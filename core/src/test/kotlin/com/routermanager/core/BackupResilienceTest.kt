package com.routermanager.core

import com.routermanager.core.adapters.dsl124.DLinkDsl124Adapter
import com.routermanager.core.api.SafeChangeExecutor
import com.routermanager.core.http.LocalHttpClient
import com.routermanager.core.model.AdapterResult
import com.routermanager.core.model.BackupRecord
import com.routermanager.core.model.BackupSnapshot
import com.routermanager.core.model.ClientLimitConfig
import com.routermanager.core.model.RouterCredentials
import com.routermanager.core.model.RouterError
import com.routermanager.core.storage.BackupDigest
import com.routermanager.core.storage.BackupStore
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.InetAddress
import java.net.ServerSocket
import java.nio.charset.StandardCharsets
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlin.concurrent.thread

/**
 * Tests reproducing the real-world DSL-124 ME_1.00 ("Server: Virtual Web 0.9") backup bug:
 * - Raw unencoded `POST /form2saveConf.cgi` body `submit.htm?saveconf.htm=Back+Settings`
 * - Close-delimited response with NO Content-Length and trailing semicolon on Content-Type
 * - Truncated XML backup / sudden socket EOF ("unexpected end of stream")
 * - Dynamic /saveconf.htm form discovery fallback
 * - HTML response disguised as HTTP 200 rejected
 * - Pure Arabic error messages & secret-free diagnostics report
 */
class BackupResilienceTest {

    private fun startRawServer(handler: (method: String, path: String, body: String, out: java.io.OutputStream) -> Unit): Pair<ServerSocket, () -> Unit> {
        val ss = ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))
        val running = java.util.concurrent.atomic.AtomicBoolean(true)
        val t = thread(isDaemon = true) {
            while (running.get()) {
                val sock = try {
                    ss.accept()
                } catch (_: Exception) {
                    break
                }
                thread(isDaemon = true) {
                    try {
                        sock.use { s ->
                            val input = s.getInputStream()
                            val headerBuf = StringBuilder()
                            var prev4 = ""
                            while (true) {
                                val b = input.read()
                                if (b == -1) break
                                headerBuf.append(b.toChar())
                                prev4 = (prev4 + b.toChar()).takeLast(4)
                                if (prev4 == "\r\n\r\n" || prev4.endsWith("\n\n")) break
                            }
                            val lines = headerBuf.toString().split(Regex("\\r?\\n"))
                            val reqLine = lines.firstOrNull().orEmpty().split(" ")
                            val method = reqLine.getOrElse(0) { "GET" }
                            val path = reqLine.getOrElse(1) { "/" }
                            val cl = lines.firstOrNull { it.startsWith("Content-Length:", true) }
                                ?.substringAfter(":")?.trim()?.toIntOrNull() ?: 0
                            val bodyBytes = ByteArray(cl)
                            var read = 0
                            while (read < cl) {
                                val n = input.read(bodyBytes, read, cl - read)
                                if (n <= 0) break
                                read += n
                            }
                            val body = String(bodyBytes, 0, read, StandardCharsets.UTF_8)
                            handler(method, path, body, s.getOutputStream())
                            s.getOutputStream().flush()
                        }
                    } catch (_: Exception) {
                    }
                }
            }
        }
        return ss to {
            running.set(false)
            try { ss.close() } catch (_: Exception) {}
            t.join(500)
        }
    }

    @Test
    fun realVirtualWeb09BackupUsesRawBodyAndCloseDelimitedXml() {
        val capturedBody = AtomicReference("")
        val capturedPath = AtomicReference("")
        val backupXml = fixture("config_backup_ok.xml")

        val (ss, stop) = startRawServer { method, path, body, out ->
            when {
                path == "/login.cgi" -> writeHttp(out, "200 OK", "text/html", "<html>OK</html>", withContentLength = true)
                path == "/status.htm" -> writeHttp(out, "200 OK", "text/html", fixture("status_device.htm"), withContentLength = true)
                path == "/form2saveConf.cgi" && method == "POST" -> {
                    capturedPath.set(path)
                    capturedBody.set(body)
                    // Exact DSL-124 ME_1.00 Virtual Web 0.9 response: NO Content-Length, trailing semicolon!
                    val hdr = "HTTP/1.1 200 OK\r\n" +
                        "Connection: close\r\n" +
                        "Server: Virtual Web 0.9\r\n" +
                        "Content-Type: application/octet-stream;\r\n" +
                        "Content-Disposition: attachment;filename=\"config.img\"\r\n" +
                        "Pragma: no-cache\r\n" +
                        "Cache-Control: no-cache\r\n\r\n"
                    out.write(hdr.toByteArray(StandardCharsets.ISO_8859_1))
                    out.write(backupXml.toByteArray(StandardCharsets.UTF_8))
                }
                else -> writeHttp(out, "404 Not Found", "text/html", "Not Found", withContentLength = true)
            }
        }
        try {
            val adapter = newAdapter(ss.localPort)
            assertTrue(adapter.login(RouterCredentials("127.0.0.1", "admin", "secret-fixture")) is AdapterResult.Success)
            val res = adapter.downloadBackup()
            assertTrue("Expected backup success, got $res", res is AdapterResult.Success)
            assertEquals("/form2saveConf.cgi", capturedPath.get())
            assertEquals("submit.htm?saveconf.htm=Back+Settings", capturedBody.get())
            val text = String((res as AdapterResult.Success).data, StandardCharsets.UTF_8)
            assertTrue(text.contains("</Config_Information_File_8671>"))

            // Diagnostics report must redact secrets & never include password or PSK value
            val report = adapter.diagnosticsLog().formatReport("0.2.1", "API 35", "127.0.0.1", adapter.adapterId, "ok")
            assertTrue(report.contains("/form2saveConf.cgi"))
            assertTrue(report.contains("Virtual Web 0.9"))
            assertFalse(report.contains("secret-fixture"))
            assertFalse(report.contains("fixture-only-not-real"))
        } finally {
            stop()
        }
    }

    @Test
    fun streamDropBeforeHeadersRetriesAndRecoversCleanly() {
        val attempts = AtomicInteger(0)
        val backupXml = fixture("config_backup_ok.xml")

        val (ss, stop) = startRawServer { _, path, _, out ->
            when (path) {
                "/login.cgi" -> writeHttp(out, "200 OK", "text/html", "<html>OK</html>", withContentLength = true)
                "/status.htm" -> writeHttp(out, "200 OK", "text/html", fixture("status_device.htm"), withContentLength = true)
                "/form2saveConf.cgi" -> {
                    if (attempts.incrementAndGet() == 1) {
                        // Simulate sudden socket EOF before response headers (triggers unexpected end of stream)
                        return@startRawServer
                    }
                    val hdr = "HTTP/1.1 200 OK\r\nConnection: close\r\nServer: Virtual Web 0.9\r\nContent-Type: application/octet-stream;\r\n\r\n"
                    out.write(hdr.toByteArray(StandardCharsets.ISO_8859_1))
                    out.write(backupXml.toByteArray(StandardCharsets.UTF_8))
                }
                else -> writeHttp(out, "404 Not Found", "text/html", "Not Found", withContentLength = true)
            }
        }
        try {
            val adapter = newAdapter(ss.localPort)
            assertTrue(adapter.login(RouterCredentials("127.0.0.1", "admin", "p")) is AdapterResult.Success)
            val res = adapter.downloadBackup()
            assertTrue("Retry should recover after dropped socket: $res", res is AdapterResult.Success)
            assertTrue(attempts.get() >= 2)
        } finally {
            stop()
        }
    }

    @Test
    fun truncatedBackupAbortsMutationWithPureArabicError() {
        val truncatedXml = fixture("config_backup_truncated.xml")
        val writeHit = AtomicInteger(0)

        val (ss, stop) = startRawServer { _, path, _, out ->
            when (path) {
                "/login.cgi" -> writeHttp(out, "200 OK", "text/html", "<html>OK</html>", withContentLength = true)
                "/status.htm" -> writeHttp(out, "200 OK", "text/html", fixture("status_device.htm"), withContentLength = true)
                "/menu.htm" -> writeHttp(out, "200 OK", "text/html", "<html><body><a href='/wladvanced.htm'>Client Limit</a></body></html>", withContentLength = true)
                "/wladvanced.htm" -> writeHttp(out, "200 OK", "text/html", fixture("wlan_advanced.htm").replace("__CHECKED__", "").replace("__MAX__", "16"), withContentLength = true)
                "/form2saveConf.cgi", "/submit.htm", "/form2saveconf.cgi" -> {
                    val hdr = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/octet-stream;\r\n\r\n"
                    out.write(hdr.toByteArray(StandardCharsets.ISO_8859_1))
                    out.write(truncatedXml.toByteArray(StandardCharsets.UTF_8))
                    if (path == "/submit.htm") writeHit.incrementAndGet()
                }
                else -> writeHttp(out, "404 Not Found", "text/html", "Not Found", withContentLength = true)
            }
        }
        try {
            val adapter = newAdapter(ss.localPort)
            val store = MemStore()
            val executor = SafeChangeExecutor(store)
            assertTrue(adapter.login(RouterCredentials("127.0.0.1", "admin", "p")) is AdapterResult.Success)

            val res = executor.applyClientLimit(adapter, "DSL-124", ClientLimitConfig(true, 4))
            assertTrue("Mutation must fail safely when backup is truncated", res is AdapterResult.Failure)
            val msg = (res as AdapterResult.Failure).error.messageArabic
            assertFalse("Must NOT leak raw English exception text: $msg", msg.contains("unexpected end of stream", ignoreCase = true))
            assertFalse("Must NOT leak EOFException: $msg", msg.contains("EOFException", ignoreCase = true))
            assertTrue("Must explain in Arabic", msg.contains("النسخة الاحتياطية"))
            assertEquals("No backup record should be saved for truncated payload", 0, store.list().size)
        } finally {
            stop()
        }
    }

    @Test
    fun discoversCustomBackupFormFromSaveConfPageWhenCandidatesFail() {
        val backupXml = fixture("config_backup_ok.xml")
        val saveConfHtml = fixture("saveconf.htm")

        val (ss, stop) = startRawServer { _, path, body, out ->
            when (path) {
                "/login.cgi" -> writeHttp(out, "200 OK", "text/html", "<html>OK</html>", withContentLength = true)
                "/status.htm" -> writeHttp(out, "200 OK", "text/html", fixture("status_device.htm"), withContentLength = true)
                "/saveconf.htm" -> writeHttp(out, "200 OK", "text/html", saveConfHtml, withContentLength = true)
                "/customSaveConf.cgi" -> {
                    assertEquals("submit.htm?saveconf.htm=Back+Settings", body)
                    val hdr = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/octet-stream;\r\n\r\n"
                    out.write(hdr.toByteArray(StandardCharsets.ISO_8859_1))
                    out.write(backupXml.toByteArray(StandardCharsets.UTF_8))
                }
                else -> writeHttp(out, "404 Not Found", "text/html", "Not Found", withContentLength = true)
            }
        }
        try {
            val adapter = newAdapter(ss.localPort)
            assertTrue(adapter.login(RouterCredentials("127.0.0.1", "admin", "p")) is AdapterResult.Success)
            val res = adapter.downloadBackup()
            assertTrue("Dynamic form discovery should succeed: $res", res is AdapterResult.Success)
            assertTrue(String((res as AdapterResult.Success).data, StandardCharsets.UTF_8).contains("</Config_Information_File_8671>"))
        } finally {
            stop()
        }
    }

    @Test
    fun htmlErrorPageDisguisedAs200IsRejectedAsBackup() {
        val (ss, stop) = startRawServer { _, path, _, out ->
            when (path) {
                "/login.cgi" -> writeHttp(out, "200 OK", "text/html", "<html>OK</html>", withContentLength = true)
                "/status.htm" -> writeHttp(out, "200 OK", "text/html", fixture("status_device.htm"), withContentLength = true)
                else -> writeHttp(out, "200 OK", "text/html", "<html><body>Error page</body></html>", withContentLength = true)
            }
        }
        try {
            val adapter = newAdapter(ss.localPort)
            assertTrue(adapter.login(RouterCredentials("127.0.0.1", "admin", "p")) is AdapterResult.Success)
            val res = adapter.downloadBackup()
            assertTrue(res is AdapterResult.Failure)
            assertTrue((res as AdapterResult.Failure).error is RouterError.BackupFailed)
        } finally {
            stop()
        }
    }

    private fun newAdapter(port: Int) = DLinkDsl124Adapter(
        httpClient = LocalHttpClient(
            connectTimeoutMs = 1500,
            readTimeoutMs = 2000,
            allowLoopbackForTests = true,
            maxRawSocketRetries = 2,
            retryDelayMs = 20L
        ),
        defaultPort = port
    )

    private fun writeHttp(out: java.io.OutputStream, status: String, contentType: String, body: String, withContentLength: Boolean) {
        val bytes = body.toByteArray(StandardCharsets.UTF_8)
        val cl = if (withContentLength) "Content-Length: ${bytes.size}\r\n" else ""
        val hdr = "HTTP/1.1 $status\r\nConnection: close\r\nContent-Type: $contentType\r\n$cl\r\n"
        out.write(hdr.toByteArray(StandardCharsets.ISO_8859_1))
        out.write(bytes)
    }

    private fun fixture(name: String): String =
        javaClass.classLoader.getResourceAsStream("fixtures/dsl124/$name")
            ?.use { String(it.readBytes(), StandardCharsets.UTF_8) }
            ?: error("Missing fixture: $name")

    private class MemStore : BackupStore {
        private val items = LinkedHashMap<String, BackupSnapshot>()
        private var seq = 1
        override fun save(adapterId: String, model: String, reason: String, payload: ByteArray): BackupRecord {
            val id = "bk-${seq++}"
            val rec = BackupRecord(id, adapterId, model, System.currentTimeMillis(), reason, payload.size, BackupDigest.sha256Short(payload))
            items[id] = BackupSnapshot(rec, payload.copyOf())
            return rec
        }
        override fun list(): List<BackupRecord> = items.values.map { it.record }
        override fun load(id: String): BackupSnapshot? = items[id]
        override fun delete(id: String): Boolean = items.remove(id) != null
    }
}
