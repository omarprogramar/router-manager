package com.routermanager.core

import com.routermanager.core.adapters.dsl124.DLinkDsl124Adapter
import com.routermanager.core.api.SafeChangeExecutor
import com.routermanager.core.api.applyContentBlockRule
import com.routermanager.core.http.LocalHttpClient
import com.routermanager.core.model.AdapterResult
import com.routermanager.core.model.BackupRecord
import com.routermanager.core.model.BackupSnapshot
import com.routermanager.core.model.ContentBlockRule
import com.routermanager.core.model.RouterCredentials
import com.routermanager.core.model.RouterError
import com.routermanager.core.storage.BackupDigest
import com.routermanager.core.storage.BackupStore
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.OutputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.URLDecoder
import java.nio.charset.StandardCharsets
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread

/**
 * Field-report regression tests (DSL-124 ME_1.00):
 * - GET /urlfilter.htm returns 404, POST /submit.htm closes connection immediately
 * - Real menu discovery finds /fw-urlblock.htm -> /form2UrlFilter.cgi without guessing paths
 * - Mutating POST NEVER auto-retries when the modem drops the socket
 * - Read GET and backup POST /form2saveConf.cgi DO retry on transient socket drops
 * - Strict post-write re-read verification reports success ONLY if domain actually appears
 * - Tightened backup validation rejects stub XML, tiny text, HTML, and truncated XML
 */
class BlockingDiscoveryAndPolicyTest {

    @Test
    fun discoversRealBlockingPageFromMenuWithoutHitting404OrBlindSubmit() {
        val requests = CopyOnWriteArrayList<String>()
        val blockedUrls = CopyOnWriteArrayList<String>()
        val capturedWriteBody = java.util.concurrent.atomic.AtomicReference("")
        val backupXml = fixture("config_backup_ok.xml")

        val (ss, stop) = startRawServer { method, path, body, out ->
            requests.add("$method $path")
            when {
                path == "/login.cgi" -> writeHttp(out, "200 OK", "text/html", "<html>OK</html>")
                path == "/status.htm" -> writeHttp(out, "200 OK", "text/html", fixture("status_device.htm"))
                path == "/" || path == "/index.htm" -> writeHttp(out, "200 OK", "text/html", fixture("menu_index.htm"))
                path == "/adv_menu.htm" -> writeHttp(out, "200 OK", "text/html", fixture("adv_menu.htm"))
                path == "/fw-urlblock.htm" && method == "GET" -> {
                    val rows = blockedUrls.mapIndexed { idx, d -> "<tr><td>${idx + 1}</td><td>$d</td><td>Delete</td></tr>" }.joinToString("\n")
                    writeHttp(out, "200 OK", "text/html", fixture("real_urlblock_page.htm").replace("__ROWS__", rows))
                }
                path == "/form2UrlFilter.cgi" && method == "POST" -> {
                    capturedWriteBody.set(body)
                    val params = parseForm(body)
                    assertEquals("real-form-token-1", params["csrf_tok"])
                    assertEquals("/fw-urlblock.htm", params["submit-url"])
                    assertEquals("1", params["urlfilter_en"])
                    assertEquals("Add", params["addUrl"])
                    params["urlAddr"]?.takeIf { it.isNotBlank() }?.let { blockedUrls.add(it) }
                    writeHttp(out, "200 OK", "text/html", "<html>Saved</html>")
                }
                path == "/form2saveConf.cgi" && method == "POST" -> {
                    writeRawBackup(out, backupXml)
                }
                path == "/urlfilter.htm" -> writeHttp(out, "404 Not Found", "text/html", "Not Found")
                path == "/submit.htm" -> return@startRawServer // Simulate modem closing socket
                else -> writeHttp(out, "404 Not Found", "text/html", "Not Found")
            }
        }

        try {
            val adapter = newAdapter(ss.localPort)
            val executor = SafeChangeExecutor(MemStore())
            assertTrue(adapter.login(RouterCredentials("127.0.0.1", "admin", "secret")) is AdapterResult.Success)
            requests.clear()

            val rule = ContentBlockRule(
                id = "b1",
                targetMac = "ALL",
                label = "اختبار حظر",
                categories = emptySet(),
                customDomains = listOf("tiktok.com")
            )
            val res = executor.applyContentBlockRule(adapter, "DSL-124", rule)
            assertTrue("Expected success, got $res", res is AdapterResult.Success)
            val out = (res as AdapterResult.Success).data
            assertTrue("Expected verified=true when domain appeared on re-read: ${out.messageArabic}", out.verified)
            assertTrue(capturedWriteBody.get().contains("urlAddr=tiktok.com"))
            assertFalse("Must NOT blindly GET /urlfilter.htm", requests.any { it == "GET /urlfilter.htm" })
            assertFalse("Must NOT blindly POST /submit.htm", requests.any { it == "POST /submit.htm" })
            assertFalse("Must NOT touch forbidden WAN path", requests.any { it.contains("wan", true) })
            assertFalse("Must NOT touch forbidden firmware path", requests.any { it.contains("fwupgrade", true) })
            assertTrue(requests.contains("POST /form2saveConf.cgi"))
            assertTrue(requests.contains("POST /form2UrlFilter.cgi"))
        } finally {
            stop()
        }
    }

    @Test
    fun mutatingPostDoesNotAutoRetryWhenModemClosesSocket() {
        val writeAttempts = AtomicInteger(0)
        val backupXml = fixture("config_backup_ok.xml")

        val (ss, stop) = startRawServer { method, path, _, out ->
            when {
                path == "/login.cgi" -> writeHttp(out, "200 OK", "text/html", "<html>OK</html>")
                path == "/status.htm" -> writeHttp(out, "200 OK", "text/html", fixture("status_device.htm"))
                path == "/index.htm" -> writeHttp(out, "200 OK", "text/html", fixture("menu_index.htm"))
                path == "/adv_menu.htm" -> writeHttp(out, "200 OK", "text/html", fixture("adv_menu.htm"))
                path == "/fw-urlblock.htm" && method == "GET" -> {
                    writeHttp(out, "200 OK", "text/html", fixture("real_urlblock_page.htm").replace("__ROWS__", ""))
                }
                path == "/form2UrlFilter.cgi" && method == "POST" -> {
                    writeAttempts.incrementAndGet()
                    // Simulate modem immediately closing the connection (like real report!)
                    return@startRawServer
                }
                path == "/form2saveConf.cgi" && method == "POST" -> writeRawBackup(out, backupXml)
                else -> writeHttp(out, "404 Not Found", "text/html", "Not Found")
            }
        }

        try {
            val adapter = newAdapter(ss.localPort)
            val executor = SafeChangeExecutor(MemStore())
            assertTrue(adapter.login(RouterCredentials("127.0.0.1", "admin", "secret")) is AdapterResult.Success)

            val rule = ContentBlockRule("b1", "ALL", "tiktok", emptySet(), listOf("tiktok.com"))
            val res = executor.applyContentBlockRule(adapter, "DSL-124", rule) as AdapterResult.Success
            assertEquals("Mutating POST MUST NOT auto-retry after socket drop", 1, writeAttempts.get())
            assertFalse(res.data.applied)
            assertFalse(res.data.verified)
            assertTrue(res.data.messageArabic.contains("لم يُعد الإرسال تلقائيًا"))
        } finally {
            stop()
        }
    }

    @Test
    fun missingBlockingPageLogsDiscoveredMenuLinksAndNeverPostsToSubmit() {
        val requests = CopyOnWriteArrayList<String>()
        val backupXml = fixture("config_backup_ok.xml")

        val (ss, stop) = startRawServer { method, path, _, out ->
            requests.add("$method $path")
            when {
                path == "/login.cgi" -> writeHttp(out, "200 OK", "text/html", "<html>OK</html>")
                path == "/status.htm" -> writeHttp(out, "200 OK", "text/html", fixture("status_device.htm"))
                path == "/index.htm" -> writeHttp(out, "200 OK", "text/html", "<html><body><a href='/status.htm'>Info</a><a href='/dhcptbl.htm'>DHCP</a><a href='/wlstatbl.htm'>WiFi</a></body></html>")
                path == "/urlfilter.htm" -> writeHttp(out, "404 Not Found", "text/html", "Not Found")
                path == "/submit.htm" -> return@startRawServer
                path == "/form2saveConf.cgi" -> writeRawBackup(out, backupXml)
                else -> writeHttp(out, "404 Not Found", "text/html", "Not Found")
            }
        }

        try {
            val adapter = newAdapter(ss.localPort)
            val executor = SafeChangeExecutor(MemStore())
            assertTrue(adapter.login(RouterCredentials("127.0.0.1", "admin", "secret")) is AdapterResult.Success)
            requests.clear()

            val rule = ContentBlockRule("b1", "ALL", "test", emptySet(), listOf("example.com"))
            val res = executor.applyContentBlockRule(adapter, "DSL-124", rule)
            assertTrue("Missing blocking page must return Failure(UnsupportedFeature), got $res", res is AdapterResult.Failure)
            assertTrue((res as AdapterResult.Failure).error is RouterError.UnsupportedFeature)
            assertFalse("Must NEVER POST /submit.htm blindly", requests.contains("POST /submit.htm"))
            val report = adapter.diagnosticsLog().formatReport(
                "0.3.0", "API 35", "127.0.0.1", adapter.adapterId, "ok", adapter.discoveredBlockingSummary(), adapter.featureAuditSummary()
            )
            assertTrue("Diagnostics must record discovered menu links", report.contains("/dhcptbl.htm"))
        } finally {
            stop()
        }
    }

    @Test
    fun writeReturning200WithoutDomainOnRereadReportsUnverified() {
        val backupXml = fixture("config_backup_ok.xml")
        val (ss, stop) = startRawServer { method, path, _, out ->
            when {
                path == "/login.cgi" -> writeHttp(out, "200 OK", "text/html", "<html>OK</html>")
                path == "/status.htm" -> writeHttp(out, "200 OK", "text/html", fixture("status_device.htm"))
                path == "/index.htm" -> writeHttp(out, "200 OK", "text/html", fixture("menu_index.htm"))
                path == "/adv_menu.htm" -> writeHttp(out, "200 OK", "text/html", fixture("adv_menu.htm"))
                path == "/fw-urlblock.htm" && method == "GET" -> {
                    // Always empty rules table — simulates modem silently ignoring the POST
                    writeHttp(out, "200 OK", "text/html", fixture("real_urlblock_page.htm").replace("__ROWS__", ""))
                }
                path == "/form2UrlFilter.cgi" && method == "POST" -> {
                    writeHttp(out, "200 OK", "text/html", "<html>OK</html>")
                }
                path == "/form2saveConf.cgi" -> writeRawBackup(out, backupXml)
                else -> writeHttp(out, "404 Not Found", "text/html", "Not Found")
            }
        }

        try {
            val adapter = newAdapter(ss.localPort)
            val executor = SafeChangeExecutor(MemStore())
            assertTrue(adapter.login(RouterCredentials("127.0.0.1", "admin", "secret")) is AdapterResult.Success)
            val res = executor.applyContentBlockRule(
                adapter, "DSL-124", ContentBlockRule("b1", "ALL", "tiktok", emptySet(), listOf("tiktok.com"))
            ) as AdapterResult.Success
            assertFalse("Must NOT report verified when domain did not appear on re-read", res.data.verified)
            assertTrue(res.data.messageArabic.contains("لم تظهر فعليًا"))
        } finally {
            stop()
        }
    }

    @Test
    fun tightenedBackupValidationRejectsStubXmlAndTinyPayloads() {
        val mode = java.util.concurrent.atomic.AtomicReference("stub_xml")
        val (ss, stop) = startRawServer { _, path, _, out ->
            when (path) {
                "/login.cgi" -> writeHttp(out, "200 OK", "text/html", "<html>OK</html>")
                "/status.htm" -> writeHttp(out, "200 OK", "text/html", fixture("status_device.htm"))
                "/form2saveConf.cgi" -> when (mode.get()) {
                    "stub_xml" -> writeRawBackup(out, "<Config_Information_File_8671></Config_Information_File_8671>")
                    "tiny_text" -> writeHttp(out, "200 OK", "text/plain", "FAKE-P2-BACKUP")
                    "truncated_xml" -> writeRawBackup(out, fixture("config_backup_truncated.xml"))
                    "ok_xml" -> writeRawBackup(out, fixture("config_backup_ok.xml"))
                }
                else -> writeHttp(out, "404 Not Found", "text/html", "Not Found")
            }
        }

        try {
            val adapter = newAdapter(ss.localPort)
            assertTrue(adapter.login(RouterCredentials("127.0.0.1", "admin", "secret")) is AdapterResult.Success)

            mode.set("stub_xml")
            assertTrue("Empty Config_Information_File must be rejected", adapter.downloadBackup() is AdapterResult.Failure)

            mode.set("tiny_text")
            assertTrue("Tiny plain text must be rejected", adapter.downloadBackup() is AdapterResult.Failure)

            mode.set("truncated_xml")
            assertTrue("Truncated XML must be rejected", adapter.downloadBackup() is AdapterResult.Failure)

            mode.set("ok_xml")
            val ok = adapter.downloadBackup()
            assertTrue("Valid complete Config_Information_File must succeed: $ok", ok is AdapterResult.Success)
        } finally {
            stop()
        }
    }

    @Test
    fun readGetStillRetriesOnTransientSocketDrop() {
        val getAttempts = AtomicInteger(0)
        val (ss, stop) = startRawServer { _, path, _, out ->
            when (path) {
                "/login.cgi" -> writeHttp(out, "200 OK", "text/html", "<html>OK</html>")
                "/status.htm" -> {
                    if (getAttempts.incrementAndGet() == 2) {
                        // Drop the first getRouterInfo() call after login
                        return@startRawServer
                    }
                    writeHttp(out, "200 OK", "text/html", fixture("status_device.htm"))
                }
                else -> writeHttp(out, "404 Not Found", "text/html", "Not Found")
            }
        }
        try {
            val adapter = newAdapter(ss.localPort)
            assertTrue(adapter.login(RouterCredentials("127.0.0.1", "admin", "secret")) is AdapterResult.Success)
            val info = adapter.getRouterInfo()
            assertTrue("Idempotent GET read should retry and recover: $info", info is AdapterResult.Success)
            assertTrue(getAttempts.get() >= 3)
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

    private fun startRawServer(handler: (method: String, path: String, body: String, out: OutputStream) -> Unit): Pair<ServerSocket, () -> Unit> {
        val ss = ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))
        val running = AtomicBoolean(true)
        val t = thread(isDaemon = true) {
            while (running.get()) {
                val sock = try { ss.accept() } catch (_: Exception) { break }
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

    private fun writeHttp(out: OutputStream, status: String, contentType: String, body: String) {
        val bytes = body.toByteArray(StandardCharsets.UTF_8)
        val hdr = "HTTP/1.1 $status\r\nConnection: close\r\nContent-Type: $contentType\r\nContent-Length: ${bytes.size}\r\n\r\n"
        out.write(hdr.toByteArray(StandardCharsets.ISO_8859_1))
        out.write(bytes)
    }

    private fun writeRawBackup(out: OutputStream, xml: String) {
        val hdr = "HTTP/1.1 200 OK\r\nConnection: close\r\nServer: Virtual Web 0.9\r\nContent-Type: application/octet-stream;\r\nContent-Disposition: attachment;filename=\"config.img\"\r\n\r\n"
        out.write(hdr.toByteArray(StandardCharsets.ISO_8859_1))
        out.write(xml.toByteArray(StandardCharsets.UTF_8))
    }

    private fun parseForm(raw: String): Map<String, String> =
        if (raw.isBlank()) emptyMap()
        else raw.split("&").mapNotNull {
            val i = it.indexOf('=')
            if (i <= 0) null
            else URLDecoder.decode(it.substring(0, i), "UTF-8") to URLDecoder.decode(it.substring(i + 1), "UTF-8")
        }.toMap()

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
