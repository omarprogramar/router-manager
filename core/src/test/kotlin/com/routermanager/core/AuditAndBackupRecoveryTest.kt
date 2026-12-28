package com.routermanager.core

import com.routermanager.core.adapters.dsl124.DLinkDsl124Adapter
import com.routermanager.core.api.SafeChangeExecutor
import com.routermanager.core.api.rebootRouterSafely
import com.routermanager.core.http.LocalHttpClient
import com.routermanager.core.model.AdapterResult
import com.routermanager.core.model.BackupRecord
import com.routermanager.core.model.BackupSnapshot
import com.routermanager.core.model.ClientLimitConfig
import com.routermanager.core.model.RouterCredentials
import com.routermanager.core.model.RouterError
import com.routermanager.core.model.WifiSettings
import com.routermanager.core.storage.BackupDigest
import com.routermanager.core.storage.BackupStore
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.OutputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.nio.charset.StandardCharsets
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread

/**
 * Audit & session-recovery tests for D-Link DSL-124 ME_1.00:
 * 1. Backup regression recovery: session expiry returning an HTML/redirect page triggers
 *    automatic in-memory re-login + /saveconf.htm warmup and succeeds with complete XML.
 * 2. Strict runtime audit: unconfirmed features are reported unsupported (false) and send
 *    ZERO guessed HTTP POST requests.
 * 3. Reboot executes ONLY from the real discovered form and verifies honestly by checking
 *    whether the modem actually drops connection.
 * 4. When Parent Control / URL Block is absent but DHCP has DNS inputs, contentBlocking=false
 *    while lanDnsFilter=true (DNS alternative).
 */
class AuditAndBackupRecoveryTest {

    @Test
    fun backupRecoversFromSessionExpiredHtmlViaAutoReLoginAndWarmup() {
        val loginCount = AtomicInteger(0)
        val warmupHits = AtomicInteger(0)
        val backupHits = AtomicInteger(0)
        val sessionValid = AtomicBoolean(true)
        val backupXml = fixture("config_backup_ok.xml")

        val (ss, stop) = startRawServer { method, path, _, out ->
            when {
                path == "/login.cgi" && method == "POST" -> {
                    loginCount.incrementAndGet()
                    sessionValid.set(true)
                    writeHttp(out, "200 OK", "text/html", "<html>OK</html>")
                }
                path == "/status.htm" -> {
                    if (!sessionValid.get()) writeHttp(out, "200 OK", "text/html", "<script>top.location='login.htm'</script>")
                    else writeHttp(out, "200 OK", "text/html", fixture("status_device.htm"))
                }
                path == "/saveconf.htm" && method == "GET" -> {
                    warmupHits.incrementAndGet()
                    writeHttp(out, "200 OK", "text/html", "<html><body>saveconf ready</body></html>")
                }
                path == "/form2saveConf.cgi" && method == "POST" -> {
                    val n = backupHits.incrementAndGet()
                    if (n == 1) {
                        // Simulate exact owner regression: modem returns HTML web page on stale session!
                        sessionValid.set(false)
                        writeHttp(out, "200 OK", "text/html", "<html><head><meta http-equiv='refresh' content='0;url=login.htm'></head><body>Please login</body></html>")
                    } else if (sessionValid.get()) {
                        writeRawBackup(out, backupXml)
                    } else {
                        writeHttp(out, "200 OK", "text/html", "<html><body>Expired</body></html>")
                    }
                }
                else -> writeHttp(out, "404 Not Found", "text/html", "Not Found")
            }
        }

        try {
            val adapter = newAdapter(ss.localPort)
            assertTrue(adapter.login(RouterCredentials("127.0.0.1", "admin", "secret-fixture")) is AdapterResult.Success)
            val loginsBefore = loginCount.get()

            val res = adapter.downloadBackup()
            assertTrue("Backup should auto-recover via re-login + warmup, got $res", res is AdapterResult.Success)
            assertEquals("Must re-authenticate once after HTML response", loginsBefore + 1, loginCount.get())
            assertTrue("Must warm up /saveconf.htm before retrying backup", warmupHits.get() >= 1)
            assertEquals(2, backupHits.get())
            assertTrue(String((res as AdapterResult.Success).data, StandardCharsets.UTF_8).contains("</Config_Information_File_8671>"))

            // Diagnostics report must NEVER leak the in-memory password used for re-login
            val report = adapter.diagnosticsLog().formatReport(
                "0.3.0", "API 35", "127.0.0.1", adapter.adapterId, "ok", "", adapter.featureAuditSummary()
            )
            assertFalse(report.contains("secret-fixture"))
            assertTrue(report.contains("RELOGIN"))
        } finally {
            stop()
        }
    }

    @Test
    fun unconfirmedFeaturesAreDisabledAndSendZeroGuessedRequests() {
        val requests = CopyOnWriteArrayList<String>()
        val backupXml = fixture("config_backup_ok.xml")

        val (ss, stop) = startRawServer { method, path, _, out ->
            requests.add("$method $path")
            when {
                path == "/login.cgi" -> writeHttp(out, "200 OK", "text/html", "<html>OK</html>")
                path == "/status.htm" -> writeHttp(out, "200 OK", "text/html", fixture("status_device.htm"))
                path == "/index.htm" -> writeHttp(out, "200 OK", "text/html", "<html><body><a href='/status.htm'>Info</a></body></html>")
                path == "/form2saveConf.cgi" -> writeRawBackup(out, backupXml)
                else -> writeHttp(out, "404 Not Found", "text/html", "Not Found")
            }
        }

        try {
            val adapter = newAdapter(ss.localPort)
            assertTrue(adapter.login(RouterCredentials("127.0.0.1", "admin", "secret")) is AdapterResult.Success)
            val caps = adapter.capabilities
            assertTrue(caps.backupRestore)
            assertFalse(caps.clientLimit)
            assertFalse(caps.macBlockAllow)
            assertFalse(caps.wifiSettings)
            assertFalse(caps.securityServicesControl)
            assertFalse(caps.firewallControl)
            assertFalse(caps.adminPasswordChange)
            assertFalse(caps.dhcpSettings)
            assertFalse(caps.staticDhcpLeases)
            assertFalse(caps.schedules)
            assertFalse(caps.qosPriority)
            assertFalse(caps.contentBlocking)
            assertFalse(caps.lanDnsFilter)
            assertFalse(caps.reboot)
            assertFalse(adapter.isRestoreSupported())

            requests.clear()
            assertTrue(adapter.setClientLimit(ClientLimitConfig(true, 4)) is AdapterResult.Failure)
            assertTrue(adapter.setDeviceBlocked("02:AA:BB:CC:DD:01", true) is AdapterResult.Failure)
            assertTrue(adapter.setWifiSettings(WifiSettings(true, "Test", "12345678", 1, false)) is AdapterResult.Failure)
            assertTrue(adapter.reboot() is AdapterResult.Failure)
            assertTrue(adapter.restoreBackup(backupXml.toByteArray()) is AdapterResult.Failure)
            assertTrue("Unconfirmed features MUST NOT send any guessed HTTP requests, got $requests", requests.isEmpty())

            val audit = adapter.featureAuditSummary()
            assertTrue(audit.contains("غير مدعوم على مودمك"))
            assertTrue(audit.contains("/form2saveConf.cgi"))
        } finally {
            stop()
        }
    }

    @Test
    fun rebootVerifiesHonestlyWhetherModemActuallyDropsConnection() {
        val modemDownAfterReboot = AtomicBoolean(false)
        val shouldActuallyDrop = AtomicBoolean(true)
        val backupXml = fixture("config_backup_ok.xml")

        val (ss, stop) = startRawServer { method, path, _, out ->
            when {
                path == "/login.cgi" -> writeHttp(out, "200 OK", "text/html", "<html>OK</html>")
                path == "/status.htm" -> {
                    if (modemDownAfterReboot.get()) return@startRawServer // Simulate modem offline during reboot
                    writeHttp(out, "200 OK", "text/html", fixture("status_device.htm"))
                }
                path == "/menu.htm" -> writeHttp(out, "200 OK", "text/html", "<html><body><a href='/do_reboot.htm'>Reboot</a></body></html>")
                path == "/do_reboot.htm" && method == "GET" -> writeHttp(
                    out,
                    "200 OK",
                    "text/html",
                    "<html><body><form method='POST' action='/form2Reboot.cgi'><input type='hidden' name='tok' value='r1'><input type='submit' name='rebootBtn' value='Reboot'></form></body></html>"
                )
                path == "/form2Reboot.cgi" && method == "POST" -> {
                    if (shouldActuallyDrop.get()) modemDownAfterReboot.set(true)
                    writeHttp(out, "200 OK", "text/html", "<html>Rebooting</html>")
                }
                path == "/form2saveConf.cgi" -> writeRawBackup(out, backupXml)
                else -> writeHttp(out, "404 Not Found", "text/html", "Not Found")
            }
        }

        try {
            val adapter = newAdapter(ss.localPort)
            val exec = SafeChangeExecutor(MemStore())
            assertTrue(adapter.login(RouterCredentials("127.0.0.1", "admin", "secret")) is AdapterResult.Success)
            assertTrue(adapter.capabilities.reboot)

            // Case 1: modem genuinely goes offline after reboot -> verified = true
            shouldActuallyDrop.set(true)
            val ok = exec.rebootRouterSafely(adapter, "DSL-124") as AdapterResult.Success
            assertTrue("Expected verified=true when modem goes offline: ${ok.data.messageArabic}", ok.data.verified)

            // Case 2: modem stays online ignoring reboot -> verified = false
            modemDownAfterReboot.set(false)
            shouldActuallyDrop.set(false)
            val fake = exec.rebootRouterSafely(adapter, "DSL-124") as AdapterResult.Success
            assertFalse("Expected verified=false when modem keeps responding", fake.data.verified)
            assertTrue(fake.data.messageArabic.contains("ما زال يستجيب"))
        } finally {
            stop()
        }
    }

    @Test
    fun dnsAlternativeEnabledWhenParentControlMissingAndDhcpHasDnsFields() {
        val (ss, stop) = startRawServer { _, path, _, out ->
            when (path) {
                "/login.cgi" -> writeHttp(out, "200 OK", "text/html", "<html>OK</html>")
                "/status.htm" -> writeHttp(out, "200 OK", "text/html", fixture("status_device.htm"))
                "/menu.htm" -> writeHttp(out, "200 OK", "text/html", "<html><body><a href='/dhcpd.htm'>DHCP</a></body></html>")
                "/dhcpd.htm" -> writeHttp(out, "200 OK", "text/html", fixture("dhcpd.htm"))
                else -> writeHttp(out, "404 Not Found", "text/html", "Not Found")
            }
        }
        try {
            val adapter = newAdapter(ss.localPort)
            assertTrue(adapter.login(RouterCredentials("127.0.0.1", "admin", "secret")) is AdapterResult.Success)
            assertFalse(adapter.capabilities.contentBlocking)
            assertTrue(adapter.capabilities.dhcpSettings)
            assertTrue(adapter.capabilities.lanDnsFilter)
        } finally {
            stop()
        }
    }

    private fun newAdapter(port: Int) = DLinkDsl124Adapter(
        httpClient = LocalHttpClient(
            connectTimeoutMs = 1500,
            readTimeoutMs = 1500,
            allowLoopbackForTests = true,
            maxRawSocketRetries = 1,
            retryDelayMs = 10L
        ),
        defaultPort = port,
        backupRetrySettleMs = 10L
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
