package com.routermanager.core

import com.routermanager.core.adapters.dsl124.DLinkDsl124Adapter
import com.routermanager.core.api.SafeChangeExecutor
import com.routermanager.core.http.LocalHttpClient
import com.routermanager.core.model.AdapterResult
import com.routermanager.core.model.BackupRecord
import com.routermanager.core.model.BackupSnapshot
import com.routermanager.core.model.ClientLimitConfig
import com.routermanager.core.model.ConnectionType
import com.routermanager.core.model.RouterCredentials
import com.routermanager.core.model.RouterError
import com.routermanager.core.storage.BackupDigest
import com.routermanager.core.storage.BackupStore
import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.net.InetSocketAddress
import java.net.URLDecoder
import java.nio.charset.StandardCharsets

class DLinkDsl124AdapterTest {
    private lateinit var server: HttpServer
    private var port: Int = 0
    private lateinit var adapter: DLinkDsl124Adapter
    private lateinit var backupStore: InMemoryBackupStore
    private lateinit var executor: SafeChangeExecutor

    // Mutable simulated modem state
    private val validUser = "admin"
    private val validPass = "fixture-secret-only"
    private val validSessionToken = "sid-mock-12345"
    private var clientLimitEnabled = false
    private var clientLimitMax = 16
    private var macFilterEnabled = false
    private val blockedMacs = LinkedHashSet<String>()
    private var backupShouldFail = false
    private val callLog = mutableListOf<String>()

    @Before
    fun setUp() {
        server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        port = server.address.port
        callLog.clear()
        clientLimitEnabled = false
        clientLimitMax = 16
        macFilterEnabled = false
        blockedMacs.clear()
        backupShouldFail = false

        server.createContext("/login.htm") { ex ->
            callLog.add("GET /login.htm")
            sendText(ex, 200, fixture("login_page.htm"))
        }

        server.createContext("/login.cgi") { ex ->
            callLog.add("POST /login.cgi")
            val params = parseForm(readBody(ex))
            if (params["username"] == validUser && params["password"] == validPass) {
                ex.responseHeaders.add("Set-Cookie", "SESSION=$validSessionToken; Path=/")
                sendText(ex, 200, "<html><body>OK</body></html>")
            } else {
                sendText(ex, 401, fixture("login_error.htm"))
            }
        }

        server.createContext("/logout.htm") { ex ->
            callLog.add("GET /logout.htm")
            ex.responseHeaders.add("Set-Cookie", "SESSION=deleted; Path=/")
            sendText(ex, 200, "<html><body>Logged out</body></html>")
        }

        server.createContext("/status.htm") { ex ->
            callLog.add("GET /status.htm")
            if (!isAuthenticated(ex)) {
                sendText(ex, 200, fixture("login_page.htm"))
                return@createContext
            }
            sendText(ex, 200, fixture("status_device.htm"))
        }

        server.createContext("/wlstatbl.htm") { ex ->
            callLog.add("GET /wlstatbl.htm")
            if (!isAuthenticated(ex)) {
                sendText(ex, 401, fixture("login_error.htm"))
                return@createContext
            }
            sendText(ex, 200, fixture("status_wireless_clients.htm"))
        }

        server.createContext("/dhcptbl.htm") { ex ->
            callLog.add("GET /dhcptbl.htm")
            if (!isAuthenticated(ex)) {
                sendText(ex, 401, fixture("login_error.htm"))
                return@createContext
            }
            sendText(ex, 200, fixture("status_dhcp_clients.htm"))
        }

        server.createContext("/wladvanced.htm") { ex ->
            callLog.add("GET /wladvanced.htm")
            if (!isAuthenticated(ex)) {
                sendText(ex, 401, fixture("login_error.htm"))
                return@createContext
            }
            val html = fixture("wlan_advanced.htm")
                .replace("__CHECKED__", if (clientLimitEnabled) "checked" else "")
                .replace("__MAX__", clientLimitMax.toString())
            sendText(ex, 200, html)
        }

        server.createContext("/fw-macfilter.htm") { ex ->
            callLog.add("GET /fw-macfilter.htm")
            if (!isAuthenticated(ex)) {
                sendText(ex, 401, fixture("login_error.htm"))
                return@createContext
            }
            val rows = blockedMacs.joinToString("\n") { "<tr><td>$it</td><td>blocked</td></tr>" }
            val html = fixture("mac_filter.htm")
                .replace("__CHECKED__", if (macFilterEnabled) "checked" else "")
                .replace("__ROWS__", rows)
            sendText(ex, 200, html)
        }

        server.createContext("/acl.htm") { ex ->
            callLog.add("GET /acl.htm")
            if (!isAuthenticated(ex)) {
                sendText(ex, 401, fixture("login_error.htm"))
                return@createContext
            }
            sendText(ex, 200, fixture("acl_security.htm"))
        }

        server.createContext("/submit.htm") { ex ->
            val raw = readBody(ex)
            val params = parseForm(raw)
            when {
                params.containsKey("submit.htm?saveconf.htm") -> {
                    callLog.add("POST /submit.htm#backup")
                    if (!isAuthenticated(ex)) {
                        sendText(ex, 401, "Unauthorized")
                        return@createContext
                    }
                    if (backupShouldFail) {
                        sendText(ex, 500, "Backup Error")
                        return@createContext
                    }
                    val payload = buildString {
                        appendLine("<Config_Information_File_8671>")
                        appendLine("<V N=\"CLIENT_LIMIT_ENABLE\" V=\"$clientLimitEnabled\"/>")
                        appendLine("<V N=\"CLIENT_LIMIT_MAX\" V=\"$clientLimitMax\"/>")
                        appendLine("<V N=\"BLOCKED_MACS\" V=\"${blockedMacs.joinToString(",")}\"/>")
                        appendLine("</Config_Information_File_8671>")
                    }.toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/octet-stream;")
                    ex.sendResponseHeaders(200, payload.size.toLong())
                    ex.responseBody.use { it.write(payload) }
                }
                params.containsKey("submit.htm?wladvanced.htm") -> {
                    callLog.add("POST /submit.htm#wladvanced")
                    if (!isAuthenticated(ex)) {
                        sendText(ex, 401, "Unauthorized")
                        return@createContext
                    }
                    clientLimitEnabled = params["clientLimitEnable"] == "1"
                    clientLimitMax = params["maxClients"]?.toIntOrNull() ?: clientLimitMax
                    sendText(ex, 200, "<html><body>Saved</body></html>")
                }
                params.containsKey("submit.htm?fw-macfilter.htm") -> {
                    callLog.add("POST /submit.htm#macfilter")
                    if (!isAuthenticated(ex)) {
                        sendText(ex, 401, "Unauthorized")
                        return@createContext
                    }
                    val action = params["action"]
                    val mac = params["macAddress"]?.uppercase()
                    if (action == "add" && !mac.isNullOrBlank()) {
                        macFilterEnabled = true
                        blockedMacs.add(mac)
                    } else if (action == "delete" && !mac.isNullOrBlank()) {
                        blockedMacs.remove(mac)
                    }
                    sendText(ex, 200, "<html><body>Updated</body></html>")
                }
                else -> sendText(ex, 404, "Not Found")
            }
        }

        server.createContext("/menu.htm") { ex ->
            callLog.add("GET /menu.htm")
            if (!isAuthenticated(ex)) {
                sendText(ex, 401, fixture("login_error.htm"))
                return@createContext
            }
            sendText(
                ex,
                200,
                """
                <html><body>
                  <a href="/status.htm">Device Info</a>
                  <a href="/wlstatbl.htm">Wireless Clients</a>
                  <a href="/dhcptbl.htm">DHCP Clients</a>
                  <a href="/wladvanced.htm">Client Limit</a>
                  <a href="/fw-macfilter.htm">MAC Filter</a>
                  <a href="/acl.htm">ACL</a>
                  <a href="/saveconf.htm">Backup</a>
                  <a href="/restore.htm">Restore</a>
                </body></html>
                """.trimIndent()
            )
        }

        server.createContext("/saveconf.htm") { ex ->
            callLog.add("GET /saveconf.htm")
            if (!isAuthenticated(ex)) return@createContext sendText(ex, 401, "Unauthorized")
            sendText(
                ex,
                200,
                """<html><body><form method="POST" action="/submit.htm"><input type="submit" name="submit.htm?saveconf.htm" value="Back Settings"></form></body></html>"""
            )
        }

        server.createContext("/restore.htm") { ex ->
            if (ex.requestMethod.equals("GET", ignoreCase = true)) {
                if (!isAuthenticated(ex)) return@createContext sendText(ex, 401, "Unauthorized")
                sendText(
                    ex,
                    200,
                    """<html><body><form method="POST" enctype="multipart/form-data" action="/restore.htm"><input type="file" name="binary"><input type="submit" name="submit.htm?restore.htm" value="Restore Settings"></form></body></html>"""
                )
                return@createContext
            }
            callLog.add("POST /restore.htm")
            if (!isAuthenticated(ex)) {
                sendText(ex, 401, "Unauthorized")
                return@createContext
            }
            val body = readBody(ex)
            assertTrue(body.contains("Config_Information_File_8671"))
            sendText(ex, 200, "<html><body>Restored</body></html>")
        }

        server.start()
        adapter = DLinkDsl124Adapter(
            httpClient = LocalHttpClient(connectTimeoutMs = 2000, readTimeoutMs = 3000, allowLoopbackForTests = true),
            defaultPort = port
        )
        backupStore = InMemoryBackupStore()
        executor = SafeChangeExecutor(backupStore)
    }

    @After
    fun tearDown() {
        server.stop(0)
    }

    @Test
    fun loginSuccessAndReadInfo() {
        val result = adapter.login(RouterCredentials("127.0.0.1", validUser, validPass))
        assertTrue("Expected login success, got $result", result is AdapterResult.Success)
        val info = (result as AdapterResult.Success).data
        assertEquals("DSL-124", info.model)
        assertEquals("ME_1.00", info.firmwareVersion)
        assertEquals("Home-Test-WiFi", info.ssid)
        assertEquals(true, info.wirelessEnabled)
        assertEquals("WPA2/AES", info.wirelessEncryption)
    }

    @Test
    fun wrongPasswordReturnsClearArabicError() {
        val result = adapter.login(RouterCredentials("127.0.0.1", validUser, "wrong-pass"))
        assertTrue(result is AdapterResult.Failure)
        val err = (result as AdapterResult.Failure).error
        assertTrue("Expected WrongPassword, got $err", err is RouterError.WrongPassword)
        assertTrue(err.messageArabic.contains("كلمة المرور"))
    }

    @Test
    fun readConnectedDevicesMergesDhcpAndWirelessWithEstimatedTag() {
        assertTrue(adapter.login(RouterCredentials("127.0.0.1", validUser, validPass)) is AdapterResult.Success)
        val result = adapter.getConnectedDevices()
        assertTrue("Expected devices success, got $result", result is AdapterResult.Success)
        val devices = (result as AdapterResult.Success).data
        assertEquals(3, devices.size)

        val galaxy = devices.first { it.mac == "02:AA:BB:CC:DD:01" }
        assertEquals("Galaxy-A54", galaxy.displayName())
        assertEquals("192.168.1.101", galaxy.ip)
        assertEquals(ConnectionType.WIFI, galaxy.connectionType)
        assertEquals(12450L, galaxy.txPackets)
        assertEquals(48210L, galaxy.rxPackets)
        assertTrue(galaxy.activityEstimated)

        val unnamed = devices.first { it.mac == "02:AA:BB:CC:DD:02" }
        assertTrue(unnamed.displayName().contains("DD:02"))

        val tv = devices.first { it.mac == "02:AA:BB:CC:DD:03" }
        assertEquals(ConnectionType.WIRED, tv.connectionType)
        assertEquals("Smart-TV", tv.displayName())
    }

    @Test
    fun blockAndUnblockDeviceEnforcesBackupFirstAndVerification() {
        assertTrue(adapter.login(RouterCredentials("127.0.0.1", validUser, validPass)) is AdapterResult.Success)
        callLog.clear()

        val blockRes = executor.applyDeviceBlock(
            adapter = adapter,
            model = "DSL-124",
            mac = "02-aa-bb-cc-dd-01",
            blocked = true,
            deviceLabel = "Galaxy-A54"
        )
        assertTrue(blockRes is AdapterResult.Success)
        val blockOutcome = (blockRes as AdapterResult.Success).data
        assertTrue(blockOutcome.applied)
        assertTrue(blockOutcome.verified)
        assertNotNull(blockOutcome.backupRecord)
        assertEquals(1, backupStore.list().size)

        // Verify strict order: backup BEFORE write BEFORE re-read verification
        val backupIdx = callLog.indexOf("POST /submit.htm#backup")
        val writeIdx = callLog.indexOf("POST /submit.htm#macfilter")
        val verifyIdx = callLog.lastIndexOf("GET /fw-macfilter.htm")
        assertTrue("Backup must happen before MAC filter write: $callLog", backupIdx in 0 until writeIdx)
        assertTrue("Verification GET must happen after write: $callLog", verifyIdx > writeIdx)

        // Unblock and verify
        val unblockRes = executor.applyDeviceBlock(
            adapter = adapter,
            model = "DSL-124",
            mac = "02:AA:BB:CC:DD:01",
            blocked = false,
            deviceLabel = "Galaxy-A54"
        )
        val unblockOutcome = (unblockRes as AdapterResult.Success).data
        assertTrue(unblockOutcome.applied)
        assertTrue(unblockOutcome.verified)
        assertFalse(blockedMacs.contains("02:AA:BB:CC:DD:01"))
    }

    @Test
    fun setClientLimitEnforcesBackupFirstAndVerification() {
        assertTrue(adapter.login(RouterCredentials("127.0.0.1", validUser, validPass)) is AdapterResult.Success)
        callLog.clear()

        val res = executor.applyClientLimit(
            adapter = adapter,
            model = "DSL-124",
            config = ClientLimitConfig(enabled = true, maxClients = 5)
        )
        assertTrue(res is AdapterResult.Success)
        val outcome = (res as AdapterResult.Success).data
        assertTrue(outcome.applied)
        assertTrue(outcome.verified)
        assertTrue(clientLimitEnabled)
        assertEquals(5, clientLimitMax)
        assertTrue(outcome.messageArabic.contains("5"))

        val backupIdx = callLog.indexOf("POST /submit.htm#backup")
        val writeIdx = callLog.indexOf("POST /submit.htm#wladvanced")
        val verifyIdx = callLog.lastIndexOf("GET /wladvanced.htm")
        assertTrue(backupIdx in 0 until writeIdx)
        assertTrue(verifyIdx > writeIdx)
    }

    @Test
    fun connectionFailureAndNonLocalAddressAreRejectedSafely() {
        // Closed local port -> RouterNotFound
        val unreachableAdapter = DLinkDsl124Adapter(
            httpClient = LocalHttpClient(connectTimeoutMs = 500, readTimeoutMs = 500, allowLoopbackForTests = true),
            defaultPort = 1
        )
        val connFail = unreachableAdapter.login(RouterCredentials("127.0.0.1", "admin", "test"))
        assertTrue(connFail is AdapterResult.Failure)
        val err = (connFail as AdapterResult.Failure).error
        assertTrue("Expected unreachable/timeout error, got $err", err is RouterError.RouterNotFound || err is RouterError.ConnectionTimeout)

        // Public internet host -> NonLocalAddressRejected
        val externalReject = adapter.probe("8.8.8.8")
        assertTrue(externalReject is AdapterResult.Failure)
        assertTrue((externalReject as AdapterResult.Failure).error is RouterError.NonLocalAddressRejected)
    }

    @Test
    fun securityAuditDetectsOpenServicesAndBackupRestoreWorks() {
        assertTrue(adapter.login(RouterCredentials("127.0.0.1", validUser, validPass)) is AdapterResult.Success)
        val audit = (adapter.getSecurityAudit() as AdapterResult.Success).data
        assertEquals(true, audit.telnetEnabled)
        assertEquals(false, audit.snmpEnabled)
        assertEquals(true, audit.upnpEnabled)
        assertEquals(false, audit.remoteWebEnabled)

        val backup = (executor.createManualBackup(adapter, "DSL-124", "اختبار") as AdapterResult.Success).data
        val restored = (executor.restoreBackupWithSafetySnapshot(adapter, "DSL-124", backup.id) as AdapterResult.Success).data
        assertTrue(restored.applied)
        assertTrue(restored.verified)
        assertEquals(2, backupStore.list().size)
    }

    @Test
    fun backupFailureAbortsMutation() {
        assertTrue(adapter.login(RouterCredentials("127.0.0.1", validUser, validPass)) is AdapterResult.Success)
        backupShouldFail = true
        callLog.clear()

        val res = executor.applyClientLimit(
            adapter = adapter,
            model = "DSL-124",
            config = ClientLimitConfig(enabled = true, maxClients = 3)
        )
        assertTrue(res is AdapterResult.Failure)
        assertTrue((res as AdapterResult.Failure).error is RouterError.BackupFailed)
        assertFalse("Write MUST NOT run when backup fails", callLog.contains("POST /submit.htm#wladvanced"))
        assertFalse(clientLimitEnabled)
    }

    private fun isAuthenticated(ex: HttpExchange): Boolean {
        val cookie = ex.requestHeaders.getFirst("Cookie").orEmpty()
        return cookie.contains("SESSION=$validSessionToken")
    }

    private fun readBody(ex: HttpExchange): String {
        return ex.requestBody.use { String(it.readBytes(), StandardCharsets.UTF_8) }
    }

    private fun parseForm(raw: String): Map<String, String> {
        if (raw.isBlank()) return emptyMap()
        return raw.split("&").mapNotNull { pair ->
            val idx = pair.indexOf('=')
            if (idx <= 0) null
            else {
                val k = URLDecoder.decode(pair.substring(0, idx), "UTF-8")
                val v = URLDecoder.decode(pair.substring(idx + 1), "UTF-8")
                k to v
            }
        }.toMap()
    }

    private fun sendText(ex: HttpExchange, code: Int, body: String) {
        val bytes = body.toByteArray(StandardCharsets.UTF_8)
        ex.responseHeaders.add("Content-Type", "text/html; charset=utf-8")
        ex.sendResponseHeaders(code, bytes.size.toLong())
        ex.responseBody.use { it.write(bytes) }
    }

    private fun fixture(name: String): String {
        return javaClass.classLoader.getResourceAsStream("fixtures/dsl124/$name")
            ?.use { String(it.readBytes(), StandardCharsets.UTF_8) }
            ?: error("Missing fixture: $name")
    }

    private class InMemoryBackupStore : BackupStore {
        private val items = LinkedHashMap<String, BackupSnapshot>()
        private var seq = 1

        override fun save(adapterId: String, model: String, reason: String, payload: ByteArray): BackupRecord {
            val id = "bk-${seq++}"
            val record = BackupRecord(
                id = id,
                adapterId = adapterId,
                model = model,
                createdAtEpochMs = System.currentTimeMillis(),
                reason = reason,
                sizeBytes = payload.size,
                sha256Short = BackupDigest.sha256Short(payload)
            )
            items[id] = BackupSnapshot(record, payload.copyOf())
            return record
        }

        override fun list(): List<BackupRecord> = items.values.map { it.record }.reversed()
        override fun load(id: String): BackupSnapshot? = items[id]
        override fun delete(id: String): Boolean = items.remove(id) != null
    }
}
