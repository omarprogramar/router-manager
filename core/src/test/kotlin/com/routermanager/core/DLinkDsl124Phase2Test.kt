package com.routermanager.core

import com.routermanager.core.adapters.dsl124.DLinkDsl124Adapter
import com.routermanager.core.api.ContentBlockingCatalog
import com.routermanager.core.api.SafeChangeExecutor
import com.routermanager.core.api.applyAdminPasswordChange
import com.routermanager.core.api.applyContentBlockRule
import com.routermanager.core.api.applyDeviceSchedule
import com.routermanager.core.api.applyDhcpConfig
import com.routermanager.core.api.applyLanDnsFilter
import com.routermanager.core.api.applyQosConfig
import com.routermanager.core.api.applySecurityServices
import com.routermanager.core.api.applyStaticLease
import com.routermanager.core.api.applyWifiSettings
import com.routermanager.core.api.rebootRouterSafely
import com.routermanager.core.api.removeContentBlockRule
import com.routermanager.core.api.removeDeviceSchedule
import com.routermanager.core.api.removeStaticLease
import com.routermanager.core.http.LocalHttpClient
import com.routermanager.core.model.AdapterResult
import com.routermanager.core.model.AdminPasswordChange
import com.routermanager.core.model.BackupRecord
import com.routermanager.core.model.BackupSnapshot
import com.routermanager.core.model.ContentBlockRule
import com.routermanager.core.model.DeviceSchedule
import com.routermanager.core.model.DhcpConfig
import com.routermanager.core.model.LanDnsConfig
import com.routermanager.core.model.QosConfig
import com.routermanager.core.model.QosPriority
import com.routermanager.core.model.QosRule
import com.routermanager.core.model.RouterCredentials
import com.routermanager.core.model.RouterError
import com.routermanager.core.model.SecurityServicesConfig
import com.routermanager.core.model.StaticDhcpLease
import com.routermanager.core.model.WifiSettings
import com.routermanager.core.storage.BackupDigest
import com.routermanager.core.storage.BackupStore
import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.net.InetSocketAddress
import java.net.URLDecoder
import java.nio.charset.StandardCharsets

class DLinkDsl124Phase2Test {
    private lateinit var server: HttpServer
    private lateinit var adapter: DLinkDsl124Adapter
    private lateinit var store: InMemoryBackupStore
    private lateinit var executor: SafeChangeExecutor

    private var adminUser = "admin"
    private var adminPass = "fixture-pass-1"
    private var wifiEnabled = true
    private var wifiSsid = "Home-Old"
    private var wifiPass = "OldWifi1234"
    private var wifiChan = 6
    private var wifiHidden = false

    private var telnetEn = true
    private var snmpEn = true
    private var upnpEn = true
    private var remoteWebEn = false
    private var spiEn = true
    private var dosEn = false

    private var dhcpEn = true
    private var dhcpStart = "192.168.1.10"
    private var dhcpEnd = "192.168.1.100"
    private var dhcpLease = 1440
    private var dns1 = ""
    private var dns2 = ""

    private val staticLeases = LinkedHashMap<String, StaticDhcpLease>()
    private val schedules = LinkedHashMap<String, DeviceSchedule>()
    private var qosEnabled = false
    private var qosRules = mutableListOf<QosRule>()
    private val blockRules = LinkedHashMap<String, ContentBlockRule>()
    private var rebootCalled = false
    private val callLog = mutableListOf<String>()

    @Before
    fun setUp() {
        server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        val port = server.address.port
        callLog.clear()
        staticLeases.clear()
        schedules.clear()
        qosRules.clear()
        blockRules.clear()
        rebootCalled = false

        server.createContext("/login.cgi") { ex ->
            val p = parseForm(readBody(ex))
            if (p["username"] == adminUser && p["password"] == adminPass) {
                ex.responseHeaders.add("Set-Cookie", "SESSION=ok; Path=/")
                sendText(ex, 200, "OK")
            } else {
                sendText(ex, 401, fixture("login_error.htm"))
            }
        }
        server.createContext("/status.htm") { ex ->
            if (!isAuthed(ex)) return@createContext sendText(ex, 200, fixture("login_page.htm"))
            sendText(ex, 200, fixture("status_device.htm"))
        }
        server.createContext("/wlbasic.htm") { ex ->
            if (!isAuthed(ex)) return@createContext sendText(ex, 401, "Unauthorized")
            val html = fixture("wlbasic.htm")
                .replace("__EN__", if (wifiEnabled) "checked" else "")
                .replace("__SSID__", wifiSsid)
                .replace("__C0__", if (wifiChan == 0) "selected" else "")
                .replace("__C1__", if (wifiChan == 1) "selected" else "")
                .replace("__C6__", if (wifiChan == 6) "selected" else "")
                .replace("__C11__", if (wifiChan == 11) "selected" else "")
                .replace("__HID__", if (wifiHidden) "checked" else "")
            sendText(ex, 200, html)
        }
        server.createContext("/wlwpa.htm") { ex ->
            if (!isAuthed(ex)) return@createContext sendText(ex, 401, "Unauthorized")
            sendText(ex, 200, fixture("wlwpa.htm").replace("__PSK__", wifiPass))
        }
        server.createContext("/acl.htm") { ex ->
            if (!isAuthed(ex)) return@createContext sendText(ex, 401, "Unauthorized")
            val html = """
                <html><body>
                  <form method="POST" action="/submit.htm">
                    <input type="checkbox" name="telnet_en" ${if (telnetEn) "checked" else ""}>
                    <input type="checkbox" name="snmp_en" ${if (snmpEn) "checked" else ""}>
                    <input type="checkbox" name="upnp_en" ${if (upnpEn) "checked" else ""}>
                    <input type="checkbox" name="wan_http_en" ${if (remoteWebEn) "checked" else ""}>
                    <input type="submit" name="submit.htm?acl.htm" value="Save Changes">
                  </form>
                </body></html>
            """.trimIndent()
            sendText(ex, 200, html)
        }
        server.createContext("/dos.htm") { ex ->
            if (!isAuthed(ex)) return@createContext sendText(ex, 401, "Unauthorized")
            val html = fixture("dos.htm")
                .replace("__SPI__", if (spiEn) "checked" else "")
                .replace("__DOS__", if (dosEn) "checked" else "")
            sendText(ex, 200, html)
        }
        server.createContext("/dhcpd.htm") { ex ->
            if (!isAuthed(ex)) return@createContext sendText(ex, 401, "Unauthorized")
            val html = fixture("dhcpd.htm")
                .replace("__EN__", if (dhcpEn) "checked" else "")
                .replace("__START__", dhcpStart)
                .replace("__END__", dhcpEnd)
                .replace("__LEASE__", dhcpLease.toString())
                .replace("__DNS1__", dns1)
                .replace("__DNS2__", dns2)
            sendText(ex, 200, html)
        }
        server.createContext("/dhcpd_static.htm") { ex ->
            if (!isAuthed(ex)) return@createContext sendText(ex, 401, "Unauthorized")
            val rows = staticLeases.values.joinToString("\n") { "<tr><td>${it.mac}</td><td>${it.ip}</td><td>${it.label}</td></tr>" }
            sendText(ex, 200, fixture("dhcpd_static.htm").replace("__ROWS__", rows))
        }
        server.createContext("/schedule.htm") { ex ->
            if (!isAuthed(ex)) return@createContext sendText(ex, 401, "Unauthorized")
            val rows = schedules.values.joinToString("\n") {
                "<tr><td>${it.id}</td><td>${it.label}</td><td>${it.targetMac}</td><td>${it.days.joinToString(",")}</td><td>${it.startTime}</td><td>${it.endTime}</td><td>${if (it.enabled) "on" else "off"}</td></tr>"
            }
            sendText(ex, 200, fixture("schedule.htm").replace("__ROWS__", rows))
        }
        server.createContext("/qos.htm") { ex ->
            if (!isAuthed(ex)) return@createContext sendText(ex, 401, "Unauthorized")
            val rows = qosRules.joinToString("\n") {
                "<tr><td>${it.id}</td><td>${it.targetMac}</td><td>${it.label}</td><td>${it.priority.wireValue}</td></tr>"
            }
            sendText(
                ex,
                200,
                fixture("qos.htm").replace("__EN__", if (qosEnabled) "checked" else "").replace("__ROWS__", rows)
            )
        }
        server.createContext("/menu.htm") { ex ->
            if (!isAuthed(ex)) return@createContext sendText(ex, 401, "Unauthorized")
            sendText(
                ex,
                200,
                """
                <html><body>
                  <a href="/wlbasic.htm">Wi-Fi</a>
                  <a href="/wlwpa.htm">Wi-Fi Security</a>
                  <a href="/acl.htm">ACL</a>
                  <a href="/dos.htm">Firewall</a>
                  <a href="/dhcpd.htm">DHCP</a>
                  <a href="/dhcpd_static.htm">Static Leases</a>
                  <a href="/schedule.htm">Schedules</a>
                  <a href="/qos.htm">QoS</a>
                  <a href="/urlfilter.htm">URL Block</a>
                  <a href="/password.htm">Password</a>
                  <a href="/reboot.htm">Reboot</a>
                  <a href="/saveconf.htm">Backup</a>
                </body></html>
                """.trimIndent()
            )
        }
        server.createContext("/saveconf.htm") { ex ->
            if (!isAuthed(ex)) return@createContext sendText(ex, 401, "Unauthorized")
            sendText(
                ex,
                200,
                """<html><body><form method="POST" action="/submit.htm"><input type="submit" name="submit.htm?saveconf.htm" value="Back Settings"></form></body></html>"""
            )
        }
        server.createContext("/urlfilter.htm") { ex ->
            if (!isAuthed(ex)) return@createContext sendText(ex, 401, "Unauthorized")
            val rows = blockRules.values.joinToString("\n") {
                val sched = if (it.scheduleStart.isNotBlank()) "${it.scheduleStart}-${it.scheduleEnd}" else ""
                "<tr><td>${it.id}</td><td>${it.label}</td><td>${it.targetMac}</td><td>${it.categories.joinToString(",")}</td><td>${it.customDomains.joinToString(",")}</td><td>$sched</td></tr>"
            }
            sendText(ex, 200, fixture("urlfilter.htm").replace("__ROWS__", rows))
        }
        server.createContext("/password.htm") { ex ->
            if (!isAuthed(ex)) return@createContext sendText(ex, 401, "Unauthorized")
            if (ex.requestMethod.equals("GET", ignoreCase = true)) {
                sendText(
                    ex,
                    200,
                    """<html><body><form method="POST" action="/password.htm"><input type="password" name="oldpass"><input type="password" name="newpass"><input type="password" name="confpass"><input type="submit" name="submit.htm?password.htm" value="Save Changes"></form></body></html>"""
                )
                return@createContext
            }
            val p = parseForm(readBody(ex))
            if (p["oldpass"] == adminPass && !p["newpass"].isNullOrBlank()) {
                callLog.add("POST /password.htm")
                adminPass = p["newpass"]!!
                sendText(ex, 200, "OK")
            } else {
                sendText(ex, 403, "Wrong old password")
            }
        }
        server.createContext("/reboot.htm") { ex ->
            if (!isAuthed(ex)) return@createContext sendText(ex, 401, "Unauthorized")
            if (ex.requestMethod.equals("GET", ignoreCase = true)) {
                sendText(
                    ex,
                    200,
                    """<html><body><form method="POST" action="/reboot.htm"><input type="submit" name="submit.htm?reboot.htm" value="Reboot"></form></body></html>"""
                )
                return@createContext
            }
            callLog.add("POST /reboot.htm")
            rebootCalled = true
            sendText(ex, 200, "Rebooting")
        }
        server.createContext("/submit.htm") { ex ->
            val p = parseForm(readBody(ex))
            when {
                p.containsKey("submit.htm?saveconf.htm") -> {
                    callLog.add("POST /backup")
                    val bytes = fixture("config_backup_ok.xml").toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/octet-stream;")
                    ex.sendResponseHeaders(200, bytes.size.toLong())
                    ex.responseBody.use { it.write(bytes) }
                }
                p.containsKey("submit.htm?wlbasic.htm") -> {
                    callLog.add("POST /wlbasic")
                    wifiEnabled = p["wlanEnabled"] == "1"
                    wifiSsid = p["ssid"].orEmpty()
                    wifiChan = p["chan"]?.toIntOrNull() ?: 0
                    wifiHidden = p["hiddenSSID"] == "1"
                    sendText(ex, 200, "OK")
                }
                p.containsKey("submit.htm?wlwpa.htm") -> {
                    callLog.add("POST /wlwpa")
                    wifiPass = p["pskValue"].orEmpty()
                    sendText(ex, 200, "OK")
                }
                p.containsKey("submit.htm?acl.htm") -> {
                    callLog.add("POST /acl")
                    telnetEn = p["telnet_en"] == "1"
                    snmpEn = p["snmp_en"] == "1"
                    upnpEn = p["upnp_en"] == "1"
                    remoteWebEn = p["wan_http_en"] == "1"
                    sendText(ex, 200, "OK")
                }
                p.containsKey("submit.htm?dos.htm") -> {
                    callLog.add("POST /dos")
                    spiEn = p["spi_en"] == "1"
                    dosEn = p["dos_en"] == "1"
                    sendText(ex, 200, "OK")
                }
                p.containsKey("submit.htm?dhcpd.htm") -> {
                    callLog.add("POST /dhcpd")
                    dhcpEn = p["enableDhcp"] == "1"
                    dhcpStart = p["startIp"].orEmpty()
                    dhcpEnd = p["endIp"].orEmpty()
                    dhcpLease = p["leaseTime"]?.toIntOrNull() ?: 1440
                    dns1 = p["dns1"].orEmpty()
                    dns2 = p["dns2"].orEmpty()
                    sendText(ex, 200, "OK")
                }
                p.containsKey("submit.htm?dhcpd_static.htm") -> {
                    callLog.add("POST /dhcpd_static")
                    val mac = p["mac"].orEmpty().uppercase()
                    if (p["action"] == "add") {
                        staticLeases[mac] = StaticDhcpLease(mac, p["ip"].orEmpty(), p["label"].orEmpty())
                    } else {
                        staticLeases.remove(mac)
                    }
                    sendText(ex, 200, "OK")
                }
                p.containsKey("submit.htm?schedule.htm") -> {
                    callLog.add("POST /schedule")
                    val id = p["id"].orEmpty()
                    if (p["action"] == "save") {
                        val days = p["days"].orEmpty().split(",").mapNotNull { it.toIntOrNull() }.toSet()
                        schedules[id] = DeviceSchedule(
                            id, p["targetMac"].orEmpty(), p["label"].orEmpty(), days,
                            p["startTime"].orEmpty(), p["endTime"].orEmpty(), p["enabled"] == "1"
                        )
                    } else {
                        schedules.remove(id)
                    }
                    sendText(ex, 200, "OK")
                }
                p.containsKey("submit.htm?qos.htm") -> {
                    callLog.add("POST /qos")
                    qosEnabled = p["qosEnable"] == "1"
                    qosRules = p["rules"].orEmpty().split(";").filter { it.isNotBlank() }.map { entry ->
                        val parts = entry.split("|")
                        val prio = QosPriority.values().firstOrNull { it.wireValue == parts[3] } ?: QosPriority.MEDIUM
                        QosRule(parts[0], parts[1], parts[2], prio)
                    }.toMutableList()
                    sendText(ex, 200, "OK")
                }
                p.containsKey("submit.htm?urlfilter.htm") -> {
                    callLog.add("POST /urlfilter")
                    val id = p["id"].orEmpty()
                    if (p["action"] == "save") {
                        blockRules[id] = ContentBlockRule(
                            id = id,
                            targetMac = p["targetMac"].orEmpty(),
                            label = p["label"].orEmpty(),
                            categories = p["categories"].orEmpty().split(",").filter { it.isNotBlank() }.toSet(),
                            customDomains = p["customDomains"].orEmpty().split(",").filter { it.isNotBlank() },
                            scheduleStart = p["scheduleStart"].orEmpty(),
                            scheduleEnd = p["scheduleEnd"].orEmpty()
                        )
                    } else {
                        blockRules.remove(id)
                    }
                    sendText(ex, 200, "OK")
                }
                else -> sendText(ex, 404, "Not found")
            }
        }

        server.start()
        adapter = DLinkDsl124Adapter(
            httpClient = LocalHttpClient(connectTimeoutMs = 2000, readTimeoutMs = 3000, allowLoopbackForTests = true),
            defaultPort = port
        )
        store = InMemoryBackupStore()
        executor = SafeChangeExecutor(store)
        assertTrue(adapter.login(RouterCredentials("127.0.0.1", adminUser, adminPass)) is AdapterResult.Success)
        callLog.clear()
    }

    @After
    fun tearDown() = server.stop(0)

    @Test
    fun wifiSettingsRoundTripWithBackupAndVerificationAndMasking() {
        val updated = WifiSettings(true, "Beit-Omar", "NewStrongPass2026", 11, hidden = true)
        assertFalse(updated.toString().contains("NewStrongPass2026"))

        val res = executor.applyWifiSettings(adapter, "DSL-124", updated) as AdapterResult.Success
        assertTrue(res.data.applied)
        assertTrue(res.data.verified)
        assertEquals(0, callLog.indexOf("POST /backup"))
        assertTrue(callLog.indexOf("POST /wlbasic") > 0)
        assertEquals("Beit-Omar", wifiSsid)
        assertEquals("NewStrongPass2026", wifiPass)
        assertEquals(11, wifiChan)
        assertTrue(wifiHidden)
    }

    @Test
    fun securityServicesFirewallAndAdminPasswordWork() {
        val secCfg = SecurityServicesConfig(
            telnetEnabled = false,
            snmpEnabled = false,
            upnpEnabled = false,
            remoteWebEnabled = false,
            firewallSpiEnabled = true,
            dosProtectionEnabled = true
        )
        val secRes = executor.applySecurityServices(adapter, "DSL-124", secCfg) as AdapterResult.Success
        assertTrue(secRes.data.applied && secRes.data.verified)
        assertFalse(telnetEn)
        assertTrue(dosEn)

        val change = AdminPasswordChange(adminPass, "UpdatedAdmin99")
        assertFalse(change.toString().contains("UpdatedAdmin99"))
        val pwdRes = executor.applyAdminPasswordChange(adapter, "DSL-124", change) as AdapterResult.Success
        assertTrue(pwdRes.data.applied && pwdRes.data.verified)
        assertEquals("UpdatedAdmin99", adminPass)
    }

    @Test
    fun dhcpAndStaticIpReservationWork() {
        val dhcp = DhcpConfig(true, "192.168.1.20", "192.168.1.80", 720)
        val res = executor.applyDhcpConfig(adapter, "DSL-124", dhcp) as AdapterResult.Success
        assertTrue(res.data.applied && res.data.verified)
        assertEquals("192.168.1.20", dhcpStart)

        val lease = StaticDhcpLease("02:aa:bb:cc:dd:09", "192.168.1.55", "TV")
        val addRes = executor.applyStaticLease(adapter, "DSL-124", lease) as AdapterResult.Success
        assertTrue(addRes.data.applied && addRes.data.verified)

        val rmRes = executor.removeStaticLease(adapter, "DSL-124", "02:AA:BB:CC:DD:09") as AdapterResult.Success
        assertTrue(rmRes.data.applied && rmRes.data.verified)
    }

    @Test
    fun schedulesQosAndRebootWork() {
        val sch = DeviceSchedule("s1", "02:AA:BB:CC:DD:01", "وقت النوم", setOf(1, 2, 3, 4, 5), "22:00", "06:00", true)
        val sAdd = executor.applyDeviceSchedule(adapter, "DSL-124", sch) as AdapterResult.Success
        assertTrue(sAdd.data.applied && sAdd.data.verified)
        val sDel = executor.removeDeviceSchedule(adapter, "DSL-124", "s1") as AdapterResult.Success
        assertTrue(sDel.data.applied && sDel.data.verified)

        val qos = QosConfig(true, rules = listOf(QosRule("q1", "02:AA:BB:CC:DD:01", "جوالي", QosPriority.HIGH)))
        val qRes = executor.applyQosConfig(adapter, "DSL-124", qos) as AdapterResult.Success
        assertTrue(qRes.data.applied && qRes.data.verified)
        assertTrue(qRes.data.messageArabic.contains("أولوية"))

        val rebootRes = executor.rebootRouterSafely(adapter, "DSL-124") as AdapterResult.Success
        assertTrue(rebootRes.data.applied && rebootCalled)
    }

    @Test
    fun contentBlockingPresetsCustomDomainsLanDnsAndHonestCapabilitiesWork() {
        assertFalse("DSL-124 must honestly report it cannot block VPN/DoH", adapter.blockingCapabilities.canBlockVpnAndDoh)
        assertTrue(ContentBlockingCatalog.VPN_BYPASS_WARNING_ARABIC.contains("VPN"))
        assertTrue(ContentBlockingCatalog.VPN_BYPASS_WARNING_ARABIC.contains("OpenWrt"))

        val rule = ContentBlockRule(
            id = "b1",
            targetMac = "02:AA:BB:CC:DD:02",
            label = "منع المقاطع القصيرة",
            categories = setOf(ContentBlockingCatalog.CATEGORY_SHORT_VIDEO, ContentBlockingCatalog.CATEGORY_ADULT),
            customDomains = listOf("https://www.example.com/"),
            scheduleStart = "18:00",
            scheduleEnd = "23:00"
        )
        val resolved = ContentBlockingCatalog.resolveDomains(rule.categories, rule.customDomains)
        assertTrue(resolved.contains("tiktok.com"))
        assertTrue(resolved.contains("youtube.com/shorts"))
        assertTrue(resolved.contains("example.com"))

        val addRes = executor.applyContentBlockRule(adapter, "DSL-124", rule) as AdapterResult.Success
        assertTrue(addRes.data.applied && addRes.data.verified)
        assertTrue(addRes.data.messageArabic.contains("VPN"))

        val rmRes = executor.removeContentBlockRule(adapter, "DSL-124", "b1") as AdapterResult.Success
        assertTrue(rmRes.data.applied && rmRes.data.verified)

        val dnsRes = executor.applyLanDnsFilter(
            adapter,
            "DSL-124",
            LanDnsConfig(true, "1.1.1.3", "1.0.0.3", "cloudflare_family")
        ) as AdapterResult.Success
        assertTrue(dnsRes.data.applied && dnsRes.data.verified)
        assertEquals("1.1.1.3", dns1)

        // Reject invalid IPv4 DNS
        val badDns = executor.applyLanDnsFilter(adapter, "DSL-124", LanDnsConfig(true, "999.1.1.1", ""))
        assertTrue(badDns is AdapterResult.Failure && badDns.error is RouterError.InvalidInput)
    }

    private fun isAuthed(ex: HttpExchange): Boolean =
        ex.requestHeaders.getFirst("Cookie").orEmpty().contains("SESSION=ok")

    private fun readBody(ex: HttpExchange): String =
        ex.requestBody.use { String(it.readBytes(), StandardCharsets.UTF_8) }

    private fun parseForm(raw: String): Map<String, String> =
        if (raw.isBlank()) emptyMap()
        else raw.split("&").mapNotNull {
            val i = it.indexOf('=')
            if (i <= 0) null
            else URLDecoder.decode(it.substring(0, i), "UTF-8") to URLDecoder.decode(it.substring(i + 1), "UTF-8")
        }.toMap()

    private fun sendText(ex: HttpExchange, code: Int, body: String) {
        val b = body.toByteArray(StandardCharsets.UTF_8)
        ex.responseHeaders.add("Content-Type", "text/html; charset=utf-8")
        ex.sendResponseHeaders(code, b.size.toLong())
        ex.responseBody.use { it.write(b) }
    }

    private fun fixture(name: String): String =
        javaClass.classLoader.getResourceAsStream("fixtures/dsl124/$name")
            ?.use { String(it.readBytes(), StandardCharsets.UTF_8) }
            ?: error("Missing fixture: $name")

    private class InMemoryBackupStore : BackupStore {
        private val items = LinkedHashMap<String, BackupSnapshot>()
        private var seq = 1
        override fun save(adapterId: String, model: String, reason: String, payload: ByteArray): BackupRecord {
            val id = "bk-${seq++}"
            val rec = BackupRecord(id, adapterId, model, System.currentTimeMillis(), reason, payload.size, BackupDigest.sha256Short(payload))
            items[id] = BackupSnapshot(rec, payload.copyOf())
            return rec
        }
        override fun list(): List<BackupRecord> = items.values.map { it.record }.reversed()
        override fun load(id: String): BackupSnapshot? = items[id]
        override fun delete(id: String): Boolean = items.remove(id) != null
    }
}
