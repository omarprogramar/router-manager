package com.routermanager.core.adapters.dsl124

import com.routermanager.core.api.ContentBlockingCapabilities
import com.routermanager.core.api.RouterAdapter
import com.routermanager.core.api.SafeChangeExecutor
import com.routermanager.core.http.HttpResult
import com.routermanager.core.http.LocalHttpClient
import com.routermanager.core.model.AdapterResult
import com.routermanager.core.model.AdminPasswordChange
import com.routermanager.core.model.ClientLimitConfig
import com.routermanager.core.model.ConnectedDevice
import com.routermanager.core.model.ContentBlockRule
import com.routermanager.core.model.DeviceSchedule
import com.routermanager.core.model.DhcpConfig
import com.routermanager.core.model.EnforcementLevel
import com.routermanager.core.model.LanDnsConfig
import com.routermanager.core.model.MacFilterPolicy
import com.routermanager.core.model.MacFilterState
import com.routermanager.core.model.ProbeResult
import com.routermanager.core.model.QosConfig
import com.routermanager.core.model.RouterCapabilities
import com.routermanager.core.model.RouterCredentials
import com.routermanager.core.model.RouterError
import com.routermanager.core.model.RouterInfo
import com.routermanager.core.model.SecurityAudit
import com.routermanager.core.model.SecurityServicesConfig
import com.routermanager.core.model.StaticDhcpLease
import com.routermanager.core.model.WifiSettings

/**
 * Isolated adapter for D-Link DSL-124 (firmware ME_1.00).
 *
 * All DSL-124 specific URL paths, form payloads, and HTML parsing live exclusively in this
 * package so future router families (TP-Link, Tenda, OpenWrt) can be plugged in via RouterAdapter
 * without touching the UI or core safety executor.
 *
 * Strictly forbids PPPoE/WAN and firmware-update paths.
 */
class DLinkDsl124Adapter(
    private val httpClient: LocalHttpClient = LocalHttpClient(),
    private val defaultPort: Int = 80
) : RouterAdapter {

    override fun diagnosticsLog(): com.routermanager.core.http.HttpDiagnosticsLog = httpClient.diagnostics

    override val adapterId: String = "dlink-dsl124-me100"
    override val displayNameArabic: String = "D-Link DSL-124 (ME_1.00)"
    override val supportedModels: List<String> = listOf("DSL-124", "ME_1.00")

    override val capabilities: RouterCapabilities = RouterCapabilities(
        connectedDevices = true,
        estimatedPacketActivity = true,
        exactByteQuotas = false,        // DSL-124 exposes packet counters only, NOT per-device byte quotas
        clientLimit = true,
        macBlockAllow = true,
        backupRestore = true,
        securityAudit = true,
        qosSpeedLimit = false,          // Numeric speed cap NOT confirmed on DSL-124 ME_1.00
        schedules = true,               // Online Time Limit / Schedules (PROVISIONAL endpoints)
        wifiSettings = true,            // Wireless Setup (PROVISIONAL endpoints)
        adminPasswordChange = true,     // Maintenance -> Admin Password (PROVISIONAL)
        securityServicesControl = true, // ACL Telnet/SNMP/UPnP/Remote Web (PROVISIONAL)
        firewallControl = true,         // SPI / DoS Settings (PROVISIONAL)
        dhcpSettings = true,            // Local Network -> DHCP Server (PROVISIONAL)
        staticDhcpLeases = true,        // DHCP static IP reservation (PROVISIONAL)
        qosPriority = true,             // Traffic priority queue (NOT numeric Mbps cap)
        contentBlocking = true,         // Parent Control / URL Block (PROVISIONAL)
        lanDnsFilter = true,            // LAN DHCP DNS family filter (no WAN/PPPoE touched!)
        reboot = true                   // Maintenance -> Reboot (PROVISIONAL)
    )

    override val blockingCapabilities: ContentBlockingCapabilities = ContentBlockingCapabilities(
        supportedLevels = setOf(EnforcementLevel.URL_AND_PARENT_CONTROL, EnforcementLevel.LAN_DNS_FILTER),
        supportsPerDeviceTarget = true,
        supportsSchedules = true,
        supportsLanDnsOverride = true,
        canBlockVpnAndDoh = false // Honest: VPN / DoH / DoT can bypass DSL-124; OpenWrt needed for deep firewall
    )

    private var baseUrl: String? = null
    private var currentGatewayIp: String = ""
    private var currentUsername: String = "admin"
    private var lastLoginUsedDefaultPassword: Boolean = false
    private var cachedBlockingDiscovery: Dsl124MenuDiscovery.DiscoveryResult? = null

    override fun discoveredBlockingSummary(): String =
        cachedBlockingDiscovery?.diagnosticSummary().orEmpty()

    override fun probe(gatewayIp: String): AdapterResult<ProbeResult> {
        val targetBase = buildBaseUrl(gatewayIp)
        val res = httpClient.get(targetBase, Dsl124Endpoints.STATUS_DEVICE)
        val fallbackRes = if (res is HttpResult.Ok && res.response.code in 200..399) {
            res
        } else {
            httpClient.get(targetBase, Dsl124Endpoints.LOGIN_PAGE)
        }

        return when (fallbackRes) {
            is HttpResult.Err -> AdapterResult.Failure(fallbackRes.error)
            is HttpResult.Ok -> {
                val body = fallbackRes.response.bodyText
                if (Dsl124HtmlParser.looksLikeDsl124(body)) {
                    AdapterResult.Success(
                        ProbeResult(
                            reachable = true,
                            matchedAdapterId = adapterId,
                            detectedModel = "D-Link DSL-124",
                            summaryArabic = "تم اكتشاف مودم D-Link DSL-124 على $gatewayIp."
                        )
                    )
                } else {
                    AdapterResult.Success(
                        ProbeResult(
                            reachable = true,
                            matchedAdapterId = null,
                            detectedModel = "",
                            summaryArabic = "تم الوصول إلى بوابة الشبكة $gatewayIp لكن الواجهة لا تبدو كمودم DSL-124."
                        )
                    )
                }
            }
        }
    }

    override fun login(credentials: RouterCredentials): AdapterResult<RouterInfo> {
        val gateway = credentials.gatewayIp.trim()
        if (gateway.isEmpty()) {
            return AdapterResult.Failure(RouterError.InvalidInput("أدخل عنوان المودم أولًا (مثل 192.168.1.1)."))
        }
        if (credentials.username.isBlank()) {
            return AdapterResult.Failure(RouterError.InvalidInput("أدخل اسم المستخدم."))
        }

        val targetBase = buildBaseUrl(gateway)
        httpClient.clearSession()
        httpClient.setBasicAuth(credentials.username.trim(), credentials.password)

        val loginRes = httpClient.postForm(
            baseUrl = targetBase,
            path = Dsl124Endpoints.LOGIN_SUBMIT,
            form = mapOf(
                "username" to credentials.username.trim(),
                "password" to credentials.password,
                "submit.htm?login.htm" to "Send"
            )
        )

        if (loginRes is HttpResult.Err) {
            return AdapterResult.Failure(loginRes.error)
        }

        val loginHttp = (loginRes as HttpResult.Ok).response
        if (loginHttp.code == 401 || loginHttp.code == 403 || Dsl124HtmlParser.looksLikeAuthError(loginHttp.bodyText)) {
            httpClient.clearSession()
            return AdapterResult.Failure(RouterError.WrongPassword())
        }

        val statusRes = httpClient.get(targetBase, Dsl124Endpoints.STATUS_DEVICE)
        if (statusRes is HttpResult.Err) {
            httpClient.clearSession()
            return AdapterResult.Failure(statusRes.error)
        }
        val statusHttp = (statusRes as HttpResult.Ok).response
        if (statusHttp.code == 401 || statusHttp.code == 403 ||
            Dsl124HtmlParser.looksLikeAuthError(statusHttp.bodyText) ||
            Dsl124HtmlParser.looksLikeLoginPage(statusHttp.bodyText)
        ) {
            httpClient.clearSession()
            return AdapterResult.Failure(RouterError.WrongPassword())
        }

        if (statusHttp.code !in 200..299) {
            httpClient.clearSession()
            return AdapterResult.Failure(RouterError.RouterNotFound(gateway))
        }

        baseUrl = targetBase
        currentGatewayIp = gateway
        currentUsername = credentials.username.trim()
        lastLoginUsedDefaultPassword = isKnownDefaultPassword(credentials.username, credentials.password)

        val info = Dsl124HtmlParser.parseDeviceInfo(statusHttp.bodyText, adapterId, gateway)
        return AdapterResult.Success(info)
    }

    override fun logout() {
        baseUrl?.let { httpClient.get(it, Dsl124Endpoints.LOGOUT) }
        httpClient.clearSession()
        baseUrl = null
        currentGatewayIp = ""
        lastLoginUsedDefaultPassword = false
        cachedBlockingDiscovery = null
    }

    override fun getRouterInfo(): AdapterResult<RouterInfo> {
        val targetBase = requireBaseUrl() ?: return AdapterResult.Failure(RouterError.SessionExpired())
        return when (val res = httpGetSafe(targetBase, Dsl124Endpoints.STATUS_DEVICE)) {
            is AdapterResult.Failure -> res
            is AdapterResult.Success -> {
                if (Dsl124HtmlParser.looksLikeLoginPage(res.data)) {
                    AdapterResult.Failure(RouterError.SessionExpired())
                } else {
                    AdapterResult.Success(Dsl124HtmlParser.parseDeviceInfo(res.data, adapterId, currentGatewayIp))
                }
            }
        }
    }

    override fun getConnectedDevices(): AdapterResult<List<ConnectedDevice>> {
        val targetBase = requireBaseUrl() ?: return AdapterResult.Failure(RouterError.SessionExpired())
        val wirelessHtml = when (val res = httpGetSafe(targetBase, Dsl124Endpoints.STATUS_WIRELESS_CLIENTS)) {
            is AdapterResult.Success -> res.data
            is AdapterResult.Failure -> return res
        }
        if (Dsl124HtmlParser.looksLikeLoginPage(wirelessHtml)) {
            return AdapterResult.Failure(RouterError.SessionExpired())
        }
        val dhcpHtml = httpGetSafe(targetBase, Dsl124Endpoints.STATUS_DHCP_CLIENTS).getOrNull().orEmpty()
        val macFilter = getMacFilterState().getOrNull()
        val blocked = if (macFilter != null && macFilter.enabled && macFilter.policy == MacFilterPolicy.DENY_LIST) {
            macFilter.entries
        } else {
            emptySet()
        }
        val wirelessRows = Dsl124HtmlParser.parseWirelessClients(wirelessHtml)
        val dhcpRows = if (dhcpHtml.isNotBlank()) Dsl124HtmlParser.parseDhcpClients(dhcpHtml) else emptyList()
        return AdapterResult.Success(Dsl124HtmlParser.mergeDevices(wirelessRows, dhcpRows, blocked))
    }

    override fun getClientLimit(): AdapterResult<ClientLimitConfig> {
        val targetBase = requireBaseUrl() ?: return AdapterResult.Failure(RouterError.SessionExpired())
        return when (val res = httpGetSafe(targetBase, Dsl124Endpoints.WLAN_ADVANCED_PAGE)) {
            is AdapterResult.Failure -> res
            is AdapterResult.Success -> {
                if (Dsl124HtmlParser.looksLikeLoginPage(res.data)) AdapterResult.Failure(RouterError.SessionExpired())
                else AdapterResult.Success(Dsl124HtmlParser.parseClientLimit(res.data))
            }
        }
    }

    override fun setClientLimit(config: ClientLimitConfig): AdapterResult<Unit> =
        postProtectedForm(
            Dsl124Endpoints.WLAN_ADVANCED_SUBMIT,
            mapOf(
                "clientLimitEnable" to if (config.enabled) "1" else "0",
                "maxClients" to config.maxClients.coerceIn(config.supportedMin, config.supportedMax).toString(),
                "submit.htm?wladvanced.htm" to "Save Changes"
            )
        )

    override fun getMacFilterState(): AdapterResult<MacFilterState> {
        val targetBase = requireBaseUrl() ?: return AdapterResult.Failure(RouterError.SessionExpired())
        return when (val res = httpGetSafe(targetBase, Dsl124Endpoints.MAC_FILTER_PAGE)) {
            is AdapterResult.Failure -> res
            is AdapterResult.Success -> {
                if (Dsl124HtmlParser.looksLikeLoginPage(res.data)) AdapterResult.Failure(RouterError.SessionExpired())
                else AdapterResult.Success(Dsl124HtmlParser.parseMacFilter(res.data))
            }
        }
    }

    override fun setDeviceBlocked(mac: String, blocked: Boolean): AdapterResult<Unit> {
        val normalizedMac = SafeChangeExecutor.normalizeMac(mac)
            ?: return AdapterResult.Failure(RouterError.InvalidInput("عنوان MAC غير صالح: $mac"))
        val form = if (blocked) {
            mapOf(
                "enableMacFilter" to "1",
                "defaultPolicy" to "deny",
                "macAddress" to normalizedMac,
                "action" to "add",
                "submit.htm?fw-macfilter.htm" to "Add Filter"
            )
        } else {
            mapOf(
                "macAddress" to normalizedMac,
                "action" to "delete",
                "submit.htm?fw-macfilter.htm" to "Delete Selected"
            )
        }
        return postProtectedForm(Dsl124Endpoints.MAC_FILTER_SUBMIT, form)
    }

    override fun downloadBackup(): AdapterResult<ByteArray> {
        val targetBase = requireBaseUrl() ?: return AdapterResult.Failure(RouterError.SessionExpired())

        // Attempt 1..N: try documented DSL-124 ME_1.00 path (/form2saveConf.cgi) FIRST
        // with literal raw body `submit.htm?saveconf.htm=Back+Settings` (never %3F-encoded!)
        // over our tolerant raw Socket HTTP client (handles `Server: Virtual Web 0.9`).
        val tried = LinkedHashSet<String>()
        var lastError: RouterError = RouterError.BackupFailed("لم يرسل المودم ملف نسخة احتياطية صالحًا.")

        for (candidatePath in Dsl124Endpoints.BACKUP_CANDIDATES) {
            if (!isPathAllowed(candidatePath)) continue
            tried.add(candidatePath)
            val outcome = tryDownloadBackupFrom(
                targetBase = targetBase,
                path = candidatePath,
                rawBody = Dsl124Endpoints.BACKUP_RAW_BODY,
                refererPath = Dsl124Endpoints.BACKUP_PAGE
            )
            if (outcome is AdapterResult.Success) return outcome
            val err = (outcome as AdapterResult.Failure).error
            if (err is RouterError.SessionExpired) return outcome
            lastError = err
        }

        // Dynamic fallback: fetch /saveconf.htm and discover real <form action="..."> & submit button
        if (isPathAllowed(Dsl124Endpoints.BACKUP_PAGE)) {
            val pageRes = httpGetSafe(targetBase, Dsl124Endpoints.BACKUP_PAGE)
            if (pageRes is AdapterResult.Success && !Dsl124HtmlParser.looksLikeLoginPage(pageRes.data)) {
                val discovered = discoverBackupForm(pageRes.data)
                if (discovered != null && isPathAllowed(discovered.first)) {
                    httpClient.recordDiagnosticNote(
                        "DISCOVER",
                        Dsl124Endpoints.BACKUP_PAGE,
                        "discovered form action=${discovered.first}"
                    )
                    val key = "${discovered.first}|${discovered.second}"
                    if (!tried.contains(key)) {
                        val outcome = tryDownloadBackupFrom(
                            targetBase = targetBase,
                            path = discovered.first,
                            rawBody = discovered.second,
                            refererPath = Dsl124Endpoints.BACKUP_PAGE
                        )
                        if (outcome is AdapterResult.Success) return outcome
                        val err = (outcome as AdapterResult.Failure).error
                        if (err is RouterError.SessionExpired) return outcome
                        lastError = err
                    }
                }
            }
        }

        return AdapterResult.Failure(lastError)
    }

    private fun tryDownloadBackupFrom(
        targetBase: String,
        path: String,
        rawBody: String,
        refererPath: String
    ): AdapterResult<ByteArray> {
        guardAllowedPath(path)
        val res = httpClient.postRawForm(
            baseUrl = targetBase,
            path = path,
            rawFormBody = rawBody,
            refererPath = refererPath,
            preferRawSocket = true,
            allowRetry = true
        )
        if (res is HttpResult.Err) {
            return AdapterResult.Failure(res.error)
        }
        val http = (res as HttpResult.Ok).response
        if (http.code == 401 || http.code == 403) {
            return AdapterResult.Failure(RouterError.SessionExpired())
        }
        if (http.code !in 200..299) {
            return AdapterResult.Failure(
                RouterError.BackupFailed("رفض المودم طلب النسخة الاحتياطية (رمز HTTP ${http.code}). افتح شاشة التشخيص لنسخ التقرير.")
            )
        }
        return validateBackupResponse(path, http)
    }

    private fun validateBackupResponse(path: String, http: com.routermanager.core.http.HttpResponse): AdapterResult<ByteArray> {
        val bytes = http.bodyBytes
        if (bytes.isEmpty()) {
            httpClient.recordDiagnosticNote("VALIDATE", path, "rejected empty body")
            return AdapterResult.Failure(RouterError.BackupFailed("أعاد المودم ملف نسخة احتياطية فارغًا."))
        }
        val headText = String(bytes, 0, bytes.size.coerceAtMost(512), Charsets.ISO_8859_1).lowercase()
        val tailText = String(
            bytes,
            (bytes.size - 256).coerceAtLeast(0),
            bytes.size.coerceAtMost(256),
            Charsets.ISO_8859_1
        ).lowercase()

        if (Dsl124HtmlParser.looksLikeLoginPage(headText)) {
            httpClient.recordDiagnosticNote("VALIDATE", path, "rejected login HTML page")
            return AdapterResult.Failure(RouterError.SessionExpired())
        }
        if (headText.contains("<!doctype") || headText.contains("<html") || headText.contains("<form") ||
            headText.contains("<head") || headText.contains("<body")
        ) {
            httpClient.recordDiagnosticNote("VALIDATE", path, "rejected HTML response (${bytes.size}B)")
            return AdapterResult.Failure(RouterError.BackupFailed("أعاد المودم صفحة ويب بدل ملف النسخة الاحتياطية."))
        }

        // Exact DSL-124 ME_1.00 XML backup completeness check:
        // must have opening tag, closing tag, AND at least one real config entry (<V N="...">).
        if (headText.contains("<config_information_file")) {
            if (!tailText.contains("</config_information_file")) {
                httpClient.recordDiagnosticNote("VALIDATE", path, "rejected truncated Config_Information_File (${bytes.size}B)")
                return AdapterResult.Failure(RouterError.TruncatedResponse("وصل ملف النسخة الاحتياطية ناقصًا قبل نهاية الملف. أعد المحاولة."))
            }
            val fullPreview = if (bytes.size <= 64 * 1024) {
                String(bytes, Charsets.ISO_8859_1)
            } else {
                String(bytes, 0, 64 * 1024, Charsets.ISO_8859_1)
            }
            if (!CONFIG_ENTRY_REGEX.containsMatchIn(fullPreview)) {
                httpClient.recordDiagnosticNote("VALIDATE", path, "rejected empty Config_Information_File without entries (${bytes.size}B)")
                return AdapterResult.Failure(RouterError.BackupFailed("ملف النسخة الاحتياطية المستلم لا يحتوي على إعدادات المودم."))
            }
            httpClient.recordDiagnosticNote("VALIDATE", path, "valid complete Config_Information_File (${bytes.size}B)")
            return AdapterResult.Success(bytes)
        }

        if (http.truncated) {
            httpClient.recordDiagnosticNote("VALIDATE", path, "rejected stream-truncated non-XML payload (${bytes.size}B)")
            return AdapterResult.Failure(RouterError.TruncatedResponse())
        }

        val ct = http.headerFirst("Content-Type").orEmpty().lowercase()
        val disp = http.headerFirst("Content-Disposition").orEmpty().lowercase()
        val isRealAttachment = (ct.contains("octet-stream") || disp.contains("attachment")) &&
            bytes.size >= MIN_NON_XML_BACKUP_BYTES
        if (!isRealAttachment) {
            httpClient.recordDiagnosticNote("VALIDATE", path, "rejected invalid non-config payload (${bytes.size}B, CT=$ct)")
            return AdapterResult.Failure(RouterError.BackupFailed("الملف المستلم لا يبدو كملف إعدادات مودم حقيقي (الحجم أو النوع غير مطابق)."))
        }

        httpClient.recordDiagnosticNote("VALIDATE", path, "accepted binary attachment backup (${bytes.size}B)")
        return AdapterResult.Success(bytes)
    }

    private fun discoverBackupForm(html: String): Pair<String, String>? {
        val formMatch = Regex("(?is)<form\\b[^>]*action\\s*=\\s*[\"']?([^\"'\\s>]+)[\"']?[^>]*>(.*?)</form>").findAll(html)
            .firstOrNull { match ->
                val body = match.groupValues[2].lowercase()
                body.contains("saveconf") || body.contains("back") || body.contains("backup")
            } ?: return null

        val rawAction = formMatch.groupValues[1].trim()
        val actionPath = if (rawAction.startsWith("/")) rawAction else "/$rawAction"
        val body = formMatch.groupValues[2]

        val submitMatch = Regex("(?is)<input\\b[^>]*type\\s*=\\s*[\"']?submit[\"']?[^>]*>").findAll(body)
            .firstOrNull { tag ->
                val l = tag.value.lowercase()
                l.contains("back") || l.contains("save") || l.contains("backup")
            } ?: return actionPath to Dsl124Endpoints.BACKUP_RAW_BODY

        val name = Regex("(?i)name\\s*=\\s*(?:\"([^\"]*)\"|'([^']*)'|([^\\s>]+))").find(submitMatch.value)
            ?.let { it.groupValues[1].ifEmpty { it.groupValues[2].ifEmpty { it.groupValues[3] } } }
            .orEmpty()
        val value = Regex("(?i)value\\s*=\\s*(?:\"([^\"]*)\"|'([^']*)'|([^\\s>]+))").find(submitMatch.value)
            ?.let { it.groupValues[1].ifEmpty { it.groupValues[2].ifEmpty { it.groupValues[3] } } }
            .orEmpty()
            .replace(" ", "+")

        return if (name.isNotBlank()) actionPath to "$name=$value"
        else actionPath to Dsl124Endpoints.BACKUP_RAW_BODY
    }

    private fun isPathAllowed(path: String): Boolean {
        val lower = path.lowercase()
        return Dsl124Endpoints.FORBIDDEN_PATH_KEYWORDS.none { lower.contains(it) }
    }

    override fun restoreBackup(payload: ByteArray): AdapterResult<Unit> {
        val targetBase = requireBaseUrl() ?: return AdapterResult.Failure(RouterError.SessionExpired())
        guardAllowedPath(Dsl124Endpoints.RESTORE_SUBMIT)
        if (payload.isEmpty()) return AdapterResult.Failure(RouterError.InvalidInput("ملف النسخة الاحتياطية فارغ."))
        return when (
            val res = httpClient.postMultipartFile(
                baseUrl = targetBase,
                path = Dsl124Endpoints.RESTORE_SUBMIT,
                fieldName = "binary",
                fileName = "dsl124-backup.bin",
                fileBytes = payload,
                extraFields = mapOf("submit.htm?restore.htm" to "Restore Settings")
            )
        ) {
            is HttpResult.Err -> AdapterResult.Failure(res.error)
            is HttpResult.Ok -> {
                if (res.response.code == 401 || res.response.code == 403) AdapterResult.Failure(RouterError.SessionExpired())
                else if (res.response.code in 200..399) AdapterResult.Success(Unit)
                else AdapterResult.Failure(RouterError.Unexpected("HTTP ${res.response.code}"))
            }
        }
    }

    override fun getSecurityAudit(): AdapterResult<SecurityAudit> {
        val targetBase = requireBaseUrl() ?: return AdapterResult.Failure(RouterError.SessionExpired())
        return when (val res = httpGetSafe(targetBase, Dsl124Endpoints.ACL_SECURITY_PAGE)) {
            is AdapterResult.Success -> AdapterResult.Success(
                Dsl124HtmlParser.parseSecurityAudit(res.data, lastLoginUsedDefaultPassword)
            )
            is AdapterResult.Failure -> AdapterResult.Success(
                SecurityAudit(usingDefaultPassword = lastLoginUsedDefaultPassword)
            )
        }
    }

    // --- Phase 2: Wi-Fi Settings ---
    override fun getWifiSettings(): AdapterResult<WifiSettings> {
        val targetBase = requireBaseUrl() ?: return AdapterResult.Failure(RouterError.SessionExpired())
        val basicHtml = when (val res = httpGetSafe(targetBase, Dsl124Endpoints.WIFI_BASIC_PAGE)) {
            is AdapterResult.Success -> res.data
            is AdapterResult.Failure -> return res
        }
        if (Dsl124HtmlParser.looksLikeLoginPage(basicHtml)) return AdapterResult.Failure(RouterError.SessionExpired())
        val secHtml = httpGetSafe(targetBase, Dsl124Endpoints.WIFI_SECURITY_PAGE).getOrNull().orEmpty()
        return AdapterResult.Success(Dsl124Phase2Parser.parseWifiSettings(basicHtml, secHtml))
    }

    override fun setWifiSettings(settings: WifiSettings): AdapterResult<Unit> {
        val basicRes = postProtectedForm(
            Dsl124Endpoints.WIFI_SUBMIT,
            mapOf(
                "wlanEnabled" to if (settings.enabled) "1" else "0",
                "ssid" to settings.ssid.trim(),
                "chan" to settings.channel.toString(),
                "hiddenSSID" to if (settings.hidden) "1" else "0",
                "submit.htm?wlbasic.htm" to "Save Changes"
            )
        )
        if (basicRes is AdapterResult.Failure) return basicRes
        return postProtectedForm(
            Dsl124Endpoints.WIFI_SUBMIT,
            mapOf(
                "pskValue" to settings.password,
                "encryption" to settings.encryption,
                "submit.htm?wlwpa.htm" to "Save Changes"
            )
        )
    }

    // --- Phase 2: Security Services / Firewall / Admin Password ---
    override fun getSecurityServices(): AdapterResult<SecurityServicesConfig> {
        val targetBase = requireBaseUrl() ?: return AdapterResult.Failure(RouterError.SessionExpired())
        val aclHtml = when (val res = httpGetSafe(targetBase, Dsl124Endpoints.ACL_SECURITY_PAGE)) {
            is AdapterResult.Success -> res.data
            is AdapterResult.Failure -> return res
        }
        val dosHtml = httpGetSafe(targetBase, Dsl124Endpoints.FIREWALL_DOS_PAGE).getOrNull().orEmpty()
        return AdapterResult.Success(Dsl124Phase2Parser.parseSecurityServices(aclHtml, dosHtml))
    }

    override fun setSecurityServices(config: SecurityServicesConfig): AdapterResult<Unit> {
        val aclRes = postProtectedForm(
            Dsl124Endpoints.ACL_SECURITY_SUBMIT,
            mapOf(
                "telnet_en" to if (config.telnetEnabled) "1" else "0",
                "snmp_en" to if (config.snmpEnabled) "1" else "0",
                "upnp_en" to if (config.upnpEnabled) "1" else "0",
                "wan_http_en" to if (config.remoteWebEnabled) "1" else "0",
                "submit.htm?acl.htm" to "Save Changes"
            )
        )
        if (aclRes is AdapterResult.Failure) return aclRes
        return postProtectedForm(
            Dsl124Endpoints.ACL_SECURITY_SUBMIT,
            mapOf(
                "spi_en" to if (config.firewallSpiEnabled) "1" else "0",
                "dos_en" to if (config.dosProtectionEnabled) "1" else "0",
                "submit.htm?dos.htm" to "Save Changes"
            )
        )
    }

    override fun changeAdminPassword(change: AdminPasswordChange): AdapterResult<Unit> {
        val res = postProtectedForm(
            Dsl124Endpoints.ADMIN_PASSWORD_SUBMIT,
            mapOf(
                "username" to currentUsername,
                "oldpass" to change.currentPassword,
                "newpass" to change.newPassword,
                "confpass" to change.newPassword,
                "submit.htm?password.htm" to "Save Changes"
            )
        )
        if (res is AdapterResult.Success) {
            httpClient.setBasicAuth(currentUsername, change.newPassword)
            lastLoginUsedDefaultPassword = isKnownDefaultPassword(currentUsername, change.newPassword)
        }
        return res
    }

    // --- Phase 2: LAN / DHCP / Static IP Reservations ---
    override fun getDhcpConfig(): AdapterResult<DhcpConfig> {
        val targetBase = requireBaseUrl() ?: return AdapterResult.Failure(RouterError.SessionExpired())
        return when (val res = httpGetSafe(targetBase, Dsl124Endpoints.DHCP_PAGE)) {
            is AdapterResult.Failure -> res
            is AdapterResult.Success -> AdapterResult.Success(Dsl124Phase2Parser.parseDhcpConfig(res.data))
        }
    }

    override fun setDhcpConfig(config: DhcpConfig): AdapterResult<Unit> =
        postProtectedForm(
            Dsl124Endpoints.DHCP_SUBMIT,
            mapOf(
                "enableDhcp" to if (config.enabled) "1" else "0",
                "startIp" to config.startIp.trim(),
                "endIp" to config.endIp.trim(),
                "leaseTime" to config.leaseTimeMinutes.toString(),
                "dns1" to config.dnsPrimary.trim(),
                "dns2" to config.dnsSecondary.trim(),
                "submit.htm?dhcpd.htm" to "Save Changes"
            )
        )

    override fun getStaticDhcpLeases(): AdapterResult<List<StaticDhcpLease>> {
        val targetBase = requireBaseUrl() ?: return AdapterResult.Failure(RouterError.SessionExpired())
        return when (val res = httpGetSafe(targetBase, Dsl124Endpoints.DHCP_STATIC_PAGE)) {
            is AdapterResult.Failure -> res
            is AdapterResult.Success -> AdapterResult.Success(Dsl124Phase2Parser.parseStaticLeases(res.data))
        }
    }

    override fun setStaticDhcpLease(lease: StaticDhcpLease): AdapterResult<Unit> =
        postProtectedForm(
            Dsl124Endpoints.DHCP_SUBMIT,
            mapOf(
                "action" to "add",
                "mac" to lease.mac.uppercase(),
                "ip" to lease.ip.trim(),
                "label" to lease.label.trim(),
                "submit.htm?dhcpd_static.htm" to "Add"
            )
        )

    override fun deleteStaticDhcpLease(mac: String): AdapterResult<Unit> =
        postProtectedForm(
            Dsl124Endpoints.DHCP_SUBMIT,
            mapOf(
                "action" to "delete",
                "mac" to mac.uppercase(),
                "submit.htm?dhcpd_static.htm" to "Delete"
            )
        )

    // --- Phase 2: Schedules / QoS Priority / Reboot ---
    override fun getDeviceSchedules(): AdapterResult<List<DeviceSchedule>> {
        val targetBase = requireBaseUrl() ?: return AdapterResult.Failure(RouterError.SessionExpired())
        return when (val res = httpGetSafe(targetBase, Dsl124Endpoints.SCHEDULES_PAGE)) {
            is AdapterResult.Failure -> res
            is AdapterResult.Success -> AdapterResult.Success(Dsl124Phase2Parser.parseDeviceSchedules(res.data))
        }
    }

    override fun saveDeviceSchedule(schedule: DeviceSchedule): AdapterResult<Unit> =
        postProtectedForm(
            Dsl124Endpoints.SCHEDULES_SUBMIT,
            mapOf(
                "action" to "save",
                "id" to schedule.id,
                "label" to schedule.label,
                "targetMac" to schedule.targetMac,
                "days" to schedule.days.sorted().joinToString(","),
                "startTime" to schedule.startTime,
                "endTime" to schedule.endTime,
                "enabled" to if (schedule.enabled) "1" else "0",
                "submit.htm?schedule.htm" to "Save"
            )
        )

    override fun deleteDeviceSchedule(scheduleId: String): AdapterResult<Unit> =
        postProtectedForm(
            Dsl124Endpoints.SCHEDULES_SUBMIT,
            mapOf(
                "action" to "delete",
                "id" to scheduleId,
                "submit.htm?schedule.htm" to "Delete"
            )
        )

    override fun getQosConfig(): AdapterResult<QosConfig> {
        val targetBase = requireBaseUrl() ?: return AdapterResult.Failure(RouterError.SessionExpired())
        return when (val res = httpGetSafe(targetBase, Dsl124Endpoints.QOS_PAGE)) {
            is AdapterResult.Failure -> res
            is AdapterResult.Success -> AdapterResult.Success(Dsl124Phase2Parser.parseQosConfig(res.data))
        }
    }

    override fun setQosConfig(config: QosConfig): AdapterResult<Unit> {
        val encodedRules = config.rules.joinToString(";") { "${it.id}|${it.targetMac}|${it.label}|${it.priority.wireValue}" }
        return postProtectedForm(
            Dsl124Endpoints.QOS_SUBMIT,
            mapOf(
                "qosEnable" to if (config.enabled) "1" else "0",
                "rules" to encodedRules,
                "submit.htm?qos.htm" to "Save Changes"
            )
        )
    }

    override fun reboot(): AdapterResult<Unit> =
        postProtectedForm(
            Dsl124Endpoints.REBOOT_SUBMIT,
            mapOf("submit.htm?reboot.htm" to "Reboot")
        )

    // --- Phase 2 / Field Fix: Content Blocking via Real Menu & Form Discovery ---
    /**
     * Read-only scan of the modem's navigation menu to find the real Parent Control / URL Block
     * page and form on DSL-124 ME_1.00. Never guesses paths or sends blind writes.
     */
    fun discoverBlockingForm(forceRefresh: Boolean = false): AdapterResult<Dsl124MenuDiscovery.DiscoveryResult> {
        val targetBase = requireBaseUrl() ?: return AdapterResult.Failure(RouterError.SessionExpired())
        if (!forceRefresh) {
            cachedBlockingDiscovery?.let { return AdapterResult.Success(it) }
        }
        val discovered = Dsl124MenuDiscovery.discoverBlockingPageAndForm(httpClient, targetBase, ::isPathAllowed)
        cachedBlockingDiscovery = discovered
        if (discovered.sessionExpired) {
            return AdapterResult.Failure(RouterError.SessionExpired())
        }
        return AdapterResult.Success(discovered)
    }

    override fun getContentBlockRules(): AdapterResult<List<ContentBlockRule>> {
        val targetBase = requireBaseUrl() ?: return AdapterResult.Failure(RouterError.SessionExpired())
        val discovery = when (val d = discoverBlockingForm(forceRefresh = false)) {
            is AdapterResult.Failure -> return d
            is AdapterResult.Success -> d.data
        }
        val form = discovery.blockingForm
            ?: return AdapterResult.Failure(
                RouterError.UnsupportedFeature(
                    "صفحة حظر المواقع / Parent Control في قائمة المودم (${discovery.diagnosticSummary()}). افتح شاشة التشخيص وانسخ التقرير لعمور."
                )
            )
        return when (val res = httpGetSafe(targetBase, form.pagePath)) {
            is AdapterResult.Failure -> res
            is AdapterResult.Success -> {
                if (Dsl124HtmlParser.looksLikeLoginPage(res.data)) {
                    AdapterResult.Failure(RouterError.SessionExpired())
                } else {
                    AdapterResult.Success(Dsl124MenuDiscovery.parseRulesFromBlockingPage(res.data))
                }
            }
        }
    }

    override fun saveContentBlockRule(rule: ContentBlockRule, expandedDomains: List<String>): AdapterResult<Unit> {
        val targetBase = requireBaseUrl() ?: return AdapterResult.Failure(RouterError.SessionExpired())
        val discovery = when (val d = discoverBlockingForm(forceRefresh = false)) {
            is AdapterResult.Failure -> return d
            is AdapterResult.Success -> d.data
        }
        val form = discovery.blockingForm
            ?: return AdapterResult.Failure(
                RouterError.UnsupportedFeature(
                    "صفحة حظر المواقع / Parent Control في قائمة المودم (${discovery.diagnosticSummary()}). افتح شاشة التشخيص وانسخ التقرير لعمور."
                )
            )
        guardAllowedPath(form.actionPath)

        if (form.kind == Dsl124MenuDiscovery.BlockingFormKind.STRUCTURED_RULE) {
            val rawBody = Dsl124MenuDiscovery.buildRawAddFormBody(form, rule, "", expandedDomains)
            return postRawMutatingOnce(targetBase, form.actionPath, rawBody, form.pagePath)
        }

        // Real DSL-124 URL Block / Parent Control form: submit each domain once using exact discovered fields.
        val batch = Dsl124MenuDiscovery.safeDomainBatch(expandedDomains)
        if (batch.isEmpty()) {
            return AdapterResult.Failure(RouterError.InvalidInput("لا توجد نطاقات صالحة للإرسال."))
        }
        for (domain in batch) {
            val rawBody = Dsl124MenuDiscovery.buildRawAddFormBody(form, rule, domain, batch)
            val res = postRawMutatingOnce(targetBase, form.actionPath, rawBody, form.pagePath)
            if (res is AdapterResult.Failure) {
                return res
            }
        }
        return AdapterResult.Success(Unit)
    }

    override fun deleteContentBlockRule(ruleId: String): AdapterResult<Unit> {
        val targetBase = requireBaseUrl() ?: return AdapterResult.Failure(RouterError.SessionExpired())
        val discovery = when (val d = discoverBlockingForm(forceRefresh = false)) {
            is AdapterResult.Failure -> return d
            is AdapterResult.Success -> d.data
        }
        val form = discovery.blockingForm
            ?: return AdapterResult.Failure(
                RouterError.UnsupportedFeature(
                    "صفحة حظر المواقع / Parent Control في قائمة المودم (${discovery.diagnosticSummary()}). افتح شاشة التشخيص وانسخ التقرير لعمور."
                )
            )
        guardAllowedPath(form.actionPath)
        val rawBody = Dsl124MenuDiscovery.buildRawDeleteFormBody(form, ruleId)
        return postRawMutatingOnce(targetBase, form.actionPath, rawBody, form.pagePath)
    }

    override fun getLanDnsConfig(): AdapterResult<LanDnsConfig> {
        val targetBase = requireBaseUrl() ?: return AdapterResult.Failure(RouterError.SessionExpired())
        return when (val res = httpGetSafe(targetBase, Dsl124Endpoints.DHCP_PAGE)) {
            is AdapterResult.Failure -> res
            is AdapterResult.Success -> AdapterResult.Success(Dsl124Phase2Parser.parseLanDnsConfig(res.data))
        }
    }

    override fun setLanDnsConfig(config: LanDnsConfig): AdapterResult<Unit> {
        val existing = getDhcpConfig().getOrNull() ?: DhcpConfig(true, "192.168.1.2", "192.168.1.254", 1440)
        val updated = existing.copy(
            dnsPrimary = if (config.enabled) config.primaryDns.trim() else "",
            dnsSecondary = if (config.enabled) config.secondaryDns.trim() else ""
        )
        return setDhcpConfig(updated)
    }

    // --- Helpers ---
    private fun postRawMutatingOnce(
        targetBase: String,
        actionPath: String,
        rawFormBody: String,
        refererPath: String
    ): AdapterResult<Unit> {
        guardAllowedPath(actionPath)
        return when (
            val res = httpClient.postRawForm(
                baseUrl = targetBase,
                path = actionPath,
                rawFormBody = rawFormBody,
                refererPath = refererPath,
                preferRawSocket = true,
                allowRetry = false
            )
        ) {
            is HttpResult.Err -> AdapterResult.Failure(res.error)
            is HttpResult.Ok -> {
                if (res.response.code == 401 || res.response.code == 403 || Dsl124HtmlParser.looksLikeLoginPage(res.response.bodyText)) {
                    AdapterResult.Failure(RouterError.SessionExpired())
                } else if (res.response.code in 200..399) {
                    AdapterResult.Success(Unit)
                } else {
                    AdapterResult.Failure(RouterError.Unexpected("رفض المودم الطلب (رمز HTTP ${res.response.code}). افتح شاشة التشخيص لنسخ التقرير."))
                }
            }
        }
    }

    private fun postProtectedForm(path: String, form: Map<String, String>): AdapterResult<Unit> {
        val targetBase = requireBaseUrl() ?: return AdapterResult.Failure(RouterError.SessionExpired())
        guardAllowedPath(path)
        // Strict single attempt: mutating POST commands NEVER auto-retry.
        return when (val res = httpClient.postForm(targetBase, path, form, allowRetry = false)) {
            is HttpResult.Err -> AdapterResult.Failure(res.error)
            is HttpResult.Ok -> {
                if (res.response.code == 401 || res.response.code == 403 || Dsl124HtmlParser.looksLikeLoginPage(res.response.bodyText)) {
                    AdapterResult.Failure(RouterError.SessionExpired())
                } else if (res.response.code in 200..399) {
                    AdapterResult.Success(Unit)
                } else {
                    AdapterResult.Failure(RouterError.Unexpected("رفض المودم الطلب (رمز HTTP ${res.response.code}). افتح شاشة التشخيص لنسخ التقرير."))
                }
            }
        }
    }

    private fun httpGetSafe(targetBase: String, path: String): AdapterResult<String> {
        guardAllowedPath(path)
        return when (val res = httpClient.get(targetBase, path)) {
            is HttpResult.Err -> AdapterResult.Failure(res.error)
            is HttpResult.Ok -> {
                val http = res.response
                if (http.code == 401 || http.code == 403) AdapterResult.Failure(RouterError.SessionExpired())
                else if (http.code in 200..299) AdapterResult.Success(http.bodyText)
                else AdapterResult.Failure(RouterError.Unexpected("HTTP ${http.code} عند قراءة $path"))
            }
        }
    }

    private fun buildBaseUrl(gatewayIp: String): String {
        val cleaned = gatewayIp.trim().removePrefix("http://").removePrefix("https://").trimEnd('/')
        return if (cleaned.contains(":")) "http://$cleaned"
        else if (defaultPort == 80) "http://$cleaned"
        else "http://$cleaned:$defaultPort"
    }

    private fun requireBaseUrl(): String? = baseUrl

    private fun guardAllowedPath(path: String) {
        val lower = path.lowercase()
        for (forbidden in Dsl124Endpoints.FORBIDDEN_PATH_KEYWORDS) {
            require(!lower.contains(forbidden)) {
                "Blocked forbidden router path keyword: $forbidden"
            }
        }
    }

    companion object {
        private const val MIN_NON_XML_BACKUP_BYTES = 256
        private val CONFIG_ENTRY_REGEX = Regex("(?i)<v\\s+n\\s*=")
        private val DEFAULT_PASSWORDS = setOf("", "admin", "password", "1234", "123456", "dlink", "user")

        internal fun isKnownDefaultPassword(username: String, password: String): Boolean {
            return username.trim().equals("admin", ignoreCase = true) &&
                DEFAULT_PASSWORDS.contains(password.trim().lowercase())
        }
    }
}
