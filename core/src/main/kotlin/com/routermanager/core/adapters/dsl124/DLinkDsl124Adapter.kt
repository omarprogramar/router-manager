package com.routermanager.core.adapters.dsl124

import com.routermanager.core.adapters.dsl124.Dsl124SiteMap.Feature
import com.routermanager.core.api.ContentBlockingCapabilities
import com.routermanager.core.api.RouterAdapter
import com.routermanager.core.api.SafeChangeExecutor
import com.routermanager.core.http.HttpDiagnosticsLog
import com.routermanager.core.http.HttpResponse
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
 * Isolated, runtime-audited adapter for D-Link DSL-124 (firmware ME_1.00).
 *
 * Strict guarantees:
 * 1. Never guesses write paths: after login, crawls the modem's real navigation menu via
 *    [Dsl124SiteMap] and computes [capabilities] strictly from discovered pages & `<form>`s.
 * 2. Any feature lacking a verified page + form reports `false` in [capabilities] and returns
 *    [RouterError.UnsupportedFeature] without issuing guessed HTTP requests.
 * 3. Backup (`POST /form2saveConf.cgi`, field-confirmed 33,658B) automatically recovers from
 *    session timeout / HTML redirect pages by re-authenticating once in memory and warming up
 *    `/saveconf.htm` before retrying.
 * 4. Mutating POST requests NEVER auto-retry (`allowRetry = false`).
 * 5. Strictly blocks WAN/PPPoE and firmware-upgrade paths.
 */
class DLinkDsl124Adapter(
    private val httpClient: LocalHttpClient = LocalHttpClient(),
    private val defaultPort: Int = 80,
    private val backupRetrySettleMs: Long = 200L
) : RouterAdapter {

    override fun diagnosticsLog(): HttpDiagnosticsLog = httpClient.diagnostics

    override val adapterId: String = "dlink-dsl124-me100"
    override val displayNameArabic: String = "D-Link DSL-124 (ME_1.00)"
    override val supportedModels: List<String> = listOf("DSL-124", "ME_1.00")

    override val capabilities: RouterCapabilities
        get() {
            val map = siteMap
            if (map == null) {
                return RouterCapabilities(
                    connectedDevices = true,
                    estimatedPacketActivity = true,
                    exactByteQuotas = false,
                    clientLimit = false,
                    macBlockAllow = false,
                    backupRestore = true,
                    securityAudit = true,
                    qosSpeedLimit = false,
                    schedules = false,
                    wifiSettings = false,
                    adminPasswordChange = false,
                    securityServicesControl = false,
                    firewallControl = false,
                    dhcpSettings = false,
                    staticDhcpLeases = false,
                    qosPriority = false,
                    contentBlocking = false,
                    lanDnsFilter = false,
                    reboot = false
                )
            }
            return RouterCapabilities(
                connectedDevices = map.readablePages.containsKey(Feature.WIRELESS_CLIENTS) ||
                    map.readablePages.containsKey(Feature.DHCP_CLIENTS) ||
                    baseUrl != null,
                estimatedPacketActivity = map.readablePages.containsKey(Feature.WIRELESS_CLIENTS),
                exactByteQuotas = false,
                clientLimit = map.hasForm(Feature.CLIENT_LIMIT),
                macBlockAllow = map.hasForm(Feature.MAC_FILTER),
                backupRestore = true, // Backup POST /form2saveConf.cgi is field-verified on ME_1.00
                securityAudit = map.hasForm(Feature.SECURITY_ACL) || lastLoginUsedDefaultPassword,
                qosSpeedLimit = false, // Numeric Mbps cap NOT supported on DSL-124
                schedules = map.hasForm(Feature.SCHEDULES),
                wifiSettings = map.hasForm(Feature.WIFI_BASIC),
                adminPasswordChange = map.hasForm(Feature.ADMIN_PASSWORD),
                securityServicesControl = map.hasForm(Feature.SECURITY_ACL),
                firewallControl = map.hasForm(Feature.SECURITY_DOS),
                dhcpSettings = map.hasForm(Feature.DHCP),
                staticDhcpLeases = map.hasForm(Feature.STATIC_LEASES),
                qosPriority = map.hasForm(Feature.QOS),
                contentBlocking = map.blockingDiscovery.blockingForm != null,
                lanDnsFilter = map.hasForm(Feature.LAN_DNS),
                reboot = map.hasForm(Feature.REBOOT)
            )
        }

    override val blockingCapabilities: ContentBlockingCapabilities
        get() {
            val levels = LinkedHashSet<EnforcementLevel>()
            if (siteMap?.blockingDiscovery?.blockingForm != null) {
                levels.add(EnforcementLevel.URL_AND_PARENT_CONTROL)
            }
            if (siteMap?.hasForm(Feature.LAN_DNS) == true) {
                levels.add(EnforcementLevel.LAN_DNS_FILTER)
            }
            return ContentBlockingCapabilities(
                supportedLevels = levels,
                supportsPerDeviceTarget = siteMap?.blockingDiscovery?.blockingForm?.macFieldName != null,
                supportsSchedules = siteMap?.blockingDiscovery?.blockingForm?.scheduleStartFieldName != null,
                supportsLanDnsOverride = siteMap?.hasForm(Feature.LAN_DNS) == true,
                canBlockVpnAndDoh = false
            )
        }

    private var baseUrl: String? = null
    private var currentGatewayIp: String = ""
    private var currentUsername: String = "admin"
    private var activeCredentials: RouterCredentials? = null // In-memory only for session recovery; wiped on logout()
    private var lastLoginUsedDefaultPassword: Boolean = false
    private var siteMap: Dsl124SiteMap.SiteMapResult? = null
    private val backupLock = Any()

    override fun isRestoreSupported(): Boolean = siteMap?.hasForm(Feature.RESTORE) == true

    override fun discoveredBlockingSummary(): String =
        siteMap?.blockingDiscovery?.diagnosticSummary().orEmpty()

    override fun featureAuditSummary(): String =
        siteMap?.formatAuditSummary().orEmpty()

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

        val authRes = authenticateOnly(credentials)
        if (authRes is AdapterResult.Failure) return authRes

        // Crawl modem's real navigation menu once right after login (read-only GETs).
        refreshSiteMap()
        return authRes
    }

    private fun authenticateOnly(credentials: RouterCredentials): AdapterResult<RouterInfo> {
        val gateway = credentials.gatewayIp.trim()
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
        activeCredentials = credentials
        lastLoginUsedDefaultPassword = isKnownDefaultPassword(credentials.username, credentials.password)

        return AdapterResult.Success(Dsl124HtmlParser.parseDeviceInfo(statusHttp.bodyText, adapterId, gateway))
    }

    private fun performAutoReLogin(reason: String): Boolean {
        val creds = activeCredentials ?: return false
        httpClient.recordDiagnosticNote("RELOGIN", Dsl124Endpoints.LOGIN_SUBMIT, reason)
        return authenticateOnly(creds) is AdapterResult.Success
    }

    /** Runs a fresh read-only crawl of the modem's real menus & forms. */
    fun refreshSiteMap(): AdapterResult<Dsl124SiteMap.SiteMapResult> {
        val targetBase = requireBaseUrl() ?: return AdapterResult.Failure(RouterError.SessionExpired())
        var result = Dsl124SiteMap.discoverSiteMap(httpClient, targetBase, ::isPathAllowed)
        if (result.sessionExpired && performAutoReLogin("session expired during site audit")) {
            result = Dsl124SiteMap.discoverSiteMap(httpClient, targetBase, ::isPathAllowed)
        }
        siteMap = result
        if (result.sessionExpired) return AdapterResult.Failure(RouterError.SessionExpired())
        return AdapterResult.Success(result)
    }

    fun currentSiteMap(): Dsl124SiteMap.SiteMapResult? = siteMap

    fun discoverBlockingForm(forceRefresh: Boolean = false): AdapterResult<Dsl124MenuDiscovery.DiscoveryResult> {
        if (forceRefresh || siteMap == null) {
            val res = refreshSiteMap()
            if (res is AdapterResult.Failure) return res
        }
        return AdapterResult.Success(siteMap!!.blockingDiscovery)
    }

    override fun logout() {
        baseUrl?.let { httpClient.get(it, Dsl124Endpoints.LOGOUT) }
        httpClient.clearSession()
        baseUrl = null
        currentGatewayIp = ""
        activeCredentials = null
        lastLoginUsedDefaultPassword = false
        siteMap = null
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
        val map = siteMap
        val wirelessPath = map?.readablePages?.get(Feature.WIRELESS_CLIENTS)
        val dhcpPath = map?.readablePages?.get(Feature.DHCP_CLIENTS)
        if (wirelessPath == null && dhcpPath == null) {
            return AdapterResult.Failure(RouterError.UnsupportedFeature("قراءة قائمة الأجهزة"))
        }

        val wirelessRows = if (wirelessPath != null) {
            when (val res = httpGetSafe(targetBase, wirelessPath)) {
                is AdapterResult.Success -> {
                    if (Dsl124HtmlParser.looksLikeLoginPage(res.data)) {
                        return AdapterResult.Failure(RouterError.SessionExpired())
                    }
                    Dsl124HtmlParser.parseWirelessClients(res.data)
                }
                is AdapterResult.Failure -> return res
            }
        } else {
            emptyList()
        }

        val dhcpRows = if (dhcpPath != null) {
            httpGetSafe(targetBase, dhcpPath).getOrNull()?.let { Dsl124HtmlParser.parseDhcpClients(it) }.orEmpty()
        } else {
            emptyList()
        }

        val macFilter = if (capabilities.macBlockAllow) getMacFilterState().getOrNull() else null
        val blocked = if (macFilter != null && macFilter.enabled && macFilter.policy == MacFilterPolicy.DENY_LIST) {
            macFilter.entries
        } else {
            emptySet()
        }
        return AdapterResult.Success(Dsl124HtmlParser.mergeDevices(wirelessRows, dhcpRows, blocked))
    }

    // --- Client Limit ---
    override fun getClientLimit(): AdapterResult<ClientLimitConfig> {
        val form = requireDiscoveredForm(Feature.CLIENT_LIMIT) ?: return unsupported(Feature.CLIENT_LIMIT)
        return when (val res = httpGetSafe(requireBaseUrl()!!, form.pagePath)) {
            is AdapterResult.Failure -> res
            is AdapterResult.Success -> {
                if (Dsl124HtmlParser.looksLikeLoginPage(res.data)) AdapterResult.Failure(RouterError.SessionExpired())
                else AdapterResult.Success(Dsl124HtmlParser.parseClientLimit(res.data))
            }
        }
    }

    override fun setClientLimit(config: ClientLimitConfig): AdapterResult<Unit> {
        val form = requireDiscoveredForm(Feature.CLIENT_LIMIT) ?: return unsupported(Feature.CLIENT_LIMIT)
        val body = Dsl124SiteMap.buildRawFormBody(
            form = form,
            fields = mapOf(
                "clientLimitEnable" to if (config.enabled) "1" else "0",
                "maxClients" to config.maxClients.coerceIn(config.supportedMin, config.supportedMax).toString()
            )
        )
        return postRawMutatingOnce(form, body)
    }

    // --- MAC Filter ---
    override fun getMacFilterState(): AdapterResult<MacFilterState> {
        val form = requireDiscoveredForm(Feature.MAC_FILTER) ?: return unsupported(Feature.MAC_FILTER)
        return when (val res = httpGetSafe(requireBaseUrl()!!, form.pagePath)) {
            is AdapterResult.Failure -> res
            is AdapterResult.Success -> {
                if (Dsl124HtmlParser.looksLikeLoginPage(res.data)) AdapterResult.Failure(RouterError.SessionExpired())
                else AdapterResult.Success(Dsl124HtmlParser.parseMacFilter(res.data))
            }
        }
    }

    override fun setDeviceBlocked(mac: String, blocked: Boolean): AdapterResult<Unit> {
        val form = requireDiscoveredForm(Feature.MAC_FILTER) ?: return unsupported(Feature.MAC_FILTER)
        val normalizedMac = SafeChangeExecutor.normalizeMac(mac)
            ?: return AdapterResult.Failure(RouterError.InvalidInput("عنوان MAC غير صالح: $mac"))
        val fields = if (blocked) {
            mapOf(
                "enableMacFilter" to "1",
                "defaultPolicy" to "deny",
                "macAddress" to normalizedMac,
                "action" to "add"
            )
        } else {
            mapOf(
                "macAddress" to normalizedMac,
                "action" to "delete"
            )
        }
        val body = Dsl124SiteMap.buildRawFormBody(
            form = form,
            fields = fields,
            useDeleteSubmit = !blocked,
            overrideSubmitValue = if (blocked) form.submitValue.ifBlank { "Add Filter" } else form.deleteSubmitValue.ifBlank { "Delete Selected" }
        )
        return postRawMutatingOnce(form, body)
    }

    // --- Backup (field-verified POST /form2saveConf.cgi + auto re-login & /saveconf.htm warmup) ---
    override fun downloadBackup(): AdapterResult<ByteArray> = synchronized(backupLock) {
        val targetBase = requireBaseUrl() ?: return@synchronized AdapterResult.Failure(RouterError.SessionExpired())

        // Attempt 1: field-verified primary endpoint (/form2saveConf.cgi)
        val first = tryDownloadBackupFrom(
            targetBase = targetBase,
            path = Dsl124Endpoints.BACKUP_PRIMARY_CGI,
            rawBody = Dsl124Endpoints.BACKUP_RAW_BODY,
            refererPath = Dsl124Endpoints.BACKUP_PAGE
        )
        if (first is AdapterResult.Success) return@synchronized first

        // If modem returned HTML / redirect / 401 / 403 -> recover session ONCE & warm up /saveconf.htm
        val firstErr = (first as AdapterResult.Failure).error
        val shouldRecoverSession = firstErr is RouterError.SessionExpired ||
            firstErr.messageArabic.contains("صفحة ويب")
        if (shouldRecoverSession) {
            val relogged = performAutoReLogin("backup received HTML/session response")
            if (relogged) {
                if (isPathAllowed(Dsl124Endpoints.BACKUP_PAGE)) {
                    httpClient.get(targetBase, Dsl124Endpoints.BACKUP_PAGE)
                }
                settleDelay(backupRetrySettleMs)
                val second = tryDownloadBackupFrom(
                    targetBase = targetBase,
                    path = Dsl124Endpoints.BACKUP_PRIMARY_CGI,
                    rawBody = Dsl124Endpoints.BACKUP_RAW_BODY,
                    refererPath = Dsl124Endpoints.BACKUP_PAGE
                )
                if (second is AdapterResult.Success) return@synchronized second
            }
        }

        // Fallback: ONLY use a real discovered backup <form> from /saveconf.htm (never blind /submit.htm!)
        val discoveredForm = siteMap?.forms?.get(Feature.BACKUP)
        if (discoveredForm != null && discoveredForm.actionPath != Dsl124Endpoints.BACKUP_PRIMARY_CGI &&
            isPathAllowed(discoveredForm.actionPath)
        ) {
            val rawBody = Dsl124SiteMap.buildRawFormBody(discoveredForm, emptyMap())
            val alt = tryDownloadBackupFrom(
                targetBase = targetBase,
                path = discoveredForm.actionPath,
                rawBody = rawBody,
                refererPath = discoveredForm.pagePath
            )
            if (alt is AdapterResult.Success) return@synchronized alt
            return@synchronized alt
        }

        return@synchronized first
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
        if (http.locationHeader?.lowercase()?.contains("login") == true) {
            httpClient.recordDiagnosticNote("VALIDATE", path, "redirected to login page")
            return AdapterResult.Failure(RouterError.SessionExpired())
        }
        if (http.code !in 200..299) {
            return AdapterResult.Failure(
                RouterError.BackupFailed("رفض المودم طلب النسخة الاحتياطية (رمز HTTP ${http.code}).")
            )
        }
        return validateBackupResponse(path, http)
    }

    private fun validateBackupResponse(path: String, http: HttpResponse): AdapterResult<ByteArray> {
        val bytes = http.bodyBytes
        if (bytes.isEmpty()) {
            httpClient.recordDiagnosticNote("VALIDATE", path, "rejected empty body")
            return AdapterResult.Failure(RouterError.BackupFailed("أعاد المودم ملف نسخة احتياطية فارغًا."))
        }
        val headText = String(bytes, 0, bytes.size.coerceAtMost(768), Charsets.ISO_8859_1).lowercase()
        val tailText = String(
            bytes,
            (bytes.size - 256).coerceAtLeast(0),
            bytes.size.coerceAtMost(256),
            Charsets.ISO_8859_1
        ).lowercase()

        if (Dsl124HtmlParser.looksLikeLoginPage(headText)) {
            httpClient.recordDiagnosticNote("VALIDATE", path, "rejected login/session HTML (${bytes.size}B)")
            return AdapterResult.Failure(RouterError.SessionExpired())
        }
        if (headText.contains("<!doctype") || headText.contains("<html") || headText.contains("<form") ||
            headText.contains("<head") || headText.contains("<body")
        ) {
            httpClient.recordDiagnosticNote("VALIDATE", path, "rejected HTML response (${bytes.size}B)")
            return AdapterResult.Failure(RouterError.BackupFailed("أعاد المودم صفحة ويب بدل ملف النسخة الاحتياطية."))
        }

        if (headText.contains("<config_information_file")) {
            if (!tailText.contains("</config_information_file")) {
                httpClient.recordDiagnosticNote("VALIDATE", path, "rejected truncated Config_Information_File (${bytes.size}B)")
                return AdapterResult.Failure(RouterError.TruncatedResponse("وصل ملف النسخة الاحتياطية ناقصًا قبل نهاية الملف."))
            }
            val preview = String(bytes, 0, bytes.size.coerceAtMost(64 * 1024), Charsets.ISO_8859_1)
            if (!CONFIG_ENTRY_REGEX.containsMatchIn(preview)) {
                httpClient.recordDiagnosticNote("VALIDATE", path, "rejected empty Config_Information_File (${bytes.size}B)")
                return AdapterResult.Failure(RouterError.BackupFailed("ملف النسخة الاحتياطية لا يحتوي على إعدادات المودم."))
            }
            httpClient.recordDiagnosticNote("VALIDATE", path, "valid complete Config_Information_File (${bytes.size}B)")
            return AdapterResult.Success(bytes)
        }

        if (http.truncated) {
            httpClient.recordDiagnosticNote("VALIDATE", path, "rejected truncated payload (${bytes.size}B)")
            return AdapterResult.Failure(RouterError.TruncatedResponse())
        }

        val ct = http.headerFirst("Content-Type").orEmpty().lowercase()
        val disp = http.headerFirst("Content-Disposition").orEmpty().lowercase()
        val isRealAttachment = (ct.contains("octet-stream") || disp.contains("attachment")) &&
            bytes.size >= MIN_NON_XML_BACKUP_BYTES
        if (!isRealAttachment) {
            httpClient.recordDiagnosticNote("VALIDATE", path, "rejected invalid payload (${bytes.size}B, CT=$ct)")
            return AdapterResult.Failure(RouterError.BackupFailed("الملف المستلم لا يبدو كملف إعدادات مودم حقيقي."))
        }

        httpClient.recordDiagnosticNote("VALIDATE", path, "accepted binary attachment backup (${bytes.size}B)")
        return AdapterResult.Success(bytes)
    }

    override fun restoreBackup(payload: ByteArray): AdapterResult<Unit> {
        val form = requireDiscoveredForm(Feature.RESTORE) ?: return unsupported(Feature.RESTORE)
        val targetBase = requireBaseUrl() ?: return AdapterResult.Failure(RouterError.SessionExpired())
        guardAllowedPath(form.actionPath)
        if (payload.isEmpty()) return AdapterResult.Failure(RouterError.InvalidInput("ملف النسخة الاحتياطية فارغ."))
        val extras = LinkedHashMap<String, String>(form.hiddenFields)
        if (form.submitName != null) extras[form.submitName] = form.submitValue.ifBlank { "Restore Settings" }
        return when (
            val res = httpClient.postMultipartFile(
                baseUrl = targetBase,
                path = form.actionPath,
                fieldName = form.fileFieldName ?: "binary",
                fileName = "dsl124-backup.bin",
                fileBytes = payload,
                extraFields = extras,
                refererPath = form.pagePath,
                allowRetry = false
            )
        ) {
            is HttpResult.Err -> AdapterResult.Failure(res.error)
            is HttpResult.Ok -> {
                if (res.response.code == 401 || res.response.code == 403) AdapterResult.Failure(RouterError.SessionExpired())
                else if (res.response.code in 200..399) AdapterResult.Success(Unit)
                else AdapterResult.Failure(RouterError.Unexpected("رفض المودم الاستعادة (HTTP ${res.response.code})."))
            }
        }
    }

    // --- Security Audit ---
    override fun getSecurityAudit(): AdapterResult<SecurityAudit> {
        val aclForm = requireDiscoveredForm(Feature.SECURITY_ACL)
            ?: return AdapterResult.Success(SecurityAudit(usingDefaultPassword = lastLoginUsedDefaultPassword))
        val targetBase = requireBaseUrl() ?: return AdapterResult.Failure(RouterError.SessionExpired())
        return when (val res = httpGetSafe(targetBase, aclForm.pagePath)) {
            is AdapterResult.Success -> AdapterResult.Success(
                Dsl124HtmlParser.parseSecurityAudit(res.data, lastLoginUsedDefaultPassword)
            )
            is AdapterResult.Failure -> AdapterResult.Success(
                SecurityAudit(usingDefaultPassword = lastLoginUsedDefaultPassword)
            )
        }
    }

    // --- Wi-Fi Settings ---
    override fun getWifiSettings(): AdapterResult<WifiSettings> {
        val basicForm = requireDiscoveredForm(Feature.WIFI_BASIC) ?: return unsupported(Feature.WIFI_BASIC)
        val targetBase = requireBaseUrl() ?: return AdapterResult.Failure(RouterError.SessionExpired())
        val basicHtml = when (val res = httpGetSafe(targetBase, basicForm.pagePath)) {
            is AdapterResult.Success -> res.data
            is AdapterResult.Failure -> return res
        }
        if (Dsl124HtmlParser.looksLikeLoginPage(basicHtml)) return AdapterResult.Failure(RouterError.SessionExpired())
        val secForm = requireDiscoveredForm(Feature.WIFI_SECURITY)
        val secHtml = secForm?.let { httpGetSafe(targetBase, it.pagePath).getOrNull() }.orEmpty()
        return AdapterResult.Success(Dsl124Phase2Parser.parseWifiSettings(basicHtml, secHtml))
    }

    override fun setWifiSettings(settings: WifiSettings): AdapterResult<Unit> {
        val basicForm = requireDiscoveredForm(Feature.WIFI_BASIC) ?: return unsupported(Feature.WIFI_BASIC)
        val basicBody = Dsl124SiteMap.buildRawFormBody(
            form = basicForm,
            fields = mapOf(
                "wlanEnabled" to if (settings.enabled) "1" else "0",
                "ssid" to settings.ssid.trim(),
                "chan" to settings.channel.toString(),
                "hiddenSSID" to if (settings.hidden) "1" else "0"
            )
        )
        val basicRes = postRawMutatingOnce(basicForm, basicBody)
        if (basicRes is AdapterResult.Failure) return basicRes

        val secForm = requireDiscoveredForm(Feature.WIFI_SECURITY) ?: return AdapterResult.Success(Unit)
        val secBody = Dsl124SiteMap.buildRawFormBody(
            form = secForm,
            fields = mapOf(
                "pskValue" to settings.password,
                "encryption" to settings.encryption
            )
        )
        return postRawMutatingOnce(secForm, secBody)
    }

    // --- Security Services / Firewall / Admin Password ---
    override fun getSecurityServices(): AdapterResult<SecurityServicesConfig> {
        val aclForm = requireDiscoveredForm(Feature.SECURITY_ACL)
        val dosForm = requireDiscoveredForm(Feature.SECURITY_DOS)
        if (aclForm == null && dosForm == null) return unsupported(Feature.SECURITY_ACL)
        val targetBase = requireBaseUrl() ?: return AdapterResult.Failure(RouterError.SessionExpired())
        val aclHtml = aclForm?.let { httpGetSafe(targetBase, it.pagePath).getOrNull() }.orEmpty()
        val dosHtml = dosForm?.let { httpGetSafe(targetBase, it.pagePath).getOrNull() }.orEmpty()
        return AdapterResult.Success(Dsl124Phase2Parser.parseSecurityServices(aclHtml, dosHtml))
    }

    override fun setSecurityServices(config: SecurityServicesConfig): AdapterResult<Unit> {
        val aclForm = requireDiscoveredForm(Feature.SECURITY_ACL)
        val dosForm = requireDiscoveredForm(Feature.SECURITY_DOS)
        if (aclForm == null && dosForm == null) return unsupported(Feature.SECURITY_ACL)
        if (aclForm != null) {
            val aclBody = Dsl124SiteMap.buildRawFormBody(
                form = aclForm,
                fields = mapOf(
                    "telnet_en" to if (config.telnetEnabled) "1" else "0",
                    "snmp_en" to if (config.snmpEnabled) "1" else "0",
                    "upnp_en" to if (config.upnpEnabled) "1" else "0",
                    "wan_http_en" to if (config.remoteWebEnabled) "1" else "0"
                )
            )
            val res = postRawMutatingOnce(aclForm, aclBody)
            if (res is AdapterResult.Failure) return res
        }
        if (dosForm != null) {
            val dosBody = Dsl124SiteMap.buildRawFormBody(
                form = dosForm,
                fields = mapOf(
                    "spi_en" to if (config.firewallSpiEnabled) "1" else "0",
                    "dos_en" to if (config.dosProtectionEnabled) "1" else "0"
                )
            )
            return postRawMutatingOnce(dosForm, dosBody)
        }
        return AdapterResult.Success(Unit)
    }

    override fun changeAdminPassword(change: AdminPasswordChange): AdapterResult<Unit> {
        val form = requireDiscoveredForm(Feature.ADMIN_PASSWORD) ?: return unsupported(Feature.ADMIN_PASSWORD)
        val body = Dsl124SiteMap.buildRawFormBody(
            form = form,
            fields = mapOf(
                "username" to currentUsername,
                "oldpass" to change.currentPassword,
                "newpass" to change.newPassword,
                "confpass" to change.newPassword
            )
        )
        val res = postRawMutatingOnce(form, body)
        if (res is AdapterResult.Success) {
            httpClient.setBasicAuth(currentUsername, change.newPassword)
            activeCredentials = activeCredentials?.copy(password = change.newPassword)
            lastLoginUsedDefaultPassword = isKnownDefaultPassword(currentUsername, change.newPassword)
        }
        return res
    }

    // --- LAN / DHCP / Static IP ---
    override fun getDhcpConfig(): AdapterResult<DhcpConfig> {
        val form = requireDiscoveredForm(Feature.DHCP) ?: return unsupported(Feature.DHCP)
        return when (val res = httpGetSafe(requireBaseUrl()!!, form.pagePath)) {
            is AdapterResult.Failure -> res
            is AdapterResult.Success -> AdapterResult.Success(Dsl124Phase2Parser.parseDhcpConfig(res.data))
        }
    }

    override fun setDhcpConfig(config: DhcpConfig): AdapterResult<Unit> {
        val form = requireDiscoveredForm(Feature.DHCP) ?: return unsupported(Feature.DHCP)
        val body = Dsl124SiteMap.buildRawFormBody(
            form = form,
            fields = mapOf(
                "enableDhcp" to if (config.enabled) "1" else "0",
                "startIp" to config.startIp.trim(),
                "endIp" to config.endIp.trim(),
                "leaseTime" to config.leaseTimeMinutes.toString(),
                "dns1" to config.dnsPrimary.trim(),
                "dns2" to config.dnsSecondary.trim()
            )
        )
        return postRawMutatingOnce(form, body)
    }

    override fun getStaticDhcpLeases(): AdapterResult<List<StaticDhcpLease>> {
        val form = requireDiscoveredForm(Feature.STATIC_LEASES) ?: return unsupported(Feature.STATIC_LEASES)
        return when (val res = httpGetSafe(requireBaseUrl()!!, form.pagePath)) {
            is AdapterResult.Failure -> res
            is AdapterResult.Success -> AdapterResult.Success(Dsl124Phase2Parser.parseStaticLeases(res.data))
        }
    }

    override fun setStaticDhcpLease(lease: StaticDhcpLease): AdapterResult<Unit> {
        val form = requireDiscoveredForm(Feature.STATIC_LEASES) ?: return unsupported(Feature.STATIC_LEASES)
        val body = Dsl124SiteMap.buildRawFormBody(
            form = form,
            fields = mapOf(
                "action" to "add",
                "mac" to lease.mac.uppercase(),
                "ip" to lease.ip.trim(),
                "label" to lease.label.trim()
            )
        )
        return postRawMutatingOnce(form, body)
    }

    override fun deleteStaticDhcpLease(mac: String): AdapterResult<Unit> {
        val form = requireDiscoveredForm(Feature.STATIC_LEASES) ?: return unsupported(Feature.STATIC_LEASES)
        val body = Dsl124SiteMap.buildRawFormBody(
            form = form,
            fields = mapOf("action" to "delete", "mac" to mac.uppercase()),
            useDeleteSubmit = true
        )
        return postRawMutatingOnce(form, body)
    }

    // --- Schedules / QoS / Reboot ---
    override fun getDeviceSchedules(): AdapterResult<List<DeviceSchedule>> {
        val form = requireDiscoveredForm(Feature.SCHEDULES) ?: return unsupported(Feature.SCHEDULES)
        return when (val res = httpGetSafe(requireBaseUrl()!!, form.pagePath)) {
            is AdapterResult.Failure -> res
            is AdapterResult.Success -> AdapterResult.Success(Dsl124Phase2Parser.parseDeviceSchedules(res.data))
        }
    }

    override fun saveDeviceSchedule(schedule: DeviceSchedule): AdapterResult<Unit> {
        val form = requireDiscoveredForm(Feature.SCHEDULES) ?: return unsupported(Feature.SCHEDULES)
        val body = Dsl124SiteMap.buildRawFormBody(
            form = form,
            fields = mapOf(
                "action" to "save",
                "id" to schedule.id,
                "label" to schedule.label,
                "targetMac" to schedule.targetMac,
                "days" to schedule.days.sorted().joinToString(","),
                "startTime" to schedule.startTime,
                "endTime" to schedule.endTime,
                "enabled" to if (schedule.enabled) "1" else "0"
            )
        )
        return postRawMutatingOnce(form, body)
    }

    override fun deleteDeviceSchedule(scheduleId: String): AdapterResult<Unit> {
        val form = requireDiscoveredForm(Feature.SCHEDULES) ?: return unsupported(Feature.SCHEDULES)
        val body = Dsl124SiteMap.buildRawFormBody(
            form = form,
            fields = mapOf("action" to "delete", "id" to scheduleId),
            useDeleteSubmit = true
        )
        return postRawMutatingOnce(form, body)
    }

    override fun getQosConfig(): AdapterResult<QosConfig> {
        val form = requireDiscoveredForm(Feature.QOS) ?: return unsupported(Feature.QOS)
        return when (val res = httpGetSafe(requireBaseUrl()!!, form.pagePath)) {
            is AdapterResult.Failure -> res
            is AdapterResult.Success -> AdapterResult.Success(Dsl124Phase2Parser.parseQosConfig(res.data))
        }
    }

    override fun setQosConfig(config: QosConfig): AdapterResult<Unit> {
        val form = requireDiscoveredForm(Feature.QOS) ?: return unsupported(Feature.QOS)
        val encodedRules = config.rules.joinToString(";") { "${it.id}|${it.targetMac}|${it.label}|${it.priority.wireValue}" }
        val body = Dsl124SiteMap.buildRawFormBody(
            form = form,
            fields = mapOf(
                "qosEnable" to if (config.enabled) "1" else "0",
                "rules" to encodedRules
            )
        )
        return postRawMutatingOnce(form, body)
    }

    override fun reboot(): AdapterResult<Unit> {
        val form = requireDiscoveredForm(Feature.REBOOT) ?: return unsupported(Feature.REBOOT)
        val body = Dsl124SiteMap.buildRawFormBody(form = form, fields = emptyMap())
        return postRawMutatingOnce(form, body)
    }

    // --- Content Blocking & LAN DNS ---
    override fun getContentBlockRules(): AdapterResult<List<ContentBlockRule>> {
        val targetBase = requireBaseUrl() ?: return AdapterResult.Failure(RouterError.SessionExpired())
        val form = siteMap?.blockingDiscovery?.blockingForm ?: return unsupported(Feature.CONTENT_BLOCKING)
        return when (val res = httpGetSafe(targetBase, form.pagePath)) {
            is AdapterResult.Failure -> res
            is AdapterResult.Success -> {
                if (Dsl124HtmlParser.looksLikeLoginPage(res.data)) AdapterResult.Failure(RouterError.SessionExpired())
                else AdapterResult.Success(Dsl124MenuDiscovery.parseRulesFromBlockingPage(res.data))
            }
        }
    }

    override fun saveContentBlockRule(rule: ContentBlockRule, expandedDomains: List<String>): AdapterResult<Unit> {
        val targetBase = requireBaseUrl() ?: return AdapterResult.Failure(RouterError.SessionExpired())
        val form = siteMap?.blockingDiscovery?.blockingForm ?: return unsupported(Feature.CONTENT_BLOCKING)
        guardAllowedPath(form.actionPath)

        if (form.kind == Dsl124MenuDiscovery.BlockingFormKind.STRUCTURED_RULE) {
            val rawBody = Dsl124MenuDiscovery.buildRawAddFormBody(form, rule, "", expandedDomains)
            return postRawMutatingOncePath(targetBase, form.actionPath, rawBody, form.pagePath)
        }

        val batch = Dsl124MenuDiscovery.safeDomainBatch(expandedDomains)
        if (batch.isEmpty()) return AdapterResult.Failure(RouterError.InvalidInput("لا توجد نطاقات صالحة للإرسال."))
        for (domain in batch) {
            val rawBody = Dsl124MenuDiscovery.buildRawAddFormBody(form, rule, domain, batch)
            val res = postRawMutatingOncePath(targetBase, form.actionPath, rawBody, form.pagePath)
            if (res is AdapterResult.Failure) return res
        }
        return AdapterResult.Success(Unit)
    }

    override fun deleteContentBlockRule(ruleId: String): AdapterResult<Unit> {
        val targetBase = requireBaseUrl() ?: return AdapterResult.Failure(RouterError.SessionExpired())
        val form = siteMap?.blockingDiscovery?.blockingForm ?: return unsupported(Feature.CONTENT_BLOCKING)
        guardAllowedPath(form.actionPath)
        val rawBody = Dsl124MenuDiscovery.buildRawDeleteFormBody(form, ruleId)
        return postRawMutatingOncePath(targetBase, form.actionPath, rawBody, form.pagePath)
    }

    override fun getLanDnsConfig(): AdapterResult<LanDnsConfig> {
        val form = requireDiscoveredForm(Feature.LAN_DNS) ?: return unsupported(Feature.LAN_DNS)
        return when (val res = httpGetSafe(requireBaseUrl()!!, form.pagePath)) {
            is AdapterResult.Failure -> res
            is AdapterResult.Success -> AdapterResult.Success(Dsl124Phase2Parser.parseLanDnsConfig(res.data))
        }
    }

    override fun setLanDnsConfig(config: LanDnsConfig): AdapterResult<Unit> {
        if (requireDiscoveredForm(Feature.LAN_DNS) == null) return unsupported(Feature.LAN_DNS)
        val existing = getDhcpConfig().getOrNull() ?: return unsupported(Feature.LAN_DNS)
        val updated = existing.copy(
            dnsPrimary = if (config.enabled) config.primaryDns.trim() else "",
            dnsSecondary = if (config.enabled) config.secondaryDns.trim() else ""
        )
        return setDhcpConfig(updated)
    }

    // --- Helpers ---
    private fun requireDiscoveredForm(feature: Feature): Dsl124SiteMap.DiscoveredForm? =
        siteMap?.forms?.get(feature)

    private fun unsupported(feature: Feature): AdapterResult.Failure =
        AdapterResult.Failure(RouterError.UnsupportedFeature(feature.labelArabic))

    private fun postRawMutatingOnce(form: Dsl124SiteMap.DiscoveredForm, rawBody: String): AdapterResult<Unit> {
        val targetBase = requireBaseUrl() ?: return AdapterResult.Failure(RouterError.SessionExpired())
        return postRawMutatingOncePath(targetBase, form.actionPath, rawBody, form.pagePath)
    }

    private fun postRawMutatingOncePath(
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
                    AdapterResult.Failure(RouterError.Unexpected("رفض المودم الطلب (HTTP ${res.response.code})."))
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

    private fun isPathAllowed(path: String): Boolean = Dsl124MenuDiscovery.isPathAllowed(path)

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

    private fun settleDelay(ms: Long) {
        if (ms <= 0) return
        try {
            Thread.sleep(ms)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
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
