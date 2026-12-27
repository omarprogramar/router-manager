package com.routermanager.core.adapters.dsl124

import com.routermanager.core.api.RouterAdapter
import com.routermanager.core.api.SafeChangeExecutor
import com.routermanager.core.http.HttpResult
import com.routermanager.core.http.LocalHttpClient
import com.routermanager.core.model.AdapterResult
import com.routermanager.core.model.ClientLimitConfig
import com.routermanager.core.model.ConnectedDevice
import com.routermanager.core.model.MacFilterPolicy
import com.routermanager.core.model.MacFilterState
import com.routermanager.core.model.ProbeResult
import com.routermanager.core.model.RouterCapabilities
import com.routermanager.core.model.RouterCredentials
import com.routermanager.core.model.RouterError
import com.routermanager.core.model.RouterInfo
import com.routermanager.core.model.SecurityAudit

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

    override val adapterId: String = "dlink-dsl124-me100"
    override val displayNameArabic: String = "D-Link DSL-124 (ME_1.00)"
    override val supportedModels: List<String> = listOf("DSL-124", "ME_1.00")

    override val capabilities: RouterCapabilities = RouterCapabilities(
        connectedDevices = true,
        estimatedPacketActivity = true,
        exactByteQuotas = false,    // DSL-124 exposes packet counters only, NOT per-device byte quotas
        clientLimit = true,
        macBlockAllow = true,
        backupRestore = true,
        securityAudit = true,
        qosSpeedLimit = false,      // Pending live modem verification (Phase 1 excludes QoS promises)
        schedules = false           // Planned for Phase 3
    )

    private var baseUrl: String? = null
    private var currentGatewayIp: String = ""
    private var lastLoginUsedDefaultPassword: Boolean = false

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
                val isDsl124 = Dsl124HtmlParser.looksLikeDsl124(body)
                if (isDsl124) {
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

        // Step 1: Try form-based login (PROVISIONAL path/fields for DSL-124 ME_1.00)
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

        // Step 2: Verify authentication by reading device status page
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
        lastLoginUsedDefaultPassword = isKnownDefaultPassword(credentials.username, credentials.password)

        val info = Dsl124HtmlParser.parseDeviceInfo(statusHttp.bodyText, adapterId, gateway)
        return AdapterResult.Success(info)
    }

    override fun logout() {
        val currentBase = baseUrl
        if (currentBase != null) {
            httpClient.get(currentBase, Dsl124Endpoints.LOGOUT)
        }
        httpClient.clearSession()
        baseUrl = null
        currentGatewayIp = ""
        lastLoginUsedDefaultPassword = false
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

        val dhcpHtml = when (val res = httpGetSafe(targetBase, Dsl124Endpoints.STATUS_DHCP_CLIENTS)) {
            is AdapterResult.Success -> res.data
            is AdapterResult.Failure -> ""
        }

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
                if (Dsl124HtmlParser.looksLikeLoginPage(res.data)) {
                    AdapterResult.Failure(RouterError.SessionExpired())
                } else {
                    AdapterResult.Success(Dsl124HtmlParser.parseClientLimit(res.data))
                }
            }
        }
    }

    override fun setClientLimit(config: ClientLimitConfig): AdapterResult<Unit> {
        val targetBase = requireBaseUrl() ?: return AdapterResult.Failure(RouterError.SessionExpired())
        guardAllowedPath(Dsl124Endpoints.WLAN_ADVANCED_SUBMIT)

        val form = mapOf(
            "clientLimitEnable" to if (config.enabled) "1" else "0",
            "maxClients" to config.maxClients.coerceIn(config.supportedMin, config.supportedMax).toString(),
            "submit.htm?wladvanced.htm" to "Save Changes"
        )
        return when (val res = httpClient.postForm(targetBase, Dsl124Endpoints.WLAN_ADVANCED_SUBMIT, form)) {
            is HttpResult.Err -> AdapterResult.Failure(res.error)
            is HttpResult.Ok -> {
                if (res.response.code == 401 || res.response.code == 403 || Dsl124HtmlParser.looksLikeLoginPage(res.response.bodyText)) {
                    AdapterResult.Failure(RouterError.SessionExpired())
                } else if (res.response.code in 200..399) {
                    AdapterResult.Success(Unit)
                } else {
                    AdapterResult.Failure(RouterError.Unexpected("HTTP ${res.response.code}"))
                }
            }
        }
    }

    override fun getMacFilterState(): AdapterResult<MacFilterState> {
        val targetBase = requireBaseUrl() ?: return AdapterResult.Failure(RouterError.SessionExpired())
        return when (val res = httpGetSafe(targetBase, Dsl124Endpoints.MAC_FILTER_PAGE)) {
            is AdapterResult.Failure -> res
            is AdapterResult.Success -> {
                if (Dsl124HtmlParser.looksLikeLoginPage(res.data)) {
                    AdapterResult.Failure(RouterError.SessionExpired())
                } else {
                    AdapterResult.Success(Dsl124HtmlParser.parseMacFilter(res.data))
                }
            }
        }
    }

    override fun setDeviceBlocked(mac: String, blocked: Boolean): AdapterResult<Unit> {
        val targetBase = requireBaseUrl() ?: return AdapterResult.Failure(RouterError.SessionExpired())
        guardAllowedPath(Dsl124Endpoints.MAC_FILTER_SUBMIT)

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

        return when (val res = httpClient.postForm(targetBase, Dsl124Endpoints.MAC_FILTER_SUBMIT, form)) {
            is HttpResult.Err -> AdapterResult.Failure(res.error)
            is HttpResult.Ok -> {
                if (res.response.code == 401 || res.response.code == 403 || Dsl124HtmlParser.looksLikeLoginPage(res.response.bodyText)) {
                    AdapterResult.Failure(RouterError.SessionExpired())
                } else if (res.response.code in 200..399) {
                    AdapterResult.Success(Unit)
                } else {
                    AdapterResult.Failure(RouterError.Unexpected("HTTP ${res.response.code}"))
                }
            }
        }
    }

    override fun downloadBackup(): AdapterResult<ByteArray> {
        val targetBase = requireBaseUrl() ?: return AdapterResult.Failure(RouterError.SessionExpired())
        guardAllowedPath(Dsl124Endpoints.BACKUP_SUBMIT)

        val res = httpClient.postForm(
            baseUrl = targetBase,
            path = Dsl124Endpoints.BACKUP_SUBMIT,
            form = mapOf(Dsl124Endpoints.BACKUP_FORM_KEY to Dsl124Endpoints.BACKUP_FORM_VALUE)
        )
        return when (res) {
            is HttpResult.Err -> AdapterResult.Failure(res.error)
            is HttpResult.Ok -> {
                val http = res.response
                if (http.code == 401 || http.code == 403) {
                    AdapterResult.Failure(RouterError.SessionExpired())
                } else if (http.code !in 200..299 || http.bodyBytes.isEmpty()) {
                    AdapterResult.Failure(RouterError.BackupFailed("استجابة المودم غير صالحة (HTTP ${http.code})."))
                } else {
                    AdapterResult.Success(http.bodyBytes)
                }
            }
        }
    }

    override fun restoreBackup(payload: ByteArray): AdapterResult<Unit> {
        val targetBase = requireBaseUrl() ?: return AdapterResult.Failure(RouterError.SessionExpired())
        guardAllowedPath(Dsl124Endpoints.RESTORE_SUBMIT)

        if (payload.isEmpty()) {
            return AdapterResult.Failure(RouterError.InvalidInput("ملف النسخة الاحتياطية فارغ."))
        }

        val res = httpClient.postMultipartFile(
            baseUrl = targetBase,
            path = Dsl124Endpoints.RESTORE_SUBMIT,
            fieldName = "binary",
            fileName = "dsl124-backup.bin",
            fileBytes = payload,
            extraFields = mapOf("submit.htm?restore.htm" to "Restore Settings")
        )
        return when (res) {
            is HttpResult.Err -> AdapterResult.Failure(res.error)
            is HttpResult.Ok -> {
                if (res.response.code == 401 || res.response.code == 403) {
                    AdapterResult.Failure(RouterError.SessionExpired())
                } else if (res.response.code in 200..399) {
                    AdapterResult.Success(Unit)
                } else {
                    AdapterResult.Failure(RouterError.Unexpected("HTTP ${res.response.code}"))
                }
            }
        }
    }

    override fun getSecurityAudit(): AdapterResult<SecurityAudit> {
        val targetBase = requireBaseUrl() ?: return AdapterResult.Failure(RouterError.SessionExpired())
        return when (val res = httpGetSafe(targetBase, Dsl124Endpoints.ACL_SECURITY_PAGE)) {
            is AdapterResult.Success -> AdapterResult.Success(
                Dsl124HtmlParser.parseSecurityAudit(res.data, lastLoginUsedDefaultPassword)
            )
            is AdapterResult.Failure -> {
                // Even if ACL page differs/unavailable, still surface default-password warning honestly.
                AdapterResult.Success(SecurityAudit(usingDefaultPassword = lastLoginUsedDefaultPassword))
            }
        }
    }

    private fun httpGetSafe(targetBase: String, path: String): AdapterResult<String> {
        guardAllowedPath(path)
        return when (val res = httpClient.get(targetBase, path)) {
            is HttpResult.Err -> AdapterResult.Failure(res.error)
            is HttpResult.Ok -> {
                val http = res.response
                if (http.code == 401 || http.code == 403) {
                    AdapterResult.Failure(RouterError.SessionExpired())
                } else if (http.code in 200..299) {
                    AdapterResult.Success(http.bodyText)
                } else {
                    AdapterResult.Failure(RouterError.Unexpected("HTTP ${http.code} عند قراءة $path"))
                }
            }
        }
    }

    private fun buildBaseUrl(gatewayIp: String): String {
        val cleaned = gatewayIp.trim().removePrefix("http://").removePrefix("https://").trimEnd('/')
        return if (cleaned.contains(":")) {
            "http://$cleaned"
        } else if (defaultPort == 80) {
            "http://$cleaned"
        } else {
            "http://$cleaned:$defaultPort"
        }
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
        private val DEFAULT_PASSWORDS = setOf("", "admin", "password", "1234", "123456", "dlink", "user")

        internal fun isKnownDefaultPassword(username: String, password: String): Boolean {
            return username.trim().equals("admin", ignoreCase = true) &&
                DEFAULT_PASSWORDS.contains(password.trim().lowercase())
        }
    }
}
