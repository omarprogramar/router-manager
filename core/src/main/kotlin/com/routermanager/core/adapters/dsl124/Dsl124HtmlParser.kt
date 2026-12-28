package com.routermanager.core.adapters.dsl124

import com.routermanager.core.model.ClientLimitConfig
import com.routermanager.core.model.ConnectedDevice
import com.routermanager.core.model.ConnectionType
import com.routermanager.core.model.MacFilterPolicy
import com.routermanager.core.model.MacFilterState
import com.routermanager.core.model.RouterInfo
import com.routermanager.core.model.SecurityAudit

/**
 * Pure-Kotlin resilient HTML parser for D-Link DSL-124 ME_1.00 pages (0 KB external dep vs Jsoup).
 * Parses label/value status rows, wireless client tables, DHCP lease tables, form inputs,
 * MAC filter rules, and security service flags.
 */
object Dsl124HtmlParser {
    private val SCRIPT_STYLE_REGEX = Regex("(?is)<(script|style)\\b[^>]*>.*?</\\1>")
    private val COMMENT_REGEX = Regex("(?is)<!--.*?-->")
    private val ROW_REGEX = Regex("(?is)<tr\\b[^>]*>(.*?)</tr>")
    private val CELL_REGEX = Regex("(?is)<t[hd]\\b[^>]*>(.*?)</t[hd]>")
    private val TAG_REGEX = Regex("(?is)<[^>]+>")
    private val INPUT_TAG_REGEX = Regex("(?is)<input\\b[^>]*>")
    private val SELECT_REGEX = Regex("(?is)<select\\b[^>]*name\\s*=\\s*[\"']?([^\"'\\s>]+)[\"']?[^>]*>(.*?)</select>")
    private val OPTION_SELECTED_REGEX = Regex("(?is)<option\\b([^>]*)>(.*?)</option>")
    private val ATTR_REGEX = Regex("(?i)([a-zA-Z_:][a-zA-Z0-9_.:-]*)\\s*=\\s*(?:\"([^\"]*)\"|'([^']*)'|([^\\s>]+))")
    private val MAC_FINDER = Regex("([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}")
    private val IP_FINDER = Regex("\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b")
    private val INT_FINDER = Regex("\\d+")

    fun looksLikeDsl124(html: String): Boolean {
        val lower = html.lowercase()
        return lower.contains("dsl-124") ||
            lower.contains("d-link") && (lower.contains("adsl router") || lower.contains("me_1.00"))
    }

    fun looksLikeLoginPage(html: String): Boolean {
        val lower = html.lowercase()
        // Never misclassify a real DSL-124 XML backup as a login page.
        if (lower.contains("<config_information_file")) return false
        // Explicit auth failure / session timeout / login redirect always mean login/session page.
        if (lower.contains("invalid username or password") ||
            lower.contains("password error") ||
            lower.contains("authentication failed") ||
            lower.contains("session expired") ||
            lower.contains("session timeout") ||
            lower.contains("session has expired") ||
            lower.contains("please login") ||
            lower.contains("please log in") ||
            lower.contains("re-login") ||
            LOGIN_REDIRECT_REGEX.containsMatchIn(lower)
        ) {
            return true
        }
        // Authenticated Wi-Fi PSK or admin password-change settings pages contain type="password" too!
        val isSettingsPasswordPage = lower.contains("pskvalue") ||
            lower.contains("wpapsk") ||
            lower.contains("passphrase") ||
            lower.contains("oldpass") ||
            lower.contains("newpass") ||
            lower.contains("confpass")
        if (isSettingsPasswordPage) return false

        return lower.contains("type=\"password\"") ||
            lower.contains("type='password'") ||
            lower.contains("type=password") ||
            lower.contains("login.cgi")
    }

    private val LOGIN_REDIRECT_REGEX = Regex(
        "(?is)(?:window|top|parent|self)?\\.?location(?:\\.href)?\\s*=\\s*[\"'][^\"']*login|" +
            "<meta[^>]+http-equiv\\s*=\\s*[\"']?refresh[\"']?[^>]+url\\s*=[^\"'>]*login"
    )

    fun looksLikeAuthError(html: String): Boolean {
        val lower = html.lowercase()
        return lower.contains("invalid username or password") ||
            lower.contains("wrong password") ||
            lower.contains("incorrect password") ||
            lower.contains("password error") ||
            lower.contains("login failed") ||
            lower.contains("unauthorized") ||
            lower.contains("authentication failed")
    }

    fun parseDeviceInfo(html: String, adapterId: String, gatewayIp: String): RouterInfo {
        val kv = extractKeyValues(html)
        fun find(vararg keys: String): String {
            for (k in keys) {
                val match = kv.entries.firstOrNull { it.key.contains(k, ignoreCase = true) }
                if (match != null && match.value.isNotBlank()) return match.value
            }
            return ""
        }

        val wirelessStatusRaw = find("wireless status", "wlan status", "wireless info")
        val wirelessEnabled = when {
            wirelessStatusRaw.contains("enable", ignoreCase = true) ||
                wirelessStatusRaw.equals("on", ignoreCase = true) -> true
            wirelessStatusRaw.contains("disable", ignoreCase = true) ||
                wirelessStatusRaw.equals("off", ignoreCase = true) -> false
            else -> null
        }

        return RouterInfo(
            adapterId = adapterId,
            model = find("alias name", "product page", "model").ifBlank { "DSL-124" },
            firmwareVersion = find("firmware version", "software version").ifBlank { "ME_1.00" },
            gatewayIp = gatewayIp,
            lanMac = MAC_FINDER.find(find("mac address", "lan mac"))?.value?.uppercase().orEmpty(),
            ssid = find("network name", "ssid"),
            wirelessEnabled = wirelessEnabled,
            wirelessChannel = find("current channel", "channel"),
            wirelessEncryption = find("encryption", "security"),
            dslStatus = find("operational status", "dsl status", "adsl status"),
            upstreamRate = find("upstream speed", "upstream rate"),
            downstreamRate = find("downstream speed", "downstream rate"),
            uptime = find("uptime")
        )
    }

    data class WirelessClientRow(
        val mac: String,
        val txPackets: Long?,
        val rxPackets: Long?
    )

    fun parseWirelessClients(html: String): List<WirelessClientRow> {
        val rows = extractTableRows(html)
        val result = ArrayList<WirelessClientRow>()
        val seen = HashSet<String>()

        var txIdx = -1
        var rxIdx = -1

        for (cells in rows) {
            if (cells.isEmpty()) continue
            val headerJoined = cells.joinToString(" ").lowercase()
            if (headerJoined.contains("mac") && (headerJoined.contains("tx") || headerJoined.contains("rx") || headerJoined.contains("sent") || headerJoined.contains("recv"))) {
                cells.forEachIndexed { idx, col ->
                    val c = col.lowercase()
                    if (txIdx == -1 && (c.contains("tx") || c.contains("sent"))) txIdx = idx
                    if (rxIdx == -1 && (c.contains("rx") || c.contains("recv") || c.contains("receive"))) rxIdx = idx
                }
                continue
            }

            val macCellIdx = cells.indexOfFirst { MAC_FINDER.containsMatchIn(it) }
            if (macCellIdx == -1) continue
            val mac = MAC_FINDER.find(cells[macCellIdx])!!.value.replace("-", ":").uppercase()
            if (!seen.add(mac)) continue

            val tx = if (txIdx in cells.indices && txIdx != macCellIdx) {
                parseLongSafe(cells[txIdx])
            } else {
                cells.getOrNull(macCellIdx + 2)?.let { parseLongSafe(it) }
            }
            val rx = if (rxIdx in cells.indices && rxIdx != macCellIdx) {
                parseLongSafe(cells[rxIdx])
            } else {
                cells.getOrNull(macCellIdx + 3)?.let { parseLongSafe(it) }
            }
            result.add(WirelessClientRow(mac = mac, txPackets = tx, rxPackets = rx))
        }
        return result
    }

    data class DhcpClientRow(
        val hostname: String,
        val ip: String,
        val mac: String,
        val leaseTime: String
    )

    fun parseDhcpClients(html: String): List<DhcpClientRow> {
        val rows = extractTableRows(html)
        val result = ArrayList<DhcpClientRow>()
        val seen = HashSet<String>()

        var hostIdx = -1
        var ipIdx = -1
        var macIdx = -1
        var leaseIdx = -1

        for (cells in rows) {
            if (cells.size < 2) continue
            val headerJoined = cells.joinToString(" ").lowercase()
            if (headerJoined.contains("ip") && headerJoined.contains("mac")) {
                cells.forEachIndexed { idx, col ->
                    val c = col.lowercase()
                    if (hostIdx == -1 && (c.contains("host") || c.contains("name") || c.contains("device"))) hostIdx = idx
                    if (ipIdx == -1 && c.contains("ip")) ipIdx = idx
                    if (macIdx == -1 && c.contains("mac")) macIdx = idx
                    if (leaseIdx == -1 && (c.contains("lease") || c.contains("expire") || c.contains("time"))) leaseIdx = idx
                }
                continue
            }

            val foundMacIdx = if (macIdx in cells.indices && MAC_FINDER.containsMatchIn(cells[macIdx])) {
                macIdx
            } else {
                cells.indexOfFirst { MAC_FINDER.containsMatchIn(it) }
            }
            if (foundMacIdx == -1) continue

            val foundIpIdx = if (ipIdx in cells.indices && IP_FINDER.containsMatchIn(cells[ipIdx])) {
                ipIdx
            } else {
                cells.indexOfFirst { IP_FINDER.containsMatchIn(it) }
            }

            val mac = MAC_FINDER.find(cells[foundMacIdx])!!.value.replace("-", ":").uppercase()
            if (!seen.add(mac)) continue

            val ip = if (foundIpIdx != -1) IP_FINDER.find(cells[foundIpIdx])?.value.orEmpty() else ""
            val host = if (hostIdx in cells.indices && hostIdx != foundMacIdx && hostIdx != foundIpIdx) {
                cells[hostIdx]
            } else {
                cells.indices.firstOrNull { it != foundMacIdx && it != foundIpIdx && !cells[it].contains(":") && cells[it].isNotBlank() }
                    ?.let { cells[it] }
                    .orEmpty()
            }
            val lease = if (leaseIdx in cells.indices && leaseIdx != foundMacIdx && leaseIdx != foundIpIdx) {
                cells[leaseIdx]
            } else {
                ""
            }
            result.add(DhcpClientRow(hostname = host, ip = ip, mac = mac, leaseTime = lease))
        }
        return result
    }

    fun mergeDevices(
        wireless: List<WirelessClientRow>,
        dhcp: List<DhcpClientRow>,
        blockedMacs: Set<String>
    ): List<ConnectedDevice> {
        val byMac = LinkedHashMap<String, ConnectedDevice>()
        val normalizedBlocked = blockedMacs.map { it.replace("-", ":").uppercase() }.toSet()

        for (d in dhcp) {
            val isWifi = wireless.any { it.mac == d.mac }
            val w = wireless.firstOrNull { it.mac == d.mac }
            byMac[d.mac] = ConnectedDevice(
                mac = d.mac,
                ip = d.ip,
                hostname = d.hostname,
                connectionType = if (isWifi) ConnectionType.WIFI else ConnectionType.WIRED,
                rxPackets = w?.rxPackets,
                txPackets = w?.txPackets,
                leaseTime = d.leaseTime,
                isBlocked = normalizedBlocked.contains(d.mac),
                isOnline = true,
                activityEstimated = true
            )
        }

        for (w in wireless) {
            if (!byMac.containsKey(w.mac)) {
                byMac[w.mac] = ConnectedDevice(
                    mac = w.mac,
                    ip = "",
                    hostname = "",
                    connectionType = ConnectionType.WIFI,
                    rxPackets = w.rxPackets,
                    txPackets = w.txPackets,
                    isBlocked = normalizedBlocked.contains(w.mac),
                    isOnline = true,
                    activityEstimated = true
                )
            }
        }

        for (blocked in normalizedBlocked) {
            if (!byMac.containsKey(blocked)) {
                byMac[blocked] = ConnectedDevice(
                    mac = blocked,
                    ip = "",
                    hostname = "",
                    connectionType = ConnectionType.UNKNOWN,
                    isBlocked = true,
                    isOnline = false,
                    activityEstimated = true
                )
            }
        }

        return byMac.values.sortedWith(compareBy<ConnectedDevice> { it.isBlocked }.thenByDescending { it.isOnline }.thenBy { it.ip })
    }

    fun parseClientLimit(html: String): ClientLimitConfig {
        val inputs = extractInputs(html)
        val selects = extractSelects(html)
        val kv = extractKeyValues(html)

        val enableInput = inputs.firstOrNull {
            val n = it["name"].orEmpty().lowercase()
            n.contains("limit_enable") ||
                n.contains("limitenable") ||
                n.contains("clientlimit_en") ||
                n.contains("max_client_en") ||
                n == "enableclientlimit" ||
                (n.contains("clientlimit") && n.contains("en"))
        }
        val enableSelect = selects.entries.firstOrNull {
            val n = it.key.lowercase()
            n.contains("limit_enable") || n.contains("limitenable") || n.contains("clientlimit")
        }?.value

        val enabled = when {
            enableInput != null -> {
                val type = enableInput["type"].orEmpty().lowercase()
                if (type == "checkbox") {
                    enableInput.containsKey("checked")
                } else {
                    val v = enableInput["value"].orEmpty()
                    v == "1" || v.equals("on", true) || v.equals("enable", true) || v.equals("enabled", true)
                }
            }
            enableSelect != null -> {
                enableSelect == "1" || enableSelect.contains("enable", ignoreCase = true)
            }
            else -> {
                val textVal = kv.entries.firstOrNull { it.key.contains("client limit", true) }?.value.orEmpty()
                textVal.contains("enable", true) || textVal.equals("on", true)
            }
        }

        val countInput = inputs.firstOrNull {
            val n = it["name"].orEmpty().lowercase()
            (n.contains("clientlimit") && !n.contains("en")) ||
                n.contains("max_client") ||
                n.contains("maxclient") ||
                n.contains("stanum") ||
                n.contains("clientnum")
        }
        val maxClients = countInput?.get("value")?.let { INT_FINDER.find(it)?.value?.toIntOrNull() }
            ?: kv.entries.firstOrNull {
                it.key.contains("max client", true) || it.key.contains("client limit", true)
            }?.value?.let { INT_FINDER.find(it)?.value?.toIntOrNull() }
            ?: 16

        return ClientLimitConfig(
            enabled = enabled,
            maxClients = maxClients.coerceIn(1, 32),
            supportedMin = 1,
            supportedMax = 32
        )
    }

    fun parseMacFilter(html: String): MacFilterState {
        val inputs = extractInputs(html)
        val selects = extractSelects(html)
        val rows = extractTableRows(html)

        val enableInput = inputs.firstOrNull {
            val n = it["name"].orEmpty().lowercase()
            n.contains("macfilter_en") || n.contains("filter_en") || n == "enablemacfilter" || n == "enabled"
        }
        val enableSelect = selects.entries.firstOrNull {
            val n = it.key.lowercase()
            n.contains("macfilter") && n.contains("en") || n == "filtermode"
        }?.value

        val enabled = when {
            enableInput != null -> {
                if (enableInput["type"].equals("checkbox", true)) {
                    enableInput.containsKey("checked")
                } else {
                    val v = enableInput["value"].orEmpty()
                    v == "1" || v.equals("on", true) || v.equals("enable", true)
                }
            }
            enableSelect != null -> {
                enableSelect != "0" && !enableSelect.contains("disable", true)
            }
            else -> html.contains("mac filter", true) && html.contains("checked", true)
        }

        val policyRaw = selects.entries.firstOrNull {
            val n = it.key.lowercase()
            n.contains("policy") || n.contains("mode") || n.contains("action")
        }?.value
            ?: inputs.firstOrNull {
                val n = it["name"].orEmpty().lowercase()
                (n.contains("policy") || n.contains("mode") || n.contains("defaultpolicy")) &&
                    (!it["type"].equals("radio", true) || it.containsKey("checked"))
            }?.get("value")
            .orEmpty()

        val policy = when {
            policyRaw.contains("deny", true) || policyRaw.contains("block", true) || policyRaw.contains("drop", true) || policyRaw == "0" -> MacFilterPolicy.DENY_LIST
            policyRaw.contains("allow", true) || policyRaw.contains("accept", true) || policyRaw.contains("permit", true) || policyRaw == "1" -> MacFilterPolicy.ALLOW_LIST
            html.contains("deny", true) && html.contains("mac filter", true) -> MacFilterPolicy.DENY_LIST
            else -> MacFilterPolicy.UNKNOWN
        }

        val entries = LinkedHashSet<String>()
        for (cells in rows) {
            for (cell in cells) {
                val m = MAC_FINDER.find(cell)
                if (m != null) {
                    entries.add(m.value.replace("-", ":").uppercase())
                }
            }
        }

        return MacFilterState(enabled = enabled, policy = policy, entries = entries)
    }

    fun parseSecurityAudit(html: String, usingDefaultPassword: Boolean): SecurityAudit {
        val inputs = extractInputs(html)
        val kv = extractKeyValues(html)

        fun flagFor(vararg keywords: String): Boolean? {
            val input = inputs.firstOrNull { map ->
                val n = map["name"].orEmpty().lowercase()
                keywords.any { n.contains(it) } && map["type"].equals("checkbox", true)
            }
            if (input != null) return input.containsKey("checked")

            val radioChecked = inputs.firstOrNull { map ->
                val n = map["name"].orEmpty().lowercase()
                keywords.any { n.contains(it) } && map["type"].equals("radio", true) && map.containsKey("checked")
            }
            if (radioChecked != null) {
                val v = radioChecked["value"].orEmpty().lowercase()
                if (v == "1" || v.contains("en") || v == "on" || v == "yes") return true
                if (v == "0" || v.contains("dis") || v == "off" || v == "no") return false
            }

            val rowVal = kv.entries.firstOrNull { entry ->
                keywords.any { entry.key.contains(it, ignoreCase = true) }
            }?.value?.lowercase()
            if (rowVal != null) {
                if (rowVal.contains("enable") || rowVal == "on" || rowVal == "open") return true
                if (rowVal.contains("disable") || rowVal == "off" || rowVal == "closed") return false
            }
            return null
        }

        return SecurityAudit(
            usingDefaultPassword = usingDefaultPassword,
            telnetEnabled = flagFor("telnet"),
            snmpEnabled = flagFor("snmp"),
            upnpEnabled = flagFor("upnp"),
            remoteWebEnabled = flagFor("wan_http", "remote_web", "remote web", "http_wan")
        )
    }

    private fun extractKeyValues(html: String): Map<String, String> {
        val map = LinkedHashMap<String, String>()
        for (cells in extractTableRows(html)) {
            if (cells.size == 2) {
                val key = cells[0].trim().trimEnd(':')
                val value = cells[1].trim()
                if (key.isNotEmpty() && !map.containsKey(key)) {
                    map[key] = value
                }
            }
        }
        return map
    }

    private fun extractTableRows(html: String): List<List<String>> {
        val cleaned = cleanHtml(html)
        val rows = ArrayList<List<String>>()
        for (rowMatch in ROW_REGEX.findAll(cleaned)) {
            val rowHtml = rowMatch.groupValues[1]
            val cells = CELL_REGEX.findAll(rowHtml)
                .map { stripTagsAndDecode(it.groupValues[1]) }
                .toList()
            if (cells.isNotEmpty()) {
                rows.add(cells)
            }
        }
        return rows
    }

    private fun extractInputs(html: String): List<Map<String, String>> {
        val cleaned = cleanHtml(html)
        val list = ArrayList<Map<String, String>>()
        for (match in INPUT_TAG_REGEX.findAll(cleaned)) {
            val tag = match.value
            val attrs = LinkedHashMap<String, String>()
            for (attr in ATTR_REGEX.findAll(tag)) {
                val key = attr.groupValues[1].lowercase()
                val value = attr.groupValues[2].ifEmpty { attr.groupValues[3].ifEmpty { attr.groupValues[4] } }
                attrs[key] = decodeEntities(value)
            }
            if (Regex("(?i)\\bchecked\\b").containsMatchIn(tag) && !attrs.containsKey("checked")) {
                attrs["checked"] = "true"
            }
            list.add(attrs)
        }
        return list
    }

    private fun extractSelects(html: String): Map<String, String> {
        val cleaned = cleanHtml(html)
        val map = LinkedHashMap<String, String>()
        for (match in SELECT_REGEX.findAll(cleaned)) {
            val name = match.groupValues[1]
            val body = match.groupValues[2]
            for (opt in OPTION_SELECTED_REGEX.findAll(body)) {
                val attrs = opt.groupValues[1]
                if (Regex("(?i)\\bselected\\b").containsMatchIn(attrs)) {
                    val valueMatch = Regex("(?i)value\\s*=\\s*(?:\"([^\"]*)\"|'([^']*)'|([^\\s>]+))").find(attrs)
                    val value = valueMatch?.let {
                        it.groupValues[1].ifEmpty { it.groupValues[2].ifEmpty { it.groupValues[3] } }
                    } ?: stripTagsAndDecode(opt.groupValues[2])
                    map[name] = value
                    break
                }
            }
        }
        return map
    }

    private fun cleanHtml(html: String): String {
        return COMMENT_REGEX.replace(SCRIPT_STYLE_REGEX.replace(html, " "), " ")
    }

    private fun stripTagsAndDecode(raw: String): String {
        return decodeEntities(TAG_REGEX.replace(raw, " "))
            .replace(Regex("\\s+"), " ")
            .trim()
    }

    private fun decodeEntities(raw: String): String {
        return raw
            .replace("&nbsp;", " ")
            .replace("&amp;", "&")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&#39;", "'")
    }

    private fun parseLongSafe(raw: String): Long? {
        val digits = raw.replace(",", "").trim()
        return INT_FINDER.find(digits)?.value?.toLongOrNull()
    }
}
