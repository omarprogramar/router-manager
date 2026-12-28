package com.routermanager.core.adapters.dsl124

import com.routermanager.core.model.ContentBlockRule
import com.routermanager.core.model.DeviceSchedule
import com.routermanager.core.model.DhcpConfig
import com.routermanager.core.model.LanDnsConfig
import com.routermanager.core.model.QosConfig
import com.routermanager.core.model.QosPriority
import com.routermanager.core.model.QosRule
import com.routermanager.core.model.SecurityServicesConfig
import com.routermanager.core.model.StaticDhcpLease
import com.routermanager.core.model.WifiSettings

/**
 * Pure-Kotlin HTML parsers for Phase 2 DSL-124 ME_1.00 settings pages (zero external deps).
 */
object Dsl124Phase2Parser {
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

    fun parseWifiSettings(basicHtml: String, securityHtml: String = ""): WifiSettings {
        val basicInputs = extractInputs(basicHtml)
        val basicSelects = extractSelects(basicHtml)
        val secInputs = extractInputs(securityHtml)

        val enabledInput = findInput(basicInputs, "wlan_en", "wlanenabled", "wifi_en", "enablewlan")
        val enabled = enabledInput?.let { isCheckedOrTruthy(it) } ?: true

        val ssid = findInput(basicInputs, "ssid")?.get("value").orEmpty()
        val channelRaw = basicSelects.entries.firstOrNull { it.key.lowercase().contains("chan") }?.value
            ?: findInput(basicInputs, "chan")?.get("value")
            ?: "0"
        val channel = channelRaw.toIntOrNull()?.coerceIn(0, 13) ?: 0

        val hiddenInput = findInput(basicInputs, "hidessid", "hidden", "broadcast")
        val hidden = if (hiddenInput != null) {
            val name = hiddenInput["name"].orEmpty().lowercase()
            if (name.contains("broadcast")) !isCheckedOrTruthy(hiddenInput) else isCheckedOrTruthy(hiddenInput)
        } else {
            false
        }

        val pwd = findInput(secInputs, "pskvalue", "wpapsk", "wifipassword", "password", "passphrase")?.get("value")
            ?: findInput(basicInputs, "pskvalue", "wpapsk", "wifipassword")?.get("value")
            ?: ""

        val encryption = findInput(secInputs, "encryption")?.get("value")
            ?.ifBlank { "WPA2-PSK" }
            ?: "WPA2-PSK"

        return WifiSettings(
            enabled = enabled,
            ssid = ssid,
            password = pwd,
            channel = channel,
            hidden = hidden,
            encryption = encryption
        )
    }

    fun parseSecurityServices(aclHtml: String, dosHtml: String = ""): SecurityServicesConfig {
        val aclInputs = extractInputs(aclHtml)
        val dosInputs = extractInputs(dosHtml)

        fun flag(inputs: List<Map<String, String>>, vararg keys: String, defaultValue: Boolean): Boolean {
            val match = findInput(inputs, *keys) ?: return defaultValue
            return isCheckedOrTruthy(match)
        }

        return SecurityServicesConfig(
            telnetEnabled = flag(aclInputs, "telnet", defaultValue = false),
            snmpEnabled = flag(aclInputs, "snmp", defaultValue = false),
            upnpEnabled = flag(aclInputs, "upnp", defaultValue = false),
            remoteWebEnabled = flag(aclInputs, "wan_http", "remote_web", "http_wan", defaultValue = false),
            firewallSpiEnabled = flag(dosInputs, "spi", "firewall", defaultValue = true),
            dosProtectionEnabled = flag(dosInputs, "dos", defaultValue = false)
        )
    }

    fun parseDhcpConfig(html: String): DhcpConfig {
        val inputs = extractInputs(html)
        val enabled = findInput(inputs, "dhcp_en", "enabledhcp", "dhcpenable")?.let { isCheckedOrTruthy(it) } ?: true
        val startIp = findInput(inputs, "startip", "dhcp_start", "poolstart")?.get("value").orEmpty().ifBlank { "192.168.1.2" }
        val endIp = findInput(inputs, "endip", "dhcp_end", "poolend")?.get("value").orEmpty().ifBlank { "192.168.1.254" }
        val leaseMin = findInput(inputs, "leasetime", "lease")?.get("value")?.toIntOrNull()?.coerceAtLeast(10) ?: 1440
        val dns1 = findInput(inputs, "dns1", "dnsprimary", "dns_primary")?.get("value").orEmpty()
        val dns2 = findInput(inputs, "dns2", "dnssecondary", "dns_secondary")?.get("value").orEmpty()

        return DhcpConfig(
            enabled = enabled,
            startIp = startIp,
            endIp = endIp,
            leaseTimeMinutes = leaseMin,
            dnsPrimary = dns1,
            dnsSecondary = dns2
        )
    }

    fun parseStaticLeases(html: String): List<StaticDhcpLease> {
        val rows = extractTableRows(html)
        val list = ArrayList<StaticDhcpLease>()
        for (cells in rows) {
            val macCell = cells.firstOrNull { MAC_FINDER.containsMatchIn(it) } ?: continue
            val ipCell = cells.firstOrNull { IP_FINDER.containsMatchIn(it) } ?: continue
            val mac = MAC_FINDER.find(macCell)!!.value.replace("-", ":").uppercase()
            val ip = IP_FINDER.find(ipCell)!!.value
            val label = cells.firstOrNull { it != macCell && it != ipCell && !it.equals("delete", true) && it.isNotBlank() }.orEmpty()
            list.add(StaticDhcpLease(mac = mac, ip = ip, label = label))
        }
        return list
    }

    fun parseDeviceSchedules(html: String): List<DeviceSchedule> {
        val rows = extractTableRows(html)
        val list = ArrayList<DeviceSchedule>()
        for ((idx, cells) in rows.withIndex()) {
            if (cells.size < 4) continue
            val header = cells.joinToString(" ").lowercase()
            if (header.contains("start") && header.contains("end")) continue
            val id = cells.getOrNull(0)?.trim().orEmpty().ifBlank { "sch-${idx + 1}" }
            val label = cells.getOrNull(1)?.trim().orEmpty()
            val macRaw = cells.getOrNull(2)?.trim().orEmpty()
            val mac = MAC_FINDER.find(macRaw)?.value?.replace("-", ":")?.uppercase() ?: "ALL"
            val days = cells.getOrNull(3)?.split(",")?.mapNotNull { it.trim().toIntOrNull() }?.toSet()
                ?: setOf(1, 2, 3, 4, 5, 6, 7)
            val start = cells.getOrNull(4)?.trim().orEmpty().ifBlank { "22:00" }
            val end = cells.getOrNull(5)?.trim().orEmpty().ifBlank { "06:00" }
            val enabled = cells.getOrNull(6)?.let { !it.equals("off", true) && !it.equals("0") && !it.equals("disabled", true) } ?: true
            list.add(
                DeviceSchedule(
                    id = id,
                    targetMac = mac,
                    label = label.ifBlank { "جدول $id" },
                    days = days,
                    startTime = start,
                    endTime = end,
                    enabled = enabled
                )
            )
        }
        return list
    }

    fun parseQosConfig(html: String): QosConfig {
        val inputs = extractInputs(html)
        val enabled = findInput(inputs, "qos_en", "qosenable", "enableqos")?.let { isCheckedOrTruthy(it) } ?: false
        val rules = ArrayList<QosRule>()
        for ((idx, cells) in extractTableRows(html).withIndex()) {
            val macCell = cells.firstOrNull { MAC_FINDER.containsMatchIn(it) } ?: continue
            val mac = MAC_FINDER.find(macCell)!!.value.replace("-", ":").uppercase()
            val prioText = cells.joinToString(" ").lowercase()
            val priority = when {
                prioText.contains("high") || prioText.contains("عالي") -> QosPriority.HIGH
                prioText.contains("low") || prioText.contains("منخفض") -> QosPriority.LOW
                else -> QosPriority.MEDIUM
            }
            val id = cells.firstOrNull()?.takeIf { it != macCell && !it.contains(" ") }.orEmpty().ifBlank { "qos-${idx + 1}" }
            val label = cells.firstOrNull { it != macCell && it != id && !it.equals(priority.wireValue, true) }.orEmpty()
            rules.add(QosRule(id = id, targetMac = mac, label = label.ifBlank { mac.takeLast(5) }, priority = priority))
        }
        return QosConfig(enabled = enabled, rules = rules)
    }

    fun parseContentBlockRules(html: String): List<ContentBlockRule> {
        val rules = ArrayList<ContentBlockRule>()
        for ((idx, cells) in extractTableRows(html).withIndex()) {
            if (cells.size < 4) continue
            val header = cells.joinToString(" ").lowercase()
            if (header.contains("domain") && header.contains("target")) continue
            val id = cells[0].trim().ifBlank { "blk-${idx + 1}" }
            val label = cells[1].trim()
            val targetRaw = cells[2].trim()
            val targetMac = if (targetRaw.equals("ALL", true)) "ALL" else MAC_FINDER.find(targetRaw)?.value?.replace("-", ":")?.uppercase() ?: "ALL"
            val cats = cells[3].split(",").map { it.trim() }.filter { it.isNotEmpty() }.toSet()
            val custom = cells.getOrNull(4)?.split(",")?.map { it.trim() }?.filter { it.isNotEmpty() }.orEmpty()
            val schedRaw = cells.getOrNull(5)?.trim().orEmpty()
            val (sStart, sEnd) = if (schedRaw.contains("-")) {
                schedRaw.substringBefore("-").trim() to schedRaw.substringAfter("-").trim()
            } else {
                "" to ""
            }
            rules.add(
                ContentBlockRule(
                    id = id,
                    targetMac = targetMac,
                    label = label.ifBlank { "قاعدة $id" },
                    categories = cats,
                    customDomains = custom,
                    scheduleStart = sStart,
                    scheduleEnd = sEnd,
                    enabled = true
                )
            )
        }
        return rules
    }

    fun parseLanDnsConfig(html: String): LanDnsConfig {
        val dhcp = parseDhcpConfig(html)
        val hasDns = dhcp.dnsPrimary.isNotBlank()
        val presetId = when (dhcp.dnsPrimary) {
            "1.1.1.3" -> "cloudflare_family"
            "208.67.222.123" -> "opendns_family"
            "185.228.168.168" -> "cleanbrowsing_family"
            "94.140.14.15" -> "adguard_family"
            else -> "custom"
        }
        return LanDnsConfig(
            enabled = hasDns,
            primaryDns = dhcp.dnsPrimary,
            secondaryDns = dhcp.dnsSecondary,
            presetId = presetId
        )
    }

    private fun findInput(inputs: List<Map<String, String>>, vararg keys: String): Map<String, String>? {
        return inputs.firstOrNull { map ->
            val name = map["name"].orEmpty().lowercase()
            keys.any { name.contains(it.lowercase()) }
        }
    }

    private fun isCheckedOrTruthy(input: Map<String, String>): Boolean {
        val type = input["type"].orEmpty().lowercase()
        if (type == "checkbox" || type == "radio") {
            return input.containsKey("checked")
        }
        val v = input["value"].orEmpty().lowercase()
        return v == "1" || v == "on" || v == "true" || v == "enable" || v == "enabled"
    }

    private fun extractTableRows(html: String): List<List<String>> {
        val cleaned = cleanHtml(html)
        val rows = ArrayList<List<String>>()
        for (rowMatch in ROW_REGEX.findAll(cleaned)) {
            val cells = CELL_REGEX.findAll(rowMatch.groupValues[1])
                .map { stripTagsAndDecode(it.groupValues[1]) }
                .toList()
            if (cells.isNotEmpty()) rows.add(cells)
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

    private fun cleanHtml(html: String): String =
        COMMENT_REGEX.replace(SCRIPT_STYLE_REGEX.replace(html, " "), " ")

    private fun stripTagsAndDecode(raw: String): String =
        decodeEntities(TAG_REGEX.replace(raw, " ")).replace(Regex("\\s+"), " ").trim()

    private fun decodeEntities(raw: String): String = raw
        .replace("&nbsp;", " ")
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
}
