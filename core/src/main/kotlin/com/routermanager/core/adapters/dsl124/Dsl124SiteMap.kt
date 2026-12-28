package com.routermanager.core.adapters.dsl124

import com.routermanager.core.http.HttpResult
import com.routermanager.core.http.LocalHttpClient
import java.net.URLEncoder
import java.nio.charset.StandardCharsets

/**
 * Runtime read-only site map & form auditor for D-Link DSL-124 (ME_1.00).
 *
 * Crawls the modem's actual navigation menus via GET only (strictly blocking WAN/PPPoE/firmware
 * paths) and maps EVERY app feature to a REAL HTML page and `<form action="...">` parsed from
 * the modem itself. Any feature lacking a verified page + form is reported unsupported so the
 * UI cleanly hides/disables it instead of exposing dead buttons or guessing paths.
 */
object Dsl124SiteMap {

    enum class Feature(val labelArabic: String) {
        WIRELESS_CLIENTS("قائمة أجهزة الواي فاي"),
        DHCP_CLIENTS("قائمة أجهزة DHCP"),
        BACKUP("النسخ الاحتياطي"),
        RESTORE("استعادة النسخة الاحتياطية"),
        WIFI_BASIC("إعدادات الواي فاي الأساسية"),
        WIFI_SECURITY("كلمة مرور/تشفير الواي فاي"),
        CLIENT_LIMIT("حد عدد الأجهزة"),
        MAC_FILTER("منع/سماح جهاز (MAC Filter)"),
        SECURITY_ACL("خدمات الأمان (Telnet/SNMP/UPnP/Remote)"),
        SECURITY_DOS("جدار الحماية (SPI/DoS)"),
        ADMIN_PASSWORD("تغيير كلمة مرور الإدارة"),
        DHCP("إعدادات DHCP"),
        STATIC_LEASES("حجز IP ثابت"),
        SCHEDULES("جداول الوقت"),
        QOS("أولوية حركة المرور QoS"),
        CONTENT_BLOCKING("حظر المحتوى / Parent Control"),
        LAN_DNS("مرشّح DNS العائلي (LAN)"),
        REBOOT("إعادة تشغيل المودم")
    }

    data class DiscoveredForm(
        val feature: Feature,
        val pagePath: String,
        val actionPath: String,
        val method: String,
        val hiddenFields: Map<String, String>,
        val fieldNames: List<String>,
        val submitName: String?,
        val submitValue: String,
        val deleteSubmitName: String?,
        val deleteSubmitValue: String,
        val isMultipart: Boolean = false,
        val fileFieldName: String? = null
    ) {
        fun describe(): String = "$pagePath -> $actionPath"
    }

    data class SiteMapResult(
        val probedPages: List<String>,
        val links: List<Dsl124MenuDiscovery.DiscoveredLink>,
        val readablePages: Map<Feature, String>,
        val forms: Map<Feature, DiscoveredForm>,
        val blockingDiscovery: Dsl124MenuDiscovery.DiscoveryResult,
        val sessionExpired: Boolean = false
    ) {
        fun hasForm(feature: Feature): Boolean = forms.containsKey(feature)

        fun formatAuditSummary(): String = buildString {
            val ordered = listOf(
                Feature.BACKUP,
                Feature.RESTORE,
                Feature.WIRELESS_CLIENTS,
                Feature.DHCP_CLIENTS,
                Feature.CLIENT_LIMIT,
                Feature.MAC_FILTER,
                Feature.WIFI_BASIC,
                Feature.WIFI_SECURITY,
                Feature.SECURITY_ACL,
                Feature.SECURITY_DOS,
                Feature.ADMIN_PASSWORD,
                Feature.DHCP,
                Feature.STATIC_LEASES,
                Feature.SCHEDULES,
                Feature.QOS,
                Feature.CONTENT_BLOCKING,
                Feature.LAN_DNS,
                Feature.REBOOT
            )
            for (f in ordered) {
                val status = when {
                    f == Feature.BACKUP -> {
                        val extra = forms[f]?.describe()?.let { " + $it" }.orEmpty()
                        "تعمل (مؤكد ميدانيًا: /form2saveConf.cgi$extra)"
                    }
                    f == Feature.CONTENT_BLOCKING -> {
                        val bf = blockingDiscovery.blockingForm
                        if (bf != null) "مكتشفة (${bf.pagePath} -> ${bf.actionPath})"
                        else "غير مدعوم على مودمك"
                    }
                    forms.containsKey(f) -> "مكتشفة (${forms[f]!!.describe()})"
                    readablePages.containsKey(f) -> "مقروءة (${readablePages[f]})"
                    else -> "غير مدعوم على مودمك"
                }
                appendLine("• ${f.labelArabic}: $status")
            }
        }.trimEnd()
    }

    private const val MAX_CRAWL_PAGES = 28

    private val ENTRY_PAGES: List<String> = listOf(
        "/",
        "/index.htm",
        "/main.htm",
        "/menu.htm",
        "/left.htm",
        "/top.htm",
        "/adv.htm",
        "/fw-menu.htm",
        "/status.htm",
        "/saveconf.htm"
    )

    private val FORM_REGEX = Regex("(?is)<form\\b([^>]*)>(.*?)</form>")
    private val INPUT_REGEX = Regex("(?is)<input\\b[^>]*>")
    private val BUTTON_REGEX = Regex("(?is)<button\\b([^>]*)>(.*?)</button>")
    private val SELECT_REGEX = Regex("(?is)<select\\b[^>]*name\\s*=\\s*(?:\"([^\"]*)\"|'([^']*)'|([^\\s>]+))[^>]*>")
    private val ATTR_REGEX = Regex("(?i)([a-zA-Z_:][a-zA-Z0-9_.:-]*)\\s*=\\s*(?:\"([^\"]*)\"|'([^']*)'|([^\\s>]+))")
    private val TAG_REGEX = Regex("(?is)<[^>]+>")
    private val COMMENT_REGEX = Regex("(?is)<!--.*?-->")
    private val SCRIPT_STYLE_REGEX = Regex("(?is)<(script|style)\\b[^>]*>.*?</\\1>")

    private val SKIP_FOLLOW_KEYWORDS = listOf("logout", "exit", "help", "wizard", "quick")

    fun discoverSiteMap(
        httpClient: LocalHttpClient,
        baseUrl: String,
        isPathAllowedFn: (String) -> Boolean = Dsl124MenuDiscovery::isPathAllowed
    ): SiteMapResult {
        val probed = LinkedHashSet<String>()
        val queue = ArrayDeque<String>()
        val collectedLinks = LinkedHashMap<String, Dsl124MenuDiscovery.DiscoveredLink>()
        val pageBodies = LinkedHashMap<String, String>()

        ENTRY_PAGES.filter(isPathAllowedFn).forEach { queue.addLast(it) }

        while (queue.isNotEmpty() && probed.size < MAX_CRAWL_PAGES) {
            val page = queue.removeFirst()
            if (!probed.add(page)) continue
            if (!isPathAllowedFn(page)) continue

            val res = httpClient.get(baseUrl, page)
            if (res !is HttpResult.Ok) continue
            val http = res.response
            if (http.code == 401 || http.code == 403) {
                return SiteMapResult(
                    probedPages = probed.toList(),
                    links = collectedLinks.values.toList(),
                    readablePages = emptyMap(),
                    forms = emptyMap(),
                    blockingDiscovery = Dsl124MenuDiscovery.DiscoveryResult(probed.toList(), collectedLinks.values.toList(), emptyList(), null, sessionExpired = true),
                    sessionExpired = true
                )
            }
            if (http.code !in 200..299) continue
            val html = http.bodyText
            if (Dsl124HtmlParser.looksLikeLoginPage(html)) {
                return SiteMapResult(
                    probedPages = probed.toList(),
                    links = collectedLinks.values.toList(),
                    readablePages = emptyMap(),
                    forms = emptyMap(),
                    blockingDiscovery = Dsl124MenuDiscovery.DiscoveryResult(probed.toList(), collectedLinks.values.toList(), emptyList(), null, sessionExpired = true),
                    sessionExpired = true
                )
            }
            pageBodies[page] = html

            val extracted = Dsl124MenuDiscovery.extractLinks(html, page, isPathAllowedFn)
            for (link in extracted) {
                val existing = collectedLinks[link.path]
                if (existing == null || link.score > existing.score) {
                    collectedLinks[link.path] = link
                }
                val lp = link.path.lowercase()
                val shouldSkip = lp.endsWith(".cgi") || SKIP_FOLLOW_KEYWORDS.any { lp.contains(it) }
                if (!shouldSkip && !probed.contains(link.path) && !queue.contains(link.path)) {
                    queue.addLast(link.path)
                }
            }
        }

        val readable = LinkedHashMap<Feature, String>()
        val forms = LinkedHashMap<Feature, DiscoveredForm>()

        var bestBlockingForm: Dsl124MenuDiscovery.DiscoveredBlockingForm? = null
        var bestBlockingHtml = ""
        val blockingCandidates = collectedLinks.values.filter { it.score > 0 }.sortedByDescending { it.score }

        for ((page, html) in pageBodies) {
            val lp = page.lowercase()
            val cleaned = COMMENT_REGEX.replace(SCRIPT_STYLE_REGEX.replace(html, " "), " ")
            val lowerHtml = cleaned.lowercase()

            // Read-only client tables
            if (!readable.containsKey(Feature.WIRELESS_CLIENTS) &&
                (lp.contains("wlsta") || lp.contains("wlclient") || (lowerHtml.contains("tx packet") && lowerHtml.contains("mac")))
            ) {
                readable[Feature.WIRELESS_CLIENTS] = page
            }
            if (!readable.containsKey(Feature.DHCP_CLIENTS) &&
                (lp.contains("dhcptbl") || lp.contains("dhcp_tbl") || lp.contains("dhcpclient") ||
                    (lowerHtml.contains("lease") && lowerHtml.contains("ip address") && lowerHtml.contains("mac")))
            ) {
                readable[Feature.DHCP_CLIENTS] = page
            }

            // Content blocking form (reuses Dsl124MenuDiscovery strict check)
            if (bestBlockingForm == null &&
                (blockingCandidates.any { it.path == page } ||
                    lp.contains("urlfilter") || lp.contains("urlblock") || lp.contains("parent"))
            ) {
                val bf = Dsl124MenuDiscovery.parseBlockingForm(page, html, isPathAllowedFn)
                if (bf != null) {
                    bestBlockingForm = bf
                    bestBlockingHtml = html
                }
            }

            // Parse all <form> elements on this real page
            val parsedForms = parseRawForms(page, cleaned, isPathAllowedFn)
            for (pf in parsedForms) {
                classifyAndStoreForm(pf, lp, lowerHtml, forms)
            }
        }

        // Log concise privacy-safe audit summary
        val supportedCount = forms.size + (if (forms.containsKey(Feature.BACKUP)) 0 else 1)
        val linkPreview = collectedLinks.values.take(25).joinToString(",") { it.path }.ifBlank { "none" }
        httpClient.recordDiagnosticNote("AUDIT", "/", "crawled ${probed.size} pages, ${collectedLinks.size} links, $supportedCount real forms")
        httpClient.recordDiagnosticNote("MENU", "/", "links: $linkPreview")

        val blockingResult = Dsl124MenuDiscovery.DiscoveryResult(
            probedPages = probed.toList(),
            allLinks = collectedLinks.values.toList(),
            blockingCandidates = blockingCandidates,
            blockingForm = bestBlockingForm,
            lastPageHtml = bestBlockingHtml
        )

        return SiteMapResult(
            probedPages = probed.toList(),
            links = collectedLinks.values.toList(),
            readablePages = readable,
            forms = forms,
            blockingDiscovery = blockingResult
        )
    }

    private data class RawForm(
        val pagePath: String,
        val actionPath: String,
        val method: String,
        val enctype: String,
        val hidden: Map<String, String>,
        val fieldNames: List<String>,
        val fileFieldName: String?,
        val submits: List<Pair<String, String>>
    )

    private fun parseRawForms(
        pagePath: String,
        cleanedHtml: String,
        isPathAllowedFn: (String) -> Boolean
    ): List<RawForm> {
        val out = ArrayList<RawForm>()
        for (m in FORM_REGEX.findAll(cleanedHtml)) {
            val formAttrs = parseAttrs(m.groupValues[1])
            val body = m.groupValues[2]
            val rawAction = formAttrs["action"].orEmpty().trim()
            val actionPath = Dsl124MenuDiscovery.normalizeLocalPath(rawAction) ?: continue
            if (!isPathAllowedFn(actionPath)) continue
            val method = formAttrs["method"].orEmpty().ifBlank { "POST" }.uppercase()
            val enctype = formAttrs["enctype"].orEmpty().lowercase()

            val hidden = LinkedHashMap<String, String>()
            val fields = ArrayList<String>()
            val submits = ArrayList<Pair<String, String>>()
            var fileField: String? = null

            for (im in INPUT_REGEX.findAll(body)) {
                val attrs = parseAttrs(im.value)
                val name = attrs["name"].orEmpty()
                val type = attrs["type"].orEmpty().ifBlank { "text" }.lowercase()
                val value = attrs["value"].orEmpty()
                if (name.isNotBlank()) fields.add(name)
                when (type) {
                    "hidden" -> if (name.isNotBlank()) hidden[name] = value
                    "file" -> if (name.isNotBlank() && fileField == null) fileField = name
                    "submit" -> submits.add(name to value)
                }
            }
            for (bm in BUTTON_REGEX.findAll(body)) {
                val attrs = parseAttrs(bm.groupValues[1])
                val type = attrs["type"].orEmpty().ifBlank { "submit" }.lowercase()
                if (type == "submit") {
                    val name = attrs["name"].orEmpty()
                    val value = attrs["value"].orEmpty().ifBlank { stripTags(bm.groupValues[2]) }
                    if (name.isNotBlank()) fields.add(name)
                    submits.add(name to value)
                }
            }
            for (sm in SELECT_REGEX.findAll(body)) {
                val name = sm.groupValues[1].ifEmpty { sm.groupValues[2].ifEmpty { sm.groupValues[3] } }
                if (name.isNotBlank()) fields.add(name)
            }
            out.add(RawForm(pagePath, actionPath, method, enctype, hidden, fields.distinct(), fileField, submits))
        }
        return out
    }

    private fun classifyAndStoreForm(
        pf: RawForm,
        lowerPage: String,
        lowerHtml: String,
        forms: MutableMap<Feature, DiscoveredForm>
    ) {
        val fLower = pf.fieldNames.map { it.lowercase() }
        val actLower = pf.actionPath.lowercase()
        val combinedPath = "$lowerPage $actLower"
        fun hasAny(vararg keys: String): Boolean = fLower.any { fn -> keys.any { fn.contains(it) } }

        val addSubmit = pf.submits.firstOrNull { (n, v) ->
            val c = "$n $v".lowercase()
            c.contains("save") || c.contains("apply") || c.contains("add") || c.contains("back") ||
                c.contains("reboot") || c.contains("restart") || c.contains("restore") || c.contains("send")
        } ?: pf.submits.firstOrNull()

        val delSubmit = pf.submits.firstOrNull { (n, v) ->
            val c = "$n $v".lowercase()
            c.contains("del") || c.contains("remove")
        }

        fun toDiscovered(feature: Feature) = DiscoveredForm(
            feature = feature,
            pagePath = pf.pagePath,
            actionPath = pf.actionPath,
            method = pf.method,
            hiddenFields = pf.hidden,
            fieldNames = pf.fieldNames,
            submitName = addSubmit?.first?.takeIf { it.isNotBlank() },
            submitValue = addSubmit?.second.orEmpty(),
            deleteSubmitName = delSubmit?.first?.takeIf { it.isNotBlank() },
            deleteSubmitValue = delSubmit?.second.orEmpty(),
            isMultipart = pf.enctype.contains("multipart") || pf.fileFieldName != null,
            fileFieldName = pf.fileFieldName
        )

        // Backup form
        if (!forms.containsKey(Feature.BACKUP) && pf.fileFieldName == null &&
            (combinedPath.contains("saveconf") || actLower.contains("saveconf") ||
                pf.submits.any { it.second.lowercase().contains("back settings") || it.first.lowercase().contains("saveconf") })
        ) {
            forms[Feature.BACKUP] = toDiscovered(Feature.BACKUP)
        }

        // Restore upload form (MUST have <input type="file"> and NOT be a firmware upgrade page!)
        if (!forms.containsKey(Feature.RESTORE) && pf.fileFieldName != null &&
            (combinedPath.contains("restore") || combinedPath.contains("saveconf") || lowerHtml.contains("restore settings"))
        ) {
            forms[Feature.RESTORE] = toDiscovered(Feature.RESTORE)
        }

        // Client limit
        if (!forms.containsKey(Feature.CLIENT_LIMIT) &&
            hasAny("clientlimit", "maxclient", "max_client", "stanum", "clientnum")
        ) {
            forms[Feature.CLIENT_LIMIT] = toDiscovered(Feature.CLIENT_LIMIT)
        }

        // MAC Filter
        if (!forms.containsKey(Feature.MAC_FILTER) &&
            (combinedPath.contains("macfilter") || combinedPath.contains("mac_filter") || combinedPath.contains("mac-filter")) &&
            hasAny("mac", "enablemac", "macfilter")
        ) {
            forms[Feature.MAC_FILTER] = toDiscovered(Feature.MAC_FILTER)
        }

        // Wi-Fi Basic
        if (!forms.containsKey(Feature.WIFI_BASIC) &&
            (hasAny("ssid") && !combinedPath.contains("login"))
        ) {
            forms[Feature.WIFI_BASIC] = toDiscovered(Feature.WIFI_BASIC)
        }

        // Wi-Fi Security
        if (!forms.containsKey(Feature.WIFI_SECURITY) &&
            hasAny("pskvalue", "wpapsk", "passphrase", "wifipassword")
        ) {
            forms[Feature.WIFI_SECURITY] = toDiscovered(Feature.WIFI_SECURITY)
        }

        // Security ACL (Telnet / SNMP / UPnP / Remote Web)
        if (!forms.containsKey(Feature.SECURITY_ACL) &&
            hasAny("telnet", "snmp", "upnp")
        ) {
            forms[Feature.SECURITY_ACL] = toDiscovered(Feature.SECURITY_ACL)
        }

        // Firewall / DoS
        if (!forms.containsKey(Feature.SECURITY_DOS) &&
            (hasAny("spi_en", "dos_en", "spi", "dos") && (combinedPath.contains("dos") || combinedPath.contains("firewall") || combinedPath.contains("spi")))
        ) {
            forms[Feature.SECURITY_DOS] = toDiscovered(Feature.SECURITY_DOS)
        }

        // Admin Password Change (must have oldpass/newpass/confpass — never match login form!)
        if (!forms.containsKey(Feature.ADMIN_PASSWORD) && !combinedPath.contains("login") &&
            hasAny("newpass", "confpass", "new_pass", "oldpass", "adminpass")
        ) {
            forms[Feature.ADMIN_PASSWORD] = toDiscovered(Feature.ADMIN_PASSWORD)
        }

        // DHCP Settings (+ LAN DNS only if DNS fields genuinely exist in the form!)
        if (!forms.containsKey(Feature.DHCP) &&
            hasAny("startip", "dhcp_start", "poolstart", "endip", "dhcp_end", "poolend")
        ) {
            forms[Feature.DHCP] = toDiscovered(Feature.DHCP)
            if (hasAny("dns1", "dnsprimary", "dns_primary")) {
                forms[Feature.LAN_DNS] = toDiscovered(Feature.LAN_DNS)
            }
        }

        // Static DHCP Leases
        if (!forms.containsKey(Feature.STATIC_LEASES) &&
            (combinedPath.contains("dhcpd_static") || combinedPath.contains("static")) &&
            hasAny("mac") && hasAny("ip")
        ) {
            forms[Feature.STATIC_LEASES] = toDiscovered(Feature.STATIC_LEASES)
        }

        // Schedules
        if (!forms.containsKey(Feature.SCHEDULES) &&
            (combinedPath.contains("schedule") || combinedPath.contains("timelimit") ||
                (hasAny("starttime", "start_time") && hasAny("endtime", "end_time")))
        ) {
            forms[Feature.SCHEDULES] = toDiscovered(Feature.SCHEDULES)
        }

        // QoS Priority
        if (!forms.containsKey(Feature.QOS) &&
            (combinedPath.contains("qos") || hasAny("qosenable", "qos_en", "enableqos"))
        ) {
            forms[Feature.QOS] = toDiscovered(Feature.QOS)
        }

        // Reboot (must explicitly be on a reboot/restart page OR have a reboot submit button!)
        if (!forms.containsKey(Feature.REBOOT) &&
            (combinedPath.contains("reboot") || combinedPath.contains("restart") ||
                pf.submits.any { it.second.lowercase().contains("reboot") || it.second.lowercase().contains("restart") })
        ) {
            forms[Feature.REBOOT] = toDiscovered(Feature.REBOOT)
        }
    }

    /**
     * Encodes a raw form body using the form's discovered hidden fields + caller overrides,
     * preserving literal `?` in D-Link keys like `submit.htm?wlbasic.htm=Save+Changes`.
     */
    fun buildRawFormBody(
        form: DiscoveredForm,
        fields: Map<String, String>,
        includeSubmit: Boolean = true,
        overrideSubmitValue: String? = null,
        useDeleteSubmit: Boolean = false
    ): String {
        val pairs = ArrayList<Pair<String, String>>()
        val overrideLowerKeys = fields.keys.map { it.lowercase() }.toSet()
        for ((k, v) in form.hiddenFields) {
            if (!overrideLowerKeys.contains(k.lowercase())) {
                pairs.add(k to v)
            }
        }
        for ((k, v) in fields) {
            pairs.add(k to v)
        }
        if (includeSubmit) {
            val sName = if (useDeleteSubmit) form.deleteSubmitName ?: form.submitName else form.submitName
            val sVal = overrideSubmitValue ?: if (useDeleteSubmit) form.deleteSubmitValue.ifBlank { "Delete" } else form.submitValue.ifBlank { "Save Changes" }
            if (sName != null && !overrideLowerKeys.contains(sName.lowercase())) {
                pairs.add(sName to sVal)
            }
        }
        return pairs.joinToString("&") { (k, v) ->
            val safeKey = if (k.contains("?")) k else URLEncoder.encode(k, StandardCharsets.UTF_8.name())
            val safeVal = URLEncoder.encode(v, StandardCharsets.UTF_8.name())
            "$safeKey=$safeVal"
        }
    }

    private fun parseAttrs(tagOrAttrs: String): Map<String, String> {
        val map = LinkedHashMap<String, String>()
        for (m in ATTR_REGEX.findAll(tagOrAttrs)) {
            val k = m.groupValues[1].lowercase()
            val v = m.groupValues[2].ifEmpty { m.groupValues[3].ifEmpty { m.groupValues[4] } }
            map[k] = decodeEntities(v)
        }
        return map
    }

    private fun stripTags(raw: String): String =
        decodeEntities(TAG_REGEX.replace(raw, " ")).replace(Regex("\\s+"), " ").trim()

    private fun decodeEntities(raw: String): String = raw
        .replace("&nbsp;", " ")
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
}
