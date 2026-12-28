package com.routermanager.core.adapters.dsl124

import com.routermanager.core.http.HttpResult
import com.routermanager.core.http.LocalHttpClient
import com.routermanager.core.model.ContentBlockRule
import com.routermanager.core.model.RouterError
import java.net.URLEncoder
import java.nio.charset.StandardCharsets

/**
 * Dynamic menu & form discovery for D-Link DSL-124 (ME_1.00) content blocking pages
 * (Parent Control / URL Block / Domain Filter).
 *
 * Strictly read-only (GET only, idempotent retries allowed). Never probes forbidden
 * WAN/PPPoE/firmware paths and never guesses mutating POST actions like `/submit.htm`
 * unless that exact `<form action="...">` was actually parsed from the modem's real HTML.
 */
object Dsl124MenuDiscovery {
    val ENTRY_PAGES: List<String> = listOf(
        "/",
        "/index.htm",
        "/main.htm",
        "/menu.htm",
        "/left.htm",
        "/top.htm",
        "/adv.htm",
        "/fw-menu.htm",
        "/status.htm"
    )

    private const val MAX_PAGES_TO_PROBES = 18
    private const val MAX_CANDIDATE_PAGES_TO_INSPECT = 6
    private const val MAX_DOMAINS_PER_SUBMIT = 20

    private val LINK_ANCHOR_REGEX = Regex("(?is)<a\\b[^>]*href\\s*=\\s*(?:\"([^\"]*)\"|'([^']*)'|([^\\s>]+))[^>]*>(.*?)</a>")
    private val FRAME_SRC_REGEX = Regex("(?is)<i?frame\\b[^>]*src\\s*=\\s*(?:\"([^\"]*)\"|'([^']*)'|([^\\s>]+))[^>]*>")
    private val AREA_HREF_REGEX = Regex("(?is)<area\\b[^>]*href\\s*=\\s*(?:\"([^\"]*)\"|'([^']*)'|([^\\s>]+))[^>]*>")
    private val JS_PAGE_REF_REGEX = Regex("(?i)[\"']([a-zA-Z0-9_./-]{2,64}\\.(?:htm|html|asp|cgi)(?:\\?[^\"'#\\s]{0,40})?)[\"']")
    private val FORM_REGEX = Regex("(?is)<form\\b([^>]*)>(.*?)</form>")
    private val INPUT_REGEX = Regex("(?is)<input\\b[^>]*>")
    private val BUTTON_REGEX = Regex("(?is)<button\\b([^>]*)>(.*?)</button>")
    private val SELECT_REGEX = Regex("(?is)<select\\b[^>]*name\\s*=\\s*(?:\"([^\"]*)\"|'([^']*)'|([^\\s>]+))[^>]*>(.*?)</select>")
    private val ATTR_REGEX = Regex("(?i)([a-zA-Z_:][a-zA-Z0-9_.:-]*)\\s*=\\s*(?:\"([^\"]*)\"|'([^']*)'|([^\\s>]+))")
    private val TAG_REGEX = Regex("(?is)<[^>]+>")
    private val COMMENT_REGEX = Regex("(?is)<!--.*?-->")
    private val SCRIPT_STYLE_REGEX = Regex("(?is)<(script|style)\\b[^>]*>.*?</\\1>")
    private val ROW_REGEX = Regex("(?is)<tr\\b[^>]*>(.*?)</tr>")
    private val CELL_REGEX = Regex("(?is)<t[hd]\\b[^>]*>(.*?)</t[hd]>")
    private val MAC_FINDER = Regex("([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}")
    private val DOMAIN_IN_CELL = Regex("(?i)\\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\\.[a-z0-9-]+)+(?:/[a-z0-9._~:/?#\\[\\]@!$&'()*+,;=-]*)?)\\b")

    private val BLOCKING_KEYWORDS = listOf(
        "urlfilter", "urlblock", "url_block", "url-block", "url_filter", "url-filter",
        "parent", "parental", "webfilter", "web_filter", "domain", "website", "keyword",
        "content", "access control", "url"
    )
    private val EXCLUDED_CANDIDATE_KEYWORDS = listOf(
        "macfilter", "mac_filter", "mac-filter", "ipfilter", "ip_filter", "portfilter",
        "port_filter", "logout", "reboot", "saveconf", "restore", "password", "wlbasic", "wlwpa", "dhcp"
    )
    private val NAV_FOLLOW_KEYWORDS = listOf(
        "menu", "nav", "left", "top", "adv", "fw", "sec", "filter", "parent", "control", "index", "main"
    )

    private val DOMAIN_FIELD_NAMES = listOf(
        "url", "domain", "keyword", "site", "website", "addr", "host", "filter_str", "urladdr", "urlstr", "blockurl", "customdomains"
    )
    private val MAC_FIELD_NAMES = listOf("mac", "targetmac", "srcmac", "clientmac", "sta_mac")
    private val LABEL_FIELD_NAMES = listOf("label", "comment", "desc", "description", "name", "rule_name")
    private val ENABLE_FIELD_NAMES = listOf("enable", "url_en", "urlen", "filter_en", "parent_en", "en", "status", "mode")

    private val STATIC_EXTENSIONS = listOf(".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg", ".woff", ".ttf")

    data class DiscoveredLink(
        val path: String,
        val label: String,
        val sourcePage: String,
        val score: Int = 0
    )

    enum class BlockingFormKind {
        STRUCTURED_RULE,
        REAL_URL_BLOCK,
        PARENT_CONTROL
    }

    data class DiscoveredBlockingForm(
        val pagePath: String,
        val actionPath: String,
        val method: String,
        val kind: BlockingFormKind,
        val hiddenFields: Map<String, String>,
        val enableFieldName: String?,
        val enableFieldValue: String,
        val domainFieldName: String?,
        val macFieldName: String?,
        val labelFieldName: String?,
        val actionFieldName: String?,
        val scheduleStartFieldName: String?,
        val scheduleEndFieldName: String?,
        val addSubmitName: String?,
        val addSubmitValue: String,
        val deleteSubmitName: String?,
        val deleteSubmitValue: String,
        val allFieldNames: List<String>
    ) {
        fun buildSummary(): String =
            "page=$pagePath action=$actionPath kind=$kind fields=${allFieldNames.take(12).joinToString(",")}"
    }

    data class DiscoveryResult(
        val probedPages: List<String>,
        val allLinks: List<DiscoveredLink>,
        val blockingCandidates: List<DiscoveredLink>,
        val blockingForm: DiscoveredBlockingForm?,
        val lastPageHtml: String = "",
        val sessionExpired: Boolean = false
    ) {
        fun diagnosticSummary(): String = when {
            blockingForm != null -> "تم العثور على ${blockingForm.pagePath} -> ${blockingForm.actionPath} (${blockingForm.kind})"
            blockingCandidates.isNotEmpty() -> "عُثر على مرشّحات (${blockingCandidates.joinToString(",") { it.path }}) لكن بلا نموذج URL/Parent صالح"
            allLinks.isNotEmpty() -> "فُحصت ${probedPages.size} صفحات و${allLinks.size} روابط دون صفحة URL Block / Parent Control"
            else -> "لم تُكتشف روابط قائمة من المودم بعد"
        }
    }

    fun isPathAllowed(path: String): Boolean {
        val lower = path.lowercase()
        return Dsl124Endpoints.FORBIDDEN_PATH_KEYWORDS.none { lower.contains(it) }
    }

    fun discoverBlockingPageAndForm(
        httpClient: LocalHttpClient,
        baseUrl: String,
        isPathAllowedFn: (String) -> Boolean = ::isPathAllowed
    ): DiscoveryResult {
        val probed = LinkedHashSet<String>()
        val queue = ArrayDeque<String>()
        val collectedLinks = LinkedHashMap<String, DiscoveredLink>()
        val pageBodies = LinkedHashMap<String, String>()

        ENTRY_PAGES.filter(isPathAllowedFn).forEach { queue.addLast(it) }

        while (queue.isNotEmpty() && probed.size < MAX_PAGES_TO_PROBES) {
            val page = queue.removeFirst()
            if (!probed.add(page)) continue
            if (!isPathAllowedFn(page)) continue

            val res = httpClient.get(baseUrl, page)
            if (res !is HttpResult.Ok) continue
            val http = res.response
            if (http.code == 401 || http.code == 403) {
                return DiscoveryResult(probed.toList(), collectedLinks.values.toList(), emptyList(), null, sessionExpired = true)
            }
            if (http.code !in 200..299) continue

            val html = http.bodyText
            if (Dsl124HtmlParser.looksLikeLoginPage(html)) {
                return DiscoveryResult(probed.toList(), collectedLinks.values.toList(), emptyList(), null, sessionExpired = true)
            }
            pageBodies[page] = html

            val extracted = extractLinks(html, page, isPathAllowedFn)
            for (link in extracted) {
                val existing = collectedLinks[link.path]
                if (existing == null || link.score > existing.score) {
                    collectedLinks[link.path] = link
                }
                val lowerPath = link.path.lowercase()
                val looksNav = NAV_FOLLOW_KEYWORDS.any { lowerPath.contains(it) || link.label.lowercase().contains(it) }
                if (looksNav && !probed.contains(link.path) && !queue.contains(link.path) && !lowerPath.endsWith(".cgi")) {
                    queue.addLast(link.path)
                }
            }
        }

        val candidates = collectedLinks.values
            .filter { it.score > 0 }
            .sortedByDescending { it.score }

        if (collectedLinks.isNotEmpty()) {
            val linkList = collectedLinks.values.take(30).joinToString(",") { it.path }
            httpClient.recordDiagnosticNote("MENU", "/", "discovered ${collectedLinks.size} links: $linkList")
        } else {
            httpClient.recordDiagnosticNote("MENU", "/", "no navigation links extracted from ${probed.size} pages")
        }

        // Check already-fetched pages first if any matched blocking keywords, then fetch remaining candidates
        var inspected = 0
        for (candidate in candidates) {
            if (inspected >= MAX_CANDIDATE_PAGES_TO_INSPECT) break
            if (!isPathAllowedFn(candidate.path)) continue
            var html = pageBodies[candidate.path]
            if (html == null) {
                inspected++
                val res = httpClient.get(baseUrl, candidate.path)
                if (res !is HttpResult.Ok) continue
                if (res.response.code == 401 || res.response.code == 403) {
                    return DiscoveryResult(probed.toList(), collectedLinks.values.toList(), candidates, null, sessionExpired = true)
                }
                if (res.response.code !in 200..299) continue
                val body = res.response.bodyText
                if (Dsl124HtmlParser.looksLikeLoginPage(body)) {
                    return DiscoveryResult(probed.toList(), collectedLinks.values.toList(), candidates, null, sessionExpired = true)
                }
                pageBodies[candidate.path] = body
                html = body
            }

            val form = parseBlockingForm(candidate.path, html, isPathAllowedFn)
            if (form != null) {
                httpClient.recordDiagnosticNote("DISCOVER", candidate.path, "matched ${form.buildSummary()}")
                return DiscoveryResult(
                    probedPages = probed.toList(),
                    allLinks = collectedLinks.values.toList(),
                    blockingCandidates = candidates,
                    blockingForm = form,
                    lastPageHtml = html
                )
            }
        }

        // Also scan directly-probed pages in case a blocking form lives directly on one of them
        for ((page, html) in pageBodies) {
            val lower = page.lowercase()
            if (candidates.any { it.path == page }) continue
            if (BLOCKING_KEYWORDS.any { lower.contains(it) }) {
                val form = parseBlockingForm(page, html, isPathAllowedFn)
                if (form != null) {
                    httpClient.recordDiagnosticNote("DISCOVER", page, "matched ${form.buildSummary()}")
                    return DiscoveryResult(probed.toList(), collectedLinks.values.toList(), candidates, form, html)
                }
            }
        }

        val candSummary = candidates.joinToString(",") { it.path }.ifBlank { "none" }
        httpClient.recordDiagnosticNote("DISCOVER", "blocking", "no valid form found; candidates=$candSummary")
        return DiscoveryResult(
            probedPages = probed.toList(),
            allLinks = collectedLinks.values.toList(),
            blockingCandidates = candidates,
            blockingForm = null
        )
    }

    fun extractLinks(
        html: String,
        sourcePage: String,
        isPathAllowedFn: (String) -> Boolean = ::isPathAllowed
    ): List<DiscoveredLink> {
        val result = LinkedHashMap<String, DiscoveredLink>()

        fun addCandidate(rawRef: String, rawLabel: String) {
            val path = normalizeLocalPath(rawRef) ?: return
            if (!isPathAllowedFn(path)) return
            val label = stripTags(rawLabel)
            val score = scoreBlockingCandidate(path, label)
            val existing = result[path]
            if (existing == null || score > existing.score) {
                result[path] = DiscoveredLink(path = path, label = label, sourcePage = sourcePage, score = score)
            }
        }

        for (m in LINK_ANCHOR_REGEX.findAll(html)) {
            val href = m.groupValues[1].ifEmpty { m.groupValues[2].ifEmpty { m.groupValues[3] } }
            addCandidate(href, m.groupValues[4])
        }
        for (m in FRAME_SRC_REGEX.findAll(html)) {
            val src = m.groupValues[1].ifEmpty { m.groupValues[2].ifEmpty { m.groupValues[3] } }
            addCandidate(src, "")
        }
        for (m in AREA_HREF_REGEX.findAll(html)) {
            val href = m.groupValues[1].ifEmpty { m.groupValues[2].ifEmpty { m.groupValues[3] } }
            addCandidate(href, "")
        }
        for (m in JS_PAGE_REF_REGEX.findAll(html)) {
            val ref = m.groupValues[1]
            if (ref.equals("submit.htm", true) || ref.endsWith("/submit.htm", true)) continue
            addCandidate(ref, "")
        }

        return result.values.toList()
    }

    fun parseBlockingForm(
        pagePath: String,
        html: String,
        isPathAllowedFn: (String) -> Boolean = ::isPathAllowed
    ): DiscoveredBlockingForm? {
        val cleaned = COMMENT_REGEX.replace(SCRIPT_STYLE_REGEX.replace(html, " "), " ")
        val candidates = ArrayList<Pair<Int, DiscoveredBlockingForm>>()

        for (match in FORM_REGEX.findAll(cleaned)) {
            val formAttrs = parseAttrs(match.groupValues[1])
            val body = match.groupValues[2]
            val rawAction = formAttrs["action"].orEmpty().trim()
            val actionPath = normalizeLocalPath(rawAction) ?: continue
            if (!isPathAllowedFn(actionPath)) continue
            val method = formAttrs["method"].orEmpty().ifBlank { "POST" }.uppercase()

            val hidden = LinkedHashMap<String, String>()
            val allFields = ArrayList<String>()
            val textFields = ArrayList<Map<String, String>>()
            val toggleFields = ArrayList<Map<String, String>>()
            val submits = ArrayList<Pair<String, String>>()

            for (im in INPUT_REGEX.findAll(body)) {
                val attrs = parseAttrs(im.value)
                val name = attrs["name"].orEmpty()
                val type = attrs["type"].orEmpty().ifBlank { "text" }.lowercase()
                val value = attrs["value"].orEmpty()
                if (name.isNotBlank()) allFields.add(name)

                when (type) {
                    "hidden" -> if (name.isNotBlank()) hidden[name] = value
                    "text", "url", "search" -> if (name.isNotBlank()) textFields.add(attrs)
                    "checkbox", "radio" -> if (name.isNotBlank()) toggleFields.add(attrs)
                    "submit" -> submits.add(name to value)
                }
            }
            for (bm in BUTTON_REGEX.findAll(body)) {
                val attrs = parseAttrs(bm.groupValues[1])
                val type = attrs["type"].orEmpty().ifBlank { "submit" }.lowercase()
                if (type == "submit") {
                    val name = attrs["name"].orEmpty()
                    val value = attrs["value"].orEmpty().ifBlank { stripTags(bm.groupValues[2]) }
                    if (name.isNotBlank()) allFields.add(name)
                    submits.add(name to value)
                }
            }
            for (sm in SELECT_REGEX.findAll(body)) {
                val name = sm.groupValues[1].ifEmpty { sm.groupValues[2].ifEmpty { sm.groupValues[3] } }
                if (name.isNotBlank()) {
                    allFields.add(name)
                    toggleFields.add(mapOf("name" to name, "type" to "select", "value" to "1"))
                }
            }

            val lowerFields = allFields.map { it.lowercase() }
            val hasStructured = lowerFields.contains("categories") && lowerFields.contains("customdomains")

            val domainField = textFields.firstOrNull { tf ->
                val n = tf["name"].orEmpty().lowercase()
                DOMAIN_FIELD_NAMES.any { n.contains(it) }
            }?.get("name")

            val macField = textFields.firstOrNull { tf ->
                val n = tf["name"].orEmpty().lowercase()
                MAC_FIELD_NAMES.any { n.contains(it) }
            }?.get("name")

            val labelField = textFields.firstOrNull { tf ->
                val n = tf["name"].orEmpty().lowercase()
                LABEL_FIELD_NAMES.any { n.contains(it) }
            }?.get("name")

            val actionField = allFields.firstOrNull { it.equals("action", true) }
            val schedStart = textFields.firstOrNull { it["name"].orEmpty().lowercase().contains("start") }?.get("name")
            val schedEnd = textFields.firstOrNull { it["name"].orEmpty().lowercase().contains("end") }?.get("name")

            val enableField = toggleFields.firstOrNull { tf ->
                val n = tf["name"].orEmpty().lowercase()
                ENABLE_FIELD_NAMES.any { n.contains(it) }
            }
            val enableName = enableField?.get("name")
            val enableVal = when {
                enableField == null -> "1"
                enableField["type"] == "checkbox" -> enableField["value"].orEmpty().ifBlank { "1" }
                else -> "1"
            }

            // Pick Add/Save/Apply submit button over Delete/Clear/Reset
            val addSubmit = submits.firstOrNull { (n, v) ->
                val combined = "$n $v".lowercase()
                combined.contains("add") || combined.contains("save") || combined.contains("apply") || combined.contains("block")
            } ?: submits.firstOrNull { (n, v) ->
                val combined = "$n $v".lowercase()
                !combined.contains("del") && !combined.contains("clear") && !combined.contains("reset")
            }

            val delSubmit = submits.firstOrNull { (n, v) ->
                val combined = "$n $v".lowercase()
                combined.contains("del") || combined.contains("remove")
            }

            val isParentControl = pagePath.lowercase().contains("parent") ||
                lowerFields.any { it.contains("parent") }

            // Strictly require a real domain/URL/keyword field (or explicit structured fields)
            if (domainField == null && !hasStructured) continue

            val kind = when {
                hasStructured -> BlockingFormKind.STRUCTURED_RULE
                isParentControl -> BlockingFormKind.PARENT_CONTROL
                else -> BlockingFormKind.REAL_URL_BLOCK
            }

            val score = (if (hasStructured) 100 else 0) +
                (if (domainField != null) 40 else 0) +
                (if (addSubmit != null) 15 else 0) +
                (if (enableName != null) 10 else 0) +
                (if (actionPath.contains("cgi", true)) 10 else 0) +
                (if (isParentControl) 5 else 0)

            candidates.add(
                score to DiscoveredBlockingForm(
                    pagePath = pagePath,
                    actionPath = actionPath,
                    method = method,
                    kind = kind,
                    hiddenFields = hidden,
                    enableFieldName = enableName,
                    enableFieldValue = enableVal,
                    domainFieldName = domainField,
                    macFieldName = macField,
                    labelFieldName = labelField,
                    actionFieldName = actionField,
                    scheduleStartFieldName = schedStart,
                    scheduleEndFieldName = schedEnd,
                    addSubmitName = addSubmit?.first?.takeIf { it.isNotBlank() },
                    addSubmitValue = addSubmit?.second.orEmpty().ifBlank { "Add" },
                    deleteSubmitName = delSubmit?.first?.takeIf { it.isNotBlank() },
                    deleteSubmitValue = delSubmit?.second.orEmpty().ifBlank { "Delete" },
                    allFieldNames = allFields.distinct()
                )
            )
        }

        return candidates.maxByOrNull { it.first }?.second
    }

    /**
     * Parses existing blocking rules from either the structured Phase 2 fixture table OR
     * a real D-Link DSL-124 URL Block / Parent Control HTML table listing domains/URLs.
     */
    fun parseRulesFromBlockingPage(html: String): List<ContentBlockRule> {
        val cleaned = COMMENT_REGEX.replace(SCRIPT_STYLE_REGEX.replace(html, " "), " ")
        val headerLooksStructured = cleaned.lowercase().contains("categories") && cleaned.lowercase().contains("custom domains")
        if (headerLooksStructured) {
            return Dsl124Phase2Parser.parseContentBlockRules(html)
        }

        val rules = ArrayList<ContentBlockRule>()
        val seenDomains = LinkedHashSet<String>()
        var idx = 0

        for (rowMatch in ROW_REGEX.findAll(cleaned)) {
            val rowHtml = rowMatch.groupValues[1]
            // Skip header rows containing <th>
            if (rowHtml.contains("<th", ignoreCase = true)) continue
            // Skip form input rows (e.g. text input row for entering a new URL)
            if (rowHtml.contains("<input", ignoreCase = true) && !rowHtml.contains("checkbox", ignoreCase = true)) continue

            val cells = CELL_REGEX.findAll(rowHtml)
                .map { stripTags(it.groupValues[1]) }
                .filter { it.isNotBlank() }
                .toList()
            if (cells.isEmpty()) continue

            val domainCell = cells.firstOrNull { c ->
                val lower = c.lowercase()
                !lower.contains("delete") &&
                    !lower.contains("http://192.") &&
                    DOMAIN_IN_CELL.containsMatchIn(c) &&
                    !lower.endsWith(".htm") &&
                    !lower.endsWith(".cgi") &&
                    !lower.endsWith(".asp")
            } ?: continue

            val domain = DOMAIN_IN_CELL.find(domainCell)?.value?.lowercase()?.removePrefix("www.") ?: continue
            if (!seenDomains.add(domain)) continue

            val mac = cells.firstOrNull { MAC_FINDER.containsMatchIn(it) }
                ?.let { MAC_FINDER.find(it)!!.value.replace("-", ":").uppercase() }
                ?: "ALL"

            idx++
            rules.add(
                ContentBlockRule(
                    id = domain,
                    targetMac = mac,
                    label = domain,
                    categories = emptySet(),
                    customDomains = listOf(domain),
                    enabled = true
                )
            )
        }

        return rules
    }

    fun buildRawAddFormBody(
        form: DiscoveredBlockingForm,
        rule: ContentBlockRule,
        domainValue: String,
        expandedDomains: List<String>
    ): String {
        val pairs = ArrayList<Pair<String, String>>()
        // Always include discovered hidden fields first (override `action` when we supply it explicitly)
        for ((k, v) in form.hiddenFields) {
            if (form.kind == BlockingFormKind.STRUCTURED_RULE && k.equals("action", true)) continue
            pairs.add(k to v)
        }
        if (form.kind == BlockingFormKind.STRUCTURED_RULE) {
            pairs.add("action" to "save")
            pairs.add("id" to rule.id)
            pairs.add("label" to rule.label)
            pairs.add("targetMac" to rule.targetMac)
            pairs.add("categories" to rule.categories.joinToString(","))
            pairs.add("customDomains" to rule.customDomains.joinToString(","))
            pairs.add("domains" to expandedDomains.joinToString(","))
            pairs.add("scheduleStart" to rule.scheduleStart)
            pairs.add("scheduleEnd" to rule.scheduleEnd)
            pairs.add("enabled" to if (rule.enabled) "1" else "0")
        } else {
            form.enableFieldName?.let { pairs.add(it to form.enableFieldValue) }
            form.domainFieldName?.let { pairs.add(it to domainValue) }
            if (form.macFieldName != null && !rule.targetMac.equals("ALL", true)) {
                pairs.add(form.macFieldName to rule.targetMac)
            }
            if (form.labelFieldName != null && rule.label.isNotBlank()) {
                pairs.add(form.labelFieldName to rule.label)
            }
            if (form.scheduleStartFieldName != null && rule.scheduleStart.isNotBlank()) {
                pairs.add(form.scheduleStartFieldName to rule.scheduleStart)
            }
            if (form.scheduleEndFieldName != null && rule.scheduleEnd.isNotBlank()) {
                pairs.add(form.scheduleEndFieldName to rule.scheduleEnd)
            }
            if (form.actionFieldName != null && form.actionFieldName !in form.hiddenFields.keys) {
                pairs.add(form.actionFieldName to "add")
            }
        }
        if (form.addSubmitName != null) {
            pairs.add(form.addSubmitName to form.addSubmitValue)
        }
        return encodePreservingQuestionMarkKeys(pairs)
    }

    fun buildRawDeleteFormBody(form: DiscoveredBlockingForm, ruleIdOrDomain: String): String {
        val pairs = ArrayList<Pair<String, String>>()
        for ((k, v) in form.hiddenFields) {
            if (k.equals("action", true)) continue
            pairs.add(k to v)
        }
        if (form.kind == BlockingFormKind.STRUCTURED_RULE) {
            pairs.add("action" to "delete")
            pairs.add("id" to ruleIdOrDomain)
        } else {
            form.domainFieldName?.let { pairs.add(it to ruleIdOrDomain) }
            if (form.actionFieldName != null) {
                pairs.add(form.actionFieldName to "delete")
            }
        }
        if (form.deleteSubmitName != null) {
            pairs.add(form.deleteSubmitName to form.deleteSubmitValue)
        } else if (form.kind == BlockingFormKind.STRUCTURED_RULE && form.addSubmitName != null) {
            pairs.add(form.addSubmitName to "Delete")
        }
        return encodePreservingQuestionMarkKeys(pairs)
    }

    fun safeDomainBatch(expandedDomains: List<String>): List<String> =
        expandedDomains.take(MAX_DOMAINS_PER_SUBMIT)

    private fun encodePreservingQuestionMarkKeys(pairs: List<Pair<String, String>>): String =
        pairs.joinToString("&") { (k, v) ->
            // D-Link DSL-124 ME_1.00 requires literal `?` in keys like `submit.htm?urlblock.htm=...`
            val safeKey = if (k.contains("?")) k else URLEncoder.encode(k, StandardCharsets.UTF_8.name())
            val safeVal = URLEncoder.encode(v, StandardCharsets.UTF_8.name())
            "$safeKey=$safeVal"
        }

    internal fun normalizeLocalPath(raw: String): String? {
        val trimmed = raw.trim().substringBefore("#").removePrefix("./")
        if (trimmed.isEmpty()) return null
        val lower = trimmed.lowercase()
        if (lower.startsWith("http://") || lower.startsWith("https://") ||
            lower.startsWith("javascript:") || lower.startsWith("mailto:") || lower.startsWith("data:")
        ) {
            return null
        }
        val withoutQuery = trimmed.substringBefore("?")
        if (STATIC_EXTENSIONS.any { withoutQuery.lowercase().endsWith(it) }) return null
        val path = if (trimmed.startsWith("/")) trimmed else "/$trimmed"
        if (path.contains("..") || path.contains(" ")) return null
        return path
    }

    private fun scoreBlockingCandidate(path: String, label: String): Int {
        val p = path.lowercase()
        val l = label.lowercase()
        val combined = "$p $l"
        if (EXCLUDED_CANDIDATE_KEYWORDS.any { p.contains(it) }) return 0
        var score = 0
        if (p.contains("urlfilter") || p.contains("urlblock") || p.contains("url_block") || p.contains("url-block") || p.contains("url_filter")) score += 50
        if (p.contains("parent") || l.contains("parent")) score += 45
        if (p.contains("webfilter") || p.contains("web_filter") || l.contains("web filter")) score += 40
        if (l.contains("url block") || l.contains("url filter") || l.contains("domain block")) score += 45
        if (combined.contains("domain") || combined.contains("website") || combined.contains("keyword")) score += 25
        if (combined.contains("block") && (combined.contains("url") || combined.contains("site") || combined.contains("web") || combined.contains("content"))) score += 30
        if (p.contains("url")) score += 20
        if (combined.contains("access control") || combined.contains("content")) score += 15
        if (p.contains("filter") && !p.contains("mac") && !p.contains("ip") && !p.contains("port")) score += 10
        return score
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
