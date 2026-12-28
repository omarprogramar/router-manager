package com.routermanager.core.api

import com.routermanager.core.model.EnforcementLevel
import com.routermanager.core.model.LanDnsPreset

/**
 * Local curated preset categories for content blocking (zero network fetches, zero tracking).
 * Designed cleanly so an OpenWrt adapter can reuse the exact same categories with deeper
 * firewall/nftables/dnsmasq enforcement later.
 */
data class ContentBlockCategory(
    val id: String,
    val nameArabic: String,
    val summaryArabic: String,
    val domains: List<String>,
    val caveatArabic: String = ""
)

object ContentBlockingCatalog {
    const val CATEGORY_SHORT_VIDEO = "short_video"
    const val CATEGORY_SOCIAL = "social"
    const val CATEGORY_GAMES = "games"
    const val CATEGORY_ADULT = "adult"

    const val TARGET_ALL_NETWORK = "ALL"

    val CATEGORIES: List<ContentBlockCategory> = listOf(
        ContentBlockCategory(
            id = CATEGORY_SHORT_VIDEO,
            nameArabic = "مقاطع قصيرة (Shorts / TikTok / Reels)",
            summaryArabic = "YouTube Shorts وTikTok وInstagram Reels",
            domains = listOf(
                "tiktok.com",
                "vm.tiktok.com",
                "vt.tiktok.com",
                "tiktokcdn.com",
                "musical.ly",
                "youtube.com/shorts",
                "m.youtube.com/shorts",
                "instagram.com/reels"
            ),
            caveatArabic = "ملاحظة: YouTube Shorts وReels تشارك نفس نطاق التطبيق الأصلي؛ الحظر عبر URL Block قد لا يفصلها دائمًا داخل تطبيقات الجوال المشفرة بـ HTTPS."
        ),
        ContentBlockCategory(
            id = CATEGORY_SOCIAL,
            nameArabic = "تواصل اجتماعي",
            summaryArabic = "Facebook وInstagram وSnapchat وX وTelegram",
            domains = listOf(
                "facebook.com",
                "fb.com",
                "m.facebook.com",
                "instagram.com",
                "snapchat.com",
                "twitter.com",
                "x.com",
                "t.me",
                "telegram.org"
            )
        ),
        ContentBlockCategory(
            id = CATEGORY_GAMES,
            nameArabic = "ألعاب إلكترونية",
            summaryArabic = "PUBG وFree Fire وRoblox وFortnite وSteam وEpic",
            domains = listOf(
                "roblox.com",
                "rbxcdn.com",
                "steampowered.com",
                "steamcommunity.com",
                "epicgames.com",
                "fortnite.com",
                "pubgmobile.com",
                "garena.com",
                "ff.garena.com",
                "supercell.com"
            )
        ),
        ContentBlockCategory(
            id = CATEGORY_ADULT,
            nameArabic = "محتوى إباحي (حماية عائلية)",
            summaryArabic = "نطاقات شائعة + تفعيل مرشّح DNS عائلي للشبكة المحلية",
            domains = listOf(
                "pornhub.com",
                "xvideos.com",
                "xnxx.com",
                "xhamster.com",
                "redtube.com",
                "youporn.com"
            ),
            caveatArabic = "لأفضل تغطية لمواقع الإباحية، فعّل أيضًا مرشّح DNS العائلي أدناه (بدون لمس PPPoE/WAN)."
        )
    )

    val DNS_PRESETS: List<LanDnsPreset> = listOf(
        LanDnsPreset(
            id = "cloudflare_family",
            nameArabic = "Cloudflare العائلي (إباحية + برمجيات ضارة)",
            descriptionArabic = "يحظر المواقع الإباحية والضارة عبر DNS الشبكة المحلية.",
            primaryIp = "1.1.1.3",
            secondaryIp = "1.0.0.3"
        ),
        LanDnsPreset(
            id = "opendns_family",
            nameArabic = "OpenDNS FamilyShield",
            descriptionArabic = "حماية عائلية قياسية مجانية لمنع المحتوى غير اللائق.",
            primaryIp = "208.67.222.123",
            secondaryIp = "208.67.220.123"
        ),
        LanDnsPreset(
            id = "cleanbrowsing_family",
            nameArabic = "CleanBrowsing Family Filter",
            descriptionArabic = "يحظر الإباحية ويفرض البحث الآمن (SafeSearch).",
            primaryIp = "185.228.168.168",
            secondaryIp = "185.228.169.168"
        ),
        LanDnsPreset(
            id = "adguard_family",
            nameArabic = "AdGuard Family Protection",
            descriptionArabic = "يحظر الإعلانات والإباحية ويفرض البحث الآمن.",
            primaryIp = "94.140.14.15",
            secondaryIp = "94.140.15.16"
        )
    )

    const val VPN_BYPASS_WARNING_ARABIC =
        "تنبيه مهم: على مودم D-Link DSL-124 يعتمد الحظر على أدوات المودم (Parent Control / URL Block / LAN DNS)، " +
            "وقد يتجاوزه استخدام VPN أو DNS مشفّر (DoH/DoT) أو بيانات الجوال. " +
            "بنية التطبيق جاهزة لإضافة محول OpenWrt لاحقًا لفرض أقوى على مستوى الجدار الناري."

    private val DOMAIN_REGEX = Regex("^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\\.[a-zA-Z0-9-]+)+(/[a-zA-Z0-9._~:/?#\\[\\]@!$&'()*+,;=-]*)?$")
    private val IPV4_REGEX = Regex("^(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})$")

    fun findCategory(id: String): ContentBlockCategory? = CATEGORIES.firstOrNull { it.id == id }

    fun normalizeAndValidateDomain(raw: String): String? {
        val cleaned = raw.trim()
            .lowercase()
            .removePrefix("https://")
            .removePrefix("http://")
            .removePrefix("www.")
            .trimEnd('/')
        if (cleaned.isEmpty() || cleaned.length > 200 || cleaned.contains(" ")) return null
        return if (DOMAIN_REGEX.matches(cleaned)) cleaned else null
    }

    fun isValidIpv4(raw: String): Boolean {
        val match = IPV4_REGEX.matchEntire(raw.trim()) ?: return false
        return match.groupValues.drop(1).all { it.toIntOrNull() in 0..255 }
    }

    fun resolveDomains(categoryIds: Set<String>, customDomains: List<String>): List<String> {
        val out = LinkedHashSet<String>()
        for (id in categoryIds) {
            findCategory(id)?.domains?.forEach { out.add(it) }
        }
        for (d in customDomains) {
            normalizeAndValidateDomain(d)?.let { out.add(it) }
        }
        return out.toList()
    }
}

/**
 * Contract describing how a router adapter enforces content blocking.
 * Allows future OpenWrtAdapter to declare EnforcementLevel.OPENWRT_DEEP_FIREWALL
 * and support stronger DoT/DoH blocking without changing the Blocking UI screen.
 */
data class ContentBlockingCapabilities(
    val supportedLevels: Set<EnforcementLevel>,
    val supportsPerDeviceTarget: Boolean,
    val supportsSchedules: Boolean,
    val supportsLanDnsOverride: Boolean,
    val canBlockVpnAndDoh: Boolean = false
)
