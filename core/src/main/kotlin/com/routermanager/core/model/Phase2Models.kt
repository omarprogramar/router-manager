package com.routermanager.core.model

/**
 * Domain models for Phase 2: Wi-Fi, Security/Firewall, LAN/DHCP/Static IP,
 * Time Schedules, QoS priority, Content Blocking, Device Tags, and Local Event Log.
 *
 * Passwords are always masked in toString() so they never leak into logs or crash dumps.
 */

enum class DeviceRole(val labelArabic: String) {
    MY_DEVICE("جهازي"),
    FAMILY("عائلة"),
    GUEST("ضيف"),
    UNSPECIFIED("")
}

data class WifiSettings(
    val enabled: Boolean,
    val ssid: String,
    val password: String,
    val channel: Int,        // 0 = Auto, 1..13
    val hidden: Boolean,
    val encryption: String = "WPA2-PSK"
) {
    override fun toString(): String {
        return "WifiSettings(enabled=$enabled, ssid=$ssid, password=***, channel=$channel, hidden=$hidden, encryption=$encryption)"
    }
}

data class SecurityServicesConfig(
    val telnetEnabled: Boolean,
    val snmpEnabled: Boolean,
    val upnpEnabled: Boolean,
    val remoteWebEnabled: Boolean,
    val firewallSpiEnabled: Boolean,
    val dosProtectionEnabled: Boolean
)

data class AdminPasswordChange(
    val currentPassword: String,
    val newPassword: String
) {
    override fun toString(): String = "AdminPasswordChange(currentPassword=***, newPassword=***)"
}

data class DhcpConfig(
    val enabled: Boolean,
    val startIp: String,
    val endIp: String,
    val leaseTimeMinutes: Int,
    val dnsPrimary: String = "",
    val dnsSecondary: String = ""
)

data class StaticDhcpLease(
    val mac: String,
    val ip: String,
    val label: String = ""
)

data class DeviceSchedule(
    val id: String,
    val targetMac: String, // "ALL" or normalized XX:XX:XX:XX:XX:XX
    val label: String,
    val days: Set<Int>,    // 1=Sun .. 7=Sat (matches Calendar / simple Arabic week)
    val startTime: String, // "HH:MM"
    val endTime: String,   // "HH:MM"
    val enabled: Boolean = true
)

enum class QosPriority(val labelArabic: String, val wireValue: String) {
    HIGH("أولوية عالية", "high"),
    MEDIUM("أولوية متوسطة", "medium"),
    LOW("أولوية منخفضة", "low")
}

data class QosRule(
    val id: String,
    val targetMac: String,
    val label: String,
    val priority: QosPriority
)

data class QosConfig(
    val enabled: Boolean,
    val modeLabel: String = "أولوية حركة مرور (وليست تحديد سرعة رقمي)",
    val rules: List<QosRule> = emptyList()
)

enum class EnforcementLevel(val labelArabic: String, val bypassNoteArabic: String) {
    URL_AND_PARENT_CONTROL(
        labelArabic = "حظر روابط + تحكم أبوي (DSL-124)",
        bypassNoteArabic = "مستوى المودم الأساسي: قد يتجاوزه VPN أو DNS مشفّر (DoH/DoT) أو بيانات الجوال."
    ),
    LAN_DNS_FILTER(
        labelArabic = "تصفية DNS على الشبكة المحلية",
        bypassNoteArabic = "يحظر النطاقات عبر DNS الشبكة المحلية، لكن قد يتجاوزه VPN أو DoH/DoT أو تغيير DNS يدويًا على الجهاز."
    ),
    OPENWRT_DEEP_FIREWALL(
        labelArabic = "جدار حماية عميق (OpenWrt مستقبلًا)",
        bypassNoteArabic = "فرض أقوى عبر منع DoT/DoH وإعادة توجيه DNS وتطبيق قواعد nftables/ipset لكل جهاز."
    )
}

data class ContentBlockRule(
    val id: String,
    val targetMac: String,        // "ALL" for whole network or normalized MAC
    val label: String,
    val categories: Set<String>,  // ContentBlockCategory IDs
    val customDomains: List<String>,
    val scheduleStart: String = "", // "" means always active
    val scheduleEnd: String = "",
    val enabled: Boolean = true
)

data class LanDnsPreset(
    val id: String,
    val nameArabic: String,
    val descriptionArabic: String,
    val primaryIp: String,
    val secondaryIp: String
)

data class LanDnsConfig(
    val enabled: Boolean,
    val primaryDns: String,
    val secondaryDns: String,
    val presetId: String = "custom"
)

data class EventLogEntry(
    val timestampMs: Long,
    val category: String,
    val messageArabic: String,
    val isWarning: Boolean = false
)
