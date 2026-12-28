package com.routermanager.core.api

import com.routermanager.core.model.AdapterResult
import com.routermanager.core.model.AdminPasswordChange
import com.routermanager.core.model.ClientLimitConfig
import com.routermanager.core.model.ConnectedDevice
import com.routermanager.core.model.ContentBlockRule
import com.routermanager.core.model.DeviceSchedule
import com.routermanager.core.model.DhcpConfig
import com.routermanager.core.model.LanDnsConfig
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
 * Unified contract implemented by every router family adapter (e.g., D-Link DSL-124,
 * and future TP-Link / Tenda / OpenWrt adapters).
 *
 * Phase 2 methods have default implementations returning UnsupportedFeature so
 * adapters only expose what their modem genuinely supports.
 *
 * Strictly excludes PPPoE/WAN modification and firmware upgrade endpoints.
 */
interface RouterAdapter {
    val adapterId: String
    val displayNameArabic: String
    val supportedModels: List<String>
    val capabilities: RouterCapabilities

    /** Privacy-safe recent HTTP request log for field diagnostics (no passwords/cookies). */
    fun diagnosticsLog(): com.routermanager.core.http.HttpDiagnosticsLog? = null

    /** Summary of discovered Parent Control / URL Block pages & form (read-only diagnostics). */
    fun discoveredBlockingSummary(): String = ""

    /** Full runtime audit table of every modem feature (supported vs unsupported + discovered path). */
    fun featureAuditSummary(): String = ""

    /** Whether a real backup-restore upload form was discovered on this modem. */
    fun isRestoreSupported(): Boolean = capabilities.backupRestore

    /** Content blocking enforcement capabilities (ready for OpenWrt deep firewall later). */
    val blockingCapabilities: ContentBlockingCapabilities
        get() = ContentBlockingCapabilities(
            supportedLevels = emptySet(),
            supportsPerDeviceTarget = false,
            supportsSchedules = false,
            supportsLanDnsOverride = false,
            canBlockVpnAndDoh = false
        )

    /** Checks whether the gateway looks like a router supported by this adapter. */
    fun probe(gatewayIp: String): AdapterResult<ProbeResult>

    /** Authenticates locally with the router web interface. */
    fun login(credentials: RouterCredentials): AdapterResult<RouterInfo>

    /** Ends the current session when supported by the router. */
    fun logout()

    /** Reads basic device/link info from the router. */
    fun getRouterInfo(): AdapterResult<RouterInfo>

    /** Reads connected wireless/DHCP clients plus MAC filter state. */
    fun getConnectedDevices(): AdapterResult<List<ConnectedDevice>>

    /** Reads current wireless client limit setting. */
    fun getClientLimit(): AdapterResult<ClientLimitConfig>

    /** Writes wireless client limit setting. Callers should go through SafeChangeExecutor. */
    fun setClientLimit(config: ClientLimitConfig): AdapterResult<Unit>

    /** Reads MAC filter policy and listed addresses. */
    fun getMacFilterState(): AdapterResult<MacFilterState>

    /** Blocks or unblocks a MAC address. Callers should go through SafeChangeExecutor. */
    fun setDeviceBlocked(mac: String, blocked: Boolean): AdapterResult<Unit>

    /** Downloads a raw configuration backup snapshot from the router. */
    fun downloadBackup(): AdapterResult<ByteArray>

    /** Uploads a previously saved configuration backup snapshot to restore the router. */
    fun restoreBackup(payload: ByteArray): AdapterResult<Unit>

    /** Reads security service exposure flags (Telnet/SNMP/UPnP/remote web). */
    fun getSecurityAudit(): AdapterResult<SecurityAudit>

    // --- Phase 2: Wi-Fi settings ---
    fun getWifiSettings(): AdapterResult<WifiSettings> =
        AdapterResult.Failure(RouterError.UnsupportedFeature("إعدادات الواي فاي"))

    fun setWifiSettings(settings: WifiSettings): AdapterResult<Unit> =
        AdapterResult.Failure(RouterError.UnsupportedFeature("إعدادات الواي فاي"))

    // --- Phase 2: Security & Firewall & Admin Password ---
    fun getSecurityServices(): AdapterResult<SecurityServicesConfig> =
        AdapterResult.Failure(RouterError.UnsupportedFeature("التحكم في خدمات الأمان وجدار الحماية"))

    fun setSecurityServices(config: SecurityServicesConfig): AdapterResult<Unit> =
        AdapterResult.Failure(RouterError.UnsupportedFeature("التحكم في خدمات الأمان وجدار الحماية"))

    fun changeAdminPassword(change: AdminPasswordChange): AdapterResult<Unit> =
        AdapterResult.Failure(RouterError.UnsupportedFeature("تغيير كلمة مرور الإدارة"))

    // --- Phase 2: LAN / DHCP / Static IP Reservations ---
    fun getDhcpConfig(): AdapterResult<DhcpConfig> =
        AdapterResult.Failure(RouterError.UnsupportedFeature("إعدادات DHCP"))

    fun setDhcpConfig(config: DhcpConfig): AdapterResult<Unit> =
        AdapterResult.Failure(RouterError.UnsupportedFeature("إعدادات DHCP"))

    fun getStaticDhcpLeases(): AdapterResult<List<StaticDhcpLease>> =
        AdapterResult.Failure(RouterError.UnsupportedFeature("حجز IP ثابت"))

    fun setStaticDhcpLease(lease: StaticDhcpLease): AdapterResult<Unit> =
        AdapterResult.Failure(RouterError.UnsupportedFeature("حجز IP ثابت"))

    fun deleteStaticDhcpLease(mac: String): AdapterResult<Unit> =
        AdapterResult.Failure(RouterError.UnsupportedFeature("حجز IP ثابت"))

    // --- Phase 2: Control (Schedules / QoS Priority / Reboot) ---
    fun getDeviceSchedules(): AdapterResult<List<DeviceSchedule>> =
        AdapterResult.Failure(RouterError.UnsupportedFeature("جداول الوقت لكل جهاز"))

    fun saveDeviceSchedule(schedule: DeviceSchedule): AdapterResult<Unit> =
        AdapterResult.Failure(RouterError.UnsupportedFeature("جداول الوقت لكل جهاز"))

    fun deleteDeviceSchedule(scheduleId: String): AdapterResult<Unit> =
        AdapterResult.Failure(RouterError.UnsupportedFeature("جداول الوقت لكل جهاز"))

    fun getQosConfig(): AdapterResult<QosConfig> =
        AdapterResult.Failure(RouterError.UnsupportedFeature("أولوية السرعة QoS"))

    fun setQosConfig(config: QosConfig): AdapterResult<Unit> =
        AdapterResult.Failure(RouterError.UnsupportedFeature("أولوية السرعة QoS"))

    fun reboot(): AdapterResult<Unit> =
        AdapterResult.Failure(RouterError.UnsupportedFeature("إعادة تشغيل المودم"))

    // --- Phase 2: Content Blocking (Parent Control / URL Block / LAN DNS) ---
    fun getContentBlockRules(): AdapterResult<List<ContentBlockRule>> =
        AdapterResult.Failure(RouterError.UnsupportedFeature("حظر المحتوى والفئات"))

    fun saveContentBlockRule(rule: ContentBlockRule, expandedDomains: List<String>): AdapterResult<Unit> =
        AdapterResult.Failure(RouterError.UnsupportedFeature("حظر المحتوى والفئات"))

    fun deleteContentBlockRule(ruleId: String): AdapterResult<Unit> =
        AdapterResult.Failure(RouterError.UnsupportedFeature("حظر المحتوى والفئات"))

    fun getLanDnsConfig(): AdapterResult<LanDnsConfig> =
        AdapterResult.Failure(RouterError.UnsupportedFeature("مرشّح DNS للشبكة المحلية"))

    fun setLanDnsConfig(config: LanDnsConfig): AdapterResult<Unit> =
        AdapterResult.Failure(RouterError.UnsupportedFeature("مرشّح DNS للشبكة المحلية"))
}
