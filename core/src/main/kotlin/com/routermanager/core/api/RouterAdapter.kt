package com.routermanager.core.api

import com.routermanager.core.model.AdapterResult
import com.routermanager.core.model.ClientLimitConfig
import com.routermanager.core.model.ConnectedDevice
import com.routermanager.core.model.MacFilterState
import com.routermanager.core.model.ProbeResult
import com.routermanager.core.model.RouterCapabilities
import com.routermanager.core.model.RouterCredentials
import com.routermanager.core.model.RouterInfo
import com.routermanager.core.model.SecurityAudit

/**
 * Unified contract implemented by every router family adapter (e.g., D-Link DSL-124,
 * and future TP-Link / Tenda / OpenWrt adapters).
 *
 * Strictly excludes PPPoE/WAN modification and firmware upgrade endpoints in Phase 1.
 */
interface RouterAdapter {
    val adapterId: String
    val displayNameArabic: String
    val supportedModels: List<String>
    val capabilities: RouterCapabilities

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
}
