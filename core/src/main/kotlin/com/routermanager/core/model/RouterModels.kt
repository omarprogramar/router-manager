package com.routermanager.core.model

/**
 * Capabilities declared by a router adapter.
 * Any unsupported feature MUST be surfaced explicitly in the UI as «غير مدعوم على مودمك».
 */
data class RouterCapabilities(
    val connectedDevices: Boolean,
    val estimatedPacketActivity: Boolean,
    val exactByteQuotas: Boolean,
    val clientLimit: Boolean,
    val macBlockAllow: Boolean,
    val backupRestore: Boolean,
    val securityAudit: Boolean,
    val qosSpeedLimit: Boolean,
    val schedules: Boolean,
    val wifiSettings: Boolean = false,
    val adminPasswordChange: Boolean = false,
    val securityServicesControl: Boolean = false,
    val firewallControl: Boolean = false,
    val dhcpSettings: Boolean = false,
    val staticDhcpLeases: Boolean = false,
    val qosPriority: Boolean = false,
    val contentBlocking: Boolean = false,
    val lanDnsFilter: Boolean = false,
    val reboot: Boolean = false
)

/**
 * Basic identity and link state read from the modem.
 * Intentionally excludes PPPoE/WAN modification credentials.
 */
data class RouterInfo(
    val adapterId: String,
    val model: String,
    val firmwareVersion: String,
    val gatewayIp: String,
    val lanMac: String = "",
    val ssid: String = "",
    val wirelessEnabled: Boolean? = null,
    val wirelessChannel: String = "",
    val wirelessEncryption: String = "",
    val dslStatus: String = "",
    val upstreamRate: String = "",
    val downstreamRate: String = "",
    val uptime: String = ""
)

enum class ConnectionType {
    WIFI,
    WIRED,
    UNKNOWN
}

data class ConnectedDevice(
    val mac: String,
    val ip: String,
    val hostname: String,
    val connectionType: ConnectionType,
    val rxPackets: Long? = null,
    val txPackets: Long? = null,
    val leaseTime: String = "",
    val isBlocked: Boolean = false,
    val isOnline: Boolean = true,
    val activityEstimated: Boolean = true
) {
    /**
     * Produces a human-friendly Arabic display label without inventing unknown vendor data.
     */
    fun displayName(localAlias: String? = null): String {
        val cleanedAlias = localAlias?.trim().orEmpty()
        if (cleanedAlias.isNotEmpty()) return cleanedAlias
        val cleanedHost = hostname.trim()
        if (cleanedHost.isNotEmpty() && cleanedHost != "*" && cleanedHost != "--" && !cleanedHost.equals("unknown", ignoreCase = true)) {
            return cleanedHost
        }
        val suffix = mac.takeLast(5).uppercase()
        return when (connectionType) {
            ConnectionType.WIFI -> "جهاز واي فاي ($suffix)"
            ConnectionType.WIRED -> "جهاز سلكي ($suffix)"
            ConnectionType.UNKNOWN -> "جهاز متصل ($suffix)"
        }
    }

    val totalPackets: Long?
        get() = if (rxPackets != null || txPackets != null) {
            (rxPackets ?: 0L) + (txPackets ?: 0L)
        } else {
            null
        }
}

data class ClientLimitConfig(
    val enabled: Boolean,
    val maxClients: Int,
    val supportedMin: Int = 1,
    val supportedMax: Int = 32
)

enum class MacFilterPolicy {
    /** Blocks listed MAC addresses (blacklist). */
    DENY_LIST,
    /** Allows only listed MAC addresses (whitelist). */
    ALLOW_LIST,
    UNKNOWN
}

data class MacFilterState(
    val enabled: Boolean,
    val policy: MacFilterPolicy,
    val entries: Set<String>
)

data class SecurityAudit(
    val usingDefaultPassword: Boolean,
    val telnetEnabled: Boolean? = null,
    val snmpEnabled: Boolean? = null,
    val upnpEnabled: Boolean? = null,
    val remoteWebEnabled: Boolean? = null
)

data class BackupRecord(
    val id: String,
    val adapterId: String,
    val model: String,
    val createdAtEpochMs: Long,
    val reason: String,
    val sizeBytes: Int,
    val sha256Short: String
)

data class BackupSnapshot(
    val record: BackupRecord,
    val payload: ByteArray
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is BackupSnapshot) return false
        return record == other.record && payload.contentEquals(other.payload)
    }

    override fun hashCode(): Int {
        return 31 * record.hashCode() + payload.contentHashCode()
    }
}

data class RouterCredentials(
    val gatewayIp: String,
    val username: String,
    val password: String
) {
    override fun toString(): String {
        // Never leak passwords into logs, crash dumps, or debugger strings.
        return "RouterCredentials(gatewayIp=$gatewayIp, username=$username, password=***)"
    }
}

data class ProbeResult(
    val reachable: Boolean,
    val matchedAdapterId: String? = null,
    val detectedModel: String = "",
    val summaryArabic: String = ""
)

data class VerifiedChangeResult(
    val applied: Boolean,
    val verified: Boolean,
    val backupRecord: BackupRecord?,
    val messageArabic: String
)
