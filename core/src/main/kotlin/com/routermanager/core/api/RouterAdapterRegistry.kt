package com.routermanager.core.api

/**
 * Registry of router adapters so new families (TP-Link, Tenda, OpenWrt)
 * can be added without modifying the UI screens.
 */
class RouterAdapterRegistry(
    private val adapters: List<RouterAdapter>
) {
    fun all(): List<RouterAdapter> = adapters.toList()

    fun findById(id: String): RouterAdapter? = adapters.firstOrNull { it.adapterId == id }

    /**
     * Probes each registered adapter against the discovered gateway and returns the first match.
     * Falls back to null if none match or the modem is unreachable.
     */
    fun detectAdapter(gatewayIp: String): RouterAdapter? {
        for (adapter in adapters) {
            val probe = adapter.probe(gatewayIp).getOrNull()
            if (probe != null && probe.reachable && probe.matchedAdapterId == adapter.adapterId) {
                return adapter
            }
        }
        return null
    }
}
