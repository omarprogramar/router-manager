package com.routermanager.app.discovery

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import java.net.Inet4Address

data class GatewayDiscoveryResult(
    val onWifi: Boolean,
    val gatewayIp: String?,
    val statusMessageArabic: String
)

/**
 * Discovers the local LAN default gateway on the active Wi-Fi network without external calls.
 */
object LanGatewayDiscovery {

    fun discover(context: Context): GatewayDiscoveryResult {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            ?: return GatewayDiscoveryResult(
                onWifi = false,
                gatewayIp = null,
                statusMessageArabic = "تعذّر الوصول إلى خدمة الشبكة على الجهاز. أدخل عنوان المودم يدويًا."
            )

        val activeNetwork = cm.activeNetwork
            ?: return GatewayDiscoveryResult(
                onWifi = false,
                gatewayIp = null,
                statusMessageArabic = "الجوال غير متصل بأي شبكة واي فاي حاليًا. اتصل بشبكة المودم ثم أعد المحاولة."
            )

        val caps = cm.getNetworkCapabilities(activeNetwork)
        val isWifiOrLan = caps != null && (
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
                caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)
            )

        if (!isWifiOrLan) {
            return GatewayDiscoveryResult(
                onWifi = false,
                gatewayIp = null,
                statusMessageArabic = "الجوال يستخدم بيانات الجوال حاليًا وليس واي فاي. اتصل بواي فاي المودم ثم أعد المحاولة."
            )
        }

        val linkProps = cm.getLinkProperties(activeNetwork)
        val gateway = linkProps?.routes
            ?.firstOrNull { it.isDefaultRoute && it.gateway is Inet4Address }
            ?.gateway
            ?.hostAddress

        return if (!gateway.isNullOrBlank()) {
            GatewayDiscoveryResult(
                onWifi = true,
                gatewayIp = gateway,
                statusMessageArabic = "تم اكتشاف بوابة الشبكة المحلية تلقائيًا: $gateway"
            )
        } else {
            GatewayDiscoveryResult(
                onWifi = true,
                gatewayIp = "192.168.1.1",
                statusMessageArabic = "متصل بواي فاي، لكن لم يُعرف عنوان البوابة تلقائيًا. جُرّب الافتراضي 192.168.1.1 — يمكنك تعديله يدويًا."
            )
        }
    }
}
