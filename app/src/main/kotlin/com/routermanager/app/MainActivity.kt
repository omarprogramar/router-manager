package com.routermanager.app

import android.app.Activity
import android.app.AlertDialog
import android.os.Bundle
import android.text.Editable
import android.text.TextWatcher
import android.view.LayoutInflater
import android.view.View
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.Switch
import android.widget.TextView
import com.routermanager.app.discovery.LanGatewayDiscovery
import com.routermanager.app.security.KeystoreCredentialVault
import com.routermanager.app.storage.FileBackupStore
import com.routermanager.core.adapters.dsl124.DLinkDsl124Adapter
import com.routermanager.core.api.RouterAdapter
import com.routermanager.core.api.RouterAdapterRegistry
import com.routermanager.core.api.SafeChangeExecutor
import com.routermanager.core.model.AdapterResult
import com.routermanager.core.model.BackupRecord
import com.routermanager.core.model.ClientLimitConfig
import com.routermanager.core.model.ConnectedDevice
import com.routermanager.core.model.ConnectionType
import com.routermanager.core.model.RouterCredentials
import com.routermanager.core.model.RouterError
import com.routermanager.core.model.RouterInfo
import com.routermanager.core.model.SecurityAudit
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.Executors

/**
 * Single-activity RTL Arabic UI coordinating the 5 Phase-1 screens:
 * Connect, Home, Connected Devices, Client Limit, and Security/Backups.
 *
 * Talks strictly to RouterAdapter & SafeChangeExecutor — never directly to DSL-124 HTTP details.
 */
class MainActivity : Activity() {

    private enum class Screen { CONNECT, HOME, DEVICES, LIMIT, SECURITY }

    private val worker = Executors.newSingleThreadExecutor()
    private val adapterRegistry = RouterAdapterRegistry(
        adapters = listOf(DLinkDsl124Adapter())
    )
    private var activeAdapter: RouterAdapter = adapterRegistry.all().first()

    private lateinit var vault: KeystoreCredentialVault
    private lateinit var backupStore: FileBackupStore
    private lateinit var safeExecutor: SafeChangeExecutor

    // Cached UI state
    private var routerInfo: RouterInfo? = null
    private var connectedDevices: List<ConnectedDevice> = emptyList()
    private var clientLimit: ClientLimitConfig = ClientLimitConfig(enabled = false, maxClients = 16)
    private var securityAudit: SecurityAudit? = null
    private var activeScreen: Screen = Screen.CONNECT

    // Shared chrome
    private lateinit var tvHeaderTitle: TextView
    private lateinit var tvHeaderSubtitle: TextView
    private lateinit var btnLogout: TextView
    private lateinit var tvGlobalBanner: TextView
    private lateinit var bottomNav: LinearLayout
    private lateinit var loadingBar: LinearLayout
    private lateinit var tvLoadingText: TextView

    private lateinit var navHome: TextView
    private lateinit var navDevices: TextView
    private lateinit var navLimit: TextView
    private lateinit var navSecurity: TextView

    // Screens
    private lateinit var screenConnect: View
    private lateinit var screenHome: View
    private lateinit var screenDevices: View
    private lateinit var screenLimit: View
    private lateinit var screenSecurity: View

    // Connect widgets
    private lateinit var tvDiscoveryStatus: TextView
    private lateinit var etGatewayIp: EditText
    private lateinit var etUsername: EditText
    private lateinit var etPassword: EditText
    private lateinit var cbRemember: CheckBox
    private lateinit var tvConnectError: TextView
    private lateinit var btnConnect: Button

    // Home widgets
    private lateinit var tvHomeModel: TextView
    private lateinit var tvHomeDetails: TextView
    private lateinit var tvHomeConnectedCount: TextView
    private lateinit var tvHomeLimitSummary: TextView
    private lateinit var tvHomeCapabilities: TextView

    // Devices widgets
    private lateinit var tvDevicesHeader: TextView
    private lateinit var devicesContainer: LinearLayout

    // Client Limit widgets
    private lateinit var tvLimitCurrentInfo: TextView
    private lateinit var swLimitEnabled: Switch
    private lateinit var etLimitMax: EditText
    private lateinit var tvLimitWarning: TextView

    // Security & Backups widgets
    private lateinit var tvSecurityWarnings: TextView
    private lateinit var backupsContainer: LinearLayout

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        vault = KeystoreCredentialVault(this)
        backupStore = FileBackupStore(this)
        safeExecutor = SafeChangeExecutor(backupStore)

        bindViews()
        wireListeners()
        restoreSavedCredentials()
        runAutoDiscovery()
        renderBackupsList()
        showScreen(Screen.CONNECT)
    }

    override fun onDestroy() {
        super.onDestroy()
        worker.shutdownNow()
    }

    private fun bindViews() {
        tvHeaderTitle = findViewById(R.id.tv_header_title)
        tvHeaderSubtitle = findViewById(R.id.tv_header_subtitle)
        btnLogout = findViewById(R.id.btn_header_logout)
        tvGlobalBanner = findViewById(R.id.tv_global_banner)
        bottomNav = findViewById(R.id.bottom_nav)
        loadingBar = findViewById(R.id.loading_bar)
        tvLoadingText = findViewById(R.id.tv_loading_text)

        navHome = findViewById(R.id.nav_home)
        navDevices = findViewById(R.id.nav_devices)
        navLimit = findViewById(R.id.nav_limit)
        navSecurity = findViewById(R.id.nav_security)

        screenConnect = findViewById(R.id.screen_connect)
        screenHome = findViewById(R.id.screen_home)
        screenDevices = findViewById(R.id.screen_devices)
        screenLimit = findViewById(R.id.screen_limit)
        screenSecurity = findViewById(R.id.screen_security)

        tvDiscoveryStatus = findViewById(R.id.tv_discovery_status)
        etGatewayIp = findViewById(R.id.et_gateway_ip)
        etUsername = findViewById(R.id.et_username)
        etPassword = findViewById(R.id.et_password)
        cbRemember = findViewById(R.id.cb_remember_password)
        tvConnectError = findViewById(R.id.tv_connect_error)
        btnConnect = findViewById(R.id.btn_connect)

        tvHomeModel = findViewById(R.id.tv_home_model)
        tvHomeDetails = findViewById(R.id.tv_home_details)
        tvHomeConnectedCount = findViewById(R.id.tv_home_connected_count)
        tvHomeLimitSummary = findViewById(R.id.tv_home_limit_summary)
        tvHomeCapabilities = findViewById(R.id.tv_home_capabilities)

        tvDevicesHeader = findViewById(R.id.tv_devices_header)
        devicesContainer = findViewById(R.id.devices_list_container)

        tvLimitCurrentInfo = findViewById(R.id.tv_limit_current_info)
        swLimitEnabled = findViewById(R.id.sw_limit_enabled)
        etLimitMax = findViewById(R.id.et_limit_max)
        tvLimitWarning = findViewById(R.id.tv_limit_warning)

        tvSecurityWarnings = findViewById(R.id.tv_security_warnings)
        backupsContainer = findViewById(R.id.backups_list_container)
    }

    private fun wireListeners() {
        findViewById<Button>(R.id.btn_discover).setOnClickListener { runAutoDiscovery() }
        btnConnect.setOnClickListener { attemptLogin() }
        btnLogout.setOnClickListener { disconnect() }

        navHome.setOnClickListener { showScreen(Screen.HOME) }
        navDevices.setOnClickListener { showScreen(Screen.DEVICES); refreshAllData() }
        navLimit.setOnClickListener { showScreen(Screen.LIMIT); refreshLimitOnly() }
        navSecurity.setOnClickListener { showScreen(Screen.SECURITY); refreshSecurityOnly() }

        findViewById<Button>(R.id.btn_home_refresh).setOnClickListener { refreshAllData() }
        findViewById<Button>(R.id.btn_shortcut_devices).setOnClickListener { showScreen(Screen.DEVICES); refreshAllData() }
        findViewById<Button>(R.id.btn_shortcut_limit).setOnClickListener { showScreen(Screen.LIMIT); refreshLimitOnly() }
        findViewById<Button>(R.id.btn_shortcut_backup).setOnClickListener { showScreen(Screen.SECURITY); refreshSecurityOnly() }

        findViewById<Button>(R.id.btn_devices_refresh).setOnClickListener { refreshAllData() }

        findViewById<Button>(R.id.btn_limit_minus).setOnClickListener {
            val current = etLimitMax.text.toString().toIntOrNull() ?: clientLimit.maxClients
            etLimitMax.setText((current - 1).coerceAtLeast(clientLimit.supportedMin).toString())
            updateLimitWarningBanner()
        }
        findViewById<Button>(R.id.btn_limit_plus).setOnClickListener {
            val current = etLimitMax.text.toString().toIntOrNull() ?: clientLimit.maxClients
            etLimitMax.setText((current + 1).coerceAtMost(clientLimit.supportedMax).toString())
            updateLimitWarningBanner()
        }
        swLimitEnabled.setOnCheckedChangeListener { _, _ -> updateLimitWarningBanner() }
        etLimitMax.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {}
            override fun afterTextChanged(s: Editable?) { updateLimitWarningBanner() }
        })
        findViewById<Button>(R.id.btn_limit_apply).setOnClickListener { confirmAndApplyLimit() }

        findViewById<Button>(R.id.btn_backup_now).setOnClickListener { createBackupNow() }
    }

    private fun restoreSavedCredentials() {
        val saved = vault.load() ?: return
        etGatewayIp.setText(saved.gatewayIp)
        etUsername.setText(saved.username)
        etPassword.setText(saved.password)
        cbRemember.isChecked = true
    }

    private fun runAutoDiscovery() {
        val discovery = LanGatewayDiscovery.discover(this)
        tvDiscoveryStatus.text = discovery.statusMessageArabic
        if (!discovery.gatewayIp.isNullOrBlank()) {
            etGatewayIp.setText(discovery.gatewayIp)
        }
    }

    private fun attemptLogin() {
        val gateway = etGatewayIp.text.toString().trim()
        val username = etUsername.text.toString().trim()
        val password = etPassword.text.toString()

        tvConnectError.visibility = View.GONE
        hideBanner()

        if (gateway.isEmpty()) {
            showConnectError("أدخل عنوان المودم أولًا (مثال: 192.168.1.1).")
            return
        }
        if (username.isEmpty()) {
            showConnectError("أدخل اسم المستخدم للمودم.")
            return
        }

        val discovery = LanGatewayDiscovery.discover(this)
        if (!discovery.onWifi) {
            showConnectError(discovery.statusMessageArabic)
            return
        }

        setLoading(true, "جارٍ الاتصال بالمودم والتحقق من الدخول...")
        worker.execute {
            val detected = adapterRegistry.detectAdapter(gateway)
            val chosen = detected ?: adapterRegistry.all().first()
            val creds = RouterCredentials(gatewayIp = gateway, username = username, password = password)
            val loginRes = chosen.login(creds)

            runOnUiThread {
                setLoading(false)
                when (loginRes) {
                    is AdapterResult.Failure -> {
                        showConnectError(loginRes.error.messageArabic)
                    }
                    is AdapterResult.Success -> {
                        activeAdapter = chosen
                        routerInfo = loginRes.data
                        if (cbRemember.isChecked) {
                            vault.save(creds)
                        } else {
                            vault.clear()
                        }
                        showScreen(Screen.HOME)
                        renderHome()
                        refreshAllData()
                    }
                }
            }
        }
    }

    private fun disconnect() {
        worker.execute {
            activeAdapter.logout()
            runOnUiThread {
                routerInfo = null
                connectedDevices = emptyList()
                securityAudit = null
                hideBanner()
                showScreen(Screen.CONNECT)
            }
        }
    }

    private fun refreshAllData() {
        setLoading(true, "جارٍ قراءة حالة المودم والأجهزة...")
        worker.execute {
            val infoRes = activeAdapter.getRouterInfo()
            val devicesRes = activeAdapter.getConnectedDevices()
            val limitRes = activeAdapter.getClientLimit()
            val auditRes = activeAdapter.getSecurityAudit()

            runOnUiThread {
                setLoading(false)
                if (infoRes is AdapterResult.Success) routerInfo = infoRes.data
                if (devicesRes is AdapterResult.Success) connectedDevices = devicesRes.data
                if (limitRes is AdapterResult.Success) clientLimit = limitRes.data
                if (auditRes is AdapterResult.Success) securityAudit = auditRes.data

                val firstError = listOfNotNull(
                    infoRes.errorOrNull(),
                    devicesRes.errorOrNull()
                ).firstOrNull()

                if (firstError is RouterError.SessionExpired) {
                    showBanner(firstError.messageArabic, isError = true)
                    showScreen(Screen.CONNECT)
                    return@runOnUiThread
                } else if (firstError != null) {
                    showBanner(firstError.messageArabic, isError = true)
                }

                renderHome()
                renderDevices()
                renderLimit()
                renderSecurity()
                renderBackupsList()
            }
        }
    }

    private fun refreshLimitOnly() {
        setLoading(true, "جارٍ قراءة إعداد حد العدد...")
        worker.execute {
            val limitRes = activeAdapter.getClientLimit()
            val devRes = activeAdapter.getConnectedDevices()
            runOnUiThread {
                setLoading(false)
                if (limitRes is AdapterResult.Success) clientLimit = limitRes.data
                if (devRes is AdapterResult.Success) connectedDevices = devRes.data
                limitRes.errorOrNull()?.let { showBanner(it.messageArabic, isError = true) }
                renderLimit()
            }
        }
    }

    private fun refreshSecurityOnly() {
        setLoading(true, "جارٍ فحص إعدادات الأمان...")
        worker.execute {
            val auditRes = activeAdapter.getSecurityAudit()
            runOnUiThread {
                setLoading(false)
                if (auditRes is AdapterResult.Success) securityAudit = auditRes.data
                renderSecurity()
                renderBackupsList()
            }
        }
    }

    private fun renderHome() {
        val info = routerInfo ?: return
        tvHomeModel.text = "${info.model} (${info.firmwareVersion})"
        val lines = buildList {
            add("عنوان المودم: ${info.gatewayIp}")
            if (info.ssid.isNotBlank()) add("اسم الشبكة (SSID): ${info.ssid}")
            if (info.wirelessChannel.isNotBlank()) add("القناة اللاسلكية: ${info.wirelessChannel}")
            if (info.wirelessEncryption.isNotBlank()) add("التشفير: ${info.wirelessEncryption}")
            if (info.dslStatus.isNotBlank()) add("حالة خط DSL: ${info.dslStatus}")
            if (info.downstreamRate.isNotBlank() || info.upstreamRate.isNotBlank()) {
                add("السرعة المتزامنة: تنزيل ${info.downstreamRate} / رفع ${info.upstreamRate}")
            }
            if (info.uptime.isNotBlank()) add("مدة التشغيل: ${info.uptime}")
        }
        tvHomeDetails.text = lines.joinToString("\n")

        val onlineCount = connectedDevices.count { it.isOnline && !it.isBlocked }
        tvHomeConnectedCount.text = onlineCount.toString()
        tvHomeLimitSummary.text = if (clientLimit.enabled) "${clientLimit.maxClients} كحد أقصى" else "مفتوح"

        val caps = activeAdapter.capabilities
        tvHomeCapabilities.text = buildString {
            appendLine("• الأجهزة المتصلة والمنع/السماح: ${if (caps.connectedDevices && caps.macBlockAllow) "مدعوم" else "غير مدعوم على مودمك"}")
            appendLine("• حد عدد الأجهزة: ${if (caps.clientLimit) "مدعوم" else "غير مدعوم على مودمك"}")
            appendLine("• النشاط من الحزم (تقديري): ${if (caps.estimatedPacketActivity) "مدعوم — وسم «تقديري»" else "غير مدعوم على مودمك"}")
            appendLine("• حصص البيانات الدقيقة بالبايت لكل جهاز: ${if (caps.exactByteQuotas) "مدعوم" else "غير مدعوم على مودمك"}")
            appendLine("• تحديد السرعة الرقمي (QoS): ${if (caps.qosSpeedLimit) "مدعوم" else "غير مدعوم على مودمك"}")
            append("• جداول الوقت: ${if (caps.schedules) "مدعوم" else "غير مدعوم على مودمك"}")
        }
    }

    private fun renderDevices() {
        devicesContainer.removeAllViews()
        val online = connectedDevices.count { it.isOnline && !it.isBlocked }
        val blocked = connectedDevices.count { it.isBlocked }
        tvDevicesHeader.text = "الأجهزة ($online متصل • $blocked محظور)"

        if (connectedDevices.isEmpty()) {
            val empty = TextView(this).apply {
                text = "لا توجد أجهزة مسجلة حاليًا أو تعذّر قراءة قائمة الأجهزة."
                setTextColor(getColor(R.color.text_secondary))
                setPadding(8, 24, 8, 24)
            }
            devicesContainer.addView(empty)
            return
        }

        val inflater = LayoutInflater.from(this)
        for (device in connectedDevices) {
            val card = inflater.inflate(R.layout.item_device, devicesContainer, false)
            val tvName = card.findViewById<TextView>(R.id.tv_device_name)
            val tvStatus = card.findViewById<TextView>(R.id.tv_device_status_badge)
            val tvMeta = card.findViewById<TextView>(R.id.tv_device_meta)
            val tvActivity = card.findViewById<TextView>(R.id.tv_device_activity)
            val tvEstBadge = card.findViewById<TextView>(R.id.tv_device_estimated_badge)
            val btnToggle = card.findViewById<Button>(R.id.btn_device_toggle_block)

            val localAlias = vault.loadAlias(device.mac)
            val label = device.displayName(localAlias)
            tvName.text = label
            tvName.setOnClickListener { promptRenameDevice(device, localAlias) }

            val connLabel = when (device.connectionType) {
                ConnectionType.WIFI -> "واي فاي"
                ConnectionType.WIRED -> "سلكي"
                ConnectionType.UNKNOWN -> "غير معروف"
            }

            if (device.isBlocked) {
                tvStatus.text = "محظور"
                tvStatus.setTextColor(getColor(R.color.danger_text))
                tvStatus.backgroundTintList = android.content.res.ColorStateList.valueOf(getColor(R.color.danger_bg))
            } else {
                tvStatus.text = connLabel
                tvStatus.setTextColor(getColor(R.color.ok_text))
                tvStatus.backgroundTintList = android.content.res.ColorStateList.valueOf(getColor(R.color.ok_bg))
            }

            val ipPart = if (device.ip.isNotBlank()) "IP: ${device.ip}   •   " else ""
            tvMeta.text = "${ipPart}MAC: ${device.mac}"

            val total = device.totalPackets
            if (total != null) {
                tvActivity.text = "نشاط الحزم: ${device.rxPackets ?: 0} استقبال / ${device.txPackets ?: 0} إرسال"
                tvEstBadge.visibility = View.VISIBLE
            } else {
                tvActivity.text = "عدّادات الحزم غير متاحة لهذا الجهاز"
                tvEstBadge.visibility = View.GONE
            }

            if (device.isBlocked) {
                btnToggle.text = "السماح للجهاز بالاتصال مجددًا"
                btnToggle.setTextColor(getColor(R.color.ok_text))
                btnToggle.setOnClickListener { confirmAndToggleBlock(device, label, blocked = false) }
            } else {
                btnToggle.text = "منع هذا الجهاز (حظر MAC)"
                btnToggle.setTextColor(getColor(R.color.danger_text))
                btnToggle.setOnClickListener { confirmAndToggleBlock(device, label, blocked = true) }
            }

            devicesContainer.addView(card)
        }
    }

    private fun promptRenameDevice(device: ConnectedDevice, currentAlias: String?) {
        val input = EditText(this).apply {
            hint = "مثال: هاتف أحمد أو تلفاز الصالة"
            setText(currentAlias.orEmpty())
            setPadding(36, 28, 36, 28)
        }
        AlertDialog.Builder(this)
            .setTitle("تسمية محلية للجهاز")
            .setMessage("تُحفظ التسمية على جوالك فقط لتسهيل التعرف على ${device.mac}.")
            .setView(input)
            .setPositiveButton("حفظ") { _, _ ->
                vault.saveAlias(device.mac, input.text.toString())
                renderDevices()
            }
            .setNegativeButton("إلغاء", null)
            .show()
    }

    private fun confirmAndToggleBlock(device: ConnectedDevice, label: String, blocked: Boolean) {
        val title = if (blocked) "تأكيد منع الجهاز" else "تأكيد السماح للجهاز"
        val message = if (blocked) {
            "سيتم حظر «$label» (${device.mac}) عبر قائمة MAC Filter في المودم.\n\nالأثر: قد ينقطع اتصال هذا الجهاز فورًا ولن يتمكن من الاتصال مجددًا حتى تسمح له.\n\nالأمان: سيُحفظ أولًا نسخة احتياطية من إعدادات المودم، ثم يُعاد فحص القائمة للتحقق."
        } else {
            "سيتم إزالة «$label» (${device.mac}) من قائمة الحظر في المودم.\n\nالأثر: سيتمكن الجهاز من الاتصال بالشبكة مجددًا.\n\nالأمان: سيُحفظ أولًا نسخة احتياطية ثم يُعاد فحص القائمة للتحقق."
        }

        AlertDialog.Builder(this)
            .setTitle(title)
            .setMessage(message)
            .setPositiveButton(if (blocked) "نعم، امنعه" else "نعم، اسمح له") { _, _ ->
                executeToggleBlock(device, label, blocked)
            }
            .setNegativeButton("إلغاء", null)
            .show()
    }

    private fun executeToggleBlock(device: ConnectedDevice, label: String, blocked: Boolean) {
        val model = routerInfo?.model ?: activeAdapter.displayNameArabic
        setLoading(true, "جارٍ أخذ نسخة احتياطية ثم تنفيذ التغيير والتحقق...")
        worker.execute {
            val outcome = safeExecutor.applyDeviceBlock(
                adapter = activeAdapter,
                model = model,
                mac = device.mac,
                blocked = blocked,
                deviceLabel = label
            )
            val refreshed = activeAdapter.getConnectedDevices().getOrNull()

            runOnUiThread {
                setLoading(false)
                if (refreshed != null) connectedDevices = refreshed
                when (outcome) {
                    is AdapterResult.Failure -> showBanner(outcome.error.messageArabic, isError = true)
                    is AdapterResult.Success -> {
                        val v = outcome.data
                        showBanner(v.messageArabic, isError = !(v.applied && v.verified))
                    }
                }
                renderHome()
                renderDevices()
                renderBackupsList()
            }
        }
    }

    private fun renderLimit() {
        val online = connectedDevices.count { it.isOnline && !it.isBlocked }
        tvLimitCurrentInfo.text = "عدد الأجهزة المتصلة حاليًا: $online جهازًا"
        swLimitEnabled.isChecked = clientLimit.enabled
        etLimitMax.setText(clientLimit.maxClients.toString())
        updateLimitWarningBanner()
    }

    private fun updateLimitWarningBanner() {
        val online = connectedDevices.count { it.isOnline && !it.isBlocked }
        val chosen = etLimitMax.text.toString().toIntOrNull()
        val enabled = swLimitEnabled.isChecked

        if (enabled && chosen != null && chosen < online) {
            tvLimitWarning.visibility = View.VISIBLE
            tvLimitWarning.text = "تحذير: الحد المختار ($chosen) أقل من عدد الأجهزة المتصلة حاليًا ($online). قد ينقطع اتصال بعض الأجهزة أو تُمنع من العودة."
        } else {
            tvLimitWarning.visibility = View.GONE
        }
    }

    private fun confirmAndApplyLimit() {
        val enabled = swLimitEnabled.isChecked
        val max = etLimitMax.text.toString().toIntOrNull()
        if (max == null || max !in clientLimit.supportedMin..clientLimit.supportedMax) {
            showBanner("أدخل رقمًا صحيحًا بين ${clientLimit.supportedMin} و${clientLimit.supportedMax}.", isError = true)
            return
        }

        val online = connectedDevices.count { it.isOnline && !it.isBlocked }
        val extraWarning = if (enabled && max < online) {
            "\n\nتحذير: الحد الجديد ($max) أقل من عدد المتصلين حاليًا ($online)!"
        } else {
            ""
        }

        val summary = if (enabled) {
            "سيتم تفعيل حد عدد الأجهزة على $max جهازًا كحد أقصى.$extraWarning"
        } else {
            "سيتم إيقاف حد عدد الأجهزة."
        }

        AlertDialog.Builder(this)
            .setTitle("تأكيد تعديل حد عدد الأجهزة")
            .setMessage("$summary\n\nسيتم أخذ نسخة احتياطية من المودم أولًا، ثم تنفيذ التعديل، ثم إعادة قراءة الإعداد للتحقق.")
            .setPositiveButton("تأكيد وتطبيق") { _, _ ->
                executeApplyLimit(ClientLimitConfig(enabled = enabled, maxClients = max))
            }
            .setNegativeButton("إلغاء", null)
            .show()
    }

    private fun executeApplyLimit(config: ClientLimitConfig) {
        val model = routerInfo?.model ?: activeAdapter.displayNameArabic
        setLoading(true, "جارٍ أخذ نسخة احتياطية ثم تطبيق حد العدد والتحقق...")
        worker.execute {
            val outcome = safeExecutor.applyClientLimit(activeAdapter, model, config)
            val updated = activeAdapter.getClientLimit().getOrNull()
            runOnUiThread {
                setLoading(false)
                if (updated != null) clientLimit = updated
                when (outcome) {
                    is AdapterResult.Failure -> showBanner(outcome.error.messageArabic, isError = true)
                    is AdapterResult.Success -> {
                        val v = outcome.data
                        showBanner(v.messageArabic, isError = !(v.applied && v.verified))
                    }
                }
                renderHome()
                renderLimit()
                renderBackupsList()
            }
        }
    }

    private fun renderSecurity() {
        val audit = securityAudit
        if (audit == null) {
            tvSecurityWarnings.text = "لم تُقرأ حالة خدمات الأمان بعد."
            return
        }
        fun flagText(label: String, value: Boolean?): String = when (value) {
            true -> "⚠️ $label: مفعّل — يُنصح بتعطيله إن لم تكن تحتاجه."
            false -> "✓ $label: معطّل."
            null -> "• $label: غير معروف (تعذّر قراءة صفحته من المودم)."
        }

        val pwdLine = if (audit.usingDefaultPassword) {
            "⚠️ كلمة مرور الإدارة: تبدو افتراضية أو ضعيفة — غيّرها فورًا من صفحة المودم."
        } else {
            "✓ كلمة مرور الإدارة: ليست من الكلمات الافتراضية الشائعة."
        }

        tvSecurityWarnings.text = listOf(
            pwdLine,
            flagText("Telnet", audit.telnetEnabled),
            flagText("SNMP", audit.snmpEnabled),
            flagText("UPnP", audit.upnpEnabled),
            flagText("الإدارة عن بُعد (Remote Web)", audit.remoteWebEnabled)
        ).joinToString("\n")
    }

    private fun createBackupNow() {
        val model = routerInfo?.model ?: activeAdapter.displayNameArabic
        setLoading(true, "جارٍ إنشاء وحفظ نسخة احتياطية محليًا...")
        worker.execute {
            val result = safeExecutor.createManualBackup(activeAdapter, model, "نسخة احتياطية يدوية")
            runOnUiThread {
                setLoading(false)
                when (result) {
                    is AdapterResult.Failure -> showBanner(result.error.messageArabic, isError = true)
                    is AdapterResult.Success -> {
                        val rec = result.data
                        val kb = String.format(Locale.US, "%.1f", rec.sizeBytes / 1024.0)
                        showBanner("تم حفظ نسخة احتياطية جديدة على الجوال ($kb ك.ب • بصمة ${rec.sha256Short}).", isError = false)
                        renderBackupsList()
                    }
                }
            }
        }
    }

    private fun renderBackupsList() {
        backupsContainer.removeAllViews()
        val records = backupStore.list()
        if (records.isEmpty()) {
            val empty = TextView(this).apply {
                text = "لا توجد نسخ احتياطية محفوظة بعد. سيُنشئ التطبيق واحدة تلقائيًا قبل أي تعديل."
                setTextColor(getColor(R.color.text_muted))
                setPadding(4, 16, 4, 16)
            }
            backupsContainer.addView(empty)
            return
        }

        val fmt = SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US)
        val inflater = LayoutInflater.from(this)
        for (rec in records) {
            val card = inflater.inflate(R.layout.item_backup, backupsContainer, false)
            card.findViewById<TextView>(R.id.tv_backup_reason).text = rec.reason
            val kb = String.format(Locale.US, "%.1f", rec.sizeBytes / 1024.0)
            card.findViewById<TextView>(R.id.tv_backup_meta).text =
                "${fmt.format(Date(rec.createdAtEpochMs))} • ${kb} ك.ب • بصمة: ${rec.sha256Short}"

            card.findViewById<Button>(R.id.btn_backup_restore).setOnClickListener {
                confirmRestore(rec)
            }
            card.findViewById<Button>(R.id.btn_backup_delete).setOnClickListener {
                AlertDialog.Builder(this)
                    .setTitle("حذف النسخة الاحتياطية")
                    .setMessage("هل تريد حذف النسخة «${rec.reason}» من جوالك؟")
                    .setPositiveButton("حذف") { _, _ ->
                        backupStore.delete(rec.id)
                        renderBackupsList()
                    }
                    .setNegativeButton("إلغاء", null)
                    .show()
            }
            backupsContainer.addView(card)
        }
    }

    private fun confirmRestore(record: BackupRecord) {
        AlertDialog.Builder(this)
            .setTitle("تأكيد استعادة النسخة الاحتياطية")
            .setMessage("سيتم استعادة إعدادات المودم من نسخة «${record.reason}» (بصمة ${record.sha256Short}).\n\nالأثر: قد يعيد المودم التشغيل وتنقطع الشبكة لدقيقة.\n\nالأمان: سيأخذ التطبيق لقطة أمان حالية أولًا قبل الاستعادة.")
            .setPositiveButton("نعم، استعد") { _, _ ->
                val model = routerInfo?.model ?: activeAdapter.displayNameArabic
                setLoading(true, "جارٍ حفظ لقطة أمان ثم استعادة النسخة الاحتياطية...")
                worker.execute {
                    val outcome = safeExecutor.restoreBackupWithSafetySnapshot(activeAdapter, model, record.id)
                    runOnUiThread {
                        setLoading(false)
                        when (outcome) {
                            is AdapterResult.Failure -> showBanner(outcome.error.messageArabic, isError = true)
                            is AdapterResult.Success -> {
                                val v = outcome.data
                                showBanner(v.messageArabic, isError = !v.applied)
                            }
                        }
                        renderBackupsList()
                    }
                }
            }
            .setNegativeButton("إلغاء", null)
            .show()
    }

    private fun showScreen(target: Screen) {
        activeScreen = target
        screenConnect.visibility = if (target == Screen.CONNECT) View.VISIBLE else View.GONE
        screenHome.visibility = if (target == Screen.HOME) View.VISIBLE else View.GONE
        screenDevices.visibility = if (target == Screen.DEVICES) View.VISIBLE else View.GONE
        screenLimit.visibility = if (target == Screen.LIMIT) View.VISIBLE else View.GONE
        screenSecurity.visibility = if (target == Screen.SECURITY) View.VISIBLE else View.GONE

        val connected = target != Screen.CONNECT
        bottomNav.visibility = if (connected) View.VISIBLE else View.GONE
        btnLogout.visibility = if (connected) View.VISIBLE else View.GONE

        tvHeaderTitle.text = when (target) {
            Screen.CONNECT -> getString(R.string.app_name)
            Screen.HOME -> "الرئيسية"
            Screen.DEVICES -> "الأجهزة المتصلة"
            Screen.LIMIT -> "حد عدد الأجهزة"
            Screen.SECURITY -> "الأمان والنسخ"
        }
        tvHeaderSubtitle.text = if (connected) {
            routerInfo?.let { "${it.model} • ${it.gatewayIp}" } ?: activeAdapter.displayNameArabic
        } else {
            getString(R.string.app_subtitle)
        }

        val activeColor = getColor(R.color.primary)
        val idleColor = getColor(R.color.text_secondary)
        navHome.setTextColor(if (target == Screen.HOME) activeColor else idleColor)
        navDevices.setTextColor(if (target == Screen.DEVICES) activeColor else idleColor)
        navLimit.setTextColor(if (target == Screen.LIMIT) activeColor else idleColor)
        navSecurity.setTextColor(if (target == Screen.SECURITY) activeColor else idleColor)
    }

    private fun showConnectError(message: String) {
        tvConnectError.text = message
        tvConnectError.visibility = View.VISIBLE
    }

    private fun showBanner(message: String, isError: Boolean) {
        tvGlobalBanner.text = message
        tvGlobalBanner.setBackgroundResource(if (isError) R.drawable.bg_banner_danger else R.drawable.bg_banner_ok)
        tvGlobalBanner.setTextColor(getColor(if (isError) R.color.danger_text else R.color.ok_text))
        tvGlobalBanner.visibility = View.VISIBLE
    }

    private fun hideBanner() {
        tvGlobalBanner.visibility = View.GONE
    }

    private fun setLoading(loading: Boolean, text: String = "جارٍ التحميل...") {
        loadingBar.visibility = if (loading) View.VISIBLE else View.GONE
        tvLoadingText.text = text
        btnConnect.isEnabled = !loading
    }
}
