package com.routermanager.app

import android.app.Activity
import android.app.AlertDialog
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.res.ColorStateList
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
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
import com.routermanager.app.storage.LocalEventLog
import com.routermanager.app.ui.UiTheme
import com.routermanager.core.adapters.dsl124.DLinkDsl124Adapter
import com.routermanager.core.api.ContentBlockingCatalog
import com.routermanager.core.api.RouterAdapter
import com.routermanager.core.api.RouterAdapterRegistry
import com.routermanager.core.api.SafeChangeExecutor
import com.routermanager.core.api.applyAdminPasswordChange
import com.routermanager.core.api.applyContentBlockRule
import com.routermanager.core.api.applyDeviceSchedule
import com.routermanager.core.api.applyDhcpConfig
import com.routermanager.core.api.applyLanDnsFilter
import com.routermanager.core.api.applyQosConfig
import com.routermanager.core.api.applySecurityServices
import com.routermanager.core.api.applyStaticLease
import com.routermanager.core.api.applyWifiSettings
import com.routermanager.core.api.rebootRouterSafely
import com.routermanager.core.api.removeContentBlockRule
import com.routermanager.core.api.removeDeviceSchedule
import com.routermanager.core.api.removeStaticLease
import com.routermanager.core.model.AdapterResult
import com.routermanager.core.model.AdminPasswordChange
import com.routermanager.core.model.BackupRecord
import com.routermanager.core.model.ClientLimitConfig
import com.routermanager.core.model.ConnectedDevice
import com.routermanager.core.model.ConnectionType
import com.routermanager.core.model.ContentBlockRule
import com.routermanager.core.model.DeviceRole
import com.routermanager.core.model.DeviceSchedule
import com.routermanager.core.model.DhcpConfig
import com.routermanager.core.model.LanDnsConfig
import com.routermanager.core.model.QosConfig
import com.routermanager.core.model.QosPriority
import com.routermanager.core.model.QosRule
import com.routermanager.core.model.RouterCredentials
import com.routermanager.core.model.RouterError
import com.routermanager.core.model.RouterInfo
import com.routermanager.core.model.SecurityAudit
import com.routermanager.core.model.SecurityServicesConfig
import com.routermanager.core.model.StaticDhcpLease
import com.routermanager.core.model.VerifiedChangeResult
import com.routermanager.core.model.WifiSettings
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.UUID
import java.util.concurrent.Executors

/**
 * Single-activity RTL Arabic UI coordinating Phase 1 & Phase 2:
 * Connect, Home (live + alerts), Devices (roles + limit), Network (Wi-Fi/DHCP/Static/QoS/Schedules/Reboot),
 * Blocking (categories + custom + schedules + LAN DNS + VPN disclosure), and Security (ACL/Firewall/AdminPass/Backups/EventLog).
 *
 * Talks strictly to RouterAdapter & SafeChangeExecutor — never directly to DSL-124 HTTP details.
 */
class MainActivity : Activity() {

    private enum class Screen { CONNECT, HOME, DEVICES, NETWORK, BLOCKING, SECURITY, DIAGNOSTICS }
    private enum class DeviceFilter { ALL, GUESTS, BLOCKED }

    private val worker = Executors.newSingleThreadExecutor()
    private val mainHandler = Handler(Looper.getMainLooper())
    private val adapterRegistry = RouterAdapterRegistry(adapters = listOf(DLinkDsl124Adapter()))
    private var activeAdapter: RouterAdapter = adapterRegistry.all().first()

    private lateinit var vault: KeystoreCredentialVault
    private lateinit var backupStore: FileBackupStore
    private lateinit var eventLog: LocalEventLog
    private lateinit var safeExecutor: SafeChangeExecutor

    // Cached state
    private var isDarkMode = false
    private var autoRefreshEnabled = true
    private var isBusy = false
    private var activeScreen: Screen = Screen.CONNECT
    private var previousScreen: Screen = Screen.HOME
    private var lastBackupSummary: String = "لم يُجرَ بعد"
    private var deviceFilter: DeviceFilter = DeviceFilter.ALL
    private var blockTargetMac: String = ContentBlockingCatalog.TARGET_ALL_NETWORK
    private var blockTargetLabel: String = "الشبكة كلها (ALL)"

    private var routerInfo: RouterInfo? = null
    private var connectedDevices: List<ConnectedDevice> = emptyList()
    private var newlyDetectedDevice: ConnectedDevice? = null
    private var clientLimit: ClientLimitConfig = ClientLimitConfig(enabled = false, maxClients = 16)
    private var wifiSettings: WifiSettings? = null
    private var securityAudit: SecurityAudit? = null
    private var securityServices: SecurityServicesConfig? = null
    private var dhcpConfig: DhcpConfig? = null
    private var staticLeases: List<StaticDhcpLease> = emptyList()
    private var schedules: List<DeviceSchedule> = emptyList()
    private var qosConfig: QosConfig = QosConfig(enabled = false)
    private var blockRules: List<ContentBlockRule> = emptyList()
    private var lastBlockingError: String? = null
    private var lastBannerTone: UiTheme.Tone = UiTheme.Tone.OK
    private var lastBannerMessage: String = ""
    private var lanDnsConfig: LanDnsConfig? = null

    private val autoRefreshTask = object : Runnable {
        override fun run() {
            if (!isBusy && activeScreen != Screen.CONNECT && activeScreen != Screen.DIAGNOSTICS &&
                autoRefreshEnabled && routerInfo != null
            ) {
                refreshLiveStatusSilently()
            }
            mainHandler.postDelayed(this, AUTO_REFRESH_INTERVAL_MS)
        }
    }

    // Shared chrome
    private lateinit var rootContainer: View
    private lateinit var tvHeaderTitle: TextView
    private lateinit var tvHeaderSubtitle: TextView
    private lateinit var tvLiveIndicator: TextView
    private lateinit var btnDarkToggle: TextView
    private lateinit var btnLogout: TextView
    private lateinit var bannerContainer: LinearLayout
    private lateinit var tvGlobalBanner: TextView
    private lateinit var btnBannerDetails: TextView
    private lateinit var btnBannerClose: TextView
    private lateinit var bottomNav: LinearLayout
    private lateinit var loadingBar: LinearLayout
    private lateinit var tvLoadingText: TextView

    private lateinit var navHome: TextView
    private lateinit var navDevices: TextView
    private lateinit var navNetwork: TextView
    private lateinit var navBlocking: TextView
    private lateinit var navSecurity: TextView

    // Screens
    private lateinit var screenConnect: View
    private lateinit var screenHome: View
    private lateinit var screenDevices: View
    private lateinit var screenNetwork: View
    private lateinit var screenBlocking: View
    private lateinit var screenSecurity: View
    private lateinit var screenDiagnostics: View

    // Connect widgets
    private lateinit var tvDiscoveryStatus: TextView
    private lateinit var etGatewayIp: EditText
    private lateinit var etUsername: EditText
    private lateinit var etPassword: EditText
    private lateinit var cbRemember: CheckBox
    private lateinit var tvConnectError: TextView
    private lateinit var btnConnect: Button

    // Home widgets
    private lateinit var cardNewDeviceAlert: View
    private lateinit var tvNewDeviceAlert: TextView
    private lateinit var btnNewDeviceBlock: Button
    private lateinit var tvHomeModel: TextView
    private lateinit var tvHomeDetails: TextView
    private lateinit var swAutoRefresh: Switch
    private lateinit var tvHomeConnectedCount: TextView
    private lateinit var tvHomeBlockedCount: TextView
    private lateinit var tvHomeLimitSummary: TextView
    private lateinit var tvHomeRecentEvents: TextView
    private lateinit var tvHomeCapabilities: TextView

    // Devices & Client Limit widgets
    private lateinit var tvDevicesHeader: TextView
    private lateinit var devicesContainer: LinearLayout
    private lateinit var limitControlsContainer: View
    private lateinit var tvLimitUnsupported: View
    private lateinit var swLimitEnabled: Switch
    private lateinit var etLimitMax: EditText
    private lateinit var tvLimitWarning: TextView

    // Network widgets
    private lateinit var wifiControls: View
    private lateinit var tvWifiUnsupported: View
    private lateinit var swWifiEnabled: Switch
    private lateinit var etWifiSsid: EditText
    private lateinit var etWifiPassword: EditText
    private lateinit var etWifiChannel: EditText
    private lateinit var cbWifiHidden: CheckBox
    private lateinit var dhcpControls: View
    private lateinit var tvDhcpUnsupported: View
    private lateinit var swDhcpEnabled: Switch
    private lateinit var etDhcpStart: EditText
    private lateinit var etDhcpEnd: EditText
    private lateinit var etDhcpLease: EditText
    private lateinit var staticLeasesSection: View
    private lateinit var staticLeasesContainer: LinearLayout
    private lateinit var qosControls: View
    private lateinit var tvQosUnsupported: View
    private lateinit var swQosEnabled: Switch
    private lateinit var qosRulesContainer: LinearLayout
    private lateinit var schedulesControls: View
    private lateinit var tvSchedulesUnsupported: View
    private lateinit var schedulesContainer: LinearLayout
    private lateinit var rebootControls: View
    private lateinit var tvRebootUnsupported: View

    // Blocking widgets
    private lateinit var cardBlockingUnsupported: View
    private lateinit var cardBlockBuilder: View
    private lateinit var cardBlockRules: View
    private lateinit var btnBlockPickTarget: Button
    private lateinit var cbCatShortVideo: CheckBox
    private lateinit var cbCatSocial: CheckBox
    private lateinit var cbCatGames: CheckBox
    private lateinit var cbCatAdult: CheckBox
    private lateinit var etBlockCustomDomains: EditText
    private lateinit var etBlockStart: EditText
    private lateinit var etBlockEnd: EditText
    private lateinit var blockingRulesContainer: LinearLayout
    private lateinit var tvLanDnsStatus: TextView
    private lateinit var lanDnsControls: View

    // Security widgets
    private lateinit var secServicesControls: View
    private lateinit var groupSecAcl: View
    private lateinit var groupSecDos: View
    private lateinit var tvSecServicesUnsupported: View
    private lateinit var tvSecurityWarnings: TextView
    private lateinit var swSecTelnet: Switch
    private lateinit var swSecSnmp: Switch
    private lateinit var swSecUpnp: Switch
    private lateinit var swSecRemoteWeb: Switch
    private lateinit var swSecSpi: Switch
    private lateinit var swSecDos: Switch
    private lateinit var adminPassControls: View
    private lateinit var tvAdminPassUnsupported: View
    private lateinit var etAdminOldPass: EditText
    private lateinit var etAdminNewPass: EditText
    private lateinit var backupsContainer: LinearLayout
    private lateinit var tvEventLogFull: TextView
    private lateinit var tvDiagReport: TextView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        vault = KeystoreCredentialVault(this)
        backupStore = FileBackupStore(this)
        eventLog = LocalEventLog(this)
        safeExecutor = SafeChangeExecutor(backupStore)

        isDarkMode = vault.isDarkMode()
        autoRefreshEnabled = vault.isAutoRefresh()

        bindViews()
        wireListeners()
        applyTheme()
        restoreSavedCredentials()
        runAutoDiscovery()
        renderStaticBlockingInfo()
        renderBackupsList()
        renderEventLog()
        showScreen(Screen.CONNECT)
    }

    override fun onResume() {
        super.onResume()
        mainHandler.removeCallbacks(autoRefreshTask)
        mainHandler.postDelayed(autoRefreshTask, AUTO_REFRESH_INTERVAL_MS)
    }

    override fun onPause() {
        super.onPause()
        mainHandler.removeCallbacks(autoRefreshTask)
    }

    override fun onDestroy() {
        super.onDestroy()
        mainHandler.removeCallbacks(autoRefreshTask)
        worker.shutdownNow()
    }

    private fun bindViews() {
        rootContainer = findViewById(R.id.root_container)
        tvHeaderTitle = findViewById(R.id.tv_header_title)
        tvHeaderSubtitle = findViewById(R.id.tv_header_subtitle)
        tvLiveIndicator = findViewById(R.id.tv_live_indicator)
        btnDarkToggle = findViewById(R.id.btn_dark_toggle)
        btnLogout = findViewById(R.id.btn_header_logout)
        bannerContainer = findViewById(R.id.banner_container)
        tvGlobalBanner = findViewById(R.id.tv_global_banner)
        btnBannerDetails = findViewById(R.id.btn_banner_details)
        btnBannerClose = findViewById(R.id.btn_banner_close)
        bottomNav = findViewById(R.id.bottom_nav)
        loadingBar = findViewById(R.id.loading_bar)
        tvLoadingText = findViewById(R.id.tv_loading_text)

        navHome = findViewById(R.id.nav_home)
        navDevices = findViewById(R.id.nav_devices)
        navNetwork = findViewById(R.id.nav_network)
        navBlocking = findViewById(R.id.nav_blocking)
        navSecurity = findViewById(R.id.nav_security)

        screenConnect = findViewById(R.id.screen_connect)
        screenHome = findViewById(R.id.screen_home)
        screenDevices = findViewById(R.id.screen_devices)
        screenNetwork = findViewById(R.id.screen_network)
        screenBlocking = findViewById(R.id.screen_blocking)
        screenSecurity = findViewById(R.id.screen_security)
        screenDiagnostics = findViewById(R.id.screen_diagnostics)

        tvDiscoveryStatus = findViewById(R.id.tv_discovery_status)
        etGatewayIp = findViewById(R.id.et_gateway_ip)
        etUsername = findViewById(R.id.et_username)
        etPassword = findViewById(R.id.et_password)
        cbRemember = findViewById(R.id.cb_remember_password)
        tvConnectError = findViewById(R.id.tv_connect_error)
        btnConnect = findViewById(R.id.btn_connect)

        cardNewDeviceAlert = findViewById(R.id.card_new_device_alert)
        tvNewDeviceAlert = findViewById(R.id.tv_new_device_alert)
        btnNewDeviceBlock = findViewById(R.id.btn_new_device_block)
        tvHomeModel = findViewById(R.id.tv_home_model)
        tvHomeDetails = findViewById(R.id.tv_home_details)
        swAutoRefresh = findViewById(R.id.sw_auto_refresh)
        swAutoRefresh.isChecked = autoRefreshEnabled
        tvHomeConnectedCount = findViewById(R.id.tv_home_connected_count)
        tvHomeBlockedCount = findViewById(R.id.tv_home_blocked_count)
        tvHomeLimitSummary = findViewById(R.id.tv_home_limit_summary)
        tvHomeRecentEvents = findViewById(R.id.tv_home_recent_events)
        tvHomeCapabilities = findViewById(R.id.tv_home_capabilities)

        tvDevicesHeader = findViewById(R.id.tv_devices_header)
        devicesContainer = findViewById(R.id.devices_list_container)
        limitControlsContainer = findViewById(R.id.limit_controls_container)
        tvLimitUnsupported = findViewById(R.id.tv_limit_unsupported)
        swLimitEnabled = findViewById(R.id.sw_limit_enabled)
        etLimitMax = findViewById(R.id.et_limit_max)
        tvLimitWarning = findViewById(R.id.tv_limit_warning)

        wifiControls = findViewById(R.id.wifi_controls)
        tvWifiUnsupported = findViewById(R.id.tv_wifi_unsupported)
        swWifiEnabled = findViewById(R.id.sw_wifi_enabled)
        etWifiSsid = findViewById(R.id.et_wifi_ssid)
        etWifiPassword = findViewById(R.id.et_wifi_password)
        etWifiChannel = findViewById(R.id.et_wifi_channel)
        cbWifiHidden = findViewById(R.id.cb_wifi_hidden)
        dhcpControls = findViewById(R.id.dhcp_controls)
        tvDhcpUnsupported = findViewById(R.id.tv_dhcp_unsupported)
        swDhcpEnabled = findViewById(R.id.sw_dhcp_enabled)
        etDhcpStart = findViewById(R.id.et_dhcp_start)
        etDhcpEnd = findViewById(R.id.et_dhcp_end)
        etDhcpLease = findViewById(R.id.et_dhcp_lease)
        staticLeasesSection = findViewById(R.id.static_leases_section)
        staticLeasesContainer = findViewById(R.id.static_leases_container)
        qosControls = findViewById(R.id.qos_controls)
        tvQosUnsupported = findViewById(R.id.tv_qos_unsupported)
        swQosEnabled = findViewById(R.id.sw_qos_enabled)
        qosRulesContainer = findViewById(R.id.qos_rules_container)
        schedulesControls = findViewById(R.id.schedules_controls)
        tvSchedulesUnsupported = findViewById(R.id.tv_schedules_unsupported)
        schedulesContainer = findViewById(R.id.schedules_container)
        rebootControls = findViewById(R.id.reboot_controls)
        tvRebootUnsupported = findViewById(R.id.tv_reboot_unsupported)

        cardBlockingUnsupported = findViewById(R.id.card_blocking_unsupported)
        cardBlockBuilder = findViewById(R.id.card_block_builder)
        cardBlockRules = findViewById(R.id.card_block_rules)
        btnBlockPickTarget = findViewById(R.id.btn_block_pick_target)
        cbCatShortVideo = findViewById(R.id.cb_cat_short_video)
        cbCatSocial = findViewById(R.id.cb_cat_social)
        cbCatGames = findViewById(R.id.cb_cat_games)
        cbCatAdult = findViewById(R.id.cb_cat_adult)
        etBlockCustomDomains = findViewById(R.id.et_block_custom_domains)
        etBlockStart = findViewById(R.id.et_block_start)
        etBlockEnd = findViewById(R.id.et_block_end)
        blockingRulesContainer = findViewById(R.id.blocking_rules_container)
        tvLanDnsStatus = findViewById(R.id.tv_lan_dns_status)
        lanDnsControls = findViewById(R.id.lan_dns_controls)

        secServicesControls = findViewById(R.id.sec_services_controls)
        groupSecAcl = findViewById(R.id.group_sec_acl)
        groupSecDos = findViewById(R.id.group_sec_dos)
        tvSecServicesUnsupported = findViewById(R.id.tv_sec_services_unsupported)
        tvSecurityWarnings = findViewById(R.id.tv_security_warnings)
        swSecTelnet = findViewById(R.id.sw_sec_telnet)
        swSecSnmp = findViewById(R.id.sw_sec_snmp)
        swSecUpnp = findViewById(R.id.sw_sec_upnp)
        swSecRemoteWeb = findViewById(R.id.sw_sec_remote_web)
        swSecSpi = findViewById(R.id.sw_sec_spi)
        swSecDos = findViewById(R.id.sw_sec_dos)
        adminPassControls = findViewById(R.id.admin_pass_controls)
        tvAdminPassUnsupported = findViewById(R.id.tv_admin_pass_unsupported)
        etAdminOldPass = findViewById(R.id.et_admin_old_pass)
        etAdminNewPass = findViewById(R.id.et_admin_new_pass)
        backupsContainer = findViewById(R.id.backups_list_container)
        tvEventLogFull = findViewById(R.id.tv_event_log_full)
        tvDiagReport = findViewById(R.id.tv_diag_report)
    }

    private fun wireListeners() {
        btnDarkToggle.setOnClickListener {
            isDarkMode = !isDarkMode
            vault.setDarkMode(isDarkMode)
            applyTheme()
        }
        btnBannerClose.setOnClickListener { hideBanner() }
        btnBannerDetails.setOnClickListener { openDiagnostics() }
        findViewById<Button>(R.id.btn_discover).setOnClickListener { runAutoDiscovery() }
        btnConnect.setOnClickListener { attemptLogin() }
        btnLogout.setOnClickListener { disconnect() }

        navHome.setOnClickListener { showScreen(Screen.HOME) }
        navDevices.setOnClickListener { showScreen(Screen.DEVICES); renderDevices() }
        navNetwork.setOnClickListener { showScreen(Screen.NETWORK); refreshNetworkSection() }
        navBlocking.setOnClickListener { showScreen(Screen.BLOCKING); refreshBlockingSection() }
        navSecurity.setOnClickListener { showScreen(Screen.SECURITY); refreshSecuritySection() }

        // Home
        swAutoRefresh.setOnCheckedChangeListener { _, checked ->
            autoRefreshEnabled = checked
            vault.setAutoRefresh(checked)
            tvLiveIndicator.text = if (checked) "● مباشر" else "○ متوقف"
        }
        findViewById<Button>(R.id.btn_home_refresh).setOnClickListener { refreshAllData() }
        findViewById<Button>(R.id.btn_shortcut_devices).setOnClickListener { showScreen(Screen.DEVICES); renderDevices() }
        findViewById<Button>(R.id.btn_shortcut_network).setOnClickListener { showScreen(Screen.NETWORK); refreshNetworkSection() }
        findViewById<Button>(R.id.btn_shortcut_blocking).setOnClickListener { showScreen(Screen.BLOCKING); refreshBlockingSection() }
        findViewById<Button>(R.id.btn_shortcut_backup).setOnClickListener { showScreen(Screen.SECURITY); refreshSecuritySection() }

        btnNewDeviceBlock.setOnClickListener {
            val d = newlyDetectedDevice ?: return@setOnClickListener
            confirmAndToggleBlock(d, d.displayName(vault.loadAlias(d.mac)), blocked = true)
        }
        findViewById<Button>(R.id.btn_new_device_allow).setOnClickListener {
            val d = newlyDetectedDevice ?: return@setOnClickListener
            vault.addKnownMac(d.mac)
            newlyDetectedDevice = null
            cardNewDeviceAlert.visibility = View.GONE
            logEvent("أجهزة", "تم اعتماد الجهاز الجديد كمعروف: ${d.mac}")
        }

        // Devices filters + limit
        findViewById<Button>(R.id.btn_devices_refresh).setOnClickListener { refreshAllData() }
        findViewById<TextView>(R.id.chip_filter_all).setOnClickListener { deviceFilter = DeviceFilter.ALL; renderDevices() }
        findViewById<TextView>(R.id.chip_filter_guests).setOnClickListener { deviceFilter = DeviceFilter.GUESTS; renderDevices() }
        findViewById<TextView>(R.id.chip_filter_blocked).setOnClickListener { deviceFilter = DeviceFilter.BLOCKED; renderDevices() }

        findViewById<Button>(R.id.btn_limit_minus).setOnClickListener {
            val current = etLimitMax.text.toString().toIntOrNull() ?: clientLimit.maxClients
            etLimitMax.setText((current - 1).coerceAtLeast(1).toString())
            updateLimitWarningBanner()
        }
        findViewById<Button>(R.id.btn_limit_plus).setOnClickListener {
            val current = etLimitMax.text.toString().toIntOrNull() ?: clientLimit.maxClients
            etLimitMax.setText((current + 1).coerceAtMost(32).toString())
            updateLimitWarningBanner()
        }
        swLimitEnabled.setOnCheckedChangeListener { _, _ -> updateLimitWarningBanner() }
        etLimitMax.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {}
            override fun afterTextChanged(s: Editable?) { updateLimitWarningBanner() }
        })
        findViewById<Button>(R.id.btn_limit_apply).setOnClickListener { confirmAndApplyLimit() }

        // Network
        findViewById<Button>(R.id.btn_wifi_apply).setOnClickListener { confirmAndApplyWifi() }
        findViewById<Button>(R.id.btn_dhcp_apply).setOnClickListener { confirmAndApplyDhcp() }
        findViewById<Button>(R.id.btn_add_static_lease).setOnClickListener { promptAddStaticLease(null) }
        findViewById<Button>(R.id.btn_qos_add_rule).setOnClickListener { promptAddQosRule(null) }
        findViewById<Button>(R.id.btn_qos_apply).setOnClickListener { confirmAndApplyQos() }
        findViewById<Button>(R.id.btn_add_schedule).setOnClickListener { promptAddSchedule(null) }
        findViewById<Button>(R.id.btn_reboot_modem).setOnClickListener { confirmReboot() }

        // Blocking
        btnBlockPickTarget.setOnClickListener { pickBlockTarget() }
        findViewById<Button>(R.id.btn_block_apply).setOnClickListener { confirmAndApplyBlockRule() }
        findViewById<Button>(R.id.btn_dns_pick_preset).setOnClickListener { pickLanDnsPreset() }
        findViewById<Button>(R.id.btn_dns_disable).setOnClickListener { confirmApplyLanDns(LanDnsConfig(false, "", "", "custom"), "إيقاف مرشّح DNS المخصص") }

        // Security
        findViewById<Button>(R.id.btn_sec_apply).setOnClickListener { confirmAndApplySecurityServices() }
        findViewById<Button>(R.id.btn_admin_pass_apply).setOnClickListener { confirmAndChangeAdminPassword() }
        findViewById<Button>(R.id.btn_backup_now).setOnClickListener { createBackupNow() }
        findViewById<Button>(R.id.btn_clear_events).setOnClickListener {
            eventLog.clear()
            renderEventLog()
        }
        findViewById<Button>(R.id.btn_open_diagnostics).setOnClickListener { openDiagnostics() }
        findViewById<Button>(R.id.btn_diag_copy).setOnClickListener { copyDiagnosticsReport() }
        findViewById<Button>(R.id.btn_diag_discover_blocking).setOnClickListener { runBlockingDiscoveryDiagnostic() }
        findViewById<Button>(R.id.btn_diag_test_backup).setOnClickListener { runBackupDiagnosticOnly() }
        findViewById<Button>(R.id.btn_diag_clear).setOnClickListener {
            activeAdapter.diagnosticsLog()?.clear()
            renderDiagnostics()
        }
        findViewById<Button>(R.id.btn_diag_back).setOnClickListener {
            showScreen(previousScreen)
        }
    }

    private fun applyTheme() {
        val p = UiTheme.palette(isDarkMode)
        btnDarkToggle.text = if (isDarkMode) "☀️" else "🌙"
        @Suppress("DEPRECATION")
        window.statusBarColor = p.headerBg
        @Suppress("DEPRECATION")
        window.navigationBarColor = p.navBg
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            window.insetsController?.setSystemBarsAppearance(
                if (isDarkMode) 0 else android.view.WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS,
                android.view.WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS
            )
        } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            @Suppress("DEPRECATION")
            val flags = window.decorView.systemUiVisibility
            @Suppress("DEPRECATION")
            window.decorView.systemUiVisibility = if (isDarkMode) {
                flags and View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR.inv()
            } else {
                flags or View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR
            }
        }
        UiTheme.applyRecursively(rootContainer, isDarkMode)
        UiTheme.applyBannerContainerStyle(bannerContainer, tvGlobalBanner, btnBannerDetails, btnBannerClose, lastBannerTone, isDarkMode)
        updateFilterChipStyles()
        renderDevices()
        renderNetwork()
        renderBlocking()
        renderSecurity()
        renderBackupsList()
        updateNavColors()
    }

    private fun logEvent(category: String, message: String, isWarning: Boolean = false) {
        eventLog.record(category, message, isWarning)
        renderEventLog()
    }

    private fun renderStaticBlockingInfo() {
        renderBlocking()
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
        if (!discovery.gatewayIp.isNullOrBlank()) etGatewayIp.setText(discovery.gatewayIp)
    }

    private fun attemptLogin() {
        val gateway = etGatewayIp.text.toString().trim()
        val username = etUsername.text.toString().trim()
        val password = etPassword.text.toString()

        tvConnectError.visibility = View.GONE
        hideBanner()
        if (gateway.isEmpty()) return showConnectError("أدخل عنوان المودم أولًا (مثال: 192.168.1.1).")
        if (username.isEmpty()) return showConnectError("أدخل اسم المستخدم للمودم.")
        val discovery = LanGatewayDiscovery.discover(this)
        if (!discovery.onWifi) return showConnectError(discovery.statusMessageArabic)

        setLoading(true, "جارٍ الاتصال بالمودم والتحقق من الدخول...")
        worker.execute {
            val chosen = adapterRegistry.detectAdapter(gateway) ?: adapterRegistry.all().first()
            val creds = RouterCredentials(gateway, username, password)
            val loginRes = chosen.login(creds)
            runOnUiThread {
                setLoading(false)
                when (loginRes) {
                    is AdapterResult.Failure -> {
                        logEvent("دخول", "فشل الاتصال: ${loginRes.error.messageArabic}", isWarning = true)
                        showConnectError(loginRes.error.messageArabic)
                    }
                    is AdapterResult.Success -> {
                        activeAdapter = chosen
                        routerInfo = loginRes.data
                        if (cbRemember.isChecked) vault.save(creds) else vault.clear()
                        logEvent("دخول", "تم الدخول بنجاح إلى ${loginRes.data.model} ($gateway)")
                        renderStaticBlockingInfo()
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
                logEvent("دخول", "تم تسجيل الخروج من المودم")
                routerInfo = null
                connectedDevices = emptyList()
                newlyDetectedDevice = null
                cardNewDeviceAlert.visibility = View.GONE
                hideBanner()
                showScreen(Screen.CONNECT)
            }
        }
    }

    private fun refreshLiveStatusSilently() {
        worker.execute {
            val infoRes = activeAdapter.getRouterInfo()
            val devRes = activeAdapter.getConnectedDevices()
            runOnUiThread {
                if (infoRes is AdapterResult.Success) routerInfo = infoRes.data
                if (devRes is AdapterResult.Success) {
                    handleDevicesUpdated(devRes.data)
                }
                renderHome()
                if (activeScreen == Screen.DEVICES) renderDevices()
            }
        }
    }

    private fun refreshAllData() {
        setLoading(true, "جارٍ قراءة حالة المودم والأجهزة...")
        worker.execute {
            val caps = activeAdapter.capabilities
            val infoRes = activeAdapter.getRouterInfo()
            val devRes = activeAdapter.getConnectedDevices()
            val limitRes = if (caps.clientLimit) activeAdapter.getClientLimit() else null
            val auditRes = if (caps.securityAudit) activeAdapter.getSecurityAudit() else null
            runOnUiThread {
                setLoading(false)
                if (infoRes is AdapterResult.Success) routerInfo = infoRes.data
                if (devRes is AdapterResult.Success) handleDevicesUpdated(devRes.data)
                if (limitRes is AdapterResult.Success) clientLimit = limitRes.data
                if (auditRes is AdapterResult.Success) securityAudit = auditRes.data

                val err = infoRes.errorOrNull()
                if (err is RouterError.SessionExpired) {
                    showBanner(err.messageArabic, true)
                    showScreen(Screen.CONNECT)
                    return@runOnUiThread
                } else if (err != null) {
                    showBanner(err.messageArabic, true)
                }

                renderHome()
                renderDevices()
                renderBackupsList()
                renderEventLog()
            }
        }
    }

    private fun handleDevicesUpdated(list: List<ConnectedDevice>) {
        val known = vault.getKnownMacs()
        if (known.isEmpty() && list.isNotEmpty()) {
            // First scan seeds baseline silently so existing home devices don't spam alerts.
            vault.markAllKnown(list.map { it.mac })
            newlyDetectedDevice = null
        } else {
            val unknown = list.firstOrNull { it.isOnline && !it.isBlocked && !known.contains(it.mac.uppercase()) }
            if (unknown != null && unknown.mac != newlyDetectedDevice?.mac) {
                newlyDetectedDevice = unknown
                val label = unknown.displayName(vault.loadAlias(unknown.mac))
                tvNewDeviceAlert.text = "جهاز جديد اتصل بالشبكة: $label (${unknown.mac})"
                btnNewDeviceBlock.visibility = if (activeAdapter.capabilities.macBlockAllow) View.VISIBLE else View.GONE
                cardNewDeviceAlert.visibility = View.VISIBLE
                logEvent("تنبيه", "جهاز جديد: $label (${unknown.mac})", isWarning = true)
            } else if (unknown == null) {
                newlyDetectedDevice = null
                cardNewDeviceAlert.visibility = View.GONE
            }
        }
        connectedDevices = list
    }

    private fun refreshNetworkSection() {
        val caps = activeAdapter.capabilities
        if (!caps.wifiSettings && !caps.dhcpSettings && !caps.staticDhcpLeases && !caps.qosPriority && !caps.schedules) {
            renderNetwork()
            return
        }
        setLoading(true, "جارٍ قراءة إعدادات الشبكة المتاحة...")
        worker.execute {
            val w = if (caps.wifiSettings) activeAdapter.getWifiSettings() else null
            val d = if (caps.dhcpSettings) activeAdapter.getDhcpConfig() else null
            val l = if (caps.staticDhcpLeases) activeAdapter.getStaticDhcpLeases() else null
            val q = if (caps.qosPriority) activeAdapter.getQosConfig() else null
            val s = if (caps.schedules) activeAdapter.getDeviceSchedules() else null
            runOnUiThread {
                setLoading(false)
                if (w is AdapterResult.Success) wifiSettings = w.data
                if (d is AdapterResult.Success) dhcpConfig = d.data
                if (l is AdapterResult.Success) staticLeases = l.data
                if (q is AdapterResult.Success) qosConfig = q.data
                if (s is AdapterResult.Success) schedules = s.data
                renderNetwork()
            }
        }
    }

    private fun refreshBlockingSection() {
        val caps = activeAdapter.capabilities
        if (!caps.contentBlocking && !caps.lanDnsFilter) {
            renderBlocking()
            return
        }
        setLoading(true, "جارٍ قراءة إعدادات الحماية المتاحة...")
        worker.execute {
            val rules = if (caps.contentBlocking) activeAdapter.getContentBlockRules() else null
            val dns = if (caps.lanDnsFilter) activeAdapter.getLanDnsConfig() else null
            runOnUiThread {
                setLoading(false)
                when (rules) {
                    is AdapterResult.Success -> {
                        blockRules = rules.data
                        lastBlockingError = null
                    }
                    is AdapterResult.Failure -> {
                        lastBlockingError = rules.error.messageArabic
                    }
                    null -> lastBlockingError = null
                }
                if (dns is AdapterResult.Success) lanDnsConfig = dns.data
                renderBlocking()
            }
        }
    }

    private fun refreshSecuritySection() {
        val caps = activeAdapter.capabilities
        if (!caps.securityAudit && !caps.securityServicesControl && !caps.firewallControl) {
            renderSecurity()
            renderBackupsList()
            renderEventLog()
            return
        }
        setLoading(true, "جارٍ قراءة إعدادات الأمان المتاحة...")
        worker.execute {
            val audit = if (caps.securityAudit) activeAdapter.getSecurityAudit() else null
            val services = if (caps.securityServicesControl || caps.firewallControl) activeAdapter.getSecurityServices() else null
            runOnUiThread {
                setLoading(false)
                if (audit is AdapterResult.Success) securityAudit = audit.data
                if (services is AdapterResult.Success) securityServices = services.data
                renderSecurity()
                renderBackupsList()
                renderEventLog()
            }
        }
    }

    // --- Renderers ---
    private fun renderHome() {
        val info = routerInfo ?: return
        val caps = activeAdapter.capabilities
        tvHomeModel.text = "${info.model} (${info.firmwareVersion})"
        val lines = buildList {
            add("العنوان: ${info.gatewayIp}")
            if (info.ssid.isNotBlank()) add("الشبكة: ${info.ssid}  •  قناة ${info.wirelessChannel.ifBlank { "-" }}")
            if (info.wirelessEncryption.isNotBlank()) add("التشفير: ${info.wirelessEncryption}")
            if (info.dslStatus.isNotBlank()) add("DSL: ${info.dslStatus}  •  ${info.downstreamRate} / ${info.upstreamRate}")
            if (info.uptime.isNotBlank()) add("مدة التشغيل: ${info.uptime}")
        }
        tvHomeDetails.text = lines.joinToString("\n")

        tvHomeConnectedCount.text = connectedDevices.count { it.isOnline && !it.isBlocked }.toString()
        tvHomeBlockedCount.text = connectedDevices.count { it.isBlocked }.toString()
        tvHomeLimitSummary.text = when {
            !caps.clientLimit -> "—"
            clientLimit.enabled -> "${clientLimit.maxClients}"
            else -> "مفتوح"
        }

        val supported = buildList {
            if (caps.backupRestore) add("النسخ الاحتياطي")
            if (caps.connectedDevices) add("الأجهزة")
            if (caps.clientLimit) add("حد العدد")
            if (caps.macBlockAllow) add("منع MAC")
            if (caps.wifiSettings) add("الواي فاي")
            if (caps.dhcpSettings) add("DHCP")
            if (caps.contentBlocking) add("حظر المواقع")
            if (caps.lanDnsFilter) add("DNS العائلي")
            if (caps.reboot) add("إعادة التشغيل")
        }
        tvHomeCapabilities.text = if (supported.isNotEmpty()) {
            "المتاح على مودمك: ${supported.joinToString(" • ")}\nالأقسام غير المدعومة مخفية تلقائيًا لتفادي الأخطاء."
        } else {
            "اضغط «التشخيص» للاطلاع على تقرير تدقيق قدرات مودمك."
        }
    }

    private fun updateFilterChipStyles() {
        val chipAll = findViewById<TextView>(R.id.chip_filter_all)
        val chipGuests = findViewById<TextView>(R.id.chip_filter_guests)
        val chipBlocked = findViewById<TextView>(R.id.chip_filter_blocked)
        UiTheme.applyPillStyle(chipAll, if (deviceFilter == DeviceFilter.ALL) UiTheme.Tone.OK else UiTheme.Tone.NEUTRAL, isDarkMode)
        UiTheme.applyPillStyle(chipGuests, if (deviceFilter == DeviceFilter.GUESTS) UiTheme.Tone.WARN else UiTheme.Tone.NEUTRAL, isDarkMode)
        UiTheme.applyPillStyle(chipBlocked, if (deviceFilter == DeviceFilter.BLOCKED) UiTheme.Tone.DANGER else UiTheme.Tone.NEUTRAL, isDarkMode)
    }

    private fun renderDevices() {
        val caps = activeAdapter.capabilities
        limitControlsContainer.visibility = if (caps.clientLimit) View.VISIBLE else View.GONE
        tvLimitUnsupported.visibility = if (caps.clientLimit) View.GONE else View.VISIBLE

        updateFilterChipStyles()
        val online = connectedDevices.count { it.isOnline && !it.isBlocked }
        val blocked = connectedDevices.count { it.isBlocked }
        tvDevicesHeader.text = "الأجهزة ($online متصل • $blocked محظور)"
        if (caps.clientLimit) {
            swLimitEnabled.isChecked = clientLimit.enabled
            etLimitMax.setText(clientLimit.maxClients.toString())
            updateLimitWarningBanner()
        }

        val filtered = when (deviceFilter) {
            DeviceFilter.ALL -> connectedDevices
            DeviceFilter.GUESTS -> connectedDevices.filter { vault.loadRole(it.mac) == DeviceRole.GUEST }
            DeviceFilter.BLOCKED -> connectedDevices.filter { it.isBlocked }
        }

        devicesContainer.removeAllViews()
        if (filtered.isEmpty()) {
            devicesContainer.addView(TextView(this).apply {
                text = if (connectedDevices.isEmpty()) "لم تُقرأ قائمة أجهزة من هذا المودم بعد." else "لا توجد أجهزة مطابقة للفلتر الحالي."
                setTextColor(UiTheme.palette(isDarkMode).textMuted)
                setPadding(8, 24, 8, 24)
            })
            return
        }

        val inflater = LayoutInflater.from(this)
        for (device in filtered) {
            val card = inflater.inflate(R.layout.item_device, devicesContainer, false)
            val alias = vault.loadAlias(device.mac)
            val role = vault.loadRole(device.mac)
            val label = device.displayName(alias)

            card.findViewById<TextView>(R.id.tv_device_name).apply {
                text = label
                setOnClickListener { promptEditDeviceNameAndRole(device, alias, role) }
            }

            val roleBadge = card.findViewById<TextView>(R.id.tv_device_role_badge)
            if (role != DeviceRole.UNSPECIFIED) {
                roleBadge.visibility = View.VISIBLE
                roleBadge.text = role.labelArabic
                roleBadge.tag = if (role == DeviceRole.GUEST) "pill_warn" else "pill_info"
            } else roleBadge.visibility = View.GONE

            val statusBadge = card.findViewById<TextView>(R.id.tv_device_status_badge)
            val connText = when (device.connectionType) {
                ConnectionType.WIFI -> "واي فاي"
                ConnectionType.WIRED -> "سلكي"
                ConnectionType.UNKNOWN -> "غير معروف"
            }
            if (device.isBlocked) {
                statusBadge.text = "محظور"
                statusBadge.tag = "pill_danger"
            } else {
                statusBadge.text = connText
                statusBadge.tag = "pill_ok"
            }

            card.findViewById<TextView>(R.id.tv_device_meta).text =
                (if (device.ip.isNotBlank()) "IP: ${device.ip}  •  " else "") + "MAC: ${device.mac}"

            val tvAct = card.findViewById<TextView>(R.id.tv_device_activity)
            val est = card.findViewById<TextView>(R.id.tv_device_estimated_badge)
            if (device.totalPackets != null) {
                tvAct.text = "نشاط الحزم: ${device.rxPackets ?: 0} استقبال / ${device.txPackets ?: 0} إرسال"
                est.visibility = View.VISIBLE
            } else {
                tvAct.text = "عدّادات الحزم غير متاحة"
                est.visibility = View.GONE
            }

            card.findViewById<Button>(R.id.btn_device_toggle_block).apply {
                if (!caps.macBlockAllow) {
                    visibility = View.GONE
                } else {
                    visibility = View.VISIBLE
                    if (device.isBlocked) {
                        text = "سماح"
                        tag = "btn_ok"
                        setOnClickListener { confirmAndToggleBlock(device, label, blocked = false) }
                    } else {
                        text = "منع"
                        tag = "btn_danger"
                        setOnClickListener { confirmAndToggleBlock(device, label, blocked = true) }
                    }
                }
            }

            card.findViewById<Button>(R.id.btn_device_more).setOnClickListener {
                showDeviceQuickActions(device, label)
            }
            UiTheme.applyRecursively(card, isDarkMode)
            devicesContainer.addView(card)
        }
    }

    private fun renderNetwork() {
        val caps = activeAdapter.capabilities

        wifiControls.visibility = if (caps.wifiSettings) View.VISIBLE else View.GONE
        tvWifiUnsupported.visibility = if (caps.wifiSettings) View.GONE else View.VISIBLE
        if (caps.wifiSettings) {
            wifiSettings?.let {
                swWifiEnabled.isChecked = it.enabled
                etWifiSsid.setText(it.ssid)
                etWifiPassword.setText(it.password)
                etWifiChannel.setText(it.channel.toString())
                cbWifiHidden.isChecked = it.hidden
            }
        }

        dhcpControls.visibility = if (caps.dhcpSettings) View.VISIBLE else View.GONE
        tvDhcpUnsupported.visibility = if (caps.dhcpSettings) View.GONE else View.VISIBLE
        if (caps.dhcpSettings) {
            dhcpConfig?.let {
                swDhcpEnabled.isChecked = it.enabled
                etDhcpStart.setText(it.startIp)
                etDhcpEnd.setText(it.endIp)
                etDhcpLease.setText(it.leaseTimeMinutes.toString())
            }
        }

        staticLeasesSection.visibility = if (caps.staticDhcpLeases) View.VISIBLE else View.GONE
        if (caps.staticDhcpLeases) {
            staticLeasesContainer.removeAllViews()
            if (staticLeases.isEmpty()) {
                staticLeasesContainer.addView(mutedLine("لا توجد حجوزات IP ثابتة حاليًا."))
            } else {
                for (lease in staticLeases) {
                    staticLeasesContainer.addView(actionRow("${lease.label.ifBlank { "جهاز" }} • ${lease.ip} (${lease.mac})", "حذف") {
                        confirmAction("حذف حجز IP", "حذف حجز العنوان ${lease.ip} لـ ${lease.mac}؟") {
                            runSafeAction { safeExecutor.removeStaticLease(activeAdapter, modelName(), lease.mac) }
                        }
                    })
                }
            }
        }

        qosControls.visibility = if (caps.qosPriority) View.VISIBLE else View.GONE
        tvQosUnsupported.visibility = if (caps.qosPriority) View.GONE else View.VISIBLE
        if (caps.qosPriority) {
            swQosEnabled.isChecked = qosConfig.enabled
            qosRulesContainer.removeAllViews()
            if (qosConfig.rules.isEmpty()) {
                qosRulesContainer.addView(mutedLine("لا توجد قواعد أولوية QoS بعد."))
            } else {
                for (rule in qosConfig.rules) {
                    qosRulesContainer.addView(actionRow("${rule.label} (${rule.targetMac}) — ${rule.priority.labelArabic}", "حذف") {
                        qosConfig = qosConfig.copy(rules = qosConfig.rules.filterNot { it.id == rule.id })
                        renderNetwork()
                    })
                }
            }
        }

        schedulesControls.visibility = if (caps.schedules) View.VISIBLE else View.GONE
        tvSchedulesUnsupported.visibility = if (caps.schedules) View.GONE else View.VISIBLE
        if (caps.schedules) {
            schedulesContainer.removeAllViews()
            if (schedules.isEmpty()) {
                schedulesContainer.addView(mutedLine("لا توجد جداول وقت محفوظة."))
            } else {
                for (sch in schedules) {
                    schedulesContainer.addView(actionRow("${sch.label} (${sch.targetMac}) • ${sch.startTime}–${sch.endTime}", "حذف") {
                        confirmAction("حذف جدول الوقت", "هل تريد حذف جدول «${sch.label}»؟") {
                            runSafeAction { safeExecutor.removeDeviceSchedule(activeAdapter, modelName(), sch.id) }
                        }
                    })
                }
            }
        }

        rebootControls.visibility = if (caps.reboot) View.VISIBLE else View.GONE
        tvRebootUnsupported.visibility = if (caps.reboot) View.GONE else View.VISIBLE
    }

    private fun renderBlocking() {
        val caps = activeAdapter.capabilities
        val hasRealBlocking = caps.contentBlocking
        val hasLanDns = caps.lanDnsFilter

        // Strictly hide blocking promises/rule-builder if no real Parent Control / URL Block form exists!
        cardBlockBuilder.visibility = if (hasRealBlocking) View.VISIBLE else View.GONE
        cardBlockRules.visibility = if (hasRealBlocking) View.VISIBLE else View.GONE
        cardBlockingUnsupported.visibility = if (!hasRealBlocking) View.VISIBLE else View.GONE

        if (hasRealBlocking) {
            blockingRulesContainer.removeAllViews()
            val err = lastBlockingError
            if (!err.isNullOrBlank()) {
                blockingRulesContainer.addView(mutedLine(err))
            } else if (blockRules.isEmpty()) {
                blockingRulesContainer.addView(mutedLine("لا توجد قواعد حظر نشطة حاليًا."))
            } else {
                for (r in blockRules) {
                    val cats = r.categories.mapNotNull { ContentBlockingCatalog.findCategory(it)?.nameArabic ?: it }.joinToString("، ")
                    val sched = if (r.scheduleStart.isNotBlank()) " • ${r.scheduleStart}–${r.scheduleEnd}" else " • دائم"
                    val target = if (r.targetMac == "ALL") "الشبكة كلها" else r.targetMac
                    val subtitle = listOfNotNull(cats.takeIf { it.isNotBlank() }, r.customDomains.joinToString(", ").takeIf { it.isNotBlank() }).joinToString(" • ")
                    blockingRulesContainer.addView(actionRow("${r.label} ($target)\n$subtitle$sched", "حذف") {
                        confirmAction("حذف قاعدة حظر", "هل تريد حذف القاعدة «${r.label}»؟") {
                            runSafeAction { safeExecutor.removeContentBlockRule(activeAdapter, modelName(), r.id) }
                        }
                    })
                }
            }
        }

        lanDnsControls.visibility = if (hasLanDns) View.VISIBLE else View.GONE
        tvLanDnsStatus.text = if (!hasLanDns) {
            "غير مدعوم على مودمك."
        } else {
            val dns = lanDnsConfig
            if (dns != null && dns.enabled) {
                "مفعّل: ${dns.primaryDns}${if (dns.secondaryDns.isNotBlank()) " / ${dns.secondaryDns}" else ""} (محلي فقط، دون لمس PPPoE/WAN)."
            } else {
                "الحالة: تلقائي (لا يمس إعدادات PPPoE/WAN)."
            }
        }
    }

    private fun renderSecurity() {
        val caps = activeAdapter.capabilities
        val hasAnySec = caps.securityServicesControl || caps.firewallControl
        secServicesControls.visibility = if (hasAnySec) View.VISIBLE else View.GONE
        tvSecServicesUnsupported.visibility = if (hasAnySec) View.GONE else View.VISIBLE
        groupSecAcl.visibility = if (caps.securityServicesControl) View.VISIBLE else View.GONE
        groupSecDos.visibility = if (caps.firewallControl) View.VISIBLE else View.GONE

        val pwdLine = if (securityAudit?.usingDefaultPassword == true) {
            "كلمة مرور الإدارة تبدو افتراضية — يُنصح بتغييرها."
        } else {
            "كلمة مرور الإدارة ليست من الكلمات الافتراضية الشائعة."
        }
        tvSecurityWarnings.text = pwdLine
        securityServices?.let {
            swSecTelnet.isChecked = it.telnetEnabled
            swSecSnmp.isChecked = it.snmpEnabled
            swSecUpnp.isChecked = it.upnpEnabled
            swSecRemoteWeb.isChecked = it.remoteWebEnabled
            swSecSpi.isChecked = it.firewallSpiEnabled
            swSecDos.isChecked = it.dosProtectionEnabled
        }

        adminPassControls.visibility = if (caps.adminPasswordChange) View.VISIBLE else View.GONE
        tvAdminPassUnsupported.visibility = if (caps.adminPasswordChange) View.GONE else View.VISIBLE
    }

    private fun renderBackupsList() {
        backupsContainer.removeAllViews()
        val records = backupStore.list()
        if (records.isEmpty()) {
            backupsContainer.addView(mutedLine("لا توجد نسخ احتياطية محفوظة بعد."))
            return
        }
        val canRestore = activeAdapter.isRestoreSupported()
        val fmt = SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US)
        val inflater = LayoutInflater.from(this)
        for (rec in records) {
            val card = inflater.inflate(R.layout.item_backup, backupsContainer, false)
            val kb = String.format(Locale.US, "%.1f", rec.sizeBytes / 1024.0)
            card.findViewById<TextView>(R.id.tv_backup_reason).text = rec.reason
            card.findViewById<TextView>(R.id.tv_backup_meta).text = "${fmt.format(Date(rec.createdAtEpochMs))} • $kb ك.ب • بصمة: ${rec.sha256Short}"
            card.findViewById<Button>(R.id.btn_backup_restore).apply {
                visibility = if (canRestore) View.VISIBLE else View.GONE
                setOnClickListener { confirmRestore(rec) }
            }
            card.findViewById<Button>(R.id.btn_backup_delete).setOnClickListener {
                confirmAction("حذف النسخة", "حذف «${rec.reason}» من جوالك؟") {
                    backupStore.delete(rec.id)
                    renderBackupsList()
                }
            }
            UiTheme.applyRecursively(card, isDarkMode)
            backupsContainer.addView(card)
        }
    }

    private fun renderEventLog() {
        val entries = eventLog.list()
        val fmt = SimpleDateFormat("HH:mm:ss", Locale.US)
        if (entries.isEmpty()) {
            tvHomeRecentEvents.text = "لا توجد أحداث مسجلة بعد."
            tvEventLogFull.text = "لا توجد أحداث مسجلة بعد."
            return
        }
        val formatLine: (com.routermanager.core.model.EventLogEntry) -> String = {
            "${if (it.isWarning) "⚠️" else "•"} [${fmt.format(Date(it.timestampMs))}] ${it.category}: ${it.messageArabic}"
        }
        tvHomeRecentEvents.text = entries.take(3).joinToString("\n", transform = formatLine)
        tvEventLogFull.text = entries.joinToString("\n", transform = formatLine)
    }

    // --- Dialogs & Actions ---
    private fun promptEditDeviceNameAndRole(device: ConnectedDevice, alias: String?, role: DeviceRole) {
        val layout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(40, 24, 40, 12)
        }
        val input = EditText(this).apply {
            hint = "مثال: هاتف عمر / تلفاز الصالة"
            setText(alias.orEmpty())
        }
        layout.addView(input)
        val roles = arrayOf("بدون وسم", "جهازي", "عائلة", "ضيف")
        var selectedIdx = when (role) {
            DeviceRole.UNSPECIFIED -> 0
            DeviceRole.MY_DEVICE -> 1
            DeviceRole.FAMILY -> 2
            DeviceRole.GUEST -> 3
        }
        dialogBuilder()
            .setTitle("تسمية ووسم الجهاز (${device.mac.takeLast(5)})")
            .setView(layout)
            .setSingleChoiceItems(roles, selectedIdx) { _, which -> selectedIdx = which }
            .setPositiveButton("حفظ") { _, _ ->
                vault.saveAlias(device.mac, input.text.toString())
                val newRole = when (selectedIdx) {
                    1 -> DeviceRole.MY_DEVICE
                    2 -> DeviceRole.FAMILY
                    3 -> DeviceRole.GUEST
                    else -> DeviceRole.UNSPECIFIED
                }
                vault.saveRole(device.mac, newRole)
                renderDevices()
            }
            .setNegativeButton("إلغاء", null)
            .show()
    }

    private fun showDeviceQuickActions(device: ConnectedDevice, label: String) {
        val caps = activeAdapter.capabilities
        val entries = mutableListOf<Pair<String, () -> Unit>>()
        entries.add("تسمية ووسم (جهازي/عائلة/ضيف)" to { promptEditDeviceNameAndRole(device, vault.loadAlias(device.mac), vault.loadRole(device.mac)) })
        if (caps.schedules) entries.add("إضافة جدول وقت لهذا الجهاز" to { promptAddSchedule(device) })
        if (caps.staticDhcpLeases) entries.add("حجز IP ثابت" to { promptAddStaticLease(device) })
        if (caps.qosPriority) entries.add("تحديد أولوية QoS" to { promptAddQosRule(device) })
        if (caps.contentBlocking) entries.add("حظر مواقع لهذا الجهاز" to {
            blockTargetMac = device.mac
            blockTargetLabel = "$label (${device.mac})"
            btnBlockPickTarget.text = blockTargetLabel
            showScreen(Screen.BLOCKING)
            refreshBlockingSection()
        })
        dialogBuilder()
            .setTitle(label)
            .setItems(entries.map { it.first }.toTypedArray()) { _, which ->
                entries[which].second.invoke()
            }.show()
    }

    private fun confirmAndToggleBlock(device: ConnectedDevice, label: String, blocked: Boolean) {
        val action = if (blocked) "منع" else "السماح لـ"
        confirmAction(
            "تأكيد $action الجهاز",
            "سيتم $action «$label» (${device.mac}) عبر MAC Filter.\nسيؤخذ أولًا نسخة احتياطية ثم يُعاد فحص القائمة للتحقق."
        ) {
            runSafeAction("حظر") {
                safeExecutor.applyDeviceBlock(activeAdapter, modelName(), device.mac, blocked, label)
            }
        }
    }

    private fun updateLimitWarningBanner() {
        val online = connectedDevices.count { it.isOnline && !it.isBlocked }
        val max = etLimitMax.text.toString().toIntOrNull()
        if (swLimitEnabled.isChecked && max != null && max < online) {
            tvLimitWarning.visibility = View.VISIBLE
            tvLimitWarning.text = "تحذير: الحد ($max) أقل من عدد المتصلين حاليًا ($online)!"
        } else {
            tvLimitWarning.visibility = View.GONE
        }
    }

    private fun confirmAndApplyLimit() {
        val max = etLimitMax.text.toString().toIntOrNull()
        if (max == null || max !in 1..32) return showBanner("أدخل عددًا بين 1 و32.", true)
        val enabled = swLimitEnabled.isChecked
        confirmAction(
            "تأكيد حد عدد الأجهزة",
            "سيتم ${if (enabled) "تفعيل الحد على $max جهازًا" else "إيقاف الحد"}.\nسيُحفظ أولًا نسخة احتياطية ثم يُعاد قراءة الإعداد."
        ) {
            runSafeAction("حد العدد") {
                safeExecutor.applyClientLimit(activeAdapter, modelName(), ClientLimitConfig(enabled, max))
            }
        }
    }

    private fun confirmAndApplyWifi() {
        val cfg = WifiSettings(
            enabled = swWifiEnabled.isChecked,
            ssid = etWifiSsid.text.toString().trim(),
            password = etWifiPassword.text.toString(),
            channel = etWifiChannel.text.toString().toIntOrNull() ?: 0,
            hidden = cbWifiHidden.isChecked
        )
        confirmAction(
            "تأكيد تعديل الواي فاي",
            "تنبيه: تغيير اسم الشبكة أو كلمة المرور أو إيقاف الواي فاي سيفصل الجوال فورًا.\nسيُحفظ أولًا نسخة احتياطية ثم يُعاد التحقق."
        ) {
            runSafeAction("واي فاي") { safeExecutor.applyWifiSettings(activeAdapter, modelName(), cfg) }
        }
    }

    private fun confirmAndApplyDhcp() {
        val cfg = DhcpConfig(
            enabled = swDhcpEnabled.isChecked,
            startIp = etDhcpStart.text.toString().trim(),
            endIp = etDhcpEnd.text.toString().trim(),
            leaseTimeMinutes = etDhcpLease.text.toString().toIntOrNull() ?: 1440,
            dnsPrimary = dhcpConfig?.dnsPrimary.orEmpty(),
            dnsSecondary = dhcpConfig?.dnsSecondary.orEmpty()
        )
        confirmAction("تأكيد تعديل DHCP", "نطاق التوزيع: ${cfg.startIp} – ${cfg.endIp}\nنسخة احتياطية أولًا ثم تحقق.") {
            runSafeAction("DHCP") { safeExecutor.applyDhcpConfig(activeAdapter, modelName(), cfg) }
        }
    }

    private fun promptAddStaticLease(prefill: ConnectedDevice?) {
        val layout = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(40, 20, 40, 8) }
        val etMac = EditText(this).apply { hint = "MAC"; setText(prefill?.mac.orEmpty()) }
        val etIp = EditText(this).apply { hint = "IP ثابت (مثال 192.168.1.50)"; setText(prefill?.ip.orEmpty()) }
        val etLbl = EditText(this).apply { hint = "الاسم"; setText(prefill?.displayName(vault.loadAlias(prefill.mac)).orEmpty()) }
        layout.addView(etMac); layout.addView(etIp); layout.addView(etLbl)
        dialogBuilder().setTitle("حجز IP ثابت").setView(layout)
            .setPositiveButton("حجز") { _, _ ->
                val lease = StaticDhcpLease(etMac.text.toString(), etIp.text.toString(), etLbl.text.toString())
                runSafeAction("DHCP ثابت") { safeExecutor.applyStaticLease(activeAdapter, modelName(), lease) }
            }.setNegativeButton("إلغاء", null).show()
    }

    private fun promptAddQosRule(prefill: ConnectedDevice?) {
        val layout = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(40, 20, 40, 8) }
        val etMac = EditText(this).apply { hint = "MAC"; setText(prefill?.mac.orEmpty()) }
        val etLbl = EditText(this).apply { hint = "اسم الجهاز"; setText(prefill?.displayName(vault.loadAlias(prefill.mac)).orEmpty()) }
        layout.addView(etMac); layout.addView(etLbl)
        val choices = arrayOf("أولوية عالية", "أولوية متوسطة", "أولوية منخفضة")
        var idx = 0
        dialogBuilder().setTitle("إضافة قاعدة أولوية QoS").setView(layout)
            .setSingleChoiceItems(choices, 0) { _, w -> idx = w }
            .setPositiveButton("إضافة") { _, _ ->
                val prio = listOf(QosPriority.HIGH, QosPriority.MEDIUM, QosPriority.LOW)[idx]
                val mac = SafeChangeExecutor.normalizeMac(etMac.text.toString()) ?: return@setPositiveButton showBanner("عنوان MAC غير صالح.", true)
                val newRule = QosRule("q-${UUID.randomUUID().toString().take(6)}", mac, etLbl.text.toString().ifBlank { mac.takeLast(5) }, prio)
                qosConfig = qosConfig.copy(rules = qosConfig.rules + newRule)
                renderNetwork()
            }.setNegativeButton("إلغاء", null).show()
    }

    private fun confirmAndApplyQos() {
        val cfg = qosConfig.copy(enabled = swQosEnabled.isChecked)
        confirmAction("تأكيد حفظ QoS", "تطبيق أولوية حركة المرور (${cfg.rules.size} قواعد).\nملاحظة: هذه أولوية وليست تحديد سرعة رقمي.") {
            runSafeAction("QoS") { safeExecutor.applyQosConfig(activeAdapter, modelName(), cfg) }
        }
    }

    private fun promptAddSchedule(prefill: ConnectedDevice?) {
        val layout = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(40, 20, 40, 8) }
        val etLbl = EditText(this).apply { hint = "اسم الجدول (مثال: وقت النوم)" }
        val etMac = EditText(this).apply { hint = "MAC أو ALL"; setText(prefill?.mac ?: "ALL") }
        val etStart = EditText(this).apply { hint = "البداية HH:MM"; setText("22:00") }
        val etEnd = EditText(this).apply { hint = "النهاية HH:MM"; setText("06:00") }
        layout.addView(etLbl); layout.addView(etMac); layout.addView(etStart); layout.addView(etEnd)
        dialogBuilder().setTitle("إضافة جدول وقت").setView(layout)
            .setPositiveButton("حفظ") { _, _ ->
                val sch = DeviceSchedule(
                    id = "s-${UUID.randomUUID().toString().take(6)}",
                    targetMac = etMac.text.toString().trim().ifBlank { "ALL" },
                    label = etLbl.text.toString().ifBlank { "جدول يومي" },
                    days = setOf(1, 2, 3, 4, 5, 6, 7),
                    startTime = etStart.text.toString().trim(),
                    endTime = etEnd.text.toString().trim(),
                    enabled = true
                )
                runSafeAction("جداول") { safeExecutor.applyDeviceSchedule(activeAdapter, modelName(), sch) }
            }.setNegativeButton("إلغاء", null).show()
    }

    private fun confirmReboot() {
        confirmAction("تأكيد إعادة تشغيل المودم", "سيُعاد تشغيل المودم وينقطع الإنترنت لحوالي دقيقة.\nسيُحفظ أولًا نسخة احتياطية من الإعدادات.") {
            runSafeAction("إعادة تشغيل") { safeExecutor.rebootRouterSafely(activeAdapter, modelName()) }
        }
    }

    private fun pickBlockTarget() {
        val items = mutableListOf("الشبكة كلها (ALL)")
        val macs = mutableListOf(ContentBlockingCatalog.TARGET_ALL_NETWORK)
        for (d in connectedDevices) {
            items.add("${d.displayName(vault.loadAlias(d.mac))} (${d.mac})")
            macs.add(d.mac)
        }
        dialogBuilder().setTitle("اختر المستهدف بالحظر")
            .setItems(items.toTypedArray()) { _, idx ->
                blockTargetMac = macs[idx]
                blockTargetLabel = items[idx]
                btnBlockPickTarget.text = blockTargetLabel
            }.show()
    }

    private fun confirmAndApplyBlockRule() {
        val cats = LinkedHashSet<String>()
        if (cbCatShortVideo.isChecked) cats.add(ContentBlockingCatalog.CATEGORY_SHORT_VIDEO)
        if (cbCatSocial.isChecked) cats.add(ContentBlockingCatalog.CATEGORY_SOCIAL)
        if (cbCatGames.isChecked) cats.add(ContentBlockingCatalog.CATEGORY_GAMES)
        if (cbCatAdult.isChecked) cats.add(ContentBlockingCatalog.CATEGORY_ADULT)
        val custom = etBlockCustomDomains.text.toString().split(",", "\n", " ").map { it.trim() }.filter { it.isNotEmpty() }
        val expanded = ContentBlockingCatalog.resolveDomains(cats, custom)
        if (expanded.isEmpty()) return showBanner("اختر فئة أو أضف موقعًا صالحًا واحدًا على الأقل.", true)

        val rule = ContentBlockRule(
            id = "b-${UUID.randomUUID().toString().take(6)}",
            targetMac = blockTargetMac,
            label = if (cats.isNotEmpty()) cats.mapNotNull { ContentBlockingCatalog.findCategory(it)?.nameArabic?.substringBefore(" (") }.joinToString("+") else custom.first(),
            categories = cats,
            customDomains = custom,
            scheduleStart = etBlockStart.text.toString().trim(),
            scheduleEnd = etBlockEnd.text.toString().trim()
        )
        confirmAction(
            "تأكيد تطبيق الحظر",
            "المستهدف: $blockTargetLabel\nعدد النطاقات: ${expanded.size}\n\n${ContentBlockingCatalog.VPN_BYPASS_WARNING_ARABIC}"
        ) {
            runSafeAction("حظر محتوى") { safeExecutor.applyContentBlockRule(activeAdapter, modelName(), rule) }
        }
    }

    private fun pickLanDnsPreset() {
        val presets = ContentBlockingCatalog.DNS_PRESETS
        val names = presets.map { "${it.nameArabic}\n(${it.primaryIp} / ${it.secondaryIp})" }.toTypedArray()
        dialogBuilder().setTitle("اختر مرشّح DNS عائلي للشبكة المحلية")
            .setItems(names) { _, idx ->
                val p = presets[idx]
                confirmApplyLanDns(LanDnsConfig(true, p.primaryIp, p.secondaryIp, p.id), p.nameArabic)
            }.show()
    }

    private fun confirmApplyLanDns(cfg: LanDnsConfig, label: String) {
        confirmAction(
            "تأكيد تعديل DNS المحلي",
            "سيتم ضبط: $label عبر DHCP للشبكة المحلية فقط (بدون لمس PPPoE/WAN).\nتذكير: قد يتجاوز VPN أو DoH/DoT هذا المستوى."
        ) {
            runSafeAction("DNS محلي") { safeExecutor.applyLanDnsFilter(activeAdapter, modelName(), cfg) }
        }
    }

    private fun confirmAndApplySecurityServices() {
        val cfg = SecurityServicesConfig(
            telnetEnabled = swSecTelnet.isChecked,
            snmpEnabled = swSecSnmp.isChecked,
            upnpEnabled = swSecUpnp.isChecked,
            remoteWebEnabled = swSecRemoteWeb.isChecked,
            firewallSpiEnabled = swSecSpi.isChecked,
            dosProtectionEnabled = swSecDos.isChecked
        )
        confirmAction("تأكيد إعدادات الأمان", "تطبيق حالة Telnet/SNMP/UPnP/Remote Web وجدار الحماية SPI/DoS.\nنسخة احتياطية أولًا ثم تحقق.") {
            runSafeAction("أمان") { safeExecutor.applySecurityServices(activeAdapter, modelName(), cfg) }
        }
    }

    private fun confirmAndChangeAdminPassword() {
        val oldP = etAdminOldPass.text.toString()
        val newP = etAdminNewPass.text.toString()
        if (oldP.isEmpty() || newP.length < 6) return showBanner("أدخل كلمة المرور الحالية وكلمة جديدة من 6 أحرف فأكثر.", true)
        confirmAction("تأكيد تغيير كلمة مرور الإدارة", "سيتم تغيير كلمة مرور المودم وتحديث الحفظ المشفّر على جهازك. نسخة احتياطية أولًا.") {
            setLoading(true, "جارٍ تغيير كلمة مرور الإدارة بأمان...")
            worker.execute {
                val res = safeExecutor.applyAdminPasswordChange(activeAdapter, modelName(), AdminPasswordChange(oldP, newP))
                runOnUiThread {
                    setLoading(false)
                    when (res) {
                        is AdapterResult.Failure -> {
                            showBanner(res.error.messageArabic, true)
                            logEvent("أمان", res.error.messageArabic, true)
                        }
                        is AdapterResult.Success -> {
                            if (res.data.applied) {
                                val saved = vault.load()
                                if (saved != null) vault.save(saved.copy(password = newP))
                                etPassword.setText(newP)
                                etAdminOldPass.setText("")
                                etAdminNewPass.setText("")
                            }
                            showBanner(res.data.messageArabic, !res.data.applied)
                            logEvent("أمان", res.data.messageArabic, !res.data.applied)
                        }
                    }
                    renderBackupsList()
                }
            }
        }
    }

    private fun createBackupNow() {
        setLoading(true, "جارٍ إنشاء نسخة احتياطية...")
        worker.execute {
            val res = safeExecutor.createManualBackup(activeAdapter, modelName(), "نسخة احتياطية يدوية")
            runOnUiThread {
                setLoading(false)
                when (res) {
                    is AdapterResult.Failure -> {
                        lastBackupSummary = "فشل: ${res.error.messageArabic}"
                        showBanner("${res.error.messageArabic}\n(اضغط هنا لفتح التشخيص ونسخ التقرير لعمور)", true)
                    }
                    is AdapterResult.Success -> {
                        val kb = String.format(Locale.US, "%.1f", res.data.sizeBytes / 1024.0)
                        val msg = "تم حفظ نسخة احتياطية ($kb ك.ب • ${res.data.sha256Short})."
                        lastBackupSummary = "نجح ($kb ك.ب • ${res.data.sha256Short})"
                        showBanner(msg, false)
                        logEvent("نسخ", msg)
                        renderBackupsList()
                    }
                }
            }
        }
    }

    private fun confirmRestore(record: BackupRecord) {
        confirmAction(
            "تأكيد الاستعادة",
            "استعادة نسخة «${record.reason}» (${record.sha256Short}). قد يعيد المودم التشغيل لدقيقة.\nسيُحفظ أولًا لقطة أمان حالية."
        ) {
            runSafeAction("استعادة") { safeExecutor.restoreBackupWithSafetySnapshot(activeAdapter, modelName(), record.id) }
        }
    }

    private fun runSafeAction(logCategory: String = "عملية", action: () -> AdapterResult<VerifiedChangeResult>) {
        setLoading(true, "نسخة احتياطية أولًا ← تطبيق ← تحقق...")
        worker.execute {
            val res = action()
            runOnUiThread {
                setLoading(false)
                when (res) {
                    is AdapterResult.Failure -> {
                        showBanner(res.error.messageArabic, true)
                        logEvent(logCategory, res.error.messageArabic, isWarning = true)
                    }
                    is AdapterResult.Success -> {
                        val v = res.data
                        showBanner(v.messageArabic, isError = !(v.applied && v.verified))
                        logEvent(logCategory, v.messageArabic, isWarning = !(v.applied && v.verified))
                    }
                }
                when (activeScreen) {
                    Screen.HOME, Screen.DEVICES -> refreshAllData()
                    Screen.NETWORK -> refreshNetworkSection()
                    Screen.BLOCKING -> refreshBlockingSection()
                    Screen.SECURITY -> refreshSecuritySection()
                    Screen.DIAGNOSTICS -> renderDiagnostics()
                    Screen.CONNECT -> Unit
                }
            }
        }
    }

    private fun dialogBuilder(): AlertDialog.Builder =
        AlertDialog.Builder(this, UiTheme.dialogTheme(isDarkMode))

    private fun confirmAction(title: String, message: String, onYes: () -> Unit) {
        dialogBuilder()
            .setTitle(title)
            .setMessage(message)
            .setPositiveButton("تأكيد") { _, _ -> onYes() }
            .setNegativeButton("إلغاء", null)
            .show()
    }

    private fun mutedLine(text: String): TextView = TextView(this).apply {
        this.text = text
        textSize = 12f
        setTextColor(UiTheme.palette(isDarkMode).textMuted)
        setPadding(4, 8, 4, 8)
    }

    private fun actionRow(label: String, btnText: String, onClick: () -> Unit): View =
        LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = android.view.Gravity.CENTER_VERTICAL
            setPadding(8, 10, 8, 10)
            addView(TextView(context).apply {
                text = label
                textSize = 12f
                setTextColor(UiTheme.palette(isDarkMode).textPrimary)
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            })
            addView(Button(context).apply {
                text = btnText
                textSize = 11f
                tag = "btn_danger"
                UiTheme.applyButtonStyle(this, "btn_danger", isDarkMode)
                setOnClickListener { onClick() }
            })
        }

    private fun openDiagnostics() {
        if (activeScreen != Screen.DIAGNOSTICS) previousScreen = activeScreen
        renderDiagnostics()
        showScreen(Screen.DIAGNOSTICS)
    }

    private fun buildDiagnosticsReport(): String {
        val log = activeAdapter.diagnosticsLog()
        val gw = routerInfo?.gatewayIp ?: etGatewayIp.text.toString().trim().ifBlank { "غير متصل" }
        return log?.formatReport(
            appVersion = BuildConfig.VERSION_NAME,
            androidVersion = "API ${Build.VERSION.SDK_INT} (${Build.VERSION.RELEASE})",
            gatewayIp = gw,
            adapterId = activeAdapter.adapterId,
            lastBackupSummary = lastBackupSummary,
            discoveredSummary = activeAdapter.discoveredBlockingSummary(),
            auditSummary = activeAdapter.featureAuditSummary()
        ) ?: "لا يتوفر سجل تشخيص لهذا المحول."
    }

    private fun renderDiagnostics() {
        tvDiagReport.text = buildDiagnosticsReport()
    }

    private fun copyDiagnosticsReport() {
        val report = buildDiagnosticsReport()
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
        cm?.setPrimaryClip(ClipData.newPlainText("RouterManager Diagnostics", report))
        showBanner("تم نسخ تقرير التشخيص بدون كلمات مرور.", isError = false)
    }

    private fun runBlockingDiscoveryDiagnostic() {
        val dsl = activeAdapter as? DLinkDsl124Adapter
            ?: return showBanner("هذا المحول لا يحتاج فحص قائمة DSL-124.", false)
        setLoading(true, "جارٍ فحص قدرات المودم (قراءة فقط)...")
        worker.execute {
            val res = dsl.refreshSiteMap()
            runOnUiThread {
                setLoading(false)
                when (res) {
                    is AdapterResult.Success -> {
                        val formsCount = res.data.forms.size
                        showBanner("تم تدقيق المودم: عُثر على $formsCount نماذج فعلية.", isError = false)
                        renderHome()
                        renderDevices()
                        renderNetwork()
                        renderBlocking()
                        renderSecurity()
                    }
                    is AdapterResult.Failure -> {
                        showBanner(res.error.messageArabic, isError = true)
                    }
                }
                renderDiagnostics()
            }
        }
    }

    private fun runBackupDiagnosticOnly() {
        setLoading(true, "جارٍ اختبار النسخ الاحتياطي فقط...")
        worker.execute {
            val res = activeAdapter.downloadBackup()
            runOnUiThread {
                setLoading(false)
                when (res) {
                    is AdapterResult.Success -> {
                        val kb = String.format(Locale.US, "%.1f", res.data.size / 1024.0)
                        lastBackupSummary = "اختبار ناجح ($kb ك.ب)"
                        showBanner("نجح اختبار النسخة الاحتياطية ($kb ك.ب).", isError = false)
                    }
                    is AdapterResult.Failure -> {
                        lastBackupSummary = "فشل الاختبار: ${res.error.messageArabic}"
                        showBanner(res.error.messageArabic, isError = true)
                    }
                }
                renderDiagnostics()
            }
        }
    }

    private fun showScreen(target: Screen) {
        if (target != activeScreen) {
            // Never chase the user with an error banner across screens.
            hideBanner()
        }
        activeScreen = target
        screenConnect.visibility = if (target == Screen.CONNECT) View.VISIBLE else View.GONE
        screenHome.visibility = if (target == Screen.HOME) View.VISIBLE else View.GONE
        screenDevices.visibility = if (target == Screen.DEVICES) View.VISIBLE else View.GONE
        screenNetwork.visibility = if (target == Screen.NETWORK) View.VISIBLE else View.GONE
        screenBlocking.visibility = if (target == Screen.BLOCKING) View.VISIBLE else View.GONE
        screenSecurity.visibility = if (target == Screen.SECURITY) View.VISIBLE else View.GONE
        screenDiagnostics.visibility = if (target == Screen.DIAGNOSTICS) View.VISIBLE else View.GONE

        val connected = target != Screen.CONNECT && target != Screen.DIAGNOSTICS
        bottomNav.visibility = if (connected) View.VISIBLE else View.GONE
        btnLogout.visibility = if (connected) View.VISIBLE else View.GONE
        tvLiveIndicator.visibility = if (connected) View.VISIBLE else View.GONE

        tvHeaderTitle.text = when (target) {
            Screen.CONNECT -> getString(R.string.app_name)
            Screen.HOME -> "الرئيسية"
            Screen.DEVICES -> "الأجهزة"
            Screen.NETWORK -> "الشبكة"
            Screen.BLOCKING -> "الحماية وDNS"
            Screen.SECURITY -> "الأمان والنسخ"
            Screen.DIAGNOSTICS -> "التشخيص"
        }
        tvHeaderSubtitle.text = if (target != Screen.CONNECT) {
            routerInfo?.let { "${it.model} • ${it.gatewayIp}" } ?: activeAdapter.displayNameArabic
        } else {
            getString(R.string.app_subtitle)
        }
        updateNavColors()
    }

    private fun updateNavColors() {
        UiTheme.applyNavItemStyle(navHome, activeScreen == Screen.HOME, isDarkMode)
        UiTheme.applyNavItemStyle(navDevices, activeScreen == Screen.DEVICES, isDarkMode)
        UiTheme.applyNavItemStyle(navNetwork, activeScreen == Screen.NETWORK, isDarkMode)
        UiTheme.applyNavItemStyle(navBlocking, activeScreen == Screen.BLOCKING, isDarkMode)
        UiTheme.applyNavItemStyle(navSecurity, activeScreen == Screen.SECURITY, isDarkMode)
    }

    private fun modelName(): String = routerInfo?.model ?: activeAdapter.displayNameArabic
    private fun showConnectError(msg: String) {
        tvConnectError.text = msg
        UiTheme.applyBannerStyle(tvConnectError, UiTheme.Tone.DANGER, isDarkMode)
        tvConnectError.visibility = View.VISIBLE
    }
    private fun showBanner(msg: String, isError: Boolean) {
        val concise = msg.replace("\n", " ").trim().let {
            if (it.length > 140) it.take(137) + "..." else it
        }
        // Deduplicate identical messages so banners never repeat/spam the user.
        if (bannerContainer.visibility == View.VISIBLE && lastBannerMessage == concise) return
        lastBannerMessage = concise
        lastBannerTone = if (isError) UiTheme.Tone.DANGER else UiTheme.Tone.OK
        tvGlobalBanner.text = concise
        btnBannerDetails.visibility = if (isError && activeScreen != Screen.DIAGNOSTICS) View.VISIBLE else View.GONE
        UiTheme.applyBannerContainerStyle(bannerContainer, tvGlobalBanner, btnBannerDetails, btnBannerClose, lastBannerTone, isDarkMode)
        bannerContainer.visibility = View.VISIBLE
    }
    private fun hideBanner() {
        bannerContainer.visibility = View.GONE
        lastBannerMessage = ""
    }
    private fun setLoading(loading: Boolean, text: String = "جارٍ التحميل...") {
        isBusy = loading
        loadingBar.visibility = if (loading) View.VISIBLE else View.GONE
        tvLoadingText.text = text
        btnConnect.isEnabled = !loading
    }

    companion object {
        private const val AUTO_REFRESH_INTERVAL_MS = 15_000L
    }
}
