package com.routermanager.core.adapters.dsl124

/**
 * Isolated web UI endpoints and form field names for D-Link DSL-124 (ME_1.00).
 *
 * IMPORTANT TRANSPARENCY NOTE:
 * - Backup endpoint (`submit.htm?saveconf.htm=Back+Settings`) matches publicly documented
 *   DSL-124 ME_1.00 behavior (CVE-2023-53974 / Realtek-DLink `submit.htm` firmware family).
 * - Navigation sections (`Wireless Setup`, `DHCP Server`, `Access Control List`, `Parent Control`,
 *   `URL Block`, `Online Time Limit`, `Schedules`, `MAC Filter`, `DOS Settings`, `QoS`)
 *   match the official D-Link DSL-124 v1.00 manual.
 * - Exact CGI/HTM paths and form field names marked PROVISIONAL below MUST be verified
 *   against a live DSL-124 ME_1.00 modem capture by the project owner during acceptance testing.
 *
 * PPPoE/WAN setup and firmware upgrade paths are INTENTIONALLY omitted and blocked by guard.
 */
object Dsl124Endpoints {
    // Login & session (PROVISIONAL paths/fields — supports Basic Auth fallback as well)
    const val LOGIN_PAGE = "/login.htm"
    const val LOGIN_SUBMIT = "/login.cgi"
    const val LOGIN_SUBMIT_ALT = "/submit.htm"
    const val LOGOUT = "/logout.htm"

    // Status pages (from manual: STATUS -> Device Info, Wireless Clients, DHCP Clients)
    const val STATUS_DEVICE = "/status.htm"
    const val STATUS_WIRELESS_CLIENTS = "/wlstatbl.htm"
    const val STATUS_DHCP_CLIENTS = "/dhcptbl.htm"

    // Wireless Setup (Phase 2 — PROVISIONAL)
    const val WIFI_BASIC_PAGE = "/wlbasic.htm"
    const val WIFI_SECURITY_PAGE = "/wlwpa.htm"
    const val WIFI_SUBMIT = "/submit.htm"

    // Advanced Wireless -> Client Limit (PROVISIONAL)
    const val WLAN_ADVANCED_PAGE = "/wladvanced.htm"
    const val WLAN_ADVANCED_SUBMIT = "/submit.htm"

    // Filtering Options -> MAC Filter (PROVISIONAL)
    const val MAC_FILTER_PAGE = "/fw-macfilter.htm"
    const val MAC_FILTER_SUBMIT = "/submit.htm"

    // Maintenance -> Backup / Restore / Reboot / Admin Password
    // Documented DSL-124 ME_1.00 (Server: Virtual Web 0.9, EDB-51129 / CVE-2023-53974):
    //   POST /form2saveConf.cgi  body: submit.htm?saveconf.htm=Back+Settings
    //   Response: Content-Type: application/octet-stream;  Content-Disposition: attachment;filename="config.img"
    //   Body: <Config_Information_File_8671>...</Config_Information_File_8671>
    const val BACKUP_PAGE = "/saveconf.htm"
    const val BACKUP_PRIMARY_CGI = "/form2saveConf.cgi"
    const val BACKUP_SUBMIT = "/submit.htm"
    const val BACKUP_FORM_KEY = "submit.htm?saveconf.htm"
    const val BACKUP_FORM_VALUE = "Back Settings"
    const val BACKUP_RAW_BODY = "submit.htm?saveconf.htm=Back+Settings"
    val BACKUP_CANDIDATES = listOf(
        "/form2saveConf.cgi",
        "/submit.htm",
        "/form2saveconf.cgi"
    )
    const val RESTORE_SUBMIT = "/restore.htm"
    const val REBOOT_SUBMIT = "/reboot.htm"           // PROVISIONAL
    const val ADMIN_PASSWORD_SUBMIT = "/password.htm" // PROVISIONAL

    // Advanced -> Access Control List / Firewall / DoS (PROVISIONAL)
    const val ACL_SECURITY_PAGE = "/acl.htm"
    const val ACL_SECURITY_SUBMIT = "/submit.htm"
    const val FIREWALL_DOS_PAGE = "/dos.htm"

    // Setup -> Local Network -> DHCP Server & Static Leases (PROVISIONAL)
    const val DHCP_PAGE = "/dhcpd.htm"
    const val DHCP_STATIC_PAGE = "/dhcpd_static.htm"
    const val DHCP_SUBMIT = "/submit.htm"

    // Advanced -> Schedules / Online Time Limit (PROVISIONAL)
    const val SCHEDULES_PAGE = "/schedule.htm"
    const val SCHEDULES_SUBMIT = "/submit.htm"

    // Advanced -> QoS Priority (PROVISIONAL)
    const val QOS_PAGE = "/qos.htm"
    const val QOS_SUBMIT = "/submit.htm"

    // Advanced -> Parent Control / URL Block
    // FIELD REPORT (DSL-124 ME_1.00): GET /urlfilter.htm returned 404 and POST /submit.htm closed the socket.
    // DLinkDsl124Adapter now discovers real pages/forms via Dsl124MenuDiscovery instead of calling these directly.
    const val URL_BLOCK_PAGE = "/urlfilter.htm"
    const val URL_BLOCK_SUBMIT = "/submit.htm"

    // Prohibited path keywords guard — enforced strictly against URL paths only
    val FORBIDDEN_PATH_KEYWORDS = listOf(
        "wan", "pppoe", "pppoa", "firmware", "upgrade", "upload_fw", "fwupgrade"
    )
}
