package com.routermanager.core.adapters.dsl124

/**
 * Isolated web UI endpoints and form field names for D-Link DSL-124 (ME_1.00).
 *
 * IMPORTANT TRANSPARENCY NOTE:
 * - Backup endpoint (`submit.htm?saveconf.htm=Back+Settings`) matches publicly documented
 *   DSL-124 ME_1.00 behavior (CVE-2023-53974 / Realtek-DLink `submit.htm` firmware family).
 * - Navigation sections (`Device Info`, `Wireless Clients`, `DHCP Clients`, `Client Limit`,
 *   `MAC Filter`, `Access Control List`) match the official D-Link DSL-124 v1.00 manual.
 * - Exact CGI/HTM paths and form field names marked PROVISIONAL below MUST be verified
 *   against a live DSL-124 ME_1.00 modem capture by the project owner during acceptance testing.
 *
 * PPPoE/WAN setup and firmware upgrade paths are INTENTIONALLY omitted.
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

    // Advanced Wireless -> Client Limit (PROVISIONAL)
    const val WLAN_ADVANCED_PAGE = "/wladvanced.htm"
    const val WLAN_ADVANCED_SUBMIT = "/submit.htm"

    // Filtering Options -> MAC Filter (PROVISIONAL)
    const val MAC_FILTER_PAGE = "/fw-macfilter.htm"
    const val MAC_FILTER_SUBMIT = "/submit.htm"

    // Maintenance -> Backup / Restore
    const val BACKUP_SUBMIT = "/submit.htm"
    const val BACKUP_FORM_KEY = "submit.htm?saveconf.htm"
    const val BACKUP_FORM_VALUE = "Back Settings"
    const val RESTORE_SUBMIT = "/restore.htm"

    // Advanced -> Access Control List / Security flags (PROVISIONAL)
    const val ACL_SECURITY_PAGE = "/acl.htm"

    // Prohibited paths guard — enforced in adapter helper for safety
    val FORBIDDEN_PATH_KEYWORDS = listOf(
        "wan", "pppoe", "pppoa", "firmware", "upgrade", "upload_fw", "fwupgrade"
    )
}
