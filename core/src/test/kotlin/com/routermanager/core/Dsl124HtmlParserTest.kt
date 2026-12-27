package com.routermanager.core

import com.routermanager.core.adapters.dsl124.Dsl124HtmlParser
import com.routermanager.core.api.SafeChangeExecutor
import com.routermanager.core.model.ConnectedDevice
import com.routermanager.core.model.ConnectionType
import com.routermanager.core.model.MacFilterPolicy
import com.routermanager.core.model.RouterCredentials
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class Dsl124HtmlParserTest {

    @Test
    fun credentialsToStringNeverExposesPassword() {
        val creds = RouterCredentials("192.168.1.1", "admin", "SuperSecret123!")
        val rendered = creds.toString()
        assertFalse(rendered.contains("SuperSecret123!"))
        assertTrue(rendered.contains("***"))
    }

    @Test
    fun normalizeMacAcceptsColonAndDashFormats() {
        assertEquals("AA:BB:CC:DD:EE:FF", SafeChangeExecutor.normalizeMac("aa-bb-cc-dd-ee-ff"))
        assertEquals("02:11:22:33:44:55", SafeChangeExecutor.normalizeMac(" 02:11:22:33:44:55 "))
        assertNull(SafeChangeExecutor.normalizeMac("not-a-mac"))
    }

    @Test
    fun displayNamePrefersLocalAliasThenHostnameThenArabicFallback() {
        val dev = ConnectedDevice(
            mac = "02:AA:BB:CC:DD:EF",
            ip = "192.168.1.50",
            hostname = "Pixel-7",
            connectionType = ConnectionType.WIFI
        )
        assertEquals("هاتف أحمد", dev.displayName("هاتف أحمد"))
        assertEquals("Pixel-7", dev.displayName(null))

        val unnamed = dev.copy(hostname = "*")
        assertEquals("جهاز واي فاي (DD:EF)", unnamed.displayName())
    }

    @Test
    fun parseMacFilterHandlesUnquotedAttributesAndDenyPolicy() {
        val html = """
            <html><body>
              <input type=checkbox name=enableMacFilter value=1 checked>
              <select name=defaultPolicy>
                <option value=deny selected>Deny</option>
                <option value=allow>Allow</option>
              </select>
              <table>
                <tr><td>02:11:22:33:44:55</td></tr>
              </table>
            </body></html>
        """.trimIndent()
        val state = Dsl124HtmlParser.parseMacFilter(html)
        assertTrue(state.enabled)
        assertEquals(MacFilterPolicy.DENY_LIST, state.policy)
        assertEquals(setOf("02:11:22:33:44:55"), state.entries)
    }

    @Test
    fun parseEmptyTablesReturnsEmptyListSafely() {
        assertTrue(Dsl124HtmlParser.parseWirelessClients("<html><body><table></table></body></html>").isEmpty())
        assertTrue(Dsl124HtmlParser.parseDhcpClients("<html><body>No leases</body></html>").isEmpty())
    }
}
