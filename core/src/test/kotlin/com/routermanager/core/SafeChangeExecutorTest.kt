package com.routermanager.core

import com.routermanager.core.api.RouterAdapter
import com.routermanager.core.api.SafeChangeExecutor
import com.routermanager.core.model.AdapterResult
import com.routermanager.core.model.BackupRecord
import com.routermanager.core.model.BackupSnapshot
import com.routermanager.core.model.ClientLimitConfig
import com.routermanager.core.model.ConnectedDevice
import com.routermanager.core.model.MacFilterPolicy
import com.routermanager.core.model.MacFilterState
import com.routermanager.core.model.ProbeResult
import com.routermanager.core.model.RouterCapabilities
import com.routermanager.core.model.RouterCredentials
import com.routermanager.core.model.RouterError
import com.routermanager.core.model.RouterInfo
import com.routermanager.core.model.SecurityAudit
import com.routermanager.core.storage.BackupDigest
import com.routermanager.core.storage.BackupStore
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SafeChangeExecutorTest {

    @Test
    fun reportsVerificationMismatchHonestlyWhenModemIgnoresLimitChange() {
        val fakeAdapter = FakeAdapter(ignoreWrites = true)
        val executor = SafeChangeExecutor(SimpleStore())

        val result = executor.applyClientLimit(
            adapter = fakeAdapter,
            model = "FakeModel",
            config = ClientLimitConfig(enabled = true, maxClients = 4)
        )
        assertTrue(result is AdapterResult.Success)
        val outcome = (result as AdapterResult.Success).data
        assertTrue(outcome.applied)
        assertFalse(outcome.verified)
        assertTrue(outcome.messageArabic.contains("مختلفة"))
    }

    @Test
    fun rejectsUnsupportedFeatureExplicitlyInArabic() {
        val adapter = FakeAdapter(supportClientLimit = false)
        val executor = SafeChangeExecutor(SimpleStore())

        val result = executor.applyClientLimit(
            adapter = adapter,
            model = "FakeModel",
            config = ClientLimitConfig(enabled = true, maxClients = 5)
        )
        assertTrue(result is AdapterResult.Failure)
        val err = (result as AdapterResult.Failure).error
        assertTrue(err is RouterError.UnsupportedFeature)
        assertTrue(err.messageArabic.contains("غير مدعومة على مودمك"))
    }

    @Test
    fun rejectsOutOfBoundsClientLimitWithoutCallingModem() {
        val adapter = FakeAdapter()
        val executor = SafeChangeExecutor(SimpleStore())

        val result = executor.applyClientLimit(
            adapter = adapter,
            model = "FakeModel",
            config = ClientLimitConfig(enabled = true, maxClients = 99, supportedMin = 1, supportedMax = 32)
        )
        assertTrue(result is AdapterResult.Failure)
        assertTrue((result as AdapterResult.Failure).error is RouterError.InvalidInput)
        assertEquals(0, adapter.backupCalls)
    }

    private class SimpleStore : BackupStore {
        private val data = mutableMapOf<String, BackupSnapshot>()
        private var seq = 1
        override fun save(adapterId: String, model: String, reason: String, payload: ByteArray): BackupRecord {
            val id = "id-${seq++}"
            val r = BackupRecord(id, adapterId, model, 0L, reason, payload.size, BackupDigest.sha256Short(payload))
            data[id] = BackupSnapshot(r, payload)
            return r
        }
        override fun list(): List<BackupRecord> = data.values.map { it.record }
        override fun load(id: String): BackupSnapshot? = data[id]
        override fun delete(id: String): Boolean = data.remove(id) != null
    }

    private class FakeAdapter(
        private val ignoreWrites: Boolean = false,
        private val supportClientLimit: Boolean = true
    ) : RouterAdapter {
        var backupCalls = 0
        private var currentLimit = ClientLimitConfig(enabled = false, maxClients = 16)

        override val adapterId = "fake"
        override val displayNameArabic = "Fake"
        override val supportedModels = listOf("Fake")
        override val capabilities = RouterCapabilities(
            connectedDevices = true,
            estimatedPacketActivity = false,
            exactByteQuotas = false,
            clientLimit = supportClientLimit,
            macBlockAllow = true,
            backupRestore = true,
            securityAudit = false,
            qosSpeedLimit = false,
            schedules = false
        )

        override fun probe(gatewayIp: String) = AdapterResult.Success(ProbeResult(true, adapterId, "Fake"))
        override fun login(credentials: RouterCredentials) = getRouterInfo()
        override fun logout() {}
        override fun getRouterInfo() = AdapterResult.Success(RouterInfo(adapterId, "Fake", "1.0", "192.168.1.1"))
        override fun getConnectedDevices() = AdapterResult.Success(emptyList<ConnectedDevice>())
        override fun getClientLimit() = AdapterResult.Success(currentLimit)
        override fun setClientLimit(config: ClientLimitConfig): AdapterResult<Unit> {
            if (!ignoreWrites) currentLimit = config
            return AdapterResult.Success(Unit)
        }
        override fun getMacFilterState() = AdapterResult.Success(MacFilterState(false, MacFilterPolicy.DENY_LIST, emptySet()))
        override fun setDeviceBlocked(mac: String, blocked: Boolean) = AdapterResult.Success(Unit)
        override fun downloadBackup(): AdapterResult<ByteArray> {
            backupCalls++
            return AdapterResult.Success("fake-backup".toByteArray())
        }
        override fun restoreBackup(payload: ByteArray) = AdapterResult.Success(Unit)
        override fun getSecurityAudit() = AdapterResult.Success(SecurityAudit(false))
    }
}
