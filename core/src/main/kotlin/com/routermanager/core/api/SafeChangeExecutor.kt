package com.routermanager.core.api

import com.routermanager.core.model.AdapterResult
import com.routermanager.core.model.BackupRecord
import com.routermanager.core.model.ClientLimitConfig
import com.routermanager.core.model.MacFilterPolicy
import com.routermanager.core.model.RouterError
import com.routermanager.core.model.VerifiedChangeResult
import com.routermanager.core.storage.BackupStore

/**
 * Enforces the mandatory safety pipeline for EVERY mutating modem operation:
 * 1. Take and persist a local configuration backup FIRST (abort if backup fails).
 * 2. Execute the requested change.
 * 3. Re-read actual state from the modem to verify the change took effect.
 * 4. Return an explicit Arabic result summarizing backup + apply + verification.
 */
class SafeChangeExecutor(
    private val backupStore: BackupStore
) {

    fun createManualBackup(
        adapter: RouterAdapter,
        model: String,
        reason: String = "نسخة احتياطية يدوية"
    ): AdapterResult<BackupRecord> {
        val payloadResult = adapter.downloadBackup()
        if (payloadResult is AdapterResult.Failure) {
            return AdapterResult.Failure(RouterError.BackupFailed(payloadResult.error.messageArabic))
        }
        val payload = (payloadResult as AdapterResult.Success).data
        if (payload.isEmpty()) {
            return AdapterResult.Failure(RouterError.BackupFailed("ملف النسخة الاحتياطية فارغ."))
        }
        return try {
            val saved = backupStore.save(
                adapterId = adapter.adapterId,
                model = model,
                reason = reason,
                payload = payload
            )
            AdapterResult.Success(saved)
        } catch (e: Exception) {
            AdapterResult.Failure(RouterError.BackupFailed(e.message ?: "تعذّر حفظ الملف على الجوال."))
        }
    }

    fun applyClientLimit(
        adapter: RouterAdapter,
        model: String,
        config: ClientLimitConfig
    ): AdapterResult<VerifiedChangeResult> {
        if (!adapter.capabilities.clientLimit) {
            return AdapterResult.Failure(RouterError.UnsupportedFeature("حد عدد الأجهزة"))
        }
        if (config.maxClients !in config.supportedMin..config.supportedMax) {
            return AdapterResult.Failure(
                RouterError.InvalidInput(
                    "العدد الأقصى يجب أن يكون بين ${config.supportedMin} و${config.supportedMax}."
                )
            )
        }

        val backup = when (val b = createManualBackup(adapter, model, "قبل تعديل حد عدد الأجهزة")) {
            is AdapterResult.Success -> b.data
            is AdapterResult.Failure -> return b
        }

        val write = adapter.setClientLimit(config)
        if (write is AdapterResult.Failure) {
            return AdapterResult.Success(
                VerifiedChangeResult(
                    applied = false,
                    verified = false,
                    backupRecord = backup,
                    messageArabic = "تم حفظ نسخة احتياطية (${backup.sha256Short}) لكن فشل تطبيق حد العدد: ${write.error.messageArabic}"
                )
            )
        }

        val verifyRead = adapter.getClientLimit()
        if (verifyRead is AdapterResult.Failure) {
            return AdapterResult.Success(
                VerifiedChangeResult(
                    applied = true,
                    verified = false,
                    backupRecord = backup,
                    messageArabic = "تم حفظ نسخة احتياطية وأُرسل التعديل، لكن تعذّر التحقق بإعادة القراءة: ${verifyRead.error.messageArabic}"
                )
            )
        }

        val actual = (verifyRead as AdapterResult.Success).data
        val matched = actual.enabled == config.enabled &&
            (!config.enabled || actual.maxClients == config.maxClients)

        return AdapterResult.Success(
            VerifiedChangeResult(
                applied = true,
                verified = matched,
                backupRecord = backup,
                messageArabic = if (matched) {
                    if (config.enabled) {
                        "تم بنجاح والتحقق من الحالة: تم تفعيل حد الأجهزة على ${actual.maxClients} جهازًا. حُفظت نسخة احتياطية قبل التغيير."
                    } else {
                        "تم بنجاح والتحقق من الحالة: تم إيقاف حد عدد الأجهزة. حُفظت نسخة احتياطية قبل التغيير."
                    }
                } else {
                    "أُرسل التعديل لكن القراءة التالية أعطت حالة مختلفة (مفعّل: ${if (actual.enabled) "نعم" else "لا"}، الحد: ${actual.maxClients}). راجع المودم أو استعد النسخة الاحتياطية."
                }
            )
        )
    }

    fun applyDeviceBlock(
        adapter: RouterAdapter,
        model: String,
        mac: String,
        blocked: Boolean,
        deviceLabel: String
    ): AdapterResult<VerifiedChangeResult> {
        if (!adapter.capabilities.macBlockAllow) {
            return AdapterResult.Failure(RouterError.UnsupportedFeature("منع/سماح جهاز (MAC Filter)"))
        }
        val normalizedMac = normalizeMac(mac)
            ?: return AdapterResult.Failure(RouterError.InvalidInput("عنوان MAC غير صالح: $mac"))

        val reason = if (blocked) "قبل منع الجهاز $deviceLabel" else "قبل السماح للجهاز $deviceLabel"
        val backup = when (val b = createManualBackup(adapter, model, reason)) {
            is AdapterResult.Success -> b.data
            is AdapterResult.Failure -> return b
        }

        val write = adapter.setDeviceBlocked(normalizedMac, blocked)
        if (write is AdapterResult.Failure) {
            val action = if (blocked) "منع" else "السماح لـ"
            return AdapterResult.Success(
                VerifiedChangeResult(
                    applied = false,
                    verified = false,
                    backupRecord = backup,
                    messageArabic = "تم حفظ نسخة احتياطية (${backup.sha256Short}) لكن فشل $action الجهاز: ${write.error.messageArabic}"
                )
            )
        }

        val verifyRead = adapter.getMacFilterState()
        if (verifyRead is AdapterResult.Failure) {
            return AdapterResult.Success(
                VerifiedChangeResult(
                    applied = true,
                    verified = false,
                    backupRecord = backup,
                    messageArabic = "تم حفظ نسخة احتياطية وأُرسل الطلب، لكن تعذّر التحقق بإعادة القراءة: ${verifyRead.error.messageArabic}"
                )
            )
        }

        val state = (verifyRead as AdapterResult.Success).data
        val isListed = state.entries.any { it.equals(normalizedMac, ignoreCase = true) }
        val verified = when (state.policy) {
            MacFilterPolicy.DENY_LIST -> if (blocked) (state.enabled && isListed) else !isListed
            MacFilterPolicy.ALLOW_LIST -> if (blocked) !isListed else (state.enabled && isListed)
            MacFilterPolicy.UNKNOWN -> false
        }

        val verb = if (blocked) "منع" else "السماح لـ"
        return AdapterResult.Success(
            VerifiedChangeResult(
                applied = true,
                verified = verified,
                backupRecord = backup,
                messageArabic = if (verified) {
                    "تم $verb الجهاز «$deviceLabel» ($normalizedMac) والتحقق من قائمة المودم بنجاح. حُفظت نسخة احتياطية قبل التغيير."
                } else {
                    "أُرسل طلب $verb الجهاز «$deviceLabel» لكن التحقق بعد التنفيذ لم يؤكد التغيير في قائمة MAC. راجع المودم أو استعد النسخة الاحتياطية."
                }
            )
        )
    }

    fun restoreBackupWithSafetySnapshot(
        adapter: RouterAdapter,
        model: String,
        targetBackupId: String
    ): AdapterResult<VerifiedChangeResult> {
        if (!adapter.capabilities.backupRestore) {
            return AdapterResult.Failure(RouterError.UnsupportedFeature("النسخ الاحتياطي والاستعادة"))
        }
        val snapshot = backupStore.load(targetBackupId)
            ?: return AdapterResult.Failure(RouterError.InvalidInput("تعذّر العثور على ملف النسخة الاحتياطية على الجوال."))

        val safetyBackup = when (val b = createManualBackup(adapter, model, "لقطة أمان قبل الاستعادة")) {
            is AdapterResult.Success -> b.data
            is AdapterResult.Failure -> return b
        }

        val restore = adapter.restoreBackup(snapshot.payload)
        if (restore is AdapterResult.Failure) {
            return AdapterResult.Success(
                VerifiedChangeResult(
                    applied = false,
                    verified = false,
                    backupRecord = safetyBackup,
                    messageArabic = "حُفظت لقطة أمان لكن فشلت الاستعادة: ${restore.error.messageArabic}"
                )
            )
        }

        // After a restore the modem may reboot briefly; attempt a non-fatal status check.
        val verifyRead = adapter.getRouterInfo()
        val verified = verifyRead is AdapterResult.Success
        return AdapterResult.Success(
            VerifiedChangeResult(
                applied = true,
                verified = verified,
                backupRecord = safetyBackup,
                messageArabic = if (verified) {
                    "تمت استعادة النسخة الاحتياطية (${snapshot.record.sha256Short}) والتحقق من استجابة المودم. حُفظت لقطة أمان قبل الاستعادة."
                } else {
                    "أُرسلت النسخة الاحتياطية للمودم (${snapshot.record.sha256Short}) وحُفظت لقطة أمان قبلها. قد يعيد المودم التشغيل الآن؛ انتظر دقيقة ثم أعد الاتصال للتحقق."
                }
            )
        )
    }

    companion object {
        private val MAC_REGEX = Regex("^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$")

        fun normalizeMac(raw: String): String? {
            val trimmed = raw.trim()
            if (!MAC_REGEX.matches(trimmed)) return null
            return trimmed.replace("-", ":").uppercase()
        }
    }
}
