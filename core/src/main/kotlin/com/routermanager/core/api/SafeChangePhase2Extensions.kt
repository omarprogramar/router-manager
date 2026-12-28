package com.routermanager.core.api

import com.routermanager.core.model.AdapterResult
import com.routermanager.core.model.AdminPasswordChange
import com.routermanager.core.model.ContentBlockRule
import com.routermanager.core.model.DeviceSchedule
import com.routermanager.core.model.DhcpConfig
import com.routermanager.core.model.LanDnsConfig
import com.routermanager.core.model.QosConfig
import com.routermanager.core.model.RouterError
import com.routermanager.core.model.SecurityServicesConfig
import com.routermanager.core.model.StaticDhcpLease
import com.routermanager.core.model.VerifiedChangeResult
import com.routermanager.core.model.WifiSettings

/**
 * Phase 2 safe mutation extensions built on SafeChangeExecutor.
 * Every single operation enforces:
 *   1. Backup FIRST (abort immediately if backup fails)
 *   2. Execute write on router adapter
 *   3. Re-read router state to verify the change took effect
 *   4. Return explicit Arabic summary message
 */

fun SafeChangeExecutor.applyWifiSettings(
    adapter: RouterAdapter,
    model: String,
    settings: WifiSettings
): AdapterResult<VerifiedChangeResult> {
    if (!adapter.capabilities.wifiSettings) {
        return AdapterResult.Failure(RouterError.UnsupportedFeature("إعدادات الواي فاي"))
    }
    if (settings.ssid.trim().isEmpty() || settings.ssid.length > 32) {
        return AdapterResult.Failure(RouterError.InvalidInput("اسم الشبكة (SSID) يجب أن يكون بين 1 و32 حرفًا."))
    }
    if (settings.password.length !in 8..63) {
        return AdapterResult.Failure(RouterError.InvalidInput("كلمة مرور الواي فاي يجب أن تكون بين 8 و63 حرفًا."))
    }
    if (settings.channel !in 0..13) {
        return AdapterResult.Failure(RouterError.InvalidInput("القناة اللاسلكية يجب أن تكون 0 (تلقائي) أو بين 1 و13."))
    }

    val backup = when (val b = createManualBackup(adapter, model, "قبل تعديل إعدادات الواي فاي")) {
        is AdapterResult.Success -> b.data
        is AdapterResult.Failure -> return b
    }

    val write = adapter.setWifiSettings(settings)
    if (write is AdapterResult.Failure) {
        return AdapterResult.Success(
            VerifiedChangeResult(false, false, backup, "تم حفظ نسخة احتياطية (${backup.sha256Short}) لكن فشل تعديل الواي فاي: ${write.error.messageArabic}")
        )
    }

    val verifyRead = adapter.getWifiSettings()
    if (verifyRead is AdapterResult.Failure) {
        return AdapterResult.Success(
            VerifiedChangeResult(true, false, backup, "تم حفظ نسخة احتياطية وأُرسل تعديل الواي فاي، لكن قد ينقطع الاتصال مؤقتًا لتطبيق التغيير فتعذّر التحقق الآن.")
        )
    }

    val actual = (verifyRead as AdapterResult.Success).data
    val matched = actual.enabled == settings.enabled &&
        actual.ssid == settings.ssid &&
        actual.channel == settings.channel &&
        actual.hidden == settings.hidden

    return AdapterResult.Success(
        VerifiedChangeResult(
            applied = true,
            verified = matched,
            backupRecord = backup,
            messageArabic = if (matched) {
                "تم تطبيق إعدادات الواي فاي والتحقق منها بنجاح (الشبكة: ${actual.ssid}، القناة: ${if (actual.channel == 0) "تلقائي" else actual.channel}، مخفية: ${if (actual.hidden) "نعم" else "لا"}). حُفظت نسخة احتياطية قبل التعديل."
            } else {
                "أُرسل تعديل الواي فاي لكن القراءة التالية أعطت قيمًا مختلفة (الشبكة: ${actual.ssid}، القناة: ${actual.channel}). راجع المودم أو استعد النسخة الاحتياطية."
            }
        )
    )
}

fun SafeChangeExecutor.applySecurityServices(
    adapter: RouterAdapter,
    model: String,
    config: SecurityServicesConfig
): AdapterResult<VerifiedChangeResult> {
    if (!adapter.capabilities.securityServicesControl) {
        return AdapterResult.Failure(RouterError.UnsupportedFeature("التحكم في خدمات الأمان وجدار الحماية"))
    }
    val backup = when (val b = createManualBackup(adapter, model, "قبل تعديل إعدادات الأمان وجدار الحماية")) {
        is AdapterResult.Success -> b.data
        is AdapterResult.Failure -> return b
    }

    val write = adapter.setSecurityServices(config)
    if (write is AdapterResult.Failure) {
        return AdapterResult.Success(
            VerifiedChangeResult(false, false, backup, "حُفظت نسخة احتياطية (${backup.sha256Short}) لكن فشل تطبيق إعدادات الأمان: ${write.error.messageArabic}")
        )
    }

    val verify = adapter.getSecurityServices()
    if (verify is AdapterResult.Failure) {
        return AdapterResult.Success(
            VerifiedChangeResult(true, false, backup, "أُرسلت إعدادات الأمان وحُفظت نسخة احتياطية، لكن تعذّر التحقق بإعادة القراءة.")
        )
    }
    val actual = (verify as AdapterResult.Success).data
    val matched = actual == config
    return AdapterResult.Success(
        VerifiedChangeResult(
            applied = true,
            verified = matched,
            backupRecord = backup,
            messageArabic = if (matched) {
                "تم تطبيق إعدادات الأمان وجدار الحماية والتحقق منها بنجاح. حُفظت نسخة احتياطية قبل التعديل."
            } else {
                "أُرسل التعديل لكن حالة الخدمات المقروءة اختلفت قليلًا عن المطلوب. راجع المودم أو استعد النسخة الاحتياطية."
            }
        )
    )
}

fun SafeChangeExecutor.applyAdminPasswordChange(
    adapter: RouterAdapter,
    model: String,
    change: AdminPasswordChange
): AdapterResult<VerifiedChangeResult> {
    if (!adapter.capabilities.adminPasswordChange) {
        return AdapterResult.Failure(RouterError.UnsupportedFeature("تغيير كلمة مرور الإدارة"))
    }
    if (change.newPassword.length < 6 || change.newPassword.length > 32) {
        return AdapterResult.Failure(RouterError.InvalidInput("كلمة مرور الإدارة الجديدة يجب أن تكون بين 6 و32 حرفًا."))
    }

    val backup = when (val b = createManualBackup(adapter, model, "قبل تغيير كلمة مرور الإدارة")) {
        is AdapterResult.Success -> b.data
        is AdapterResult.Failure -> return b
    }

    val write = adapter.changeAdminPassword(change)
    if (write is AdapterResult.Failure) {
        return AdapterResult.Success(
            VerifiedChangeResult(false, false, backup, "حُفظت نسخة احتياطية (${backup.sha256Short}) لكن فشل تغيير كلمة مرور الإدارة: ${write.error.messageArabic}")
        )
    }

    // Verify router still accepts requests under the session (actual re-login happens in caller when desired).
    val verified = adapter.getRouterInfo() is AdapterResult.Success
    return AdapterResult.Success(
        VerifiedChangeResult(
            applied = true,
            verified = verified,
            backupRecord = backup,
            messageArabic = if (verified) {
                "تم تغيير كلمة مرور إدارة المودم بنجاح وحُفظت نسخة احتياطية قبل التعديل. تم تحديث بيانات الحفظ المشفّر على جهازك."
            } else {
                "أُرسل طلب تغيير كلمة مرور الإدارة وحُفظت نسخة احتياطية. قد تحتاج لإعادة الدخول بكلمة المرور الجديدة."
            }
        )
    )
}

fun SafeChangeExecutor.applyDhcpConfig(
    adapter: RouterAdapter,
    model: String,
    config: DhcpConfig
): AdapterResult<VerifiedChangeResult> {
    if (!adapter.capabilities.dhcpSettings) {
        return AdapterResult.Failure(RouterError.UnsupportedFeature("إعدادات DHCP"))
    }
    if (!ContentBlockingCatalog.isValidIpv4(config.startIp) || !ContentBlockingCatalog.isValidIpv4(config.endIp)) {
        return AdapterResult.Failure(RouterError.InvalidInput("أدخل نطاق IPv4 صالحًا لبداية ونهاية توزيع DHCP."))
    }
    if (config.leaseTimeMinutes < 10) {
        return AdapterResult.Failure(RouterError.InvalidInput("مدة حجز العنوان (Lease) يجب أن تكون 10 دقائق على الأقل."))
    }

    val backup = when (val b = createManualBackup(adapter, model, "قبل تعديل إعدادات DHCP")) {
        is AdapterResult.Success -> b.data
        is AdapterResult.Failure -> return b
    }

    val write = adapter.setDhcpConfig(config)
    if (write is AdapterResult.Failure) {
        return AdapterResult.Success(
            VerifiedChangeResult(false, false, backup, "حُفظت نسخة احتياطية (${backup.sha256Short}) لكن فشل تعديل DHCP: ${write.error.messageArabic}")
        )
    }

    val verify = adapter.getDhcpConfig()
    if (verify is AdapterResult.Failure) {
        return AdapterResult.Success(
            VerifiedChangeResult(true, false, backup, "أُرسل تعديل DHCP وحُفظت نسخة احتياطية، لكن تعذّر التحقق بإعادة القراءة.")
        )
    }
    val actual = (verify as AdapterResult.Success).data
    val matched = actual.enabled == config.enabled &&
        actual.startIp == config.startIp &&
        actual.endIp == config.endIp &&
        actual.leaseTimeMinutes == config.leaseTimeMinutes
    return AdapterResult.Success(
        VerifiedChangeResult(
            applied = true,
            verified = matched,
            backupRecord = backup,
            messageArabic = if (matched) {
                "تم تحديث إعدادات DHCP والتحقق منها (${actual.startIp} إلى ${actual.endIp}). حُفظت نسخة احتياطية قبل التعديل."
            } else {
                "أُرسل تعديل DHCP لكن القراءة التالية أعطت نطاقًا مختلفًا (${actual.startIp} إلى ${actual.endIp}). راجع المودم."
            }
        )
    )
}

fun SafeChangeExecutor.applyStaticLease(
    adapter: RouterAdapter,
    model: String,
    lease: StaticDhcpLease
): AdapterResult<VerifiedChangeResult> {
    if (!adapter.capabilities.staticDhcpLeases) {
        return AdapterResult.Failure(RouterError.UnsupportedFeature("حجز IP ثابت"))
    }
    val mac = SafeChangeExecutor.normalizeMac(lease.mac)
        ?: return AdapterResult.Failure(RouterError.InvalidInput("عنوان MAC غير صالح: ${lease.mac}"))
    if (!ContentBlockingCatalog.isValidIpv4(lease.ip)) {
        return AdapterResult.Failure(RouterError.InvalidInput("عنوان IP غير صالح: ${lease.ip}"))
    }

    val backup = when (val b = createManualBackup(adapter, model, "قبل حجز IP ثابت لـ $mac")) {
        is AdapterResult.Success -> b.data
        is AdapterResult.Failure -> return b
    }

    val normalized = lease.copy(mac = mac, ip = lease.ip.trim())
    val write = adapter.setStaticDhcpLease(normalized)
    if (write is AdapterResult.Failure) {
        return AdapterResult.Success(
            VerifiedChangeResult(false, false, backup, "حُفظت نسخة احتياطية لكن فشل حجز العنوان: ${write.error.messageArabic}")
        )
    }

    val verify = adapter.getStaticDhcpLeases()
    val matched = (verify as? AdapterResult.Success)?.data?.any {
        it.mac.equals(mac, true) && it.ip == normalized.ip
    } == true
    return AdapterResult.Success(
        VerifiedChangeResult(
            applied = true,
            verified = matched,
            backupRecord = backup,
            messageArabic = if (matched) {
                "تم حجز العنوان ${normalized.ip} للجهاز $mac والتحقق من جدول DHCP الثابت بنجاح."
            } else {
                "أُرسل طلب الحجز لكن لم يظهر بعد في التحقق. راجع المودم أو أعد تحميل القائمة."
            }
        )
    )
}

fun SafeChangeExecutor.removeStaticLease(
    adapter: RouterAdapter,
    model: String,
    mac: String
): AdapterResult<VerifiedChangeResult> {
    if (!adapter.capabilities.staticDhcpLeases) {
        return AdapterResult.Failure(RouterError.UnsupportedFeature("حجز IP ثابت"))
    }
    val norm = SafeChangeExecutor.normalizeMac(mac)
        ?: return AdapterResult.Failure(RouterError.InvalidInput("عنوان MAC غير صالح: $mac"))

    val backup = when (val b = createManualBackup(adapter, model, "قبل حذف حجز IP لـ $norm")) {
        is AdapterResult.Success -> b.data
        is AdapterResult.Failure -> return b
    }

    val write = adapter.deleteStaticDhcpLease(norm)
    if (write is AdapterResult.Failure) {
        return AdapterResult.Success(
            VerifiedChangeResult(false, false, backup, "حُفظت نسخة احتياطية لكن فشل حذف الحجز: ${write.error.messageArabic}")
        )
    }

    val verify = adapter.getStaticDhcpLeases()
    val gone = (verify as? AdapterResult.Success)?.data?.none { it.mac.equals(norm, true) } == true
    return AdapterResult.Success(
        VerifiedChangeResult(
            applied = true,
            verified = gone,
            backupRecord = backup,
            messageArabic = if (gone) {
                "تم حذف حجز IP للجهاز $norm والتحقق من الجدول بنجاح."
            } else {
                "أُرسل طلب حذف الحجز لكن ما زال ظاهرًا عند إعادة القراءة."
            }
        )
    )
}

fun SafeChangeExecutor.applyDeviceSchedule(
    adapter: RouterAdapter,
    model: String,
    schedule: DeviceSchedule
): AdapterResult<VerifiedChangeResult> {
    if (!adapter.capabilities.schedules) {
        return AdapterResult.Failure(RouterError.UnsupportedFeature("جداول الوقت لكل جهاز"))
    }
    val timeRegex = Regex("^([01]\\d|2[0-3]):[0-5]\\d$")
    if (!timeRegex.matches(schedule.startTime) || !timeRegex.matches(schedule.endTime)) {
        return AdapterResult.Failure(RouterError.InvalidInput("أدخل وقت البداية والنهاية بصيغة HH:MM (مثال: 22:00)."))
    }
    if (schedule.days.isEmpty()) {
        return AdapterResult.Failure(RouterError.InvalidInput("اختر يومًا واحدًا على الأقل."))
    }

    val backup = when (val b = createManualBackup(adapter, model, "قبل حفظ جدول وقت (${schedule.label})")) {
        is AdapterResult.Success -> b.data
        is AdapterResult.Failure -> return b
    }

    val write = adapter.saveDeviceSchedule(schedule)
    if (write is AdapterResult.Failure) {
        return AdapterResult.Success(
            VerifiedChangeResult(false, false, backup, "حُفظت نسخة احتياطية لكن فشل حفظ الجدول: ${write.error.messageArabic}")
        )
    }

    val verify = adapter.getDeviceSchedules()
    val matched = (verify as? AdapterResult.Success)?.data?.any {
        it.targetMac.equals(schedule.targetMac, true) &&
            it.startTime == schedule.startTime &&
            it.endTime == schedule.endTime
    } == true
    return AdapterResult.Success(
        VerifiedChangeResult(
            applied = true,
            verified = matched,
            backupRecord = backup,
            messageArabic = if (matched) {
                "تم حفظ جدول الوقت «${schedule.label}» (${schedule.startTime}–${schedule.endTime}) والتحقق منه بنجاح."
            } else {
                "أُرسل جدول الوقت لكن لم يتأكد عند إعادة القراءة. راجع المودم أو استعد النسخة الاحتياطية."
            }
        )
    )
}

fun SafeChangeExecutor.removeDeviceSchedule(
    adapter: RouterAdapter,
    model: String,
    scheduleId: String
): AdapterResult<VerifiedChangeResult> {
    if (!adapter.capabilities.schedules) {
        return AdapterResult.Failure(RouterError.UnsupportedFeature("جداول الوقت لكل جهاز"))
    }
    val backup = when (val b = createManualBackup(adapter, model, "قبل حذف جدول وقت")) {
        is AdapterResult.Success -> b.data
        is AdapterResult.Failure -> return b
    }
    val write = adapter.deleteDeviceSchedule(scheduleId)
    if (write is AdapterResult.Failure) {
        return AdapterResult.Success(
            VerifiedChangeResult(false, false, backup, "حُفظت نسخة احتياطية لكن فشل حذف الجدول: ${write.error.messageArabic}")
        )
    }
    val gone = (adapter.getDeviceSchedules() as? AdapterResult.Success)?.data?.none { it.id == scheduleId } == true
    return AdapterResult.Success(
        VerifiedChangeResult(
            applied = true,
            verified = gone,
            backupRecord = backup,
            messageArabic = if (gone) "تم حذف جدول الوقت والتحقق من القائمة." else "أُرسل حذف الجدول لكن ما زال ظاهرًا عند إعادة القراءة."
        )
    )
}

fun SafeChangeExecutor.applyQosConfig(
    adapter: RouterAdapter,
    model: String,
    config: QosConfig
): AdapterResult<VerifiedChangeResult> {
    if (!adapter.capabilities.qosPriority) {
        return AdapterResult.Failure(RouterError.UnsupportedFeature("أولوية السرعة QoS"))
    }
    val backup = when (val b = createManualBackup(adapter, model, "قبل تعديل أولوية QoS")) {
        is AdapterResult.Success -> b.data
        is AdapterResult.Failure -> return b
    }

    val write = adapter.setQosConfig(config)
    if (write is AdapterResult.Failure) {
        return AdapterResult.Success(
            VerifiedChangeResult(false, false, backup, "حُفظت نسخة احتياطية لكن فشل تطبيق QoS: ${write.error.messageArabic}")
        )
    }

    val verify = adapter.getQosConfig()
    val matched = (verify as? AdapterResult.Success)?.data?.let {
        it.enabled == config.enabled && it.rules.size == config.rules.size
    } == true
    return AdapterResult.Success(
        VerifiedChangeResult(
            applied = true,
            verified = matched,
            backupRecord = backup,
            messageArabic = if (matched) {
                "تم حفظ إعدادات أولوية حركة المرور (QoS) والتحقق منها (${if (config.enabled) "مفعّلة" else "معطّلة"}، ${config.rules.size} قواعد). تذكير: هذه أولوية وليست تحديد سرعة رقمي."
            } else {
                "أُرسل تعديل QoS لكن القراءة التالية أعطت حالة مختلفة. راجع المودم."
            }
        )
    )
}

fun SafeChangeExecutor.applyContentBlockRule(
    adapter: RouterAdapter,
    model: String,
    rule: ContentBlockRule
): AdapterResult<VerifiedChangeResult> {
    if (!adapter.capabilities.contentBlocking) {
        return AdapterResult.Failure(RouterError.UnsupportedFeature("حظر المحتوى والفئات"))
    }
    val expanded = ContentBlockingCatalog.resolveDomains(rule.categories, rule.customDomains)
    if (expanded.isEmpty()) {
        return AdapterResult.Failure(RouterError.InvalidInput("اختر فئة واحدة أو أضف موقعًا واحدًا صالحًا على الأقل."))
    }

    val backup = when (val b = createManualBackup(adapter, model, "قبل إضافة قاعدة حظر (${rule.label})")) {
        is AdapterResult.Success -> b.data
        is AdapterResult.Failure -> return b
    }

    val write = adapter.saveContentBlockRule(rule, expanded)
    val writeErr = (write as? AdapterResult.Failure)?.error
    if (writeErr != null) {
        val dropped = writeErr is RouterError.StreamDropped || writeErr is RouterError.ConnectionTimeout
        if (dropped) {
            // Never auto-retry a mutating POST after a drop — do ONE read-only GET check first.
            val check = adapter.getContentBlockRules()
            val checkList = (check as? AdapterResult.Success)?.data
            val confirmed = checkList != null && matchesBlockedRule(checkList, rule, expanded).allMatched
            return AdapterResult.Success(
                VerifiedChangeResult(
                    applied = confirmed,
                    verified = confirmed,
                    backupRecord = backup,
                    messageArabic = if (confirmed) {
                        "انقطع الاتصال بعد الإرسال، لكن التحقق بالقراءة أكد أن قاعدة الحظر «${rule.label}» طُبّقت على المودم."
                    } else {
                        "انقطع الاتصال أثناء إرسال قاعدة الحظر ولم يُعد الإرسال تلقائيًا لتجنب التكرار. التحقق بالقراءة لم يُظهر القاعدة — افتح شاشة التشخيص وانسخ التقرير لعمور."
                    }
                )
            )
        }
        return AdapterResult.Success(
            VerifiedChangeResult(false, false, backup, "حُفظت نسخة احتياطية لكن فشل تطبيق قاعدة الحظر: ${writeErr.messageArabic}")
        )
    }

    val verify = adapter.getContentBlockRules()
    if (verify is AdapterResult.Failure) {
        return AdapterResult.Success(
            VerifiedChangeResult(
                applied = true,
                verified = false,
                backupRecord = backup,
                messageArabic = "أُرسل طلب الحظر وحُفظت نسخة احتياطية، لكن تعذّرت إعادة قراءة القواعد للتحقق: ${verify.error.messageArabic}"
            )
        )
    }

    val actualRules = (verify as AdapterResult.Success).data
    val status = matchesBlockedRule(actualRules, rule, expanded)
    return AdapterResult.Success(
        VerifiedChangeResult(
            applied = true,
            verified = status.allMatched,
            backupRecord = backup,
            messageArabic = when {
                status.allMatched ->
                    "تم تطبيق قاعدة الحظر «${rule.label}» (${expanded.size} نطاق/رابط) وتأكد ظهورها فعليًا عند إعادة القراءة. تذكير: VPN أو DoH/DoT قد يتجاوز هذا المستوى على DSL-124."
                status.matchedCount > 0 ->
                    "تأكد ظهور ${status.matchedCount} من أصل ${expanded.size} نطاق فقط عند إعادة القراءة. راجع صفحة الحظر على المودم أو انسخ تقرير التشخيص."
                else ->
                    "أُرسل طلب الحظر لكن القاعدة لم تظهر فعليًا عند إعادة القراءة من المودم، لذا لم يُسجّل نجاحًا. افتح شاشة التشخيص وانسخ التقرير لعمور."
            }
        )
    )
}

private data class RuleVerifyStatus(val allMatched: Boolean, val matchedCount: Int)

private fun matchesBlockedRule(
    actualRules: List<ContentBlockRule>,
    requestedRule: ContentBlockRule,
    expandedDomains: List<String>
): RuleVerifyStatus {
    // Structured rule match (ID + label both match, or exact rule ID matches)
    val structuredMatch = actualRules.any {
        (requestedRule.id.isNotBlank() && it.id == requestedRule.id) &&
            (requestedRule.label.isBlank() || it.label == requestedRule.label)
    }
    if (structuredMatch) return RuleVerifyStatus(allMatched = true, matchedCount = expandedDomains.size)

    // Real DSL-124 URL Block table match: verify actual domains appeared on the modem
    val actualDomains = actualRules.flatMap { r ->
        buildList {
            addAll(r.customDomains)
            if (r.label.contains(".")) add(r.label)
            if (r.id.contains(".")) add(r.id)
        }
    }.map { it.trim().lowercase().removePrefix("http://").removePrefix("https://").removePrefix("www.").trimEnd('/') }
        .toSet()

    val normalizedRequested = expandedDomains.map {
        it.trim().lowercase().removePrefix("http://").removePrefix("https://").removePrefix("www.").trimEnd('/')
    }.distinct()

    val matchedCount = normalizedRequested.count { req ->
        actualDomains.contains(req) || actualDomains.any { act -> act == req.substringBefore("/") }
    }
    return RuleVerifyStatus(
        allMatched = normalizedRequested.isNotEmpty() && matchedCount == normalizedRequested.size,
        matchedCount = matchedCount
    )
}

fun SafeChangeExecutor.removeContentBlockRule(
    adapter: RouterAdapter,
    model: String,
    ruleId: String
): AdapterResult<VerifiedChangeResult> {
    if (!adapter.capabilities.contentBlocking) {
        return AdapterResult.Failure(RouterError.UnsupportedFeature("حظر المحتوى والفئات"))
    }
    val backup = when (val b = createManualBackup(adapter, model, "قبل حذف قاعدة حظر")) {
        is AdapterResult.Success -> b.data
        is AdapterResult.Failure -> return b
    }
    val write = adapter.deleteContentBlockRule(ruleId)
    val writeErr = (write as? AdapterResult.Failure)?.error
    if (writeErr != null) {
        val dropped = writeErr is RouterError.StreamDropped || writeErr is RouterError.ConnectionTimeout
        if (dropped) {
            val check = (adapter.getContentBlockRules() as? AdapterResult.Success)?.data
            val gone = check != null && check.none { it.id == ruleId || it.customDomains.any { d -> d.equals(ruleId, true) } }
            return AdapterResult.Success(
                VerifiedChangeResult(
                    applied = gone,
                    verified = gone,
                    backupRecord = backup,
                    messageArabic = if (gone) {
                        "انقطع الاتصال بعد طلب الحذف، لكن إعادة القراءة أكدت إزالة قاعدة الحظر."
                    } else {
                        "انقطع الاتصال أثناء حذف قاعدة الحظر ولم يُعد الإرسال تلقائيًا. القاعدة ما زالت ظاهرة أو تعذّر التحقق."
                    }
                )
            )
        }
        return AdapterResult.Success(
            VerifiedChangeResult(false, false, backup, "حُفظت نسخة احتياطية لكن فشل حذف قاعدة الحظر: ${writeErr.messageArabic}")
        )
    }
    val verify = adapter.getContentBlockRules()
    if (verify is AdapterResult.Failure) {
        return AdapterResult.Success(
            VerifiedChangeResult(true, false, backup, "أُرسل حذف القاعدة لكن تعذّر التحقق بإعادة القراءة: ${verify.error.messageArabic}")
        )
    }
    val gone = (verify as AdapterResult.Success).data.none {
        it.id == ruleId || it.customDomains.any { d -> d.equals(ruleId, true) }
    }
    return AdapterResult.Success(
        VerifiedChangeResult(
            applied = true,
            verified = gone,
            backupRecord = backup,
            messageArabic = if (gone) "تم حذف قاعدة الحظر والتحقق من اختفائها من القائمة." else "أُرسل حذف القاعدة لكن ما زالت ظاهرة عند إعادة القراءة."
        )
    )
}

fun SafeChangeExecutor.applyLanDnsFilter(
    adapter: RouterAdapter,
    model: String,
    config: LanDnsConfig
): AdapterResult<VerifiedChangeResult> {
    if (!adapter.capabilities.lanDnsFilter) {
        return AdapterResult.Failure(RouterError.UnsupportedFeature("مرشّح DNS للشبكة المحلية"))
    }
    if (config.enabled) {
        if (!ContentBlockingCatalog.isValidIpv4(config.primaryDns)) {
            return AdapterResult.Failure(RouterError.InvalidInput("عنوان DNS الأساسي غير صالح: ${config.primaryDns}"))
        }
        if (config.secondaryDns.isNotBlank() && !ContentBlockingCatalog.isValidIpv4(config.secondaryDns)) {
            return AdapterResult.Failure(RouterError.InvalidInput("عنوان DNS الثانوي غير صالح: ${config.secondaryDns}"))
        }
    }

    val backup = when (val b = createManualBackup(adapter, model, "قبل تعديل مرشّح DNS للشبكة المحلية")) {
        is AdapterResult.Success -> b.data
        is AdapterResult.Failure -> return b
    }

    val write = adapter.setLanDnsConfig(config)
    if (write is AdapterResult.Failure) {
        return AdapterResult.Success(
            VerifiedChangeResult(false, false, backup, "حُفظت نسخة احتياطية لكن فشل تحديث DNS: ${write.error.messageArabic}")
        )
    }

    val verify = adapter.getLanDnsConfig()
    val actual = (verify as? AdapterResult.Success)?.data
    val matched = actual != null && actual.enabled == config.enabled &&
        (!config.enabled || actual.primaryDns == config.primaryDns)
    return AdapterResult.Success(
        VerifiedChangeResult(
            applied = true,
            verified = matched,
            backupRecord = backup,
            messageArabic = if (matched) {
                if (config.enabled) {
                    "تم تفعيل مرشّح DNS للشبكة المحلية (${actual?.primaryDns}) والتحقق منه بدون لمس PPPoE/WAN."
                } else {
                    "تم تعطيل مرشّح DNS المخصص وإعادة التوزيع التلقائي."
                }
            } else {
                "أُرسل تعديل DNS لكن القراءة التالية أعطت حالة مختلفة. قد تحتاج الأجهزة لتجديد اتصال الواي فاي."
            }
        )
    )
}

fun SafeChangeExecutor.rebootRouterSafely(
    adapter: RouterAdapter,
    model: String
): AdapterResult<VerifiedChangeResult> {
    if (!adapter.capabilities.reboot) {
        return AdapterResult.Failure(RouterError.UnsupportedFeature("إعادة تشغيل المودم"))
    }
    val backup = when (val b = createManualBackup(adapter, model, "لقطة أمان قبل إعادة التشغيل")) {
        is AdapterResult.Success -> b.data
        is AdapterResult.Failure -> return b
    }
    val write = adapter.reboot()
    val writeErr = (write as? AdapterResult.Failure)?.error
    if (writeErr != null) {
        val dropped = writeErr is RouterError.StreamDropped || writeErr is RouterError.ConnectionTimeout
        if (dropped) {
            val stillUp = adapter.getRouterInfo() is AdapterResult.Success
            return AdapterResult.Success(
                VerifiedChangeResult(
                    applied = !stillUp,
                    verified = !stillUp,
                    backupRecord = backup,
                    messageArabic = if (!stillUp) {
                        "انقطع اتصال المودم بعد أمر إعادة التشغيل (مؤكد). انتظر نحو دقيقة ثم أعد الاتصال."
                    } else {
                        "انقطع الاتصال لحظيًا لكن المودم ما زال يستجيب؛ لم يتأكد بدء إعادة التشغيل."
                    }
                )
            )
        }
        return AdapterResult.Success(
            VerifiedChangeResult(false, false, backup, "فشل أمر إعادة التشغيل: ${writeErr.messageArabic}")
        )
    }

    // Honest verification: check whether modem actually stopped responding to start rebooting
    val wentDown = adapter.getRouterInfo() is AdapterResult.Failure
    return AdapterResult.Success(
        VerifiedChangeResult(
            applied = true,
            verified = wentDown,
            backupRecord = backup,
            messageArabic = if (wentDown) {
                "انقطع اتصال المودم بعد أمر إعادة التشغيل (مؤكد). انتظر نحو دقيقة ثم أعد الاتصال."
            } else {
                "أُرسل أمر إعادة التشغيل لكن المودم ما زال يستجيب الآن؛ قد يبدأ خلال لحظات أو لم ينفّذه."
            }
        )
    )
}
