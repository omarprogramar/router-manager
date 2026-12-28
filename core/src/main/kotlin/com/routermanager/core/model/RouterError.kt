package com.routermanager.core.model

/**
 * Explicit typed errors mapped directly to clear Arabic messages without exposing raw English stack errors.
 */
sealed class RouterError(val messageArabic: String) {
    data class WrongPassword(
        val detail: String = "اسم المستخدم أو كلمة المرور غير صحيحة."
    ) : RouterError(detail)

    data class RouterNotFound(
        val gatewayIp: String
    ) : RouterError("تعذّر العثور على المودم على العنوان $gatewayIp. تأكد من العنوان وأن المودم يعمل.")

    data class NotOnSameNetwork(
        val detail: String = "يبدو أن الجوال ليس على نفس شبكة المودم المحلية. اتصل بواي فاي المودم ثم أعد المحاولة."
    ) : RouterError(detail)

    data class NonLocalAddressRejected(
        val host: String
    ) : RouterError("تم رفض العنوان $host لأن التطبيق محلي فقط ولا يتصل بعناوين الإنترنت الخارجية.")

    data class ConnectionTimeout(
        val gatewayIp: String
    ) : RouterError("انتهت مهلة الاتصال بالمودم ($gatewayIp). تحقق من قوة الإشارة وأعد المحاولة.")

    data class StreamDropped(
        val detail: String = "قطع المودم الاتصال قبل إكمال الرد. أعد المحاولة أو افتح شاشة التشخيص لنسخ التقرير."
    ) : RouterError(detail)

    data class TruncatedResponse(
        val detail: String = "وصل الرد من المودم ناقصًا قبل اكتمال الملف. أعد المحاولة أو افتح شاشة التشخيص لنسخ التقرير."
    ) : RouterError(detail)

    data class SessionExpired(
        val detail: String = "انتهت جلسة الدخول إلى المودم. سجّل الدخول مجددًا."
    ) : RouterError(detail)

    data class UnsupportedFeature(
        val featureNameArabic: String
    ) : RouterError("ميزة «$featureNameArabic» غير مدعومة على مودمك.")

    data class BackupFailed(
        val reason: String
    ) : RouterError("تم إلغاء التغيير لأن أخذ النسخة الاحتياطية لم يكتمل: $reason")

    data class VerificationFailed(
        val detail: String
    ) : RouterError("أُرسل التعديل لكن التحقق بعد التنفيذ لم يؤكد الحالة الجديدة: $detail")

    data class InvalidInput(
        val detail: String
    ) : RouterError(detail)

    data class ParseError(
        val pageName: String
    ) : RouterError("تعذّر قراءة صفحة المودم ($pageName). قد يختلف إصدار الواجهة عن DSL-124 ME_1.00.")

    data class Unexpected(
        val detail: String = "تعذّر إتمام الطلب مع المودم. افتح شاشة التشخيص لنسخ التقرير."
    ) : RouterError(detail)
}

sealed class AdapterResult<out T> {
    data class Success<T>(val data: T) : AdapterResult<T>()
    data class Failure(val error: RouterError) : AdapterResult<Nothing>()

    inline fun <R> map(transform: (T) -> R): AdapterResult<R> = when (this) {
        is Success -> Success(transform(data))
        is Failure -> this
    }

    inline fun onSuccess(action: (T) -> Unit): AdapterResult<T> {
        if (this is Success) action(data)
        return this
    }

    inline fun onFailure(action: (RouterError) -> Unit): AdapterResult<T> {
        if (this is Failure) action(error)
        return this
    }

    fun getOrNull(): T? = (this as? Success)?.data
    fun errorOrNull(): RouterError? = (this as? Failure)?.error
}
