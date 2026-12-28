package com.routermanager.core.http

import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

data class HttpDiagnosticEntry(
    val timestampMs: Long,
    val method: String,
    val path: String,
    val transport: String,     // "urlconn" or "raw-socket"
    val attempt: Int,
    val statusCode: Int?,      // null when connection/stream failed before HTTP status
    val responseBytes: Int,
    val contentType: String = "",
    val contentLengthHeader: String = "",
    val serverHeader: String = "",
    val truncated: Boolean = false,
    val durationMs: Long = 0L,
    val outcome: String = "",  // e.g. "OK", "UnexpectedEndOfStream", "Timeout"
    val note: String = ""
)

/**
 * Privacy-safe in-memory ring buffer recording recent modem HTTP requests and outcomes
 * for field diagnostics without storing passwords, cookies, Authorization headers, or backup bodies.
 */
class HttpDiagnosticsLog(
    private val maxEntries: Int = 50
) {
    private val entries = ArrayDeque<HttpDiagnosticEntry>()

    @Synchronized
    fun record(entry: HttpDiagnosticEntry) {
        val clean = entry.copy(
            path = sanitizePath(entry.path),
            note = sanitizeText(entry.note)
        )
        entries.addFirst(clean)
        while (entries.size > maxEntries) {
            entries.removeLast()
        }
    }

    @Synchronized
    fun list(): List<HttpDiagnosticEntry> = entries.toList()

    @Synchronized
    fun clear() {
        entries.clear()
    }

    fun formatReport(
        appVersion: String,
        androidVersion: String,
        gatewayIp: String,
        adapterId: String,
        lastBackupSummary: String = "",
        discoveredSummary: String = "",
        auditSummary: String = ""
    ): String {
        val fmt = SimpleDateFormat("HH:mm:ss", Locale.US)
        val snapshot = list()
        return buildString {
            appendLine("=== تقرير تشخيص مدير المودم (بدون كلمات مرور) ===")
            appendLine("الإصدار: $appVersion | أندرويد: $androidVersion")
            appendLine("المودم: $gatewayIp | المحول: $adapterId")
            if (lastBackupSummary.isNotBlank()) {
                appendLine("آخر نسخة احتياطية: $lastBackupSummary")
            }
            if (discoveredSummary.isNotBlank()) {
                appendLine("اكتشاف الحظر/القائمة: $discoveredSummary")
            }
            if (auditSummary.isNotBlank()) {
                appendLine("--- تدقيق قدرات المودم الفعلية ---")
                appendLine(auditSummary)
            }
            appendLine("عدد الطلبات المسجلة: ${snapshot.size}")
            appendLine("------------------------------------------------")
            if (snapshot.isEmpty()) {
                appendLine("لا توجد طلبات مسجلة بعد.")
            } else {
                for (e in snapshot) {
                    val t = fmt.format(Date(e.timestampMs))
                    val code = e.statusCode?.toString() ?: "ERR"
                    val trunc = if (e.truncated) " [TRUNCATED]" else ""
                    append("[$t] ${e.method} ${e.path} | ${e.transport}#${e.attempt} -> $code (${e.outcome})$trunc")
                    append(" | ${e.responseBytes}B | ${e.durationMs}ms")
                    if (e.contentType.isNotBlank()) append(" | CT=${e.contentType}")
                    if (e.contentLengthHeader.isNotBlank()) append(" | CL=${e.contentLengthHeader}")
                    if (e.serverHeader.isNotBlank()) append(" | Srv=${e.serverHeader}")
                    if (e.note.isNotBlank()) append(" | ${e.note}")
                    appendLine()
                }
            }
        }
    }

    companion object {
        private val SENSITIVE_QUERY_REGEX = Regex("(?i)(pass|pwd|psk|token|auth|key|cookie|session)=[^&\\s]*")

        internal fun sanitizePath(raw: String): String {
            return SENSITIVE_QUERY_REGEX.replace(raw.trim(), "$1=***").take(140)
        }

        internal fun sanitizeText(raw: String): String {
            val masked = SENSITIVE_QUERY_REGEX.replace(raw.trim(), "$1=***")
                .replace(Regex("(?i)authorization:\\s*[^\\r\\n]+"), "Authorization: ***")
                .replace(Regex("(?i)cookie:\\s*[^\\r\\n]+"), "Cookie: ***")
                .replace(Regex("(?i)V\\s*=\\s*\"[^\"]*\""), "V=\"***\"")
            return masked.replace("\n", " ").take(180)
        }
    }
}
