package com.routermanager.app.storage

import android.content.Context
import com.routermanager.core.model.EventLogEntry
import java.io.File

/**
 * Local-only privacy-safe event log (last 100 entries) stored in app-private storage.
 * Never record passwords, session tokens, or backup payloads here.
 */
class LocalEventLog(context: Context) {
    private val file = File(context.filesDir, "events.tsv")

    fun record(category: String, messageArabic: String, isWarning: Boolean = false) {
        val safeCat = category.replace("\t", " ").replace("\n", " ").trim()
        val safeMsg = messageArabic.replace("\t", " ").replace("\n", " ").trim()
        val now = System.currentTimeMillis()
        val existing = list().toMutableList()
        existing.add(0, EventLogEntry(now, safeCat, safeMsg, isWarning))
        val trimmed = existing.take(MAX_ENTRIES)
        file.writeText(
            trimmed.joinToString("\n") {
                "${it.timestampMs}\t${it.category}\t${if (it.isWarning) "1" else "0"}\t${it.messageArabic}"
            } + if (trimmed.isNotEmpty()) "\n" else ""
        )
    }

    fun list(): List<EventLogEntry> {
        if (!file.exists()) return emptyList()
        return file.readLines().mapNotNull { line ->
            val p = line.split("\t", limit = 4)
            if (p.size < 4) null
            else EventLogEntry(
                timestampMs = p[0].toLongOrNull() ?: 0L,
                category = p[1],
                isWarning = p[2] == "1",
                messageArabic = p[3]
            )
        }
    }

    fun clear() {
        if (file.exists()) file.delete()
    }

    companion object {
        private const val MAX_ENTRIES = 100
    }
}
