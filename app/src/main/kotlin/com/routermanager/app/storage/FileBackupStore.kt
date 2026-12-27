package com.routermanager.app.storage

import android.content.Context
import com.routermanager.core.model.BackupRecord
import com.routermanager.core.model.BackupSnapshot
import com.routermanager.core.storage.BackupDigest
import com.routermanager.core.storage.BackupStore
import java.io.File
import java.util.UUID

/**
 * Stores modem configuration backup snapshots strictly inside app-private internal storage.
 * Zero external storage permissions and zero cloud uploads.
 */
class FileBackupStore(context: Context) : BackupStore {
    private val dir = File(context.filesDir, "backups").apply { mkdirs() }
    private val indexFile = File(dir, "index.tsv")

    override fun save(
        adapterId: String,
        model: String,
        reason: String,
        payload: ByteArray
    ): BackupRecord {
        val id = UUID.randomUUID().toString().replace("-", "").take(16)
        val createdAt = System.currentTimeMillis()
        val digest = BackupDigest.sha256Short(payload)
        val cleanReason = reason.replace("\t", " ").replace("\n", " ").trim()

        val dataFile = File(dir, "$id.bin")
        dataFile.writeBytes(payload)

        val record = BackupRecord(
            id = id,
            adapterId = adapterId,
            model = model,
            createdAtEpochMs = createdAt,
            reason = cleanReason,
            sizeBytes = payload.size,
            sha256Short = digest
        )

        val line = listOf(
            record.id,
            record.adapterId,
            record.model,
            record.createdAtEpochMs.toString(),
            record.reason,
            record.sizeBytes.toString(),
            record.sha256Short
        ).joinToString("\t") + "\n"
        indexFile.appendText(line)
        return record
    }

    override fun list(): List<BackupRecord> {
        if (!indexFile.exists()) return emptyList()
        return indexFile.readLines()
            .mapNotNull { line ->
                val parts = line.split("\t")
                if (parts.size < 7) return@mapNotNull null
                val dataFile = File(dir, "${parts[0]}.bin")
                if (!dataFile.exists()) return@mapNotNull null
                BackupRecord(
                    id = parts[0],
                    adapterId = parts[1],
                    model = parts[2],
                    createdAtEpochMs = parts[3].toLongOrNull() ?: 0L,
                    reason = parts[4],
                    sizeBytes = parts[5].toIntOrNull() ?: dataFile.length().toInt(),
                    sha256Short = parts[6]
                )
            }
            .sortedByDescending { it.createdAtEpochMs }
    }

    override fun load(id: String): BackupSnapshot? {
        val record = list().firstOrNull { it.id == id } ?: return null
        val file = File(dir, "$id.bin")
        if (!file.exists()) return null
        return BackupSnapshot(record = record, payload = file.readBytes())
    }

    override fun delete(id: String): Boolean {
        val target = File(dir, "$id.bin")
        val deleted = if (target.exists()) target.delete() else false
        val remaining = list().filterNot { it.id == id }
        val rebuilt = remaining.sortedBy { it.createdAtEpochMs }.joinToString("") { r ->
            listOf(r.id, r.adapterId, r.model, r.createdAtEpochMs.toString(), r.reason, r.sizeBytes.toString(), r.sha256Short)
                .joinToString("\t") + "\n"
        }
        indexFile.writeText(rebuilt)
        return deleted
    }
}
