package com.routermanager.core.storage

import com.routermanager.core.model.BackupRecord
import com.routermanager.core.model.BackupSnapshot
import java.security.MessageDigest

/**
 * Storage contract for saving router configuration backups strictly on the user's device.
 */
interface BackupStore {
    fun save(
        adapterId: String,
        model: String,
        reason: String,
        payload: ByteArray
    ): BackupRecord

    fun list(): List<BackupRecord>

    fun load(id: String): BackupSnapshot?

    fun delete(id: String): Boolean
}

object BackupDigest {
    fun sha256Short(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        val hex = StringBuilder(12)
        for (i in 0 until 6) {
            hex.append("%02x".format(digest[i]))
        }
        return hex.toString()
    }
}
