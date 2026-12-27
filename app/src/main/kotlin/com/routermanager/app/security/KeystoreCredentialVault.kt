package com.routermanager.app.security

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import com.routermanager.core.model.RouterCredentials
import java.nio.charset.StandardCharsets
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Encrypts saved modem credentials strictly on the user's device using Android Keystore
 * AES-256-GCM (zero external crypto dependencies).
 *
 * Credentials never leave the device and are never printed to logs.
 */
class KeystoreCredentialVault(context: Context) {
    private val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    fun save(credentials: RouterCredentials) {
        val secretKey = getOrCreateKey()
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, secretKey)
        val iv = cipher.iv
        val payload = listOf(
            credentials.gatewayIp,
            credentials.username,
            credentials.password
        ).joinToString(FIELD_SEP).toByteArray(StandardCharsets.UTF_8)
        val encrypted = cipher.doFinal(payload)

        prefs.edit()
            .putString(KEY_IV, Base64.encodeToString(iv, Base64.NO_WRAP))
            .putString(KEY_DATA, Base64.encodeToString(encrypted, Base64.NO_WRAP))
            .apply()
    }

    fun load(): RouterCredentials? {
        val ivStr = prefs.getString(KEY_IV, null) ?: return null
        val dataStr = prefs.getString(KEY_DATA, null) ?: return null
        return try {
            val secretKey = getOrCreateKey()
            val iv = Base64.decode(ivStr, Base64.NO_WRAP)
            val encrypted = Base64.decode(dataStr, Base64.NO_WRAP)
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(128, iv))
            val plain = String(cipher.doFinal(encrypted), StandardCharsets.UTF_8)
            val parts = plain.split(FIELD_SEP)
            if (parts.size != 3) null
            else RouterCredentials(gatewayIp = parts[0], username = parts[1], password = parts[2])
        } catch (_: Exception) {
            clear()
            null
        }
    }

    fun clear() {
        prefs.edit().remove(KEY_IV).remove(KEY_DATA).apply()
    }

    fun saveAlias(mac: String, alias: String) {
        val key = ALIAS_PREFIX + mac.uppercase()
        val cleaned = alias.trim()
        if (cleaned.isEmpty()) {
            prefs.edit().remove(key).apply()
        } else {
            prefs.edit().putString(key, cleaned).apply()
        }
    }

    fun loadAlias(mac: String): String? {
        return prefs.getString(ALIAS_PREFIX + mac.uppercase(), null)
    }

    private fun getOrCreateKey(): SecretKey {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val existing = ks.getEntry(KEY_ALIAS, null) as? KeyStore.SecretKeyEntry
        if (existing != null) return existing.secretKey

        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build()
        generator.init(spec)
        return generator.generateKey()
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val KEY_ALIAS = "router_manager_creds_v1"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val PREFS_NAME = "router_vault_prefs"
        private const val KEY_IV = "enc_iv"
        private const val KEY_DATA = "enc_data"
        private const val ALIAS_PREFIX = "alias_"
        private const val FIELD_SEP = "\u001F"
    }
}
