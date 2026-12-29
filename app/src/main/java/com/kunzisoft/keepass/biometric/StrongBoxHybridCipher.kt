/*
 * Copyright 2020 Jeremy Jamet / Kunzisoft.
 *
 * This file is part of KeePassDX.
 *
 *  KeePassDX is free software: you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation, either version 3 of the License, or
 *  (at your option) any later version.
 *
 *  KeePassDX is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with KeePassDX.  If not, see <http://www.gnu.org/licenses/>.
 *
 */
package com.kunzisoft.keepass.biometric

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import androidx.annotation.RequiresApi
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.spec.MGF1ParameterSpec
import java.util.Arrays
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource
import javax.crypto.spec.SecretKeySpec

@RequiresApi(Build.VERSION_CODES.P)
object StrongBoxHybridCipher {
    const val KEY_ALIAS = "com.kunzisoft.keepass.biometric.rsa.key"
    private const val KEYSTORE = "AndroidKeyStore"
    private const val RSA_TRANSFORMATION = "RSA/ECB/OAEPPadding"
    private const val GCM_TRANSFORMATION = "AES/GCM/NoPadding"
    private const val RSA_KEY_SIZE_BITS = 2048
    private const val DEK_SIZE_BYTES = 32
    private const val GCM_IV_SIZE_BYTES = 12
    private const val GCM_TAG_BITS = 128
    private const val RSA_WRAPPED_DEK_BYTES = 256
    private const val HEADER_SIZE = 5 + RSA_WRAPPED_DEK_BYTES
    private val MAGIC = "KPH1".toByteArray(Charsets.US_ASCII)
    private const val ENVELOPE_VERSION: Byte = 1
    private const val AAD_PREFIX = "com.kunzisoft.keepass.biometric:v1:"

    data class Envelope(val value: ByteArray, val iv: ByteArray)

    fun isSupported(context: Context): Boolean =
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.P
            && context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)

    fun isHybridEnvelope(encryptedValue: ByteArray): Boolean =
        encryptedValue.size >= HEADER_SIZE + 16
            && encryptedValue.copyOfRange(0, MAGIC.size).contentEquals(MAGIC)

    /** Cipher for the public-key wrap; do NOT pass to BiometricPrompt.CryptoObject. */
    fun preparePublicKeyCipher(context: Context, deviceCredentialAuth: Boolean): Cipher {
        loadOrCreateKey(context, deviceCredentialAuth)
        val keyStore = loadKeyStore()
        val publicKey: PublicKey = keyStore.getCertificate(KEY_ALIAS)?.publicKey
            ?: throw KeyPermanentlyInvalidatedException("StrongBox certificate missing")
        return Cipher.getInstance(RSA_TRANSFORMATION).apply {
            init(Cipher.ENCRYPT_MODE, publicKey, oaepSpec())
        }
    }

    /** Cipher for the StrongBox unwrap; used in BiometricPrompt.CryptoObject. */
    fun prepareUnwrapCipher(context: Context, deviceCredentialAuth: Boolean): Cipher {
        if (!isSupported(context)) {
            throw KeyPermanentlyInvalidatedException("StrongBox unavailable")
        }
        val keyStore = loadKeyStore()
        val privateKey = keyStore.getKey(KEY_ALIAS, null) as? PrivateKey
            ?: throw KeyPermanentlyInvalidatedException("StrongBox wrap key missing")
        ensureStrongBoxBacked(privateKey)
        return Cipher.getInstance(RSA_TRANSFORMATION).apply {
            init(Cipher.DECRYPT_MODE, privateKey, oaepSpec())
        }
    }

    fun encryptCredential(
        publicKeyCipher: Cipher,
        credential: ByteArray,
        databaseUri: String
    ): Envelope {
        val rawDek = ByteArray(DEK_SIZE_BYTES)
        val iv = ByteArray(GCM_IV_SIZE_BYTES)
        try {
            SecureRandom().nextBytes(rawDek)
            SecureRandom().nextBytes(iv)
            val aes = Cipher.getInstance(GCM_TRANSFORMATION)
            aes.init(
                Cipher.ENCRYPT_MODE,
                SecretKeySpec(rawDek, "AES"),
                GCMParameterSpec(GCM_TAG_BITS, iv)
            )
            aes.updateAAD(aad(databaseUri))
            val ciphertext = aes.doFinal(credential)

            val wrappedDek = publicKeyCipher.doFinal(rawDek)
            check(wrappedDek.size == RSA_WRAPPED_DEK_BYTES)

            val out = ByteArray(HEADER_SIZE + ciphertext.size)
            MAGIC.copyInto(out, 0)
            out[4] = ENVELOPE_VERSION
            wrappedDek.copyInto(out, 5)
            ciphertext.copyInto(out, HEADER_SIZE)
            return Envelope(out, iv)
        } finally {
            Arrays.fill(rawDek, 0)
        }
    }

    fun decryptCredential(
        authenticatedUnwrapCipher: Cipher,
        encryptedValue: ByteArray,
        iv: ByteArray,
        databaseUri: String
    ): ByteArray {
        check(isHybridEnvelope(encryptedValue)) { "Not a hybrid envelope" }
        check(encryptedValue[4] == ENVELOPE_VERSION) { "Unsupported envelope version" }
        check(iv.size == GCM_IV_SIZE_BYTES) { "Invalid GCM IV" }

        val wrappedDek = encryptedValue.copyOfRange(5, HEADER_SIZE)
        val ciphertext = encryptedValue.copyOfRange(HEADER_SIZE, encryptedValue.size)
        var rawDek: ByteArray? = null
        try {
            rawDek = authenticatedUnwrapCipher.doFinal(wrappedDek)
            check(rawDek.size == DEK_SIZE_BYTES) { "Unexpected DEK size" }
            val aes = Cipher.getInstance(GCM_TRANSFORMATION)
            aes.init(
                Cipher.DECRYPT_MODE,
                SecretKeySpec(rawDek, "AES"),
                GCMParameterSpec(GCM_TAG_BITS, iv)
            )
            aes.updateAAD(aad(databaseUri))
            return aes.doFinal(ciphertext)
        } finally {
            rawDek?.let { Arrays.fill(it, 0) }
        }
    }

    fun deleteKey() {
        try {
            val keyStore = loadKeyStore()
            if (keyStore.containsAlias(KEY_ALIAS)) {
                keyStore.deleteEntry(KEY_ALIAS)
            }
        } catch (_: Exception) {
            // Best-effort cleanup.
        }
    }

    private fun loadKeyStore(): KeyStore =
        KeyStore.getInstance(KEYSTORE).apply { load(null) }

    private fun loadOrCreateKey(context: Context, deviceCredentialAuth: Boolean) {
        if (!isSupported(context)) {
            throw KeyPermanentlyInvalidatedException("StrongBox unavailable")
        }
        val keyStore = loadKeyStore()
        if (keyStore.containsAlias(KEY_ALIAS)) {
            val existing = keyStore.getKey(KEY_ALIAS, null) as? PrivateKey
                ?: throw KeyPermanentlyInvalidatedException("StrongBox wrap key invalid")
            ensureStrongBoxBacked(existing)
            return
        }
        val builder = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_DECRYPT // public key comes from the certificate
        )
            .setKeySize(RSA_KEY_SIZE_BITS)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP)
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true)
            .setIsStrongBoxBacked(true)
        // From API 35, MGF1 must be set explicitly; below that Android derives
        // MGF1 from setDigests().
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.VANILLA_ICE_CREAM) {
            builder.setMgf1Digests(KeyProperties.DIGEST_SHA256)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            builder.setUserAuthenticationParameters(
                0,
                if (deviceCredentialAuth) KeyProperties.AUTH_DEVICE_CREDENTIAL
                else KeyProperties.AUTH_BIOMETRIC_STRONG
            )
        } else {
            @Suppress("DEPRECATION")
            builder.setUserAuthenticationValidityDurationSeconds(
                if (deviceCredentialAuth) 5 else -1
            )
        }
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, KEYSTORE)
            .apply { initialize(builder.build()) }
            .generateKeyPair()
        val created = keyStore.getKey(KEY_ALIAS, null) as? PrivateKey
            ?: throw KeyPermanentlyInvalidatedException("StrongBox wrap key not created")
        ensureStrongBoxBacked(created)
    }

    private fun ensureStrongBoxBacked(privateKey: PrivateKey) {
        val factory = KeyFactory.getInstance(KeyProperties.KEY_ALGORITHM_RSA, KEYSTORE)
        val info = factory.getKeySpec(privateKey, KeyInfo::class.java)
        val strongBox = info.isInsideSecureHardware
            && (Build.VERSION.SDK_INT < Build.VERSION_CODES.S
                || info.securityLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX)
        if (!strongBox) {
            // KeyPermanentlyInvalidatedException triggers the existing
            // cleanup/re-enrollment path in DeviceUnlockManager.
            throw KeyPermanentlyInvalidatedException("Wrapping key is not StrongBox-backed")
        }
    }

    private fun oaepSpec() = OAEPParameterSpec(
        "SHA-256",
        "MGF1",
        MGF1ParameterSpec.SHA256,
        PSource.PSpecified.DEFAULT
    )

    private fun aad(databaseUri: String): ByteArray =
        (AAD_PREFIX + databaseUri).toByteArray(Charsets.UTF_8)
}
