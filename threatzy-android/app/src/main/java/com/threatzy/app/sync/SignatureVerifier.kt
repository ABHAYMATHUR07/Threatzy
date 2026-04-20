package com.threatzy.app.sync

import android.util.Base64
import android.util.Log
import java.io.File
import java.security.KeyFactory
import java.security.PublicKey
import java.security.Signature
import java.security.spec.X509EncodedKeySpec

/**
 * RSA signature verification helper.
 *
 * Supports both in-memory byte array verification and
 * streaming file-based verification (for large delta files).
 */
object SignatureVerifier {

    private const val TAG = "SignatureVerifier"
    private const val ALGORITHM = "SHA256withRSA"

    /**
     * Verify a signature against the given data using an RSA public key.
     */
    fun verify(data: ByteArray, signature: ByteArray, publicKey: PublicKey): Boolean {
        return try {
            val sig = Signature.getInstance(ALGORITHM)
            sig.initVerify(publicKey)
            sig.update(data)
            sig.verify(signature)
        } catch (e: Exception) {
            Log.e(TAG, "Signature verification failed", e)
            false
        }
    }

    /**
     * Verify a base64-encoded signature.
     */
    fun verifyBase64(data: ByteArray, signatureB64: String, publicKey: PublicKey): Boolean {
        return try {
            val signatureBytes = Base64.decode(signatureB64, Base64.DEFAULT)
            verify(data, signatureBytes, publicKey)
        } catch (e: Exception) {
            Log.e(TAG, "Failed to decode base64 signature", e)
            false
        }
    }

    /**
     * Verify a hex-encoded signature.
     */
    fun verifyHex(data: ByteArray, signatureHex: String, publicKey: PublicKey): Boolean {
        return try {
            val signatureBytes = decodeHex(signatureHex)
            verify(data, signatureBytes, publicKey)
        } catch (e: Exception) {
            Log.e(TAG, "Failed to decode hex signature", e)
            false
        }
    }

    /**
     * Verify an encoded signature by trying hex first, then base64.
     */
    fun verifyEncoded(data: ByteArray, encodedSignature: String, publicKey: PublicKey): Boolean {
        val normalized = encodedSignature.trim()
        if (normalized.isEmpty()) return false

        if (looksLikeHex(normalized) && verifyHex(data, normalized, publicKey)) {
            return true
        }

        return verifyBase64(data, normalized, publicKey)
    }

    /**
     * Streaming file-based signature verification.
     *
     * Reads the file in 8KB chunks and feeds them to the Signature object
     * incrementally — never loads the entire file into memory.
     * Ideal for large delta files (25MB+).
     *
     * @param file       The file to verify.
     * @param signatureB64 Base64-encoded signature string.
     * @param publicKey   RSA public key.
     * @return true if signature is valid, false otherwise.
     */
    fun verifyFile(file: File, signatureB64: String, publicKey: PublicKey): Boolean {
        return try {
            val normalized = signatureB64.trim()
            if (normalized.isEmpty()) return false

            val sig = Signature.getInstance(ALGORITHM)
            sig.initVerify(publicKey)

            // Stream file in 8KB chunks — no full-file ByteArray allocation
            file.inputStream().buffered(8192).use { input ->
                val buffer = ByteArray(8192)
                var bytesRead: Int
                while (input.read(buffer).also { bytesRead = it } != -1) {
                    sig.update(buffer, 0, bytesRead)
                }
            }

            // Decode signature — try hex first, then base64
            val sigBytes = if (looksLikeHex(normalized)) {
                try {
                    decodeHex(normalized)
                } catch (_: Exception) {
                    Base64.decode(normalized, Base64.DEFAULT)
                }
            } else {
                Base64.decode(normalized, Base64.DEFAULT)
            }

            sig.verify(sigBytes)
        } catch (e: Exception) {
            Log.e(TAG, "File signature verification failed", e)
            false
        }
    }

    /**
     * Parse an RSA public key from PEM text.
     */
    fun parsePublicKeyPem(pem: String): PublicKey? {
        return try {
            val cleaned = pem
                .replace("-----BEGIN PUBLIC KEY-----", "")
                .replace("-----END PUBLIC KEY-----", "")
                .replace("\\s".toRegex(), "")

            val keyBytes = Base64.decode(cleaned, Base64.DEFAULT)
            val keySpec = X509EncodedKeySpec(keyBytes)
            val keyFactory = KeyFactory.getInstance("RSA")
            keyFactory.generatePublic(keySpec)
        } catch (e: Exception) {
            Log.e(TAG, "Failed to parse public key PEM", e)
            null
        }
    }

    private fun looksLikeHex(value: String): Boolean {
        val normalized = value.removePrefix("0x").removePrefix("0X")
        return normalized.length >= 2 &&
            normalized.length % 2 == 0 &&
            normalized.all { it.isDigit() || it.lowercaseChar() in 'a'..'f' }
    }

    private fun decodeHex(value: String): ByteArray {
        val normalized = value.removePrefix("0x").removePrefix("0X")
        require(normalized.length % 2 == 0) { "Invalid hex length" }

        val output = ByteArray(normalized.length / 2)
        var index = 0
        while (index < normalized.length) {
            val high = normalized[index].digitToInt(16)
            val low = normalized[index + 1].digitToInt(16)
            output[index / 2] = ((high shl 4) + low).toByte()
            index += 2
        }
        return output
    }
}
