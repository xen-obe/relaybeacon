package org.relaybeacon.android

/** Retired bridge name. Existing ciphertext stays untouched and is never decrypted. */
@Suppress("UNUSED_PARAMETER")
object KeyVault {
    @JvmStatic
    fun seal(binding: String, secret: String): String =
        throw IllegalStateException("凭据落盘已停用。")

    @JvmStatic
    fun unseal(binding: String, envelope: String): String =
        throw IllegalStateException("历史密文仅供保留，请重新填写本次进程使用的 Key。")
}
