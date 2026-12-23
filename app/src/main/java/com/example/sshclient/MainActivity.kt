import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.biometric.BiometricPrompt.AuthenticationResult
import androidx.biometric.BiometricPrompt.CryptoObject
import androidx.biometric.BiometricPrompt.PromptInfo

private fun runBiometric(
    cipher: Cipher?,
    title: String,
    onOk: (Cipher?) -> Unit,
    onFail: (String) -> Unit
) {
    val act = ctx as? FragmentActivity ?: run { onFail("No activity"); return }
    val prompt = BiometricPrompt(
        act,
        ContextCompat.getMainExecutor(act),
        object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                onOk(result.cryptoObject?.cipher)
            }
            override fun onAuthenticationError(code: Int, errString: CharSequence) {
                onFail(errString.toString())
            }
        }
    )
    
    val info = BiometricPrompt.PromptInfo.Builder()
        .setTitle(title)
        .setSubtitle("SSH Pult")
        .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
        .build()
    
    if (cipher != null) {
        prompt.authenticate(BiometricPrompt.CryptoObject(cipher), info)
    } else {
        prompt.authenticate(info)
    }
}

private fun doAuth(ssh: SSHClient, tmpKeyFile: File) {
    val kd = keyData
    if (useKey && kd != null) {
        val pkf = if (passphrase.isBlank()) {
            OpenSSHKeyFile().apply { init(tmpKeyFile) }
        } else {
            OpenSSHKeyFile().apply { 
                initWithPassphrase(passphrase.toCharArray())
            }
        }
        ssh.authPublickey(user.trim(), pkf)
    } else {
        ssh.authPassword(user.trim(), password)
    }
}
