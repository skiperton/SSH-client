package com.example.sshclient

import android.content.Context
import android.hardware.biometrics.BiometricManager
import android.net.Uri
import android.os.Bundle
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import android.view.WindowManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import net.schmizz.sshj.SSHClient
import net.schmizz.sshj.common.IOUtils
import net.schmizz.sshj.common.SecurityUtils
import net.schmizz.sshj.transport.verification.HostKeyVerifier
import net.schmizz.sshj.userauth.keyprovider.OpenSSHKeyFile
import net.schmizz.sshj.userauth.password.PasswordFinder
import java.io.File
import java.security.KeyStore
import java.security.PublicKey
import java.util.concurrent.TimeUnit
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.spec.GCMParameterSpec

private fun pinnedVerifier(expectedFp: String) = object : HostKeyVerifier {
    override fun verify(hostname: String, port: Int, key: PublicKey): Boolean =
        SecurityUtils.getFingerprint(key) == expectedFp
    override fun findExistingAlgorithms(hostname: String, port: Int): List<String> = emptyList()
}

private fun collectingVerifier(onKey: (PublicKey) -> Unit) = object : HostKeyVerifier {
    override fun verify(hostname: String, port: Int, key: PublicKey): Boolean {
        onKey(key)
        return true
    }
    override fun findExistingAlgorithms(hostname: String, port: Int): List<String> = emptyList()
}

private object KnownKeys {
    private fun prefs(ctx: Context) = ctx.getSharedPreferences("ssh_known_hosts", Context.MODE_PRIVATE)
    fun load(ctx: Context, host: String, port: Int): String? =
        prefs(ctx).getString("$host:$port", null)
    fun save(ctx: Context, host: String, port: Int, fp: String) {
        prefs(ctx).edit().putString("$host:$port", fp).apply()
    }
    fun remove(ctx: Context, host: String, port: Int) {
        prefs(ctx).edit().remove("$host:$port").apply()
    }
}

private object KeyVault {
    private const val ALIAS = "pult_wrap"
    private const val PREFS = "ssh_key_vault"
    private val FALLBACK_FILE = "ssh_key_plain.bin"

    private fun prefs(ctx: Context) = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    private fun secretKey(): java.security.Key {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        return ks.getKey(ALIAS, null)
    }

    private fun ensureKey() {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        if (!ks.containsAlias(ALIAS)) {
            val kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
            kg.init(
                KeyGenParameterSpec.Builder(
                    ALIAS,
                    KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
                )
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setUserAuthenticationRequired(true)
                    .setUserAuthenticationValidityDurationSeconds(-1)
                    .setInvalidatedByBiometricEnrollment(false)
                    .build()
            )
            kg.generateKey()
        }
    }

    fun newEncryptCipher(): Cipher {
        ensureKey()
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, secretKey())
        return c
    }

    fun newDecryptCipher(ctx: Context): Cipher? {
        val iv = prefs(ctx).getString("iv", null) ?: return null
        ensureKey()
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(
            Cipher.DECRYPT_MODE, secretKey(),
            GCMParameterSpec(128, Base64.decode(iv, Base64.NO_WRAP))
        )
        return c
    }

    fun storeEncrypted(ctx: Context, cipher: Cipher, plain: ByteArray) {
        val ct = cipher.doFinal(plain)
        prefs(ctx).edit()
            .putString("iv", Base64.encodeToString(cipher.iv, Base64.NO_WRAP))
            .putString("ct", Base64.encodeToString(ct, Base64.NO_WRAP))
            .apply()
    }

    fun decryptStored(ctx: Context, cipher: Cipher): ByteArray {
        val ct = prefs(ctx).getString("ct", null)
            ?: throw IllegalStateException("No stored key")
        return cipher.doFinal(Base64.decode(ct, Base64.NO_WRAP))
    }

    fun hasStored(ctx: Context): Boolean = prefs(ctx).getString("ct", null) != null

    fun wipe(ctx: Context) {
        prefs(ctx).edit().clear().apply()
        File(ctx.filesDir, FALLBACK_FILE).delete()
    }

    fun saveFallback(ctx: Context, plain: ByteArray) {
        File(ctx.filesDir, FALLBACK_FILE).writeBytes(plain)
    }

    fun loadFallback(ctx: Context): ByteArray? =
        File(ctx.filesDir, FALLBACK_FILE).takeIf { it.exists() }?.readBytes()
}

class MainActivity : FragmentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE
        )
        setContent { SshApp() }
    }
}

@Composable
fun SshApp() {
    val ctx = LocalContext.current
    val log = remember { mutableStateListOf<String>() }
    val scope = rememberCoroutineScope()

    var host by remember { mutableStateOf("") }
    var port by remember { mutableStateOf("22") }
    var user by remember { mutableStateOf("root") }

    var useKey by remember { mutableStateOf(true) }
    var keyData by remember { mutableStateOf<ByteArray?>(null) }
    var keyName by remember { mutableStateOf<String?>(null) }
    var passphrase by remember { mutableStateOf("") }
    var keySaved by remember { mutableStateOf(false) }

    var password by remember { mutableStateOf("") }
    var command by remember { mutableStateOf("uname -a") }
    var connected by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var client by remember { mutableStateOf<SSHClient?>(null) }
    var pendingFp by remember { mutableStateOf<String?>(null) }

    keySaved = KeyVault.hasStored(ctx)

    fun logLine(s: String) { log.add(s); if (log.size > 500) log.removeAt(0) }

    fun biometricReady(): Boolean {
        val act = ctx as? FragmentActivity ?: return false
        return BiometricManager.from(act)
            .canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) ==
            BiometricManager.BIOMETRIC_SUCCESS
    }

    fun runBiometric(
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
        if (cipher != null) prompt.authenticate(BiometricPrompt.CryptoObject(cipher), info)
        else prompt.authenticate(info)
    }

    val keyPicker = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        if (uri != null) {
            try {
                val bytes = ctx.contentResolver.openInputStream(uri)?.use { it.readBytes() }
                    ?: throw IllegalStateException("Empty file")
                keyData = bytes
                keyName = uri.lastPathSegment ?: "key"
                useKey = true
                logLine("[OK] Loaded private key: $keyName")
                if (biometricReady()) {
                    val cipher = KeyVault.newEncryptCipher()
                    runBiometric(
                        cipher, "Save key to app vault",
                        onOk = { c ->
                            if (c == null) { logLine("[ERR] Encryption cipher missing"); return@runBiometric }
                            try {
                                KeyVault.storeEncrypted(ctx, c, bytes)
                                keySaved = true
                                logLine("[OK] Key encrypted, unlock requires biometrics")
                            } catch (e: Exception) {
                                logLine("[ERR] Encryption failed: ${e.message}")
                            }
                        },
                        onFail = { m -> logLine("[--] Key NOT saved: $m (kept in memory only)") }
                    )
                } else {
                    KeyVault.saveFallback(ctx, bytes)
                    logLine("[!!] No biometrics on device: key stored UNENCRYPTED in app dir. Set up fingerprint/PIN and re-save.")
                }
            } catch (e: Exception) {
                logLine("[ERR] Cannot read key: ${e.message}")
            }
        }
    }

    fun doAuth(ssh: SSHClient, tmpKeyFile: File) {
        val kd = keyData
        if (useKey && kd != null) {
            val pkf = if (passphrase.isBlank()) OpenSSHKeyFile().also { it.init(tmpKeyFile) }
            else OpenSSHKeyFile(PasswordFinder { passphrase.toCharArray() }).also { it.init(tmpKeyFile) }
            ssh.authPublickey(user.trim(), pkf)
        } else {
            ssh.authPassword(user.trim(), password)
        }
    }

    fun connectPinned(h: String, p: Int, fp: String) {
        busy = true
        scope.launch(Dispatchers.IO) {
            var ssh: SSHClient? = null
            var tmp: File? = null
            try {
                ssh = SSHClient()
                ssh.addHostKeyVerifier(pinnedVerifier(fp))
                ssh.setConnectTimeout(10_000)
                ssh.setTimeout(30_000)
                ssh.useCompression()
                ssh.connect(h, p)
                KnownKeys.save(ctx, h, p, fp)
                val kd = keyData
                if (useKey && kd != null) {
                    tmp = File.createTempFile("id_", ".key", ctx.cacheDir)
                    tmp.writeBytes(kd)
                }
                doAuth(ssh, tmp!!)
                withContext(Dispatchers.Main) {
                    client = ssh
                    connected = true
                    password = ""
                    passphrase = ""
                    logLine("[OK] Connected to $h (host key verified, auth passed)")
                }
            } catch (e: Exception) {
                try { ssh?.disconnect() } catch (_: Exception) {}
                logLine("[ERR] ${e.message}")
                logLine("  Auth fail with key: check passphrase and authorized_keys on server.")
                logLine("  Server reinstalled: use 'Reset saved host key'.")
            } finally {
                tmp?.delete()
                busy = false
            }
        }
    }

    fun decryptAndConnect(h: String, p: Int, savedFp: String) {
        try {
            val cipher = KeyVault.newDecryptCipher(ctx)
            if (cipher == null) {
                logLine("[--] No stored key, pick the file again")
                busy = false
                return
            }
            runBiometric(
                cipher, "Unlock SSH key",
                onOk = { c ->
                    try {
                        keyData = KeyVault.decryptStored(ctx, c!!)
                        connectPinned(h, p, savedFp)
                    } catch (e: Exception) {
                        busy = false
                        logLine("[ERR] Decryption failed: ${e.message}")
                        logLine("  If device lock was changed: pick the key file again.")
                    }
                },
                onFail = { m ->
                    busy = false
                    logLine("[--] Biometrics failed: $m")
                }
            )
        } catch (e: Exception) {
            busy = false
            logLine("[ERR] Vault unavailable: ${e.message}")
            logLine("  Pick the key file again - it will be re-saved.")
        }
    }

    fun connect() {
        val h = host.trim()
        val p = port.toIntOrNull() ?: 22
        if (h.isBlank()) return
        if (!useKey && password.isBlank()) return
        if (useKey && keyData == null) {
            val fb = KeyVault.loadFallback(ctx)
            if (fb != null) {
                keyData = fb
                logLine("[--] Using key from app dir (no encryption)")
            } else if (!KeyVault.hasStored(ctx)) {
                logLine("[--] No key selected: tap 'Pick key' or switch to password")
                return
            }
        }
        busy = true
        scope.launch(Dispatchers.IO) {
            try {
                val saved = KnownKeys.load(ctx, h, p)
                if (saved != null) {
                    withContext(Dispatchers.Main) {
                        if (useKey && keyData == null) decryptAndConnect(h, p, saved)
                        else connectPinned(h, p, saved)
                    }
                    return@launch
                }
                var fp: String? = null
                val probe = SSHClient()
                probe.addHostKeyVerifier(collectingVerifier { fp = SecurityUtils.getFingerprint(it) })
                probe.setConnectTimeout(10_000)
                probe.setTimeout(20_000)
                probe.connect(h, p)
                probe.disconnect()
                val f = fp
                withContext(Dispatchers.Main) {
                    if (f == null) {
                        logLine("[ERR] Failed to read server key fingerprint")
                        busy = false
                    } else {
                        pendingFp = f
                    }
                }
            } catch (e: Exception) {
                logLine("[ERR] Connect failed: ${e.message}")
                withContext(Dispatchers.Main) { busy = false }
            }
        }
    }

    fun runCommand() {
        val ssh = client ?: return
        val cmdText = command
        busy = true
        scope.launch(Dispatchers.IO) {
            try {
                logLine("$ $cmdText")
                val session = ssh.startSession()
                val cmd = session.exec(cmdText)
                cmd.join(20, TimeUnit.SECONDS)
                val out = IOUtils.readFully(cmd.inputStream).toString()
                val err = try { IOUtils.readFully(cmd.errorStream).toString() } catch (_: Exception) { "" }
                if (out.isNotBlank()) log.add(out)
                if (err.isNotBlank()) log.add("stderr: $err")
                logLine("[exit code: ${cmd.exitStatus ?: -1}]")
                session.close()
            } catch (e: Exception) {
                logLine("[ERR] ${e.message}")
            } finally { busy = false }
        }
    }

    DisposableEffect(Unit) {
        onDispose {
            try { client?.disconnect() } catch (_: Exception) {}
        }
    }

    pendingFp?.let { fp ->
        AlertDialog(
            onDismissRequest = { pendingFp = null; busy = false },
            title = { Text("New server key") },
            text = {
                Column {
                    Text("Fingerprint of ${host.trim()}:")
                    Text(fp, fontFamily = FontFamily.Monospace)
                    Spacer(Modifier.height(8.dp))
                    Text("First connection to this server. Verify the fingerprint on the server itself (ssh-keygen -l) or from a trusted source, then trust it.")
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    pendingFp = null
                    val h = host.trim(); val p = port.toIntOrNull() ?: 22
                    if (useKey && keyData == null) decryptAndConnect(h, p, fp)
                    else connectPinned(h, p, fp)
                }) { Text("Trust") }
            },
            dismissButton = {
                TextButton(onClick = {
                    pendingFp = null; busy = false
                    logLine("[--] Key rejected, connection cancelled")
                }) { Text("Cancel") }
            }
        )
    }

    MaterialTheme(colorScheme = darkColorScheme()) {
        Surface(modifier = Modifier.fillMaxSize()) {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(16.dp)
                    .imePadding()
            ) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = host, onValueChange = { host = it },
                        label = { Text("Host") },
                        modifier = Modifier.weight(2f), singleLine = true
                    )
                    OutlinedTextField(
                        value = port, onValueChange = { port = it.filter { c -> c.isDigit() } },
                        label = { Text("Port") },
                        modifier = Modifier.weight(1f), singleLine = true
                    )
                }
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(
                    value = user, onValueChange = { user = it },
                    label = { Text("User") },
                    modifier = Modifier.fillMaxWidth(), singleLine = true
                )
                Spacer(Modifier.height(8.dp))

                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    FilterChip(
                        selected = useKey,
                        onClick = { useKey = true },
                        label = { Text(if (keyName != null) "Key: $keyName" else "Key") }
                    )
                    FilterChip(
                        selected = !useKey,
                        onClick = { useKey = false },
                        label = { Text("Password") }
                    )
                    if (useKey) {
                        Button(enabled = !busy, onClick = { keyPicker.launch(arrayOf("*/*")) }) {
                            Text("Pick key", fontSize = 12.sp)
                        }
                    }
                }
                if (useKey && keySaved) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(
                            "Key in vault: unlocked by biometrics",
                            fontSize = 12.sp,
                            modifier = Modifier.weight(1f)
                        )
                        TextButton(enabled = !busy, onClick = {
                            KeyVault.wipe(ctx)
                            keySaved = false
                            keyData = null
                            keyName = null
                            logLine("[--] Key removed from vault")
                        }) { Text("Delete", fontSize = 12.sp) }
                    }
                }
                Spacer(Modifier.height(8.dp))

                if (useKey) {
                    OutlinedTextField(
                        value = passphrase, onValueChange = { passphrase = it },
                        label = { Text("Key passphrase (if any)") },
                        visualTransformation = PasswordVisualTransformation(),
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                        modifier = Modifier.fillMaxWidth(), singleLine = true
                    )
                } else {
                    OutlinedTextField(
                        value = password, onValueChange = { password = it },
                        label = { Text("Password") },
                        visualTransformation = PasswordVisualTransformation(),
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                        modifier = Modifier.fillMaxWidth(), singleLine = true
                    )
                }
                Spacer(Modifier.height(8.dp))

                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(
                        enabled = !busy && !connected && host.isNotBlank(),
                        onClick = { connect() },
                        modifier = Modifier.weight(1f)
                    ) { Text(if (busy) "..." else "Connect") }

                    Button(
                        enabled = connected && !busy && command.isNotBlank(),
                        onClick = { runCommand() },
                        modifier = Modifier.weight(1f)
                    ) { Text(if (busy) "..." else "Run") }

                    Button(
                        enabled = connected && !busy,
                        onClick = {
                            busy = true
                            scope.launch(Dispatchers.IO) {
                                try { client?.disconnect() } catch (_: Exception) {}
                                withContext(Dispatchers.Main) {
                                    client = null; connected = false
                                    logLine("[--] Disconnected"); busy = false
                                }
                            }
                        },
                        modifier = Modifier.weight(1f)
                    ) { Text("Disconnect") }
                }
                Spacer(Modifier.height(4.dp))
                TextButton(
                    enabled = !busy && host.isNotBlank(),
                    onClick = {
                        KnownKeys.remove(ctx, host.trim(), port.toIntOrNull() ?: 22)
                        logLine("[--] Saved host key reset for ${host.trim()}")
                    }
                ) { Text("Reset saved host key", fontSize = 12.sp) }
                Spacer(Modifier.height(4.dp))
                OutlinedTextField(
                    value = command, onValueChange = { command = it },
                    label = { Text("Command") },
                    modifier = Modifier.fillMaxWidth(), singleLine = true
                )
                Spacer(Modifier.height(8.dp))
                Text("Log:", style = MaterialTheme.typography.labelLarge)
                Column(
                    modifier = Modifier
                        .weight(1f)
                        .verticalScroll(rememberScrollState())
                ) {
                    log.forEach { line ->
                        Text(
                            line,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 12.sp,
                            modifier = Modifier.padding(vertical = 1.dp)
                        )
                    }
                }
            }
        }
    }
}
