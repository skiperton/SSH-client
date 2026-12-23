package com.example.sshclient

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import net.schmizz.sshj.SSHClient
import net.schmizz.sshj.common.IOUtils
import net.schmizz.sshj.transport.verification.HostKeyVerifier
import java.util.concurrent.TimeUnit

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent { SshScreen() }
    }
}

@Composable
fun SshScreen() {
    var host by remember { mutableStateOf("") }
    var port by remember { mutableStateOf("22") }
    var user by remember { mutableStateOf("root") }
    var password by remember { mutableStateOf("") }
    var command by remember { mutableStateOf("uname -a") }
    var log by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()

    Column(
        modifier = Modifier.fillMaxSize().padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        Text(
            "Внутренний SSH-пульт. Пароль не сохраняется.",
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.secondary
        )
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedTextField(
                value = host,
                onValueChange = { host = it },
                label = { Text("Хост") },
                modifier = Modifier.weight(2f),
                singleLine = true
            )
            OutlinedTextField(
                value = port,
                onValueChange = { port = it },
                label = { Text("Порт") },
                modifier = Modifier.weight(1f),
                singleLine = true
            )
        }
        OutlinedTextField(
            value = user,
            onValueChange = { user = it },
            label = { Text("Пользователь") },
            modifier = Modifier.fillMaxWidth(),
            singleLine = true
        )
        OutlinedTextField(
            value = password,
            onValueChange = { password = it },
            label = { Text("Пароль") },
            modifier = Modifier.fillMaxWidth(),
            singleLine = true,
            visualTransformation = androidx.compose.ui.text.input.PasswordVisualTransformation()
        )
        OutlinedTextField(
            value = command,
            onValueChange = { command = it },
            label = { Text("Команда") },
            modifier = Modifier.fillMaxWidth(),
            singleLine = true
        )
        Button(
            onClick = {
                if (!isValidHost(host) || !isValidPort(port)) {
                    log += "Ошибка: неверный хост или порт\n"
                    return@Button
                }
                busy = true
                scope.launch {
                    try {
                        log += "$ $command\n" + exec(host, port.toIntOrNull() ?: 22, user, password, command) + "\n"
                    } catch (e: Exception) {
                        log += "Ошибка: ${e.message}\n"
                    }
                    busy = false
                }
            },
            enabled = !busy && host.isNotBlank() && user.isNotBlank(),
            modifier = Modifier.fillMaxWidth()
        ) { Text(if (busy) "Выполняю…" else "Подключиться и выполнить") }
        Text("Лог:", style = MaterialTheme.typography.titleSmall)
        Text(
            text = log.ifBlank { "— пусто —" },
            modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState())
        )
    }
}

private fun isValidHost(host: String): Boolean =
    host.matches(Regex("^[a-zA-Z0-9.-]+$")) && host.isNotEmpty()

private fun isValidPort(port: String): Boolean {
    val p = port.toIntOrNull() ?: return false
    return p in 1..65535
}

// ВАЖНО: замени эту строку на реальный отпечаток твоего SSH-сервера
private const val EXPECTED_FINGERPRINT = "SHA256:abcdef1234567890..."

private suspend fun exec(host: String, port: Int, user: String, pass: String, cmd: String): String =
    withContext(Dispatchers.IO) {
        SSHClient().use { ssh ->
            ssh.addHostKeyVerifier(SafeFingerprintVerifier(EXPECTED_FINGERPRINT))
            ssh.setConnectTimeout(10000)
            ssh.connect(host, port)
            ssh.authPassword(user, pass)
            
            ssh.startSession().use { session ->
                val c = session.exec(cmd)
                c.join(30000, TimeUnit.MILLISECONDS)
                
                val out = IOUtils.readFully(c.inputStream).toString()
                val err = IOUtils.readFully(c.errorStream).toString()
                
                buildString {
                    append(out)
                    if (err.isNotBlank()) append("\n[stderr]\n$err")
                    if (c.exitStatus != 0) append("\n[exit ${c.exitStatus}]")
                }
            }
        }
    }

class SafeFingerprintVerifier(private val expectedFingerprint: String) : HostKeyVerifier {
    override fun verify(hostname: String?, ip: String?, key: net.schmizz.sshj.common.KeyType, fingerprint: String?): Boolean {
        return fingerprint == expectedFingerprint
    }
}
