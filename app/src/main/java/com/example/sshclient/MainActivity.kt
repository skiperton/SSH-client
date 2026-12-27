package com.example.sshclient

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import net.schmizz.sshj.SSHClient
import net.schmizz.sshj.transport.verification.PromiscuousVerifier
import org.bouncycastle.jce.provider.BouncyCastleProvider
import java.security.Security
import java.util.concurrent.TimeUnit

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        // Обязательно регистрируем BouncyCastle до инициализации UI и SSHJ
        Security.removeProvider("BC")
        Security.insertProviderAt(BouncyCastleProvider(), 1)

        super.onCreate(savedInstanceState)

        setContent {
            MaterialTheme(colorScheme = darkColorScheme()) {
                Surface(
                    modifier = Modifier.fillMaxSize(),
                    color = MaterialTheme.colorScheme.background
                ) {
                    SshClientScreen()
                }
            }
        }
    }
}

@Composable
fun SshClientScreen() {
    var host by remember { mutableStateOf("") }
    var port by remember { mutableStateOf("22") }
    var username by remember { mutableStateOf("root") }
    var password by remember { mutableStateOf("") }
    var command by remember { mutableStateOf("uname -a && uptime") }
    var terminalOutput by remember { mutableStateOf("Готов к подключению...\n") }
    var isLoading by remember { mutableStateOf(false) }

    val coroutineScope = rememberCoroutineScope()
    val scrollState = rememberScrollState()

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(16.dp)
            .imePadding(),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        Text(
            text = "SSH ульт",
            style = MaterialTheme.typography.headlineSmall,
            color = MaterialTheme.colorScheme.primary
        )

        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedTextField(
                value = host,
                onValueChange = { host = it },
                label = { Text("IP / Хост") },
                singleLine = true,
                modifier = Modifier.weight(2.5f)
            )
            OutlinedTextField(
                value = port,
                onValueChange = { port = it },
                label = { Text("Порт") },
                singleLine = true,
                modifier = Modifier.weight(1f)
            )
        }

        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedTextField(
                value = username,
                onValueChange = { username = it },
                label = { Text("Логин") },
                singleLine = true,
                modifier = Modifier.weight(1f)
            )
            OutlinedTextField(
                value = password,
                onValueChange = { password = it },
                label = { Text("Пароль") },
                singleLine = true,
                visualTransformation = PasswordVisualTransformation(),
                modifier = Modifier.weight(1f)
            )
        }

        OutlinedTextField(
            value = command,
            onValueChange = { command = it },
            label = { Text("Команда") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth()
        )

        Button(
            onClick = {
                if (host.isBlank() || username.isBlank()) {
                    terminalOutput += "\n[Ошибка] Укажите хост и логин.\n"
                    return@Button
                }
                isLoading = true
                terminalOutput += "\n> $command\n"

                coroutineScope.launch {
                    val result = executeSshCommand(
                        host = host.trim(),
                        port = port.toIntOrNull() ?: 22,
                        user = username.trim(),
                        pass = password,
                        cmd = command
                    )
                    terminalOutput += "$result\n"
                    isLoading = false
                    scrollState.animateScrollTo(scrollState.maxValue)
                }
            },
            enabled = !isLoading,
            modifier = Modifier.fillMaxWidth()
        ) {
            Text(if (isLoading) "Выполняется..." else "Выполнить команду")
        }

        // Окно вывода терминала
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .weight(1f)
                .background(Color(0xFF121212), shape = MaterialTheme.shapes.small)
                .padding(12.dp)
        ) {
            Text(
                text = terminalOutput,
                color = Color(0xFF00FF66),
                fontFamily = FontFamily.Monospace,
                fontSize = 13.sp,
                modifier = Modifier
                    .fillMaxSize()
                    .verticalScroll(scrollState)
            )
        }
    }
}

suspend fun executeSshCommand(
    host: String,
    port: Int,
    user: String,
    pass: String,
    cmd: String
): String = withContext(Dispatchers.IO) {
    val ssh = SSHClient()
    return@withContext try {
        // Принимаем любой отпечаток ключа сервера (удобно для быстрого старта)
        ssh.addHostKeyVerifier(PromiscuousVerifier())
        ssh.connectTimeout = 10000
        ssh.connect(host, port)
        ssh.authPassword(user, pass)

        val session = ssh.startSession()
        try {
            val command = session.exec(cmd)
            val output = command.inputStream.bufferedReader().use { it.readText() }
            val error = command.errorStream.bufferedReader().use { it.readText() }
            command.join(15, TimeUnit.SECONDS)

            buildString {
                if (output.isNotBlank()) append(output.trim())
                if (error.isNotBlank()) {
                    if (isNotEmpty()) append("\n")
                    append("[ERR]: ${error.trim()}")
                }
                if (isEmpty()) append("(Команда выполнена без вывода)")
            }
        } finally {
            session.close()
        }
    } catch (e: Exception) {
        "[Ошибка подключения]: ${e.localizedMessage ?: e.javaClass.simpleName}"
    } finally {
        try {
            if (ssh.isConnected) ssh.disconnect()
        } catch (_: Exception) {
        }
    }
}
