package com.example.sshclient

import android.content.Context
import androidx.compose.ui.platform.LocalContext
import org.json.JSONArray
import org.json.JSONObject
import java.net.Inet4Address
import java.net.NetworkInterface
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.*
import net.schmizz.sshj.SSHClient
import net.schmizz.sshj.connection.channel.direct.Session
import net.schmizz.sshj.transport.verification.PromiscuousVerifier
import org.bouncycastle.jce.provider.BouncyCastleProvider
import java.io.BufferedWriter
import java.security.Security
class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        Security.removeProvider("BC")
        Security.insertProviderAt(BouncyCastleProvider(), 1)
        super.onCreate(savedInstanceState)

        setContent {
            MaterialTheme(colorScheme = darkColorScheme()) {
                Surface(modifier = Modifier.fillMaxSize()) {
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
    var isConnected by remember { mutableStateOf(false) }
    var isConnecting by remember { mutableStateOf(false) }
    var errorMsg by remember { mutableStateOf<String?>(null) }
    val localIp by remember {
        mutableStateOf(
            try {
                NetworkInterface.getNetworkInterfaces()?.toList()
                    ?.flatMap { it.inetAddresses.toList() }
                    ?.firstOrNull { !it.isLoopbackAddress && it is Inet4Address }
                    ?.hostAddress ?: "Не определён"
            } catch (_: Exception) {
                "Ошибка сети"
            }
        )
    }
    val context = LocalContext.current
    val prefs = remember { context.getSharedPreferences("ssh_servers_prefs", Context.MODE_PRIVATE) }
    var savedServers by remember {
        mutableStateOf(
            try {
                val arr = JSONArray(prefs.getString("list", "[]"))
                List(arr.length()) { arr.getJSONObject(it) }
            } catch (_: Exception) {
                emptyList<JSONObject>()
            }
        )
    }

    fun saveCurrentServer() {
        if (host.isBlank() || username.isBlank()) return
        val newObj = JSONObject().apply {
            put("host", host.trim())
            put("port", port.trim().ifBlank { "22" })
            put("user", username.trim())
            put("pass", password)
        }
        val updated = savedServers.filterNot {
            it.optString("host") == newObj.optString("host") && it.optString("user") == newObj.optString("user")
        } + newObj
        savedServers = updated
        prefs.edit().putString("list", JSONArray(updated).toString()).apply()
    }

    fun deleteServer(target: JSONObject) {
        val updated = savedServers.filterNot { it == target }
        savedServers = updated
        prefs.edit().putString("list", JSONArray(updated).toString()).apply()
    }

    var command by remember { mutableStateOf("") }
    var terminalOutput by remember { mutableStateOf("") }

    var sshClient by remember { mutableStateOf<SSHClient?>(null) }
    var sshSession by remember { mutableStateOf<Session?>(null) }
    var shellWriter by remember { mutableStateOf<BufferedWriter?>(null) }

    val scope = rememberCoroutineScope()
    val scrollState = rememberScrollState()

    fun disconnect() {
        scope.launch(Dispatchers.IO) {
            try { shellWriter?.close() } catch (_: Exception) {}
            try { sshSession?.close() } catch (_: Exception) {}
            try { sshClient?.disconnect() } catch (_: Exception) {}
            withContext(Dispatchers.Main) {
                isConnected = false
                shellWriter = null
                sshSession = null
                sshClient = null
            }
        }
    }

    if (!isConnected) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(20.dp)
                .imePadding(),
            verticalArrangement = Arrangement.Center,
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            Text(
                text = "Ваш IP: $localIp",
                style = MaterialTheme.typography.bodyMedium,
                color = Color(0xFF00FF66)
            )
            Spacer(modifier = Modifier.height(8.dp))

            Text(
                text = "SSH Подключение",
                style = MaterialTheme.typography.headlineSmall,
                color = MaterialTheme.colorScheme.primary
            )
            Spacer(modifier = Modifier.height(16.dp))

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
            Spacer(modifier = Modifier.height(8.dp))
            OutlinedTextField(
                value = username,
                onValueChange = { username = it },
                label = { Text("Логин") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            Spacer(modifier = Modifier.height(8.dp))
            OutlinedTextField(
                value = password,
                onValueChange = { password = it },
                label = { Text("Пароль") },
                singleLine = true,
                visualTransformation = PasswordVisualTransformation(),
                modifier = Modifier.fillMaxWidth()
            )
            if (errorMsg != null) {
                Spacer(modifier = Modifier.height(8.dp))
                Text(text = errorMsg!!, color = MaterialTheme.colorScheme.error)
            }
            Spacer(modifier = Modifier.height(16.dp))
            Button(
                onClick = {
                    if (host.isBlank() || username.isBlank()) {
                        errorMsg = "Укажите хост и логин"
                        return@Button
                    }
                    isConnecting = true
                    errorMsg = null
                    scope.launch(Dispatchers.IO) {
                        try {
                            val ssh = SSHClient()
                            ssh.addHostKeyVerifier(PromiscuousVerifier())
                            ssh.connectTimeout = 10000
                            ssh.connect(host.trim(), port.toIntOrNull() ?: 22)
                            ssh.authPassword(username.trim(), password)
                            val session = ssh.startSession()
                            session.allocateDefaultPTY()
                            val shell = session.startShell()
                            val writer = shell.outputStream.bufferedWriter()
                            withContext(Dispatchers.Main) {
                                sshClient = ssh
                                sshSession = session
                                shellWriter = writer
                                terminalOutput = ""
                                isConnected = true
                                saveCurrentServer()
                                isConnecting = false
                            }
                            val reader = shell.inputStream.bufferedReader()
                            val buffer = CharArray(1024)
                            while (isActive && shell.isOpen) {
                                val read = reader.read(buffer)
                                if (read == -1) break
                                val chunk = String(buffer, 0, read)
                                withContext(Dispatchers.Main) {
                                    terminalOutput += chunk
                                    scrollState.scrollTo(scrollState.maxValue)
                                }
                            }
                        } catch (e: Exception) {
                            withContext(Dispatchers.Main) {
                                errorMsg = "Ошибка: ${e.localizedMessage ?: e.javaClass.simpleName}"
                                isConnecting = false
                            }
                        }
                    }
                },
                enabled = !isConnecting,
                modifier = Modifier.fillMaxWidth()
          ) {
                Text(if (isConnecting) "Подключение..." else "Подключиться")
            }

            if (savedServers.isNotEmpty()) {
                Spacer(modifier = Modifier.height(16.dp))
                Text("Сохранённые серверы:", style = MaterialTheme.typography.titleSmall, color = Color.Gray)
                Spacer(modifier = Modifier.height(6.dp))
                savedServers.forEach { item ->
                    Row(
                        modifier = Modifier.fillMaxWidth().padding(vertical = 2.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        OutlinedButton(
                            onClick = {
                                host = item.optString("host")
                                port = item.optString("port", "22")
                                username = item.optString("user")
                                password = item.optString("pass")
                            },
                            modifier = Modifier.weight(1f)
                        ) {
                            Text("${item.optString("user")}@${item.optString("host")}:${item.optString("port")}")
                        }
                        TextButton(onClick = { deleteServer(item) }) {
                            Text("✕", color = Color(0xFFFF5555))
                        }
                    }
                }
            }
        }
    } else {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .background(Color(0xFF0D0D0D))
                .imePadding()
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(Color(0xFF1A1A1A))
                    .padding(horizontal = 12.dp, vertical = 6.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Text(
                    text = "$username@$host",
                    color = Color.White,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 14.sp
                )
                TextButton(onClick = { disconnect() }) {
                    Text("Отключиться", color = Color(0xFFFF5555))
                }
            }

            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .weight(1f)
                    .padding(8.dp)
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
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(Color(0xFF1A1A1A))
                    .padding(horizontal = 8.dp, vertical = 4.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                OutlinedButton(onClick = {
                    scope.launch(Dispatchers.IO) {
                        try { shellWriter?.write("\u0003"); shellWriter?.flush() } catch (_: Exception) {}
                    }
                }) { Text("Ctrl+C", fontSize = 12.sp) }

                OutlinedButton(onClick = {
                    scope.launch(Dispatchers.IO) {
                        try { shellWriter?.write("\t"); shellWriter?.flush() } catch (_: Exception) {}
                    }
                }) { Text("Tab", fontSize = 12.sp) }

                OutlinedButton(onClick = { terminalOutput = "" }) {
                    Text("Clear", fontSize = 12.sp)
                }
            }

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(Color(0xFF141414))
                    .padding(8.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                OutlinedTextField(
                    value = command,
                    onValueChange = { command = it },
                    placeholder = { Text("Введите команду...") },
                    singleLine = true,
                    modifier = Modifier.weight(1f)
                )
                Button(onClick = {
                    val cmd = command
                    command = ""
                    scope.launch(Dispatchers.IO) {
                        try {
                            shellWriter?.write("$cmd\n")
                            shellWriter?.flush()
                        } catch (_: Exception) {}
                    }
                }) {
                    Text("Enter")
                }
            }
        }
    }
}
