package br.com.nexusvpn.ui

import android.Manifest
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import br.com.nexusvpn.vpn.Core
import br.com.nexusvpn.vpn.CoreResult
import br.com.nexusvpn.vpn.NexusVpnService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject

private val Acc = Color(0xFF22D3EE)
private val Acc2 = Color(0xFF8B5CF6)
private val Ok = Color(0xFF22C55E)
private val Warn = Color(0xFFF59E0B)
private val Err = Color(0xFFEF4444)
private val Bg = Color(0xFF0B1020)
private val CardBg = Color(0xFF151D3A)
private val Muted = Color(0xFF8E9BC4)

private suspend fun api(method: String, path: String, body: JSONObject? = null): CoreResult =
    withContext(Dispatchers.IO) { Core.call(method, path, body) }

private fun bytes(n: Long): String {
    var v = n.toDouble(); var i = 0; val u = listOf("B", "KB", "MB", "GB", "TB")
    while (v >= 1024 && i < 4) { v /= 1024; i++ }
    return if (i == 0) "${v.toLong()} B" else "%.1f %s".format(v, u[i])
}

private val pathLabel = mapOf("direct" to "Direta (P2P)", "relay" to "Relay", "probing" to "Conectando…", "offline" to "Offline")
private fun pathColor(p: String) = when (p) { "direct" -> Ok; "relay" -> Acc2; "probing" -> Warn; else -> Muted }

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        Core.init(this)
        setContent {
            MaterialTheme(colorScheme = darkColorScheme(primary = Acc, secondary = Acc2, background = Bg, surface = CardBg, error = Err)) {
                Surface(Modifier.fillMaxSize(), color = Bg) { Box(Modifier.safeDrawingPadding()) { App() } }
            }
        }
    }
}

@Composable
fun App() {
    val ctx = LocalContext.current
    var status by remember { mutableStateOf<JSONObject?>(null) }
    var tick by remember { mutableIntStateOf(0) }
    LaunchedEffect(tick) {
        while (true) {
            val r = api("GET", "/status")
            status = if (r.ok) r.obj else JSONObject().put("error", r.error)
            delay(2000)
        }
    }
    val notifPerm = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) {}
    LaunchedEffect(Unit) { if (Build.VERSION.SDK_INT >= 33) notifPerm.launch(Manifest.permission.POST_NOTIFICATIONS) }
    val vpnPerm = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { res ->
        if (res.resultCode == android.app.Activity.RESULT_OK) NexusVpnService.start(ctx, NexusVpnService.ACTION_CONNECT)
    }
    val connect: () -> Unit = {
        val i = VpnService.prepare(ctx)
        if (i != null) vpnPerm.launch(i) else NexusVpnService.start(ctx, NexusVpnService.ACTION_CONNECT)
    }
    val s = status
    when {
        Core.initError != null -> Box(Modifier.padding(24.dp)) { Text("O núcleo da VPN não iniciou: ${Core.initError}", color = Err) }
        s == null -> Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) { CircularProgressIndicator() }
        !s.optBoolean("logged_in") -> LoginScreen(s) { connect(); tick++ }
        else -> MainScreen(s, connect) { tick++ }
    }
}

@Composable
fun LoginScreen(s: JSONObject, onDone: () -> Unit) {
    val scope = rememberCoroutineScope()
    var register by remember { mutableStateOf(false) }
    var server by remember { mutableStateOf(s.optString("server_url")) }
    var name by remember { mutableStateOf("") }
    var email by remember { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    var totp by remember { mutableStateOf("") }
    var showTotp by remember { mutableStateOf(false) }
    var device by remember { mutableStateOf(Build.MODEL ?: "android") }
    var error by remember { mutableStateOf(s.optString("error")) }
    var busy by remember { mutableStateOf(false) }
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(24.dp).imePadding(), horizontalAlignment = Alignment.CenterHorizontally) {
        Spacer(Modifier.height(24.dp))
        Text("NEXUS VPN", fontSize = 28.sp, fontWeight = FontWeight.Bold)
        Text(if (register) "Crie sua conta no servidor NEXUS." else "Entre na sua conta para conectar este aparelho.", color = Muted)
        Spacer(Modifier.height(16.dp))
        OutlinedTextField(server, { server = it }, label = { Text("Servidor (https://…)") }, singleLine = true, modifier = Modifier.fillMaxWidth(), keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri))
        if (register) OutlinedTextField(name, { name = it }, label = { Text("Seu nome") }, singleLine = true, modifier = Modifier.fillMaxWidth())
        OutlinedTextField(email, { email = it }, label = { Text("E-mail") }, singleLine = true, modifier = Modifier.fillMaxWidth(), keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Email))
        OutlinedTextField(password, { password = it }, label = { Text("Senha") }, singleLine = true, visualTransformation = PasswordVisualTransformation(), modifier = Modifier.fillMaxWidth(), keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password))
        if (showTotp) OutlinedTextField(totp, { totp = it.filter(Char::isDigit).take(6) }, label = { Text("Código do autenticador") }, singleLine = true, modifier = Modifier.fillMaxWidth(), keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword))
        OutlinedTextField(device, { device = it }, label = { Text("Nome deste aparelho") }, singleLine = true, modifier = Modifier.fillMaxWidth())
        if (error.isNotEmpty()) Text(error, color = Err, modifier = Modifier.padding(top = 8.dp))
        Spacer(Modifier.height(12.dp))
        Button(enabled = !busy, modifier = Modifier.fillMaxWidth(), onClick = {
            busy = true; error = ""
            scope.launch {
                val r = api("POST", "/login", JSONObject().put("server_url", server.trim()).put("email", email.trim()).put("password", password)
                    .put("totp", totp).put("name", name.trim()).put("device_name", device.trim()).put("register", register))
                busy = false
                if (r.ok) { password = ""; onDone() } else {
                    error = r.error
                    if (r.error.contains("autenticador")) showTotp = true
                }
            }
        }) { Text(if (busy) "Aguarde…" else if (register) "Criar conta" else "Entrar") }
        TextButton(onClick = { register = !register }) { Text(if (register) "Já tem conta? Entrar" else "Não tem conta? Criar conta") }
        Text("Esqueceu a senha? Use “Esqueci minha senha” no painel web do servidor (endereço + /admin/).", color = Muted, fontSize = 12.sp)
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun MainScreen(s: JSONObject, connect: () -> Unit, refresh: () -> Unit) {
    var tab by remember { mutableIntStateOf(0) }
    Scaffold(
        containerColor = Bg,
        bottomBar = {
            NavigationBar(containerColor = CardBg) {
                listOf(Icons.Default.PowerSettingsNew to "Início", Icons.Default.Hub to "Redes", Icons.Default.Devices to "Dispositivos", Icons.Default.Settings to "Ajustes")
                    .forEachIndexed { i, (ic, l) -> NavigationBarItem(selected = tab == i, onClick = { tab = i }, icon = { Icon(ic, l) }, label = { Text(l) }) }
            }
        }
    ) { pad ->
        Box(Modifier.padding(pad).fillMaxSize()) {
            when (tab) {
                0 -> HomeTab(s, connect)
                1 -> NetworksTab(s, refresh)
                2 -> DevicesTab(s)
                3 -> SettingsTab(s, refresh)
            }
        }
    }
}

@Composable
fun Card(content: @Composable ColumnScope.() -> Unit) =
    Column(Modifier.fillMaxWidth().padding(vertical = 5.dp).background(CardBg, RoundedCornerShape(12.dp)).border(1.dp, Color(0xFF243056), RoundedCornerShape(12.dp)).padding(14.dp), content = content)

@Composable
fun Kv(k: String, v: String) = Row(Modifier.fillMaxWidth().padding(vertical = 3.dp), horizontalArrangement = Arrangement.SpaceBetween) {
    Text(k, color = Muted); Text(v, fontWeight = FontWeight.SemiBold)
}

@Composable
fun HomeTab(s: JSONObject, connect: () -> Unit) {
    val ctx = LocalContext.current
    val state = s.optString("state")
    val on = state == "connected"; val busy = state == "connecting"
    val nets = s.optJSONArray("networks") ?: JSONArray()
    val active = (0 until nets.length()).map { nets.getJSONObject(it) }.filter { it.optString("status") == "active" }
    val peers = s.optJSONArray("peers") ?: JSONArray()
    val peerList = (0 until peers.length()).map { peers.getJSONObject(it) }
    LazyColumn(Modifier.fillMaxSize().padding(16.dp)) {
        item {
            if (s.optString("error").isNotEmpty()) Text(s.optString("error"), color = Err, modifier = Modifier.padding(bottom = 8.dp))
            else if (s.optBoolean("offline")) Text("Servidor inacessível: os túneis seguem com a última configuração válida.", color = Warn, modifier = Modifier.padding(bottom = 8.dp))
            NexusVpnService.lastError?.let { if (!on) Text(it, color = Err) }
            Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally) {
                val ring = if (on) Ok else if (busy) Warn else Color(0xFF243056)
                Box(Modifier.size(140.dp).border(4.dp, ring, CircleShape).background(CardBg, CircleShape).clickable {
                    if (on || busy) NexusVpnService.start(ctx, NexusVpnService.ACTION_DISCONNECT) else connect()
                }, contentAlignment = Alignment.Center) {
                    Icon(Icons.Default.PowerSettingsNew, if (on || busy) "Desconectar" else "Conectar", tint = if (on) Ok else Muted, modifier = Modifier.size(56.dp))
                }
                Spacer(Modifier.height(10.dp))
                Text(when (state) { "connected" -> "Conectado"; "connecting" -> "Conectando…"; "error" -> "Erro"; else -> "Desconectado" }, fontSize = 24.sp, fontWeight = FontWeight.Bold)
                Text(if (on && active.isEmpty()) "Entre em uma rede na aba Redes." else if (on || busy) "Toque para desconectar" else "Toque para conectar", color = Muted)
            }
            Spacer(Modifier.height(12.dp))
            Card {
                Kv("Rede", active.joinToString { it.optString("name") }.ifEmpty { "—" })
                Kv("IP virtual", active.joinToString { it.optString("ip") }.ifEmpty { "—" })
                Kv("Dispositivos online", "${s.optInt("online_peers")} de ${peerList.size}")
                val lats = peerList.map { it.optDouble("latency_ms") }.filter { it > 0 }
                Kv("Latência média", if (lats.isEmpty()) "—" else "%.1f ms".format(lats.average()))
                Kv("Download / Upload", "${bytes(s.optLong("rx_rate"))}/s · ${bytes(s.optLong("tx_rate"))}/s")
                val d = peerList.count { it.optString("path") == "direct" }; val r = peerList.count { it.optString("path") == "relay" }
                Kv("Tipo de conexão", if (!on) "—" else if (d > 0 && r > 0) "$d P2P · $r Relay" else if (d > 0) "Direta (P2P)" else if (r > 0) "Relay" else "—")
            }
            Text("Dispositivos na rede", fontWeight = FontWeight.Bold, modifier = Modifier.padding(top = 12.dp))
            if (peerList.isEmpty()) Text("Nenhum outro dispositivo ainda. Convide alguém em Redes.", color = Muted)
        }
        items(peerList) { p -> PeerCard(p) }
    }
}

@Composable
fun PeerCard(p: JSONObject) = Card {
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
        Text(p.optString("name"), fontWeight = FontWeight.Bold)
        val path = p.optString("path")
        Text(pathLabel[path] ?: "—", color = pathColor(path), fontSize = 12.sp)
    }
    val ips = p.optJSONArray("ips") ?: JSONArray()
    Text((0 until ips.length()).joinToString { ips.getString(it) }, fontFamily = FontFamily.Monospace, fontSize = 13.sp)
    val lat = p.optDouble("latency_ms")
    Text("${p.optString("os")} · ${if (lat > 0) "%.1f ms".format(lat) else "—"} · ↓${bytes(p.optLong("rx_bytes"))} ↑${bytes(p.optLong("tx_bytes"))}", color = Muted, fontSize = 12.sp)
}

private fun copy(ctx: Context, text: String) {
    ctx.getSystemService(ClipboardManager::class.java).setPrimaryClip(ClipData.newPlainText("NEXUS", text))
}

@Composable
fun NetworksTab(s: JSONObject, refresh: () -> Unit) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var nets by remember { mutableStateOf<List<JSONObject>>(emptyList()) }
    var msg by remember { mutableStateOf("") }
    var reload by remember { mutableIntStateOf(0) }
    var dialog by remember { mutableStateOf<String?>(null) }
    var target by remember { mutableStateOf<JSONObject?>(null) }
    var input by remember { mutableStateOf("") }
    var inviteCode by remember { mutableStateOf<String?>(null) }
    LaunchedEffect(reload) {
        val r = api("GET", "/api/v1/networks")
        if (r.ok) nets = (0 until r.arr.length()).map { r.arr.getJSONObject(it) } else msg = r.error
    }
    val mine = s.optJSONArray("networks") ?: JSONArray()
    val mineById = (0 until mine.length()).associate { mine.getJSONObject(it).let { n -> n.optString("id") to n } }
    fun run(block: suspend () -> CoreResult, okMsg: (CoreResult) -> String) = scope.launch {
        val r = block()
        msg = if (r.ok) okMsg(r) else r.error
        dialog = null; input = ""; reload++; refresh()
    }
    LazyColumn(Modifier.fillMaxSize().padding(16.dp)) {
        item {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("Redes", fontSize = 22.sp, fontWeight = FontWeight.Bold, modifier = Modifier.weight(1f))
                OutlinedButton(onClick = { dialog = "join" }) { Text("Convite") }
                Spacer(Modifier.width(8.dp))
                Button(onClick = { dialog = "create" }) { Text("Criar") }
            }
            if (msg.isNotEmpty()) Text(msg, color = Acc, modifier = Modifier.padding(vertical = 6.dp))
            if (nets.isEmpty()) Text("Você ainda não participa de nenhuma rede.", color = Muted)
        }
        items(nets) { n ->
            val m = mineById[n.optString("id")]
            val role = n.optString("role"); val admin = role == "owner" || role == "admin"
            Card {
                Row { Text(n.optString("name"), fontWeight = FontWeight.Bold, fontSize = 17.sp, modifier = Modifier.weight(1f)); Text(n.optString("cidr"), fontFamily = FontFamily.Monospace) }
                Text(mapOf("owner" to "Dono", "admin" to "Administrador", "member" to "Membro")[role] ?: role, color = Muted, fontSize = 12.sp)
                Text(if (m != null) "Este aparelho: ${m.optString("ip")} (${if (m.optString("status") == "active") "ativo" else "aguardando aprovação"})" else "Este aparelho não está nesta rede.", fontSize = 13.sp)
                Text("${n.optInt("online_count")} de ${n.optInt("device_count")} online", color = Muted, fontSize = 12.sp)
                Row(Modifier.padding(top = 6.dp)) {
                    if (admin) TextButton(onClick = {
                        scope.launch {
                            val r = api("POST", "/api/v1/networks/${n.optString("id")}/invites", JSONObject().put("expires_in_hours", 24).put("max_uses", 1))
                            if (r.ok) { inviteCode = r.obj.optString("code"); copy(ctx, inviteCode!!) } else msg = r.error
                        }
                    }) { Text("Convite") }
                    if (m != null) TextButton(onClick = { target = n; dialog = "leave" }) { Text("Sair") }
                    if (role == "owner") TextButton(onClick = { target = n; dialog = "delete" }) { Text("Excluir", color = Err) }
                }
            }
        }
    }
    inviteCode?.let { code ->
        AlertDialog(onDismissRequest = { inviteCode = null },
            title = { Text("Convite criado") },
            text = { Column { Text("Válido por 24 h, 1 uso. Já foi copiado."); Spacer(Modifier.height(8.dp)); Text(code, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold) } },
            confirmButton = { TextButton(onClick = {
                ctx.startActivity(Intent.createChooser(Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, "Entre na minha rede NEXUS VPN com o convite: $code"), "Compartilhar convite"))
            }) { Text("Compartilhar") } },
            dismissButton = { TextButton(onClick = { inviteCode = null }) { Text("Fechar") } })
    }
    when (dialog) {
        "join" -> InputDialog("Entrar com convite", "NXS-XXXXX-XXXXX-XXXXX-XXXXX", input, { input = it }, { dialog = null }) {
            run({ api("POST", "/join", JSONObject().put("code", input.trim())) }) { r ->
                if (r.obj.optString("status") == "pending") "Pedido enviado a ${r.obj.optString("network_name")}; aguarde aprovação."
                else "Você entrou em ${r.obj.optString("network_name")} com IP ${r.obj.optString("ip")}"
            }
        }
        "create" -> InputDialog("Criar rede", "Nome da rede", input, { input = it }, { dialog = null }) {
            val name = input.trim()
            run({
                val n = api("POST", "/api/v1/networks", JSONObject().put("name", name))
                if (!n.ok) n else {
                    val inv = api("POST", "/api/v1/networks/${n.obj.optString("id")}/invites", JSONObject().put("expires_in_hours", 1).put("max_uses", 1))
                    if (!inv.ok) inv else api("POST", "/join", JSONObject().put("code", inv.obj.optString("code")))
                }
            }) { "Rede $name criada" }
        }
        "leave" -> AlertDialog(onDismissRequest = { dialog = null }, title = { Text("Sair da rede") },
            text = { Text("Este aparelho deixará a rede ${target?.optString("name")}.") },
            confirmButton = { TextButton(onClick = { run({ api("POST", "/leave", JSONObject().put("network_id", target!!.optString("id"))) }) { "Você saiu da rede" } }) { Text("Sair") } },
            dismissButton = { TextButton(onClick = { dialog = null }) { Text("Cancelar") } })
        "delete" -> InputDialog("Excluir ${target?.optString("name")}? Digite o nome para confirmar. Não pode ser desfeito.", "Nome da rede", input, { input = it }, { dialog = null }) {
            if (input == target?.optString("name")) run({ api("DELETE", "/api/v1/networks/${target!!.optString("id")}?confirm=true") }) { "Rede excluída" }
            else msg = "O nome não confere"
        }
    }
}

@Composable
fun InputDialog(title: String, hint: String, value: String, onChange: (String) -> Unit, dismiss: () -> Unit, ok: () -> Unit) =
    AlertDialog(onDismissRequest = dismiss, title = { Text(title, fontSize = 17.sp) },
        text = { OutlinedTextField(value, onChange, placeholder = { Text(hint) }, singleLine = true) },
        confirmButton = { TextButton(onClick = ok, enabled = value.isNotBlank()) { Text("OK") } },
        dismissButton = { TextButton(onClick = dismiss) { Text("Cancelar") } })

@Composable
fun DevicesTab(s: JSONObject) {
    val scope = rememberCoroutineScope()
    var devs by remember { mutableStateOf<List<JSONObject>>(emptyList()) }
    var reload by remember { mutableIntStateOf(0) }
    var msg by remember { mutableStateOf("") }
    var revoke by remember { mutableStateOf<JSONObject?>(null) }
    LaunchedEffect(reload) {
        val r = api("GET", "/api/v1/devices")
        if (r.ok) devs = (0 until r.arr.length()).map { r.arr.getJSONObject(it) }.filter { !it.optBoolean("revoked") } else msg = r.error
    }
    val peers = s.optJSONArray("peers") ?: JSONArray()
    LazyColumn(Modifier.fillMaxSize().padding(16.dp)) {
        item { Text("Dispositivos nas suas redes", fontSize = 20.sp, fontWeight = FontWeight.Bold); if (peers.length() == 0) Text("Nenhum.", color = Muted) }
        items((0 until peers.length()).map { peers.getJSONObject(it) }) { PeerCard(it) }
        item { Text("Meus dispositivos", fontSize = 20.sp, fontWeight = FontWeight.Bold, modifier = Modifier.padding(top = 16.dp)); if (msg.isNotEmpty()) Text(msg, color = Acc) }
        items(devs) { d ->
            Card {
                val me = d.optString("id") == s.optString("device_id")
                Text(d.optString("name") + if (me) " (este)" else "", fontWeight = FontWeight.Bold)
                Text("${d.optString("os")} · ${d.optString("client_version")} · ${if (d.optBoolean("online")) "online" else "offline"}", color = Muted, fontSize = 12.sp)
                if (!me) TextButton(onClick = { revoke = d }) { Text("Revogar", color = Err) }
            }
        }
    }
    revoke?.let { d ->
        AlertDialog(onDismissRequest = { revoke = null }, title = { Text("Revogar ${d.optString("name")}?") },
            text = { Text("O dispositivo perde o acesso imediatamente e precisará entrar de novo.") },
            confirmButton = { TextButton(onClick = { scope.launch { val r = api("POST", "/api/v1/devices/${d.optString("id")}/revoke"); msg = if (r.ok) "Revogado" else r.error; revoke = null; reload++ } }) { Text("Revogar", color = Err) } },
            dismissButton = { TextButton(onClick = { revoke = null }) { Text("Cancelar") } })
    }
}

@Composable
fun SettingsTab(s: JSONObject, refresh: () -> Unit) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var set by remember { mutableStateOf<JSONObject?>(null) }
    var msg by remember { mutableStateOf("") }
    var log by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf<String?>(null) }
    LaunchedEffect(Unit) { val r = api("GET", "/settings"); if (r.ok) set = r.obj }
    fun save(k: String, v: Boolean) = scope.launch {
        val n = JSONObject(set.toString()).put(k, v)
        val r = api("PUT", "/settings", n)
        if (r.ok) { set = n; msg = "Salvo." } else msg = r.error
    }
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp)) {
        Text("Ajustes", fontSize = 22.sp, fontWeight = FontWeight.Bold)
        Text("${s.optString("email")} · ${s.optString("device_name")} · v${s.optString("version")}", color = Muted, fontSize = 12.sp)
        set?.let { st ->
            Toggle("Reconectar automaticamente (inclusive após reiniciar)", st.optBoolean("auto_connect")) { save("auto_connect", it) }
            Toggle("DNS interno (nomes .nexus)", st.optBoolean("dns")) { save("dns", it) }
            Toggle("Forçar Relay (diagnóstico)", st.optBoolean("force_relay")) { save("force_relay", it) }
        }
        Text("Para manter a VPN sempre ligada, ative “VPN sempre ativa” para o NEXUS VPN em Configurações › Rede › VPN.", color = Muted, fontSize = 12.sp, modifier = Modifier.padding(vertical = 6.dp))
        OutlinedButton(onClick = { ctx.startActivity(Intent(android.provider.Settings.ACTION_VPN_SETTINGS)) }) { Text("Abrir configurações de VPN do Android") }
        if (msg.isNotEmpty()) Text(msg, color = Acc)
        Text("Segurança", fontWeight = FontWeight.Bold, modifier = Modifier.padding(top = 16.dp))
        Text("As chaves privadas ficam só neste aparelho, cifradas com o Android Keystore.", color = Muted, fontSize = 12.sp)
        Row { OutlinedButton(onClick = { confirm = "rotate" }) { Text("Renovar chaves") }; Spacer(Modifier.width(8.dp)); OutlinedButton(onClick = { confirm = "logout" }) { Text("Sair da conta", color = Err) } }
        Text("Diagnóstico", fontWeight = FontWeight.Bold, modifier = Modifier.padding(top = 16.dp))
        Row {
            OutlinedButton(onClick = { scope.launch { val r = api("GET", "/logs?lines=200"); log = (r.data as? String) ?: r.error } }) { Text("Ver log") }
            Spacer(Modifier.width(8.dp))
            OutlinedButton(onClick = { scope.launch { val d = api("GET", "/diagnostics"); copy(ctx, (d.data?.toString() ?: "") + "\n\n" + log); msg = "Relatório copiado" } }) { Text("Copiar relatório") }
        }
        if (log.isNotEmpty()) Text(log, fontFamily = FontFamily.Monospace, fontSize = 10.sp, modifier = Modifier.padding(top = 8.dp).background(CardBg).padding(8.dp))
        Text("Atualizações: instale o APK novo publicado pelo administrador; os dados e a conta são mantidos.", color = Muted, fontSize = 12.sp, modifier = Modifier.padding(top = 16.dp))
    }
    confirm?.let { c ->
        AlertDialog(onDismissRequest = { confirm = null },
            title = { Text(if (c == "logout") "Sair da conta" else "Renovar chaves") },
            text = { Text(if (c == "logout") "A VPN será desligada e este aparelho será removido da conta e de todas as redes." else "Gera novas chaves WireGuard e reconecta.") },
            confirmButton = { TextButton(onClick = {
                scope.launch {
                    if (c == "logout") NexusVpnService.start(ctx, NexusVpnService.ACTION_DISCONNECT)
                    val r = api("POST", if (c == "logout") "/logout" else "/rotate-keys")
                    msg = if (r.ok) (if (c == "logout") "Saiu" else "Chaves renovadas") else r.error
                    confirm = null; refresh()
                }
            }) { Text("Confirmar") } },
            dismissButton = { TextButton(onClick = { confirm = null }) { Text("Cancelar") } })
    }
}

@Composable
fun Toggle(label: String, value: Boolean, onChange: (Boolean) -> Unit) =
    Row(Modifier.fillMaxWidth().padding(vertical = 6.dp), verticalAlignment = Alignment.CenterVertically) {
        Text(label, modifier = Modifier.weight(1f)); Switch(value, onChange)
    }
