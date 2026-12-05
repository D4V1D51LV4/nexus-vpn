package br.com.nexusvpn.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import br.com.nexusvpn.R
import br.com.nexusvpn.ui.MainActivity
import org.json.JSONObject
import java.net.InetAddress
import kotlin.concurrent.thread

/**
 * Serviço VPN do Android. O túnel WireGuard roda no núcleo Go; este serviço só
 * cria a interface (VpnService.Builder), protege os sockets do núcleo e mantém a
 * notificação persistente exigida pelo sistema.
 */
class NexusVpnService : VpnService() {
    companion object {
        const val ACTION_CONNECT = "br.com.nexusvpn.CONNECT"
        const val ACTION_DISCONNECT = "br.com.nexusvpn.DISCONNECT"
        private const val CHANNEL = "vpn"
        private const val CHANNEL_ALERT = "alert"
        private const val NOTIF_ID = 1
        @Volatile var instance: NexusVpnService? = null
            private set
        @Volatile var lastError: String? = null

        fun start(ctx: Context, action: String) {
            val i = Intent(ctx, NexusVpnService::class.java).setAction(action)
            if (action == ACTION_CONNECT) ctx.startForegroundService(i) else ctx.startService(i)
        }
    }

    private val main = Handler(Looper.getMainLooper())
    private var cm: ConnectivityManager? = null
    private var currentNet: Network? = null
    @Volatile private var running = false

    private val netCb = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) { currentNet = network; refreshUpstream(network); Core.networkChanged() }
        override fun onLinkPropertiesChanged(network: Network, lp: LinkProperties) { if (network == currentNet) updateDns(lp) }
        override fun onLost(network: Network) { if (network == currentNet) { currentNet = null; Core.networkChanged() } }
    }

    override fun onCreate() {
        super.onCreate()
        instance = this
        createChannels()
        cm = getSystemService(ConnectivityManager::class.java)
        // rede física (não-VPN) padrão: DNS de saída e aviso de troca Wi-Fi ↔ dados
        val req = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        runCatching { cm?.registerBestMatchingNetworkCallback(req, netCb, main) }
            .onFailure { cm?.registerNetworkCallback(req, netCb) }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        // intent nulo = reinício pelo sistema ou VPN sempre ativa → conectar
        val action = intent?.action ?: ACTION_CONNECT
        if (action == ACTION_DISCONNECT) {
            thread { Core.call("POST", "/disconnect"); main.post { tunnelClosed() } }
            return START_NOT_STICKY
        }
        startForegroundCompat(buildNotification("Conectando…"))
        running = true
        thread {
            val r = Core.call("POST", "/connect")
            if (!r.ok) {
                lastError = r.error
                alert("Não foi possível conectar", r.error)
                main.post { tunnelClosed() }
            } else {
                lastError = null
                startStatusLoop()
            }
        }
        return START_STICKY
    }

    /** Chamado pelo núcleo (thread Go) com a configuração da interface. */
    fun establish(cfg: JSONObject): Int {
        val b = Builder().setSession("NEXUS VPN").setBlocking(true)
        val mtu = cfg.optInt("mtu", 1280)
        b.setMtu(if (mtu in 576..1500) mtu else 1280)
        cfg.optJSONArray("addresses")?.let { a -> for (i in 0 until a.length()) prefix(a.getString(i)) { ip, p -> b.addAddress(ip, p) } }
        cfg.optJSONArray("routes")?.let { a -> for (i in 0 until a.length()) prefix(a.getString(i)) { ip, p -> b.addRoute(ip, p) } }
        cfg.optJSONArray("dns")?.let { a -> for (i in 0 until a.length()) b.addDnsServer(a.getString(i)) }
        cfg.optJSONArray("domains")?.let { a -> for (i in 0 until a.length()) b.addSearchDomain(a.getString(i)) }
        b.setConfigureIntent(PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE))
        b.setMetered(false)
        currentNet?.let { b.setUnderlyingNetworks(arrayOf(it)) }
        val pfd: ParcelFileDescriptor = b.establish() ?: return -1
        return pfd.detachFd() // o núcleo passa a ser dono do descritor
    }

    private inline fun prefix(s: String, f: (InetAddress, Int) -> Unit) {
        val (ip, p) = s.split("/").let { it[0] to (it.getOrNull(1)?.toIntOrNull() ?: 32) }
        f(InetAddress.getByName(ip), p)
    }

    /** O núcleo desligou o túnel (ou falhou): encerra o serviço. */
    fun tunnelClosed() {
        main.post {
            running = false
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
        }
    }

    override fun onRevoke() {
        // outra VPN assumiu ou o usuário revogou nas configurações
        thread { Core.call("POST", "/disconnect") }
        alert("NEXUS VPN desligada", "A permissão de VPN foi revogada ou outra VPN foi ativada.")
        tunnelClosed()
    }

    override fun onDestroy() {
        running = false
        runCatching { cm?.unregisterNetworkCallback(netCb) }
        instance = null
        super.onDestroy()
    }

    private fun refreshUpstream(n: Network) { cm?.getLinkProperties(n)?.let { updateDns(it) } }
    private fun updateDns(lp: LinkProperties) {
        Core.underlying = lp
        Core.upstreamDns = lp.dnsServers.joinToString(",") { it.hostAddress ?: "" }
    }

    private fun startStatusLoop() {
        thread(isDaemon = true) {
            var lastText = ""
            while (running) {
                val s = Core.call("GET", "/status").obj
                val state = s.optString("state")
                val online = s.optInt("online_peers")
                val nets = s.optJSONArray("networks")
                val ips = (0 until (nets?.length() ?: 0)).map { nets!!.getJSONObject(it) }
                    .filter { it.optString("status") == "active" }.joinToString { "${it.optString("name")} ${it.optString("ip")}" }
                val text = when (state) {
                    "connected" -> "Conectado · $online online" + if (ips.isNotEmpty()) " · $ips" else ""
                    "connecting" -> "Conectando…"
                    "error" -> "Erro: " + s.optString("error")
                    else -> "Desconectado"
                }
                if (text != lastText) {
                    getSystemService(NotificationManager::class.java).notify(NOTIF_ID, buildNotification(text))
                    lastText = text
                }
                Thread.sleep(3000)
            }
        }
    }

    private fun createChannels() {
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel(CHANNEL, "VPN ativa", NotificationManager.IMPORTANCE_LOW).apply { setShowBadge(false) })
        nm.createNotificationChannel(NotificationChannel(CHANNEL_ALERT, "Avisos", NotificationManager.IMPORTANCE_DEFAULT))
    }

    private fun buildNotification(text: String): Notification {
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
        val stop = PendingIntent.getService(this, 1, Intent(this, NexusVpnService::class.java).setAction(ACTION_DISCONNECT), PendingIntent.FLAG_IMMUTABLE)
        return Notification.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle("NEXUS VPN")
            .setContentText(text)
            .setContentIntent(open)
            .setOngoing(true)
            .addAction(Notification.Action.Builder(null, "Desconectar", stop).build())
            .build()
    }

    private fun alert(title: String, text: String) {
        val n = Notification.Builder(this, CHANNEL_ALERT).setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(title).setContentText(text).setAutoCancel(true)
            .setContentIntent(PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)).build()
        runCatching { getSystemService(NotificationManager::class.java).notify(2, n) }
    }

    private fun startForegroundCompat(n: Notification) {
        if (Build.VERSION.SDK_INT >= 34) startForeground(NOTIF_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED)
        else startForeground(NOTIF_ID, n)
    }
}
