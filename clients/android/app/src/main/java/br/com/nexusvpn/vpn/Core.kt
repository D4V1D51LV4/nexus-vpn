package br.com.nexusvpn.vpn

import android.content.Context
import android.net.LinkProperties
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Log
import org.json.JSONArray
import org.json.JSONObject
import org.json.JSONTokener
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Resposta da API local do núcleo: status HTTP e o JSON de dados. */
class CoreResult(val status: Int, val data: Any?) {
    val ok get() = status in 200..299
    val obj get() = data as? JSONObject ?: JSONObject()
    val arr get() = data as? JSONArray ?: JSONArray()
    val error: String
        get() = (data as? JSONObject)?.optString("error")?.takeIf { it.isNotEmpty() }
            ?: (data as? String) ?: "erro $status"
}

/** Núcleo Go (gomobile) e a ponte Host que ele usa. Um por processo. */
object Core {
    private const val TAG = "NexusCore"
    private lateinit var client: mobile.Client
    @Volatile var initError: String? = null
        private set
    @Volatile var upstreamDns: String = ""
    @Volatile var underlying: LinkProperties? = null

    fun init(ctx: Context) {
        if (::client.isInitialized) return
        val app = ctx.applicationContext
        try {
            val version = app.packageManager.getPackageInfo(app.packageName, 0).versionName ?: "1.0.0"
            client = mobile.Mobile.new_(CoreHost(app), app.filesDir.absolutePath, version)
        } catch (e: Exception) {
            initError = e.message ?: e.toString()
            Log.e(TAG, "núcleo não iniciou", e)
        }
    }

    val ready get() = ::client.isInitialized

    /** Chamada síncrona — use fora da thread principal. */
    fun call(method: String, path: String, body: JSONObject? = null): CoreResult {
        if (!ready) return CoreResult(500, JSONObject().put("error", initError ?: "núcleo não iniciado"))
        val raw = client.call(method, path, body?.toString() ?: "")
        val o = JSONObject(raw)
        val data = o.opt("data")
        return CoreResult(o.getInt("status"), if (data is String && data.isNotEmpty()) tryJson(data) else data)
    }

    private fun tryJson(s: String): Any? = try { JSONTokener(s).nextValue() } catch (_: Exception) { s }

    fun wantConnected() = ready && client.wantConnected()
    fun networkChanged() { if (ready) client.networkChanged() }
    fun shutdown() { if (ready) client.shutdown() }
}

/** Implementação Kotlin da interface mobile.Host do núcleo. */
class CoreHost(private val ctx: Context) : mobile.Host {
    private val stateFile = File(ctx.filesDir, "state.bin")

    override fun establishTun(configJSON: String): Int =
        NexusVpnService.instance?.establish(JSONObject(configJSON))
            ?: throw IllegalStateException("serviço VPN não está ativo")

    override fun closeTun() { NexusVpnService.instance?.tunnelClosed() }

    override fun protect(fd: Int): Boolean = NexusVpnService.instance?.protect(fd) ?: false

    override fun upstreamDNS(): String = Core.upstreamDns

    override fun loadState(): ByteArray? {
        if (!stateFile.exists()) return null
        val b = stateFile.readBytes()
        if (b.size < 13) return null
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, b, 0, 12))
        return c.doFinal(b, 12, b.size - 12)
    }

    override fun saveState(b: ByteArray) {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, key())
        val tmp = File(ctx.filesDir, "state.bin.tmp")
        tmp.writeBytes(c.iv + c.doFinal(b))
        if (!tmp.renameTo(stateFile)) { stateFile.delete(); tmp.renameTo(stateFile) }
    }

    override fun log(line: String) { Log.i("NexusVPN", line) }

    /** Chave AES-256 não exportável no Android Keystore (cifra o estado com tokens e chaves WireGuard). */
    private fun key(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(ALIAS, null) as? SecretKey)?.let { return it }
        val g = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        g.init(
            KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build()
        )
        return g.generateKey()
    }

    companion object { private const val ALIAS = "nexus_state_v1" }
}
