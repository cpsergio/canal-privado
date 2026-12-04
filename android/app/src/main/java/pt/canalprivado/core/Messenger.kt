package pt.canalprivado.core

import android.util.Log
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.json.JSONObject
import org.signal.libsignal.protocol.UntrustedIdentityException
import pt.canalprivado.crypto.Crypto
import pt.canalprivado.crypto.unb64
import pt.canalprivado.data.Contact
import pt.canalprivado.data.Db
import pt.canalprivado.net.Server
import pt.canalprivado.net.ServerException

/**
 * Lógica central: registo, envio/receção de mensagens encriptadas e sinalização de chamadas.
 * Formato do convite: https://o-teu-servidor.pt#CODIGO.IMPRESSAO_DIGITAL_DO_ADMIN
 */
class Messenger(
    private val db: Db,
    val crypto: Crypto,
    val server: Server,
    private val scope: CoroutineScope,
    private val notifier: Notifier,
) {
    val isRegistered get() = db.getString("token") != null
    val isAdmin get() = db.getString("is_admin") == "1"
    val myId get() = db.getString("user_id") ?: ""
    val adminId get() = db.getString("admin_id") ?: ""
    val serverUrl get() = db.getString("server_url") ?: ""
    val revoked = MutableStateFlow(false)

    /** Conversa aberta no ecrã (para não notificar mensagens que já se estão a ver). */
    val openChat = MutableStateFlow<String?>(null)

    /** Recebe sinalização de chamadas (oferta, resposta, ICE, fim). */
    var onCallSignal: ((from: String, msg: JSONObject) -> Unit)? = null

    private val sendLock = Mutex()

    init {
        server.onOpen = { onConnected() }
        server.onRevoked = { revoked.value = true }
        scope.launch { server.events.collect { handleEvent(it) } }
    }

    fun start() {
        if (isRegistered) server.start(serverUrl, db.getString("token")!!)
    }

    // ---------- registo ----------

    suspend fun registerAdmin(url: String, name: String, setupCode: String) {
        val keys = crypto.createAccount()
        val r = server.register(url, JSONObject().put("name", name).put("adminSetupCode", setupCode).put("keys", keys))
        saveAccount(url, r, admin = true)
        start()
    }

    suspend fun registerClient(invite: String, name: String) {
        val hash = invite.trim().indexOf('#')
        require(hash > 0) { "Convite inválido" }
        val url = invite.substring(0, hash)
        val parts = invite.substring(hash + 1).split('.')
        require(parts.size == 2 && parts[0].length >= 16 && parts[1].length == 22) { "Convite inválido" }
        val (code, adminFpr) = parts

        val keys = crypto.createAccount()
        val r = server.register(url, JSONObject().put("name", name).put("inviteCode", code).put("keys", keys))
        saveAccount(url, r, admin = false)
        db.putString("admin_fpr", adminFpr)
        start()
        // A primeira sessão com o admin é criada logo, e a identidade dele é
        // verificada contra a impressão digital que veio no convite.
        waitConnected()
        ensureSession(adminId)
    }

    private fun saveAccount(url: String, r: JSONObject, admin: Boolean) {
        db.putString("server_url", url.trimEnd('/'))
        db.putString("user_id", r.getString("userId"))
        db.putString("token", r.getString("token"))
        db.putString("is_admin", if (admin) "1" else "0")
        val a = r.getJSONObject("admin")
        db.putString("admin_id", a.getString("id"))
        if (!admin) db.upsertContact(a.getString("id"), a.getString("name"), true)
    }

    private suspend fun waitConnected() {
        repeat(100) { if (server.connected.value) return; kotlinx.coroutines.delay(100) }
        throw ServerException("Sem ligação ao servidor")
    }

    // ---------- ligação ----------

    private suspend fun onConnected() {
        runCatching { syncContacts() }
        runCatching {
            val n = server.request("prekey_count").getInt("count")
            if (n < 20) server.request("upload_prekeys", JSONObject().put("preKeys", crypto.newPreKeys(100 - n)))
        }
        runCatching { if (!isAdmin) ensureSession(adminId) }
    }

    suspend fun syncContacts() {
        val arr = server.request("contacts").getJSONArray("contacts")
        db.replaceContacts((0 until arr.length()).map {
            val c = arr.getJSONObject(it)
            Contact(c.getString("id"), c.getString("name"), c.getBoolean("admin"))
        })
    }

    private suspend fun ensureSession(peer: String) {
        if (crypto.hasSession(peer)) return
        val bundle = server.request("get_bundle", JSONObject().put("userId", peer)).getJSONObject("bundle")
        if (!isAdmin && peer == adminId) {
            val expected = db.getString("admin_fpr")
            val actual = crypto.fingerprintOf(bundle.getString("identityKey").unb64())
            if (expected != null && expected != actual) {
                throw SecurityException("A identidade do servidor não corresponde ao convite. Possível interceção — não continues.")
            }
        }
        crypto.startSession(bundle)
    }

    // ---------- envio ----------

    suspend fun sendText(peer: String, text: String) {
        val ts = System.currentTimeMillis()
        val id = db.addMessage(peer, true, text, ts, 0)
        val ok = runCatching {
            sendContent(peer, JSONObject().put("kind", "text").put("body", text).put("ts", ts), ephemeral = false)
        }.onFailure { Log.w(TAG, "falha no envio", it) }.isSuccess
        db.setStatus(id, if (ok) 1 else 2)
    }

    suspend fun retry(msgId: Long, peer: String, text: String) {
        val ok = runCatching {
            sendContent(peer, JSONObject().put("kind", "text").put("body", text).put("ts", System.currentTimeMillis()), false)
        }.isSuccess
        db.setStatus(msgId, if (ok) 1 else 2)
    }

    /** Sinalização de chamada: encriptada como uma mensagem, mas não fica guardada no servidor. */
    fun sendSignal(peer: String, msg: JSONObject) {
        scope.launch { runCatching { sendContent(peer, msg, ephemeral = true) }.onFailure { Log.w(TAG, "sinal falhou", it) } }
    }

    private suspend fun sendContent(peer: String, content: JSONObject, ephemeral: Boolean) = sendLock.withLock {
        ensureSession(peer)
        val (type, body) = crypto.encrypt(peer, content.toString().toByteArray())
        server.request("send", JSONObject()
            .put("to", peer)
            .put("ephemeral", ephemeral)
            .put("envelope", JSONObject().put("type", type).put("body", body)))
    }

    // ---------- receção ----------

    private suspend fun handleEvent(e: JSONObject) {
        when (e.optString("type")) {
            "contact_added" -> e.getJSONObject("user").let { db.upsertContact(it.getString("id"), it.getString("name"), false) }
            "message" -> handleMessage(e)
        }
    }

    private suspend fun handleMessage(e: JSONObject) {
        val from = e.getString("from")
        val env = e.getJSONObject("envelope")
        // Defesa em profundidade: o servidor já impõe a regra, mas a app também confirma.
        val allowed = if (isAdmin) from != myId else from == adminId
        if (allowed) {
            try {
                val plain = sendLock.withLock { crypto.decrypt(from, env.getInt("type"), env.getString("body")) }
                val content = JSONObject(String(plain))
                when (val kind = content.optString("kind")) {
                    "text" -> {
                        db.addMessage(from, false, content.getString("body"), e.optLong("ts", System.currentTimeMillis()), 1)
                        if (openChat.value != from) {
                            db.setUnread(from, null)
                            notifier.message(from, db.contactName(from), content.getString("body"))
                        }
                    }
                    else -> if (kind.startsWith("call-")) onCallSignal?.invoke(from, content)
                }
            } catch (ex: UntrustedIdentityException) {
                db.addMessage(from, false, "⚠️ A chave de segurança deste contacto mudou. Mensagem bloqueada até verificares o número de segurança.", System.currentTimeMillis(), 2)
            } catch (ex: Exception) {
                Log.w(TAG, "não foi possível desencriptar", ex)
                // Sessão dessincronizada: apaga-a para que a próxima mensagem crie uma nova.
                crypto.forgetSession(from)
            }
        }
        if (!e.optBoolean("ephemeral")) runCatching { server.request("ack", JSONObject().put("id", e.getString("id"))) }
    }

    // ---------- admin ----------

    suspend fun createInvite(): String {
        val code = crypto.randomCode()
        server.request("create_invite", JSONObject().put("code", code))
        return "$serverUrl#$code.${crypto.myFingerprint()}"
    }

    suspend fun revoke(peer: String) {
        server.request("revoke", JSONObject().put("userId", peer))
        syncContacts()
    }

    suspend fun turn(): JSONObject = server.request("turn")

    companion object { const val TAG = "CanalPrivado" }
}
