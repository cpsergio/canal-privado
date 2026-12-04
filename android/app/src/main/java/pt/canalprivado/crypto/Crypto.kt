package pt.canalprivado.crypto

import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import org.signal.libsignal.protocol.IdentityKey
import org.signal.libsignal.protocol.IdentityKeyPair
import org.signal.libsignal.protocol.SessionBuilder
import org.signal.libsignal.protocol.SessionCipher
import org.signal.libsignal.protocol.SignalProtocolAddress
import org.signal.libsignal.protocol.ecc.ECKeyPair
import org.signal.libsignal.protocol.ecc.ECPublicKey
import org.signal.libsignal.protocol.kem.KEMKeyPair
import org.signal.libsignal.protocol.kem.KEMKeyType
import org.signal.libsignal.protocol.kem.KEMPublicKey
import org.signal.libsignal.protocol.message.CiphertextMessage
import org.signal.libsignal.protocol.message.PreKeySignalMessage
import org.signal.libsignal.protocol.message.SignalMessage
import org.signal.libsignal.protocol.state.KyberPreKeyRecord
import org.signal.libsignal.protocol.state.PreKeyBundle
import org.signal.libsignal.protocol.state.PreKeyRecord
import org.signal.libsignal.protocol.state.SignedPreKeyRecord
import pt.canalprivado.data.Db
import java.security.MessageDigest
import java.security.SecureRandom

fun ByteArray.b64(): String = Base64.encodeToString(this, Base64.NO_WRAP)
fun String.unb64(): ByteArray = Base64.decode(this, Base64.NO_WRAP)
fun ByteArray.b64url(): String = Base64.encodeToString(this, Base64.NO_WRAP or Base64.URL_SAFE or Base64.NO_PADDING)

/** Toda a criptografia da app passa por aqui. O servidor nunca recebe chaves privadas. */
class Crypto(private val db: Db) {
    val store = SqlSignalStore(db)
    private val lock = Any()

    val hasAccount: Boolean get() = db.getBytes(SqlSignalStore.K_IDENTITY) != null

    /** Cria a identidade e as prekeys locais; devolve o JSON público para o registo. */
    fun createAccount(): JSONObject = synchronized(lock) {
        val identity = IdentityKeyPair.generate()
        db.putBytes(SqlSignalStore.K_IDENTITY, identity.serialize())
        db.putInt(SqlSignalStore.K_REG_ID, SecureRandom().nextInt(16380) + 1)
        JSONObject()
            .put("registrationId", store.getLocalRegistrationId())
            .put("identityKey", identity.publicKey.serialize().b64())
            .put("signedPreKey", newSignedPreKey(1))
            .put("kyberPreKey", newKyberPreKey(1))
            .put("preKeys", newPreKeys(100))
    }

    private fun newSignedPreKey(id: Int): JSONObject {
        val priv = store.getIdentityKeyPair().privateKey
        val kp = ECKeyPair.generate()
        val sig = priv.calculateSignature(kp.publicKey.serialize())
        store.storeSignedPreKey(id, SignedPreKeyRecord(id, System.currentTimeMillis(), kp, sig))
        return JSONObject().put("id", id).put("publicKey", kp.publicKey.serialize().b64()).put("signature", sig.b64())
    }

    private fun newKyberPreKey(id: Int): JSONObject {
        val priv = store.getIdentityKeyPair().privateKey
        val kp = KEMKeyPair.generate(KEMKeyType.KYBER_1024)
        val sig = priv.calculateSignature(kp.publicKey.serialize())
        store.storeKyberPreKey(id, KyberPreKeyRecord(id, System.currentTimeMillis(), kp, sig))
        return JSONObject().put("id", id).put("publicKey", kp.publicKey.serialize().b64()).put("signature", sig.b64())
    }

    /** Gera mais prekeys de uso único (o servidor entrega uma a cada nova sessão). */
    fun newPreKeys(n: Int): JSONArray = synchronized(lock) {
        val start = db.getInt("next_prekey_id", 1)
        val arr = JSONArray()
        for (i in 0 until n) {
            val id = ((start + i - 1) % 0xFFFFFE) + 1
            val kp = ECKeyPair.generate()
            store.storePreKey(id, PreKeyRecord(id, kp))
            arr.put(JSONObject().put("id", id).put("publicKey", kp.publicKey.serialize().b64()))
        }
        db.putInt("next_prekey_id", ((start + n - 1) % 0xFFFFFE) + 1)
        arr
    }

    fun address(userId: String) = SignalProtocolAddress(userId, 1)
    private fun me() = address(db.getString("user_id") ?: error("sem conta"))

    fun hasSession(peer: String): Boolean = store.containsSession(address(peer))

    /** Constrói a sessão (X3DH/PQXDH) a partir do pacote de chaves público do outro lado. */
    fun startSession(b: JSONObject) = synchronized(lock) {
        val pre = b.optJSONObject("preKey")
        val spk = b.getJSONObject("signedPreKey")
        val kyb = b.getJSONObject("kyberPreKey")
        val bundle = PreKeyBundle(
            b.getInt("registrationId"), b.getInt("deviceId"),
            pre?.getInt("id") ?: PreKeyBundle.NULL_PRE_KEY_ID,
            pre?.let { ECPublicKey(it.getString("publicKey").unb64()) },
            spk.getInt("id"), ECPublicKey(spk.getString("publicKey").unb64()), spk.getString("signature").unb64(),
            IdentityKey(b.getString("identityKey").unb64()),
            kyb.getInt("id"), KEMPublicKey(kyb.getString("publicKey").unb64()), kyb.getString("signature").unb64(),
        )
        SessionBuilder(store, address(b.getString("userId")), me()).process(bundle)
    }

    fun encrypt(peer: String, plaintext: ByteArray): Pair<Int, String> = synchronized(lock) {
        val c = SessionCipher(store, me(), address(peer)).encrypt(plaintext)
        c.type to c.serialize().b64()
    }

    fun decrypt(peer: String, type: Int, body: String): ByteArray = synchronized(lock) {
        val cipher = SessionCipher(store, me(), address(peer))
        val raw = body.unb64()
        when (type) {
            CiphertextMessage.PREKEY_TYPE -> cipher.decrypt(PreKeySignalMessage(raw))
            CiphertextMessage.WHISPER_TYPE -> cipher.decrypt(SignalMessage(raw))
            else -> error("tipo de mensagem desconhecido")
        }
    }

    fun forgetSession(peer: String) = store.deleteSession(address(peer))

    // ---------- verificação de identidade ----------

    /** Impressão digital curta da identidade (vai dentro do convite). */
    fun fingerprintOf(identityKey: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(identityKey).b64url().take(22)

    fun myFingerprint(): String = fingerprintOf(store.getIdentityKeyPair().publicKey.serialize())

    /**
     * Número de segurança para comparar de viva voz ou presencialmente:
     * igual nos dois telemóveis se ninguém estiver no meio.
     */
    fun safetyNumber(peer: String): String? {
        val theirs = store.getIdentity(address(peer))?.serialize() ?: return null
        val mine = store.getIdentityKeyPair().publicKey.serialize()
        val (a, b) = listOf(mine, theirs).sortedWith { x, y -> compareBytes(x, y) }
        var h = a + b
        repeat(5200) { h = MessageDigest.getInstance("SHA-512").digest(h) }
        val sb = StringBuilder()
        for (i in 0 until 12) {
            val v = ((h[i * 2].toInt() and 0xFF) shl 8 or (h[i * 2 + 1].toInt() and 0xFF)) % 100000
            sb.append(v.toString().padStart(5, '0'))
            if (i < 11) sb.append(if (i % 4 == 3) "\n" else " ")
        }
        return sb.toString()
    }

    private fun compareBytes(x: ByteArray, y: ByteArray): Int {
        for (i in 0 until minOf(x.size, y.size)) {
            val d = (x[i].toInt() and 0xFF) - (y[i].toInt() and 0xFF)
            if (d != 0) return d
        }
        return x.size - y.size
    }

    fun randomCode(): String = ByteArray(16).also { SecureRandom().nextBytes(it) }.b64url()
}
