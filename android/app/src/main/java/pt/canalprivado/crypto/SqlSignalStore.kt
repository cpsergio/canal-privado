package pt.canalprivado.crypto

import org.signal.libsignal.protocol.IdentityKey
import org.signal.libsignal.protocol.IdentityKeyPair
import org.signal.libsignal.protocol.InvalidKeyIdException
import org.signal.libsignal.protocol.NoSessionException
import org.signal.libsignal.protocol.ReusedBaseKeyException
import org.signal.libsignal.protocol.SignalProtocolAddress
import org.signal.libsignal.protocol.ecc.ECPublicKey
import org.signal.libsignal.protocol.groups.state.SenderKeyRecord
import org.signal.libsignal.protocol.state.IdentityKeyStore
import org.signal.libsignal.protocol.state.KyberPreKeyRecord
import org.signal.libsignal.protocol.state.PreKeyRecord
import org.signal.libsignal.protocol.state.SessionRecord
import org.signal.libsignal.protocol.state.SignalProtocolStore
import org.signal.libsignal.protocol.state.SignedPreKeyRecord
import pt.canalprivado.data.Db
import java.util.UUID

/** Implementação persistente (SQLite) das stores da libsignal. */
class SqlSignalStore(private val db: Db) : SignalProtocolStore {

    // ---------- identidade ----------
    override fun getIdentityKeyPair(): IdentityKeyPair =
        IdentityKeyPair(db.getBytes(K_IDENTITY) ?: error("conta não criada"))

    override fun getLocalRegistrationId(): Int = db.getInt(K_REG_ID)

    override fun saveIdentity(address: SignalProtocolAddress, identityKey: IdentityKey): IdentityKeyStore.IdentityChange {
        val old = db.blob("identities", "name", address.name)
        db.putBlob("identities", "name", "key", address.name, identityKey.serialize())
        return if (old == null || old.contentEquals(identityKey.serialize())) IdentityKeyStore.IdentityChange.NEW_OR_UNCHANGED
        else IdentityKeyStore.IdentityChange.REPLACED_EXISTING
    }

    /**
     * Confiança na primeira utilização, e nunca aceitar silenciosamente uma identidade nova.
     * O cliente fixa a identidade do admin a partir da impressão digital do convite.
     */
    override fun isTrustedIdentity(address: SignalProtocolAddress, identityKey: IdentityKey, direction: IdentityKeyStore.Direction): Boolean {
        val old = db.blob("identities", "name", address.name) ?: return true
        return old.contentEquals(identityKey.serialize())
    }

    override fun getIdentity(address: SignalProtocolAddress): IdentityKey? =
        db.blob("identities", "name", address.name)?.let { IdentityKey(it) }

    // ---------- prekeys de uso único ----------
    override fun loadPreKey(preKeyId: Int): PreKeyRecord =
        db.blob("prekeys", "id", preKeyId.toString())?.let { PreKeyRecord(it) } ?: throw InvalidKeyIdException("prekey $preKeyId")

    override fun storePreKey(preKeyId: Int, record: PreKeyRecord) = db.putBlob("prekeys", "id", "record", preKeyId, record.serialize())
    override fun containsPreKey(preKeyId: Int) = db.blob("prekeys", "id", preKeyId.toString()) != null
    override fun removePreKey(preKeyId: Int) = db.deleteRow("prekeys", "id", preKeyId.toString())

    // ---------- signed prekeys ----------
    override fun loadSignedPreKey(signedPreKeyId: Int): SignedPreKeyRecord =
        db.blob("signed_prekeys", "id", signedPreKeyId.toString())?.let { SignedPreKeyRecord(it) }
            ?: throw InvalidKeyIdException("signed prekey $signedPreKeyId")

    override fun loadSignedPreKeys(): List<SignedPreKeyRecord> = db.allBlobs("signed_prekeys").map { SignedPreKeyRecord(it) }
    override fun storeSignedPreKey(signedPreKeyId: Int, record: SignedPreKeyRecord) =
        db.putBlob("signed_prekeys", "id", "record", signedPreKeyId, record.serialize())
    override fun containsSignedPreKey(signedPreKeyId: Int) = db.blob("signed_prekeys", "id", signedPreKeyId.toString()) != null
    override fun removeSignedPreKey(signedPreKeyId: Int) = db.deleteRow("signed_prekeys", "id", signedPreKeyId.toString())

    // ---------- kyber (pós-quântico) ----------
    override fun loadKyberPreKey(kyberPreKeyId: Int): KyberPreKeyRecord =
        db.blob("kyber_prekeys", "id", kyberPreKeyId.toString())?.let { KyberPreKeyRecord(it) }
            ?: throw InvalidKeyIdException("kyber prekey $kyberPreKeyId")

    override fun loadKyberPreKeys(): List<KyberPreKeyRecord> = db.allBlobs("kyber_prekeys").map { KyberPreKeyRecord(it) }
    override fun storeKyberPreKey(kyberPreKeyId: Int, record: KyberPreKeyRecord) =
        db.putBlob("kyber_prekeys", "id", "record", kyberPreKeyId, record.serialize())
    override fun containsKyberPreKey(kyberPreKeyId: Int) = db.blob("kyber_prekeys", "id", kyberPreKeyId.toString()) != null

    // A chave Kyber publicada é "last resort" (reutilizável), mas o mesmo baseKey nunca pode repetir.
    override fun markKyberPreKeyUsed(kyberPreKeyId: Int, signedPreKeyId: Int, baseKey: ECPublicKey) {
        if (!db.markKyberUsed(kyberPreKeyId, signedPreKeyId, baseKey.serialize())) throw ReusedBaseKeyException()
    }

    // ---------- sessões ----------
    private fun key(a: SignalProtocolAddress) = "${a.name}.${a.deviceId}"

    override fun loadSession(address: SignalProtocolAddress): SessionRecord? =
        db.blob("sessions", "addr", key(address))?.let { SessionRecord(it) }

    override fun loadExistingSessions(addresses: List<SignalProtocolAddress>): List<SessionRecord> =
        addresses.map { loadSession(it) ?: throw NoSessionException(it, "sem sessão para $it") }

    override fun getSubDeviceSessions(name: String): List<Int> =
        db.keys("sessions", "addr", "$name.").mapNotNull { it.substringAfterLast('.').toIntOrNull() }.filter { it != 1 }

    override fun storeSession(address: SignalProtocolAddress, record: SessionRecord) =
        db.putBlob("sessions", "addr", "record", key(address), record.serialize())

    override fun containsSession(address: SignalProtocolAddress) = loadSession(address) != null
    override fun deleteSession(address: SignalProtocolAddress) = db.deleteRow("sessions", "addr", key(address))
    override fun deleteAllSessions(name: String) = db.keys("sessions", "addr", "$name.").forEach { db.deleteRow("sessions", "addr", it) }

    // ---------- grupos (não usados: só há conversas 1-para-1 com o admin) ----------
    override fun storeSenderKey(sender: SignalProtocolAddress, distributionId: UUID, record: SenderKeyRecord) {}
    override fun loadSenderKey(sender: SignalProtocolAddress, distributionId: UUID): SenderKeyRecord? = null

    companion object {
        const val K_IDENTITY = "identity_keypair"
        const val K_REG_ID = "registration_id"
    }
}
