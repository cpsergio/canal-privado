package pt.canalprivado.data

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow

data class Contact(val id: String, val name: String, val admin: Boolean, val unread: Int = 0)

data class Message(
    val id: Long,
    val peer: String,
    val outgoing: Boolean,
    val body: String,
    val ts: Long,
    val status: Int, // 0 = a enviar, 1 = enviado, 2 = falhou
)

/**
 * Base de dados local (só no telemóvel). Guarda chaves Signal, contactos e mensagens.
 * Para proteger também o ficheiro em repouso, ver "Próximos passos" no README (SQLCipher).
 */
class Db(context: Context) : SQLiteOpenHelper(context, "canal.db", null, 1) {

    override fun onCreate(db: SQLiteDatabase) {
        db.execSQL("CREATE TABLE kv (k TEXT PRIMARY KEY, v BLOB)")
        db.execSQL("CREATE TABLE sessions (addr TEXT PRIMARY KEY, record BLOB NOT NULL)")
        db.execSQL("CREATE TABLE identities (name TEXT PRIMARY KEY, key BLOB NOT NULL)")
        db.execSQL("CREATE TABLE prekeys (id INTEGER PRIMARY KEY, record BLOB NOT NULL)")
        db.execSQL("CREATE TABLE signed_prekeys (id INTEGER PRIMARY KEY, record BLOB NOT NULL)")
        db.execSQL("CREATE TABLE kyber_prekeys (id INTEGER PRIMARY KEY, record BLOB NOT NULL)")
        db.execSQL("CREATE TABLE kyber_used (kid INTEGER, sid INTEGER, base BLOB, PRIMARY KEY (kid, sid, base))")
        db.execSQL("CREATE TABLE contacts (id TEXT PRIMARY KEY, name TEXT NOT NULL, admin INTEGER NOT NULL, unread INTEGER NOT NULL DEFAULT 0)")
        db.execSQL(
            "CREATE TABLE messages (id INTEGER PRIMARY KEY AUTOINCREMENT, peer TEXT NOT NULL, " +
                "outgoing INTEGER NOT NULL, body TEXT NOT NULL, ts INTEGER NOT NULL, status INTEGER NOT NULL)"
        )
        db.execSQL("CREATE INDEX messages_peer ON messages(peer, ts)")
    }

    override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) {}

    // ---------- chave/valor ----------
    @Synchronized fun getBytes(k: String): ByteArray? =
        readableDatabase.rawQuery("SELECT v FROM kv WHERE k = ?", arrayOf(k)).use { if (it.moveToFirst()) it.getBlob(0) else null }

    @Synchronized fun putBytes(k: String, v: ByteArray?) {
        if (v == null) writableDatabase.delete("kv", "k = ?", arrayOf(k))
        else writableDatabase.insertWithOnConflict("kv", null, ContentValues().apply { put("k", k); put("v", v) }, SQLiteDatabase.CONFLICT_REPLACE)
    }

    fun getString(k: String): String? = getBytes(k)?.toString(Charsets.UTF_8)
    fun putString(k: String, v: String?) = putBytes(k, v?.toByteArray(Charsets.UTF_8))
    fun getInt(k: String, def: Int = 0): Int = getString(k)?.toIntOrNull() ?: def
    fun putInt(k: String, v: Int) = putString(k, v.toString())

    // ---------- blobs por chave (sessões, prekeys, ...) ----------
    @Synchronized fun blob(table: String, keyCol: String, key: String): ByteArray? =
        readableDatabase.rawQuery("SELECT * FROM $table WHERE $keyCol = ?", arrayOf(key)).use {
            if (it.moveToFirst()) it.getBlob(1) else null
        }

    @Synchronized fun putBlob(table: String, keyCol: String, valCol: String, key: Any, value: ByteArray) {
        val cv = ContentValues().apply {
            when (key) { is Int -> put(keyCol, key); else -> put(keyCol, key.toString()) }
            put(valCol, value)
        }
        writableDatabase.insertWithOnConflict(table, null, cv, SQLiteDatabase.CONFLICT_REPLACE)
    }

    @Synchronized fun deleteRow(table: String, keyCol: String, key: String) {
        writableDatabase.delete(table, "$keyCol = ?", arrayOf(key))
    }

    @Synchronized fun allBlobs(table: String): List<ByteArray> =
        readableDatabase.rawQuery("SELECT record FROM $table", null).use { c ->
            buildList { while (c.moveToNext()) add(c.getBlob(0)) }
        }

    @Synchronized fun keys(table: String, keyCol: String, likePrefix: String): List<String> =
        readableDatabase.rawQuery("SELECT $keyCol FROM $table WHERE $keyCol LIKE ?", arrayOf("$likePrefix%")).use { c ->
            buildList { while (c.moveToNext()) add(c.getString(0)) }
        }

    /** Devolve false se este par (kyber, signed, baseKey) já tinha sido usado (ataque de repetição). */
    @Synchronized fun markKyberUsed(kid: Int, sid: Int, base: ByteArray): Boolean {
        val cv = ContentValues().apply { put("kid", kid); put("sid", sid); put("base", base) }
        return writableDatabase.insertWithOnConflict("kyber_used", null, cv, SQLiteDatabase.CONFLICT_IGNORE) != -1L
    }

    // ---------- contactos ----------
    private val _contacts = MutableStateFlow<List<Contact>>(emptyList())
    val contacts: StateFlow<List<Contact>> get() { if (_contacts.value.isEmpty()) refreshContacts(); return _contacts }

    @Synchronized fun refreshContacts() {
        _contacts.value = readableDatabase.rawQuery(
            "SELECT c.id, c.name, c.admin, c.unread FROM contacts c " +
                "LEFT JOIN (SELECT peer, MAX(ts) t FROM messages GROUP BY peer) m ON m.peer = c.id ORDER BY m.t DESC, c.name",
            null
        ).use { c -> buildList { while (c.moveToNext()) add(Contact(c.getString(0), c.getString(1), c.getInt(2) == 1, c.getInt(3))) } }
    }

    @Synchronized fun upsertContact(id: String, name: String, admin: Boolean) {
        writableDatabase.execSQL(
            "INSERT INTO contacts (id, name, admin) VALUES (?, ?, ?) ON CONFLICT(id) DO UPDATE SET name = excluded.name, admin = excluded.admin",
            arrayOf<Any>(id, name, if (admin) 1 else 0)
        )
        refreshContacts()
    }

    @Synchronized fun replaceContacts(list: List<Contact>) {
        val keep = list.map { it.id }.toSet()
        readableDatabase.rawQuery("SELECT id FROM contacts", null).use { c ->
            val gone = buildList { while (c.moveToNext()) c.getString(0).takeIf { it !in keep }?.let(::add) }
            gone.forEach { writableDatabase.delete("contacts", "id = ?", arrayOf(it)) }
        }
        list.forEach { upsertContact(it.id, it.name, it.admin) }
        refreshContacts()
    }

    fun contactName(id: String): String = contacts.value.firstOrNull { it.id == id }?.name ?: "Contacto"

    @Synchronized fun setUnread(peer: String, n: Int?) {
        if (n == null) writableDatabase.execSQL("UPDATE contacts SET unread = unread + 1 WHERE id = ?", arrayOf(peer))
        else writableDatabase.execSQL("UPDATE contacts SET unread = ? WHERE id = ?", arrayOf<Any>(n, peer))
        refreshContacts()
    }

    // ---------- mensagens ----------
    private val _changed = MutableStateFlow(0L)
    val messagesChanged: StateFlow<Long> = _changed

    @Synchronized fun addMessage(peer: String, outgoing: Boolean, body: String, ts: Long, status: Int): Long {
        val id = writableDatabase.insert("messages", null, ContentValues().apply {
            put("peer", peer); put("outgoing", if (outgoing) 1 else 0); put("body", body); put("ts", ts); put("status", status)
        })
        _changed.value++
        refreshContacts()
        return id
    }

    @Synchronized fun setStatus(id: Long, status: Int) {
        writableDatabase.execSQL("UPDATE messages SET status = ? WHERE id = ?", arrayOf<Any>(status, id))
        _changed.value++
    }

    @Synchronized fun messages(peer: String): List<Message> =
        readableDatabase.rawQuery(
            "SELECT id, peer, outgoing, body, ts, status FROM messages WHERE peer = ? ORDER BY ts, id", arrayOf(peer)
        ).use { c ->
            buildList { while (c.moveToNext()) add(Message(c.getLong(0), c.getString(1), c.getInt(2) == 1, c.getString(3), c.getLong(4), c.getInt(5))) }
        }
}
