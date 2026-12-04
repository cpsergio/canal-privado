package pt.canalprivado

import android.app.Application
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import pt.canalprivado.call.CallManager
import pt.canalprivado.core.Messenger
import pt.canalprivado.core.Notifier
import pt.canalprivado.crypto.Crypto
import pt.canalprivado.data.Db
import pt.canalprivado.net.Server

class App : Application() {
    lateinit var db: Db
    lateinit var messenger: Messenger
    lateinit var calls: CallManager
    val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    override fun onCreate() {
        super.onCreate()
        instance = this
        build()
    }

    private fun build() {
        db = Db(this)
        val notifier = Notifier(this)
        messenger = Messenger(db, Crypto(db), Server(scope), scope, notifier)
        calls = CallManager(this, messenger, notifier)
        messenger.start()
    }

    /** Apaga tudo (conta, chaves, mensagens) — usado se a conta for revogada ou o convite falhar. */
    fun wipe() {
        messenger.server.stop()
        db.close()
        deleteDatabase("canal.db")
        build()
    }

    companion object {
        lateinit var instance: App
            private set
    }
}
