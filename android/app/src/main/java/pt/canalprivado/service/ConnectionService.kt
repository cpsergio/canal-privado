package pt.canalprivado.service

import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import pt.canalprivado.App
import pt.canalprivado.core.Notifier

/**
 * Mantém a ligação ao servidor aberta em segundo plano para receber mensagens e chamadas
 * sem depender do Firebase/Google. Mostra uma notificação discreta enquanto está ativo.
 */
class ConnectionService : Service() {
    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val app = application as App
        val type = if (Build.VERSION.SDK_INT >= 34) ServiceInfo.FOREGROUND_SERVICE_TYPE_REMOTE_MESSAGING else 0
        ServiceCompat.startForeground(this, Notifier.CONN_ID, Notifier(this).connection(), type)
        app.messenger.start()
        return START_STICKY
    }

    companion object {
        fun start(ctx: Context) {
            if (!App.instance.messenger.isRegistered) return
            ContextCompat.startForegroundService(ctx, Intent(ctx, ConnectionService::class.java))
        }
        fun stop(ctx: Context) = ctx.stopService(Intent(ctx, ConnectionService::class.java))
    }
}

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        runCatching { ConnectionService.start(context) }
    }
}
