package pt.canalprivado.core

import android.Manifest
import android.annotation.SuppressLint
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import pt.canalprivado.R
import pt.canalprivado.ui.CallActivity
import pt.canalprivado.ui.MainActivity

class Notifier(private val ctx: Context) {
    init {
        val nm = ctx.getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel(CH_MSG, "Mensagens", NotificationManager.IMPORTANCE_HIGH))
        nm.createNotificationChannel(NotificationChannel(CH_CALL, "Chamadas", NotificationManager.IMPORTANCE_HIGH))
        nm.createNotificationChannel(NotificationChannel(CH_CONN, "Ligação ativa", NotificationManager.IMPORTANCE_MIN))
    }

    private fun allowed() = ContextCompat.checkSelfPermission(ctx, Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED

    @SuppressLint("MissingPermission") // verificado em allowed()
    /** Por privacidade, a notificação não mostra o texto (só quem enviou). */
    fun message(peer: String, name: String, @Suppress("UNUSED_PARAMETER") body: String) {
        if (!allowed()) return
        val pi = PendingIntent.getActivity(ctx, peer.hashCode(),
            Intent(ctx, MainActivity::class.java).putExtra("peer", peer).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val n = NotificationCompat.Builder(ctx, CH_MSG)
            .setSmallIcon(R.drawable.ic_launcher)
            .setContentTitle(name)
            .setContentText("Nova mensagem")
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setAutoCancel(true)
            .setContentIntent(pi)
            .build()
        NotificationManagerCompat.from(ctx).notify(peer.hashCode(), n)
    }

    @SuppressLint("MissingPermission")
    fun incomingCall(peer: String, name: String, video: Boolean) {
        if (!allowed()) return
        val intent = Intent(ctx, CallActivity::class.java).putExtra("peer", peer).putExtra("incoming", true).putExtra("video", video)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        val pi = PendingIntent.getActivity(ctx, 1, intent, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val n = NotificationCompat.Builder(ctx, CH_CALL)
            .setSmallIcon(R.drawable.ic_launcher)
            .setContentTitle(name)
            .setContentText(if (video) "Videochamada a chegar" else "Chamada a chegar")
            .setCategory(NotificationCompat.CATEGORY_CALL)
            .setPriority(NotificationCompat.PRIORITY_MAX)
            .setFullScreenIntent(pi, true)
            .setContentIntent(pi)
            .setOngoing(true)
            .build()
        NotificationManagerCompat.from(ctx).notify(CALL_ID, n)
    }

    fun cancelCall() = NotificationManagerCompat.from(ctx).cancel(CALL_ID)

    fun connection(): Notification = NotificationCompat.Builder(ctx, CH_CONN)
        .setSmallIcon(R.drawable.ic_launcher)
        .setContentTitle("Canal Privado")
        .setContentText("Ligado de forma segura")
        .setOngoing(true)
        .build()

    companion object {
        const val CH_MSG = "msg"; const val CH_CALL = "call"; const val CH_CONN = "conn"
        const val CALL_ID = 42; const val CONN_ID = 1
    }
}
