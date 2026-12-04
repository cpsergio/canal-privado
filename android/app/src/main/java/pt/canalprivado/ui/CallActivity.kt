package pt.canalprivado.ui

import android.Manifest
import android.content.pm.PackageManager
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import kotlinx.coroutines.delay
import org.webrtc.RendererCommon
import org.webrtc.SurfaceViewRenderer
import pt.canalprivado.App
import pt.canalprivado.call.Phase

class CallActivity : ComponentActivity() {
    private val calls get() = App.instance.calls
    private var local: SurfaceViewRenderer? = null
    private var remote: SurfaceViewRenderer? = null

    private val perms = registerForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { res ->
        if (res[Manifest.permission.RECORD_AUDIO] != true) { calls.hangup(); finish(); return@registerForActivityResult }
        pendingAction?.invoke(); pendingAction = null
    }
    private var pendingAction: (() -> Unit)? = null
    private var outgoing = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON or WindowManager.LayoutParams.FLAG_SECURE)

        val peer = intent.getStringExtra("peer")
        val video = intent.getBooleanExtra("video", false)
        outgoing = peer != null && !intent.getBooleanExtra("incoming", false)
        if (outgoing) withPermissions(video) { calls.startCall(peer!!, video) }

        local = SurfaceViewRenderer(this).apply {
            init(calls.egl.eglBaseContext, null); setMirror(true); setZOrderMediaOverlay(true)
            setScalingType(RendererCommon.ScalingType.SCALE_ASPECT_FILL)
        }
        remote = SurfaceViewRenderer(this).apply {
            init(calls.egl.eglBaseContext, null); setScalingType(RendererCommon.ScalingType.SCALE_ASPECT_FIT)
        }
        calls.attachViews(local!!, remote!!)

        setContent { MaterialTheme(colorScheme = darkColorScheme()) { CallScreen() } }
    }

    private fun withPermissions(video: Boolean, action: () -> Unit) {
        val needed = buildList {
            add(Manifest.permission.RECORD_AUDIO)
            if (video) add(Manifest.permission.CAMERA)
        }.filter { ContextCompat.checkSelfPermission(this, it) != PackageManager.PERMISSION_GRANTED }
        if (needed.isEmpty()) action() else { pendingAction = action; perms.launch(needed.toTypedArray()) }
    }

    override fun onDestroy() {
        calls.detachViews()
        local?.release(); remote?.release()
        super.onDestroy()
    }

    @Composable
    private fun CallScreen() {
        val s by calls.state.collectAsStateWithLifecycle()
        val name = App.instance.db.contactName(s.peer)
        var elapsed by remember { mutableStateOf("") }

        LaunchedEffect(s.phase, s.since) {
            while (s.phase == Phase.CONNECTED) {
                val sec = (System.currentTimeMillis() - s.since) / 1000
                elapsed = "%02d:%02d".format(sec / 60, sec % 60); delay(1000)
            }
        }
        LaunchedEffect(s.phase) {
            // Fecha o ecrã quando a chamada termina (ou se já não há chamada a receber).
            if (s.phase == Phase.ENDED) { delay(1200); calls.reset(); finish() }
            if (s.phase == Phase.IDLE && !outgoing) finish()
        }

        Box(Modifier.fillMaxSize().background(Color(0xFF101418))) {
            if (s.video) {
                AndroidView({ remote!! }, Modifier.fillMaxSize())
                AndroidView({ local!! }, Modifier.align(Alignment.TopEnd).padding(16.dp).systemBarsPadding().size(110.dp, 160.dp))
            }
            Column(Modifier.fillMaxWidth().systemBarsPadding().padding(top = 48.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                Text(name, style = MaterialTheme.typography.headlineMedium, color = Color.White)
                Text(if (s.phase == Phase.CONNECTED) elapsed else s.info, color = Color.White.copy(alpha = 0.8f))
                Text("🔒 Encriptada de ponta a ponta", style = MaterialTheme.typography.labelSmall, color = Color.White.copy(alpha = 0.6f))
            }
            Row(
                Modifier.align(Alignment.BottomCenter).systemBarsPadding().padding(bottom = 40.dp),
                horizontalArrangement = Arrangement.spacedBy(24.dp)
            ) {
                if (s.phase == Phase.RINGING) {
                    RoundBtn(Icons.Default.CallEnd, Color(0xFFC62828)) { calls.hangup() }
                    RoundBtn(if (s.video) Icons.Default.Videocam else Icons.Default.Call, Color(0xFF2E7D32)) {
                        withPermissions(s.video) { calls.accept() }
                    }
                } else {
                    RoundBtn(if (s.muted) Icons.Default.MicOff else Icons.Default.Mic, Color(0xFF37474F)) { calls.toggleMute() }
                    RoundBtn(if (s.speaker) Icons.Default.VolumeUp else Icons.Default.VolumeDown, Color(0xFF37474F)) { calls.toggleSpeaker() }
                    if (s.video) RoundBtn(Icons.Default.Cameraswitch, Color(0xFF37474F)) { calls.switchCamera() }
                    RoundBtn(Icons.Default.CallEnd, Color(0xFFC62828)) { calls.hangup() }
                }
            }
        }
    }

    @Composable
    private fun RoundBtn(icon: ImageVector, color: Color, onClick: () -> Unit) {
        FilledIconButton(onClick = onClick, modifier = Modifier.size(64.dp), shape = CircleShape,
            colors = IconButtonDefaults.filledIconButtonColors(containerColor = color)) {
            Icon(icon, null, tint = Color.White)
        }
    }
}
