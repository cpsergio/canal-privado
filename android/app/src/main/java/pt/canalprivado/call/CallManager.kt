package pt.canalprivado.call

import android.content.Context
import android.content.Intent
import android.media.AudioManager
import android.util.Log
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import org.json.JSONObject
import org.webrtc.AudioTrack
import org.webrtc.Camera2Enumerator
import org.webrtc.CameraVideoCapturer
import org.webrtc.DataChannel
import org.webrtc.DefaultVideoDecoderFactory
import org.webrtc.DefaultVideoEncoderFactory
import org.webrtc.EglBase
import org.webrtc.IceCandidate
import org.webrtc.MediaConstraints
import org.webrtc.MediaStream
import org.webrtc.PeerConnection
import org.webrtc.PeerConnectionFactory
import org.webrtc.RtpTransceiver
import org.webrtc.SdpObserver
import org.webrtc.SessionDescription
import org.webrtc.SurfaceTextureHelper
import org.webrtc.SurfaceViewRenderer
import org.webrtc.VideoSource
import org.webrtc.VideoTrack
import org.webrtc.audio.JavaAudioDeviceModule
import pt.canalprivado.App
import pt.canalprivado.core.Messenger
import pt.canalprivado.core.Notifier
import pt.canalprivado.ui.CallActivity
import java.util.UUID

enum class Phase { IDLE, RINGING, CALLING, CONNECTING, CONNECTED, ENDED }

data class CallState(
    val phase: Phase = Phase.IDLE,
    val peer: String = "",
    val video: Boolean = false,
    val incoming: Boolean = false,
    val muted: Boolean = false,
    val speaker: Boolean = false,
    val since: Long = 0,
    val info: String = "",
)

/**
 * Chamadas de voz/vídeo com WebRTC. O SDP (que contém as impressões digitais DTLS) viaja
 * dentro de mensagens Signal, por isso o áudio/vídeo fica encriptado de ponta a ponta
 * (DTLS-SRTP) e autenticado — o servidor TURN só reencaminha pacotes cifrados.
 */
class CallManager(private val ctx: Context, private val messenger: Messenger, private val notifier: Notifier) {
    private val _state = MutableStateFlow(CallState())
    val state: StateFlow<CallState> = _state

    val egl: EglBase by lazy { EglBase.create() }
    private val factory: PeerConnectionFactory by lazy {
        PeerConnectionFactory.initialize(PeerConnectionFactory.InitializationOptions.builder(ctx).createInitializationOptions())
        PeerConnectionFactory.builder()
            .setAudioDeviceModule(
                JavaAudioDeviceModule.builder(ctx)
                    .setUseHardwareAcousticEchoCanceler(true)
                    .setUseHardwareNoiseSuppressor(true)
                    .createAudioDeviceModule()
            )
            .setVideoEncoderFactory(DefaultVideoEncoderFactory(egl.eglBaseContext, true, true))
            .setVideoDecoderFactory(DefaultVideoDecoderFactory(egl.eglBaseContext))
            .createPeerConnectionFactory()
    }

    private var pc: PeerConnection? = null
    private var callId = ""
    private var pendingOffer: JSONObject? = null
    private val pendingIce = mutableListOf<IceCandidate>()
    private var remoteSet = false
    private var audioTrack: AudioTrack? = null
    private var videoTrack: VideoTrack? = null
    private var videoSource: VideoSource? = null
    private var capturer: CameraVideoCapturer? = null
    private var texHelper: SurfaceTextureHelper? = null
    private var localView: SurfaceViewRenderer? = null
    private var remoteView: SurfaceViewRenderer? = null
    private var remoteVideo: VideoTrack? = null
    private var timeout: Job? = null
    private val scope get() = App.instance.scope
    private val audio get() = ctx.getSystemService(AudioManager::class.java)

    init {
        messenger.onCallSignal = { from, msg -> onSignal(from, msg) }
    }

    // ---------- API usada pelo ecrã ----------

    fun startCall(peer: String, video: Boolean) {
        if (_state.value.phase != Phase.IDLE && _state.value.phase != Phase.ENDED) return
        callId = UUID.randomUUID().toString()
        _state.value = CallState(Phase.CALLING, peer, video, incoming = false, speaker = video, info = "A ligar…")
        scope.launch {
            try {
                createPeer(peer, video)
                pc!!.createOffer(sdp { offer ->
                    pc?.setLocalDescription(sdp {}, offer)
                    messenger.sendSignal(peer, JSONObject().put("kind", "call-offer").put("callId", callId)
                        .put("sdp", offer.description).put("video", video))
                }, MediaConstraints())
                armTimeout(45_000, "Sem resposta")
            } catch (e: Exception) {
                Log.w(TAG, "erro ao ligar", e); end("Erro: ${e.message}", notify = true)
            }
        }
    }

    fun accept() {
        val offer = pendingOffer ?: return
        val s = _state.value
        notifier.cancelCall()
        timeout?.cancel()
        _state.value = s.copy(phase = Phase.CONNECTING, info = "A ligar…")
        scope.launch {
            try {
                createPeer(s.peer, s.video)
                pc!!.setRemoteDescription(sdp {
                    remoteSet = true; drainIce()
                    pc?.createAnswer(sdp { answer ->
                        pc?.setLocalDescription(sdp {}, answer)
                        messenger.sendSignal(s.peer, JSONObject().put("kind", "call-answer").put("callId", callId).put("sdp", answer.description))
                    }, MediaConstraints())
                }, SessionDescription(SessionDescription.Type.OFFER, offer.getString("sdp")))
            } catch (e: Exception) {
                Log.w(TAG, "erro ao atender", e); end("Erro: ${e.message}", notify = true)
            }
        }
    }

    fun hangup() {
        val s = _state.value
        if (s.phase == Phase.IDLE || s.phase == Phase.ENDED) return
        val kind = if (s.phase == Phase.RINGING) "call-reject" else "call-end"
        messenger.sendSignal(s.peer, JSONObject().put("kind", kind).put("callId", callId))
        end(if (kind == "call-reject") "Recusada" else "Terminada", notify = false)
    }

    fun toggleMute() {
        val m = !_state.value.muted
        audioTrack?.setEnabled(!m)
        _state.value = _state.value.copy(muted = m)
    }

    fun toggleSpeaker() {
        val sp = !_state.value.speaker
        @Suppress("DEPRECATION")
        audio.isSpeakerphoneOn = sp
        _state.value = _state.value.copy(speaker = sp)
    }

    fun switchCamera() { capturer?.switchCamera(null) }

    fun attachViews(local: SurfaceViewRenderer, remote: SurfaceViewRenderer) {
        localView = local; remoteView = remote
        videoTrack?.addSink(local)
        remoteVideo?.addSink(remote)
    }

    fun detachViews() {
        localView?.let { videoTrack?.removeSink(it) }
        remoteView?.let { remoteVideo?.removeSink(it) }
        localView = null; remoteView = null
    }

    fun reset() { if (_state.value.phase == Phase.ENDED) _state.value = CallState() }

    // ---------- sinalização recebida (já desencriptada) ----------

    private fun onSignal(from: String, msg: JSONObject) {
        val s = _state.value
        val id = msg.optString("callId")
        when (msg.optString("kind")) {
            "call-offer" -> {
                if (s.phase != Phase.IDLE && s.phase != Phase.ENDED) {
                    messenger.sendSignal(from, JSONObject().put("kind", "call-busy").put("callId", id)); return
                }
                callId = id; pendingOffer = msg; remoteSet = false; pendingIce.clear()
                val video = msg.optBoolean("video")
                _state.value = CallState(Phase.RINGING, from, video, incoming = true, speaker = video, info = "A chamar…")
                val name = App.instance.db.contactName(from)
                notifier.incomingCall(from, name, video)
                runCatching {
                    ctx.startActivity(Intent(ctx, CallActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                }
                armTimeout(45_000, "Chamada perdida")
            }
            "call-answer" -> if (id == callId && from == s.peer) {
                timeout?.cancel()
                _state.value = s.copy(phase = Phase.CONNECTING, info = "A ligar…")
                pc?.setRemoteDescription(sdp { remoteSet = true; drainIce() },
                    SessionDescription(SessionDescription.Type.ANSWER, msg.getString("sdp")))
            }
            "call-ice" -> if (id == callId && from == s.peer) {
                val c = IceCandidate(msg.getString("sdpMid"), msg.getInt("sdpMLineIndex"), msg.getString("candidate"))
                if (remoteSet) pc?.addIceCandidate(c) else synchronized(pendingIce) { pendingIce.add(c) }
            }
            "call-reject" -> if (id == callId) end("Recusada", notify = false)
            "call-busy" -> if (id == callId) end("Ocupado", notify = false)
            "call-end" -> if (id == callId) end("Terminada", notify = false)
        }
    }

    // ---------- WebRTC ----------

    private suspend fun createPeer(peer: String, video: Boolean) {
        val turn = runCatching { messenger.turn() }.getOrNull()
        val servers = mutableListOf<PeerConnection.IceServer>()
        val urls = turn?.optJSONArray("urls")
        if (urls != null && urls.length() > 0) {
            servers += PeerConnection.IceServer.builder((0 until urls.length()).map { urls.getString(it) })
                .setUsername(turn!!.getString("username")).setPassword(turn.getString("credential")).createIceServer()
        }
        val config = PeerConnection.RTCConfiguration(servers).apply {
            sdpSemantics = PeerConnection.SdpSemantics.UNIFIED_PLAN
            continualGatheringPolicy = PeerConnection.ContinualGatheringPolicy.GATHER_CONTINUALLY
            // Com TURN configurado, o tráfego passa sempre pelo teu servidor:
            // nenhum dos lados fica a conhecer o endereço IP do outro.
            if (servers.isNotEmpty()) iceTransportsType = PeerConnection.IceTransportsType.RELAY
        }
        pc = factory.createPeerConnection(config, object : PeerConnection.Observer {
            override fun onIceCandidate(c: IceCandidate) {
                messenger.sendSignal(peer, JSONObject().put("kind", "call-ice").put("callId", callId)
                    .put("candidate", c.sdp).put("sdpMid", c.sdpMid).put("sdpMLineIndex", c.sdpMLineIndex))
            }
            override fun onConnectionChange(newState: PeerConnection.PeerConnectionState) {
                when (newState) {
                    PeerConnection.PeerConnectionState.CONNECTED ->
                        _state.value = _state.value.copy(phase = Phase.CONNECTED, since = System.currentTimeMillis(), info = "")
                    PeerConnection.PeerConnectionState.FAILED -> end("Ligação falhou", notify = true)
                    else -> {}
                }
            }
            override fun onTrack(transceiver: RtpTransceiver) {
                val t = transceiver.receiver.track()
                if (t is VideoTrack) { remoteVideo = t; remoteView?.let { t.addSink(it) } }
            }
            override fun onSignalingChange(s: PeerConnection.SignalingState) {}
            override fun onIceConnectionChange(s: PeerConnection.IceConnectionState) {}
            override fun onIceConnectionReceivingChange(b: Boolean) {}
            override fun onIceGatheringChange(s: PeerConnection.IceGatheringState) {}
            override fun onIceCandidatesRemoved(c: Array<out IceCandidate>) {}
            override fun onAddStream(s: MediaStream) {}
            override fun onRemoveStream(s: MediaStream) {}
            override fun onDataChannel(d: DataChannel) {}
            override fun onRenegotiationNeeded() {}
        }) ?: error("não foi possível criar a ligação")

        audio.mode = AudioManager.MODE_IN_COMMUNICATION
        @Suppress("DEPRECATION")
        audio.isSpeakerphoneOn = video

        audioTrack = factory.createAudioTrack("a0", factory.createAudioSource(MediaConstraints())).also {
            pc!!.addTrack(it, listOf("s0"))
        }
        if (video) startCamera()
    }

    private fun startCamera() {
        val en = Camera2Enumerator(ctx)
        val name = en.deviceNames.firstOrNull { en.isFrontFacing(it) } ?: en.deviceNames.firstOrNull() ?: return
        val cap = en.createCapturer(name, null)
        val helper = SurfaceTextureHelper.create("camera", egl.eglBaseContext)
        val src = factory.createVideoSource(false)
        cap.initialize(helper, ctx, src.capturerObserver)
        cap.startCapture(1280, 720, 30)
        capturer = cap; texHelper = helper; videoSource = src
        videoTrack = factory.createVideoTrack("v0", src).also {
            pc!!.addTrack(it, listOf("s0"))
            localView?.let { v -> it.addSink(v) }
        }
    }

    private fun drainIce() {
        val list = synchronized(pendingIce) { pendingIce.toList().also { pendingIce.clear() } }
        list.forEach { pc?.addIceCandidate(it) }
    }

    private fun armTimeout(ms: Long, reason: String) {
        timeout?.cancel()
        timeout = scope.launch {
            delay(ms)
            val p = _state.value.phase
            if (p == Phase.RINGING || p == Phase.CALLING) {
                if (p == Phase.CALLING) messenger.sendSignal(_state.value.peer, JSONObject().put("kind", "call-end").put("callId", callId))
                end(reason, notify = false)
            }
        }
    }

    @Synchronized
    private fun end(reason: String, notify: Boolean) {
        if (_state.value.phase == Phase.ENDED || _state.value.phase == Phase.IDLE) return
        logCall(_state.value, reason)
        if (notify) messenger.sendSignal(_state.value.peer, JSONObject().put("kind", "call-end").put("callId", callId))
        timeout?.cancel()
        notifier.cancelCall()
        detachViews()
        runCatching { capturer?.stopCapture() }
        capturer?.dispose(); capturer = null
        videoSource?.dispose(); videoSource = null
        texHelper?.dispose(); texHelper = null
        pc?.dispose(); pc = null   // liberta também as faixas associadas
        audioTrack = null; videoTrack = null; remoteVideo = null
        pendingOffer = null; remoteSet = false
        synchronized(pendingIce) { pendingIce.clear() }
        audio.mode = AudioManager.MODE_NORMAL
        @Suppress("DEPRECATION")
        audio.isSpeakerphoneOn = false
        _state.value = _state.value.copy(phase = Phase.ENDED, info = reason)
    }

    /** Guarda a chamada no histórico local (só no telemóvel) e avisa se foi perdida. */
    private fun logCall(s: CallState, reason: String) {
        val db = App.instance.db
        val kind = if (s.video) "Videochamada" else "Chamada"
        var missed = false
        val text = when {
            s.since > 0 -> {
                val sec = (System.currentTimeMillis() - s.since) / 1000
                "$kind ${if (s.incoming) "recebida" else "efetuada"} · %d:%02d".format(sec / 60, sec % 60)
            }
            s.incoming && reason == "Recusada" -> "$kind recusada"
            s.incoming -> { missed = true; "$kind perdida" }
            else -> "$kind efetuada · ${reason.lowercase()}"
        }
        db.addMessage(s.peer, !s.incoming, text, System.currentTimeMillis(), if (missed) 2 else 1)
        if (missed) {
            db.setUnread(s.peer, null)
            notifier.missedCall(s.peer, db.contactName(s.peer), s.video)
        }
    }

    /** Adaptador para não repetir os quatro métodos do SdpObserver. */
    private fun sdp(onOk: (SessionDescription) -> Unit) = object : SdpObserver {
        override fun onCreateSuccess(d: SessionDescription) = onOk(d)
        override fun onSetSuccess() = onOk(SessionDescription(SessionDescription.Type.OFFER, ""))
        override fun onCreateFailure(e: String?) { Log.w(TAG, "SDP: $e"); end("Erro de ligação", notify = true) }
        override fun onSetFailure(e: String?) { Log.w(TAG, "SDP: $e"); end("Erro de ligação", notify = true) }
    }

    companion object { const val TAG = "CanalCall" }
}
