package pt.canalprivado.net

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import org.json.JSONObject
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

class ServerException(msg: String) : Exception(msg)

/** Ligação ao servidor de encaminhamento: HTTPS para o registo, WebSocket para o resto. */
class Server(private val scope: CoroutineScope) {
    private val http = OkHttpClient.Builder()
        .pingInterval(25, TimeUnit.SECONDS)
        .readTimeout(0, TimeUnit.MILLISECONDS)
        .build()

    private var baseUrl = ""
    private var token = ""
    private var ws: WebSocket? = null
    private var loop: Job? = null
    private val rid = AtomicInteger(0)
    private val pending = ConcurrentHashMap<Int, CompletableDeferred<JSONObject>>()

    private val _connected = MutableStateFlow(false)
    val connected: StateFlow<Boolean> = _connected

    private val _events = MutableSharedFlow<JSONObject>(extraBufferCapacity = 256)
    val events: SharedFlow<JSONObject> = _events

    /** Chamado quando a ligação abre (para reenviar pendentes, repor prekeys, etc.). */
    var onOpen: (suspend () -> Unit)? = null
    var onRevoked: (() -> Unit)? = null

    suspend fun register(url: String, body: JSONObject): JSONObject = withContext(Dispatchers.IO) {
        val req = Request.Builder()
            .url(url.trimEnd('/') + "/v1/register")
            .post(body.toString().toRequestBody("application/json".toMediaType()))
            .build()
        http.newCall(req).execute().use { r ->
            val j = JSONObject(r.body?.string() ?: "{}")
            if (!r.isSuccessful) throw ServerException(j.optString("error", "erro ${r.code}"))
            j
        }
    }

    fun start(url: String, authToken: String) {
        baseUrl = url.trimEnd('/'); token = authToken
        if (loop?.isActive == true) return
        loop = scope.launch {
            var backoff = 1000L
            while (true) {
                val closed = CompletableDeferred<Int>()
                val wsUrl = baseUrl.replaceFirst("https://", "wss://").replaceFirst("http://", "ws://") + "/v1/ws"
                ws = http.newWebSocket(
                    Request.Builder().url(wsUrl).header("Authorization", "Bearer $token").build(),
                    object : WebSocketListener() {
                        override fun onOpen(webSocket: WebSocket, response: Response) {
                            _connected.value = true
                            backoff = 1000L
                            scope.launch { runCatching { onOpen?.invoke() } }
                        }
                        override fun onMessage(webSocket: WebSocket, text: String) {
                            val m = runCatching { JSONObject(text) }.getOrNull() ?: return
                            if (m.has("rid")) pending.remove(m.getInt("rid"))?.complete(m)
                            else _events.tryEmit(m)
                        }
                        override fun onClosing(webSocket: WebSocket, code: Int, reason: String) {
                            closed.complete(code)
                            webSocket.close(1000, null)
                        }
                        override fun onClosed(webSocket: WebSocket, code: Int, reason: String) { closed.complete(code) }
                        override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                            closed.complete(response?.code ?: -1)
                        }
                    })
                val code = closed.await()
                _connected.value = false
                pending.values.forEach { it.completeExceptionally(ServerException("ligação perdida")) }
                pending.clear()
                if (code == 4003 || code == 401) { onRevoked?.invoke(); return@launch }
                delay(backoff)
                backoff = (backoff * 2).coerceAtMost(60_000L)
            }
        }
    }

    fun stop() { loop?.cancel(); ws?.close(1000, null); _connected.value = false }

    /** Pedido/resposta sobre o WebSocket. Lança ServerException se o servidor recusar. */
    suspend fun request(type: String, body: JSONObject = JSONObject(), timeoutMs: Long = 15_000): JSONObject {
        val socket = ws ?: throw ServerException("sem ligação")
        if (!_connected.value) throw ServerException("sem ligação")
        val id = rid.incrementAndGet()
        val d = CompletableDeferred<JSONObject>()
        pending[id] = d
        body.put("rid", id).put("type", type)
        if (!socket.send(body.toString())) { pending.remove(id); throw ServerException("falha no envio") }
        val r = try { withTimeout(timeoutMs) { d.await() } } finally { pending.remove(id) }
        if (!r.optBoolean("ok")) throw ServerException(r.optString("error", "erro"))
        return r
    }
}
