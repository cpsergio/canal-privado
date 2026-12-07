package pt.canalprivado.ui

import android.Manifest
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.Send
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import kotlinx.coroutines.launch
import pt.canalprivado.App
import pt.canalprivado.data.Contact
import pt.canalprivado.service.ConnectionService
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

class MainActivity : ComponentActivity() {
    private var openPeer by mutableStateOf<String?>(null)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Impede capturas de ecrã e a pré-visualização nas apps recentes.
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        openPeer = intent.getStringExtra("peer")
        if (Build.VERSION.SDK_INT >= 33) {
            registerForActivityResult(ActivityResultContracts.RequestPermission()) {}.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
        setContent { MaterialTheme(colorScheme = lightColorScheme()) { Root() } }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        intent.getStringExtra("peer")?.let { openPeer = it }
    }

    @Composable
    private fun Root() {
        val app = App.instance
        var registered by remember { mutableStateOf(app.messenger.isRegistered) }
        val revoked by app.messenger.revoked.collectAsStateWithLifecycle()

        LaunchedEffect(registered) { if (registered) ConnectionService.start(this@MainActivity) }

        when {
            revoked -> RevokedScreen { ConnectionService.stop(this); app.wipe(); registered = false }
            !registered -> SetupScreen { registered = true }
            app.messenger.isAdmin -> {
                val peer = openPeer
                if (peer == null) ContactsScreen(onOpen = { openPeer = it })
                else { BackHandler { openPeer = null }; PeerScreen(peer, onBack = { openPeer = null }) }
            }
            else -> PeerScreen(app.messenger.adminId, onBack = null)
        }
    }
}

// ---------------- Configuração inicial ----------------

@Composable
fun SetupScreen(onDone: () -> Unit) {
    val m = App.instance.messenger
    val scope = rememberCoroutineScope()
    var adminMode by remember { mutableStateOf(false) }
    var name by remember { mutableStateOf("") }
    var invite by remember { mutableStateOf("") }
    var url by remember { mutableStateOf("https://") }
    var code by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }

    Column(Modifier.fillMaxSize().systemBarsPadding().imePadding().padding(24.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
        Icon(Icons.Default.Lock, null, Modifier.size(48.dp), tint = MaterialTheme.colorScheme.primary)
        Text("Canal Privado", style = MaterialTheme.typography.headlineMedium)
        Text("Chamadas de voz e vídeo com encriptação de ponta a ponta.", style = MaterialTheme.typography.bodyMedium)

        OutlinedTextField(name, { name = it }, label = { Text("O teu nome") }, singleLine = true, modifier = Modifier.fillMaxWidth())
        if (!adminMode) {
            OutlinedTextField(invite, { invite = it }, label = { Text("Convite") }, minLines = 2, modifier = Modifier.fillMaxWidth())
        } else {
            OutlinedTextField(url, { url = it }, label = { Text("Endereço do servidor") }, singleLine = true, modifier = Modifier.fillMaxWidth())
            OutlinedTextField(code, { code = it }, label = { Text("Código de configuração") }, singleLine = true,
                visualTransformation = PasswordVisualTransformation(), modifier = Modifier.fillMaxWidth())
        }
        error?.let { Text(it, color = MaterialTheme.colorScheme.error) }

        Button(
            enabled = !busy && name.isNotBlank() && (if (adminMode) url.startsWith("https://") && code.length >= 12 else invite.contains('#')),
            onClick = {
                busy = true; error = null
                scope.launch {
                    try {
                        if (adminMode) m.registerAdmin(url.trim(), name.trim(), code.trim())
                        else m.registerClient(invite.trim(), name.trim())
                        onDone()
                    } catch (e: SecurityException) {
                        App.instance.wipe(); error = e.message
                    } catch (e: Exception) {
                        if (App.instance.messenger.isRegistered) onDone() else error = e.message ?: "Erro"
                    } finally { busy = false }
                }
            },
            modifier = Modifier.fillMaxWidth()
        ) { Text(if (busy) "A configurar…" else "Entrar") }

        TextButton(onClick = { adminMode = !adminMode; error = null }) {
            Text(if (adminMode) "Tenho um convite" else "Sou o administrador")
        }
    }
}

@Composable
fun RevokedScreen(onOk: () -> Unit) {
    Column(Modifier.fillMaxSize().padding(24.dp), verticalArrangement = Arrangement.Center) {
        Text("O acesso foi removido pelo administrador.", style = MaterialTheme.typography.titleMedium)
        Spacer(Modifier.height(16.dp))
        Button(onClick = onOk) { Text("Apagar dados e sair") }
    }
}

// ---------------- Lista de contactos (só admin) ----------------

@OptIn(ExperimentalMaterial3Api::class, ExperimentalFoundationApi::class)
@Composable
fun ContactsScreen(onOpen: (String) -> Unit) {
    val app = App.instance
    val contacts by app.db.contacts.collectAsStateWithLifecycle()
    val connected by app.messenger.server.connected.collectAsStateWithLifecycle()
    val scope = rememberCoroutineScope()
    var invite by remember { mutableStateOf<String?>(null) }
    var toRevoke by remember { mutableStateOf<Contact?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    val ctx = androidx.compose.ui.platform.LocalContext.current

    Scaffold(
        topBar = { TopAppBar(title = { Text("Contactos") }, actions = { ConnDot(connected) }) },
        floatingActionButton = {
            ExtendedFloatingActionButton(
                onClick = { scope.launch { runCatching { invite = app.messenger.createInvite() }.onFailure { error = it.message } } },
                icon = { Icon(Icons.Default.PersonAdd, null) }, text = { Text("Convidar") })
        }
    ) { pad ->
        if (contacts.isEmpty()) {
            Box(Modifier.padding(pad).fillMaxSize(), contentAlignment = Alignment.Center) {
                Text("Ainda ninguém. Cria um convite e envia-o a quem queres.", Modifier.padding(32.dp))
            }
        }
        LazyColumn(Modifier.padding(pad)) {
            items(contacts, key = { it.id }) { c ->
                ListItem(
                    headlineContent = { Text(c.name) },
                    leadingContent = { Icon(Icons.Default.AccountCircle, null, Modifier.size(40.dp)) },
                    supportingContent = { if (c.unread > 0) Text("${c.unread} chamada(s) perdida(s)", color = MaterialTheme.colorScheme.error) },
                    trailingContent = {
                        Row {
                            IconButton({ ctx.startActivity(Intent(ctx, CallActivity::class.java).putExtra("peer", c.id).putExtra("video", false)) }) {
                                Icon(Icons.Default.Call, "Chamada")
                            }
                            IconButton({ ctx.startActivity(Intent(ctx, CallActivity::class.java).putExtra("peer", c.id).putExtra("video", true)) }) {
                                Icon(Icons.Default.Videocam, "Videochamada")
                            }
                        }
                    },
                    modifier = Modifier.combinedClickable(onClick = { onOpen(c.id) }, onLongClick = { toRevoke = c })
                )
            }
        }
    }

    invite?.let { text ->
        AlertDialog(
            onDismissRequest = { invite = null },
            title = { Text("Novo convite") },
            text = {
                Column {
                    Text("Envia este convite a uma pessoa. Só pode ser usado uma vez e expira em 7 dias.")
                    Spacer(Modifier.height(8.dp))
                    SelectionContainer { Text(text, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall) }
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    ctx.startActivity(Intent.createChooser(Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, text), "Enviar convite"))
                    invite = null
                }) { Text("Partilhar") }
            },
            dismissButton = { TextButton(onClick = { invite = null }) { Text("Fechar") } }
        )
    }

    toRevoke?.let { c ->
        AlertDialog(
            onDismissRequest = { toRevoke = null },
            title = { Text("Remover ${c.name}?") },
            text = { Text("Esta pessoa deixa de conseguir falar contigo. A app dela é desligada.") },
            confirmButton = { TextButton(onClick = { scope.launch { runCatching { app.messenger.revoke(c.id) } }; toRevoke = null }) { Text("Remover") } },
            dismissButton = { TextButton(onClick = { toRevoke = null }) { Text("Cancelar") } }
        )
    }
    error?.let { AlertDialog(onDismissRequest = { error = null }, confirmButton = { TextButton({ error = null }) { Text("OK") } }, text = { Text(it) }) }
}

// ---------------- Contacto: chamadas e histórico ----------------

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun PeerScreen(peer: String, onBack: (() -> Unit)?) {
    val app = App.instance
    val ctx = androidx.compose.ui.platform.LocalContext.current
    val changed by app.db.messagesChanged.collectAsStateWithLifecycle()
    val contacts by app.db.contacts.collectAsStateWithLifecycle()
    val connected by app.messenger.server.connected.collectAsStateWithLifecycle()
    val history = remember(changed, peer) { app.db.messages(peer).reversed() }
    val name = contacts.firstOrNull { it.id == peer }?.name ?: ""
    var safety by remember { mutableStateOf<String?>(null) }
    val fmt = remember { SimpleDateFormat("dd/MM HH:mm", Locale.getDefault()) }

    DisposableEffect(peer) {
        app.messenger.openChat.value = peer
        app.db.setUnread(peer, 0)
        onDispose { app.messenger.openChat.value = null }
    }

    val call = { video: Boolean ->
        ctx.startActivity(Intent(ctx, CallActivity::class.java).putExtra("peer", peer).putExtra("video", video))
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(if (onBack == null) "Canal Privado" else name) },
                navigationIcon = { onBack?.let { IconButton(it) { Icon(Icons.AutoMirrored.Filled.ArrowBack, "Voltar") } } },
                actions = {
                    IconButton({ safety = app.messenger.crypto.safetyNumber(peer) ?: "Faz ou recebe uma chamada primeiro." }) {
                        Icon(Icons.Default.VerifiedUser, "Número de segurança")
                    }
                    ConnDot(connected)
                }
            )
        }
    ) { pad ->
        Column(Modifier.padding(pad).fillMaxSize(), horizontalAlignment = Alignment.CenterHorizontally) {
            Spacer(Modifier.height(32.dp))
            Icon(Icons.Default.AccountCircle, null, Modifier.size(96.dp), tint = MaterialTheme.colorScheme.primary)
            Text(name.ifEmpty { "A ligar ao servidor…" }, style = MaterialTheme.typography.headlineSmall)
            Text(if (connected) "🔒 Chamadas encriptadas de ponta a ponta" else "Sem ligação ao servidor",
                style = MaterialTheme.typography.labelMedium)
            Spacer(Modifier.height(28.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(20.dp)) {
                Button(onClick = { call(false) }, enabled = connected, modifier = Modifier.height(64.dp)) {
                    Icon(Icons.Default.Call, null); Spacer(Modifier.width(8.dp)); Text("Voz")
                }
                Button(onClick = { call(true) }, enabled = connected, modifier = Modifier.height(64.dp)) {
                    Icon(Icons.Default.Videocam, null); Spacer(Modifier.width(8.dp)); Text("Vídeo")
                }
            }
            Spacer(Modifier.height(28.dp))
            HorizontalDivider()
            if (history.isEmpty()) {
                Text("Ainda não há chamadas.", Modifier.padding(24.dp), style = MaterialTheme.typography.bodyMedium)
            }
            LazyColumn(Modifier.fillMaxWidth().weight(1f)) {
                items(history, key = { it.id }) { h ->
                    ListItem(
                        headlineContent = {
                            Text(h.body, color = if (h.status == 2) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface)
                        },
                        supportingContent = { Text(fmt.format(Date(h.ts))) },
                        leadingContent = {
                            Icon(if (h.outgoing) Icons.Default.CallMade else if (h.status == 2) Icons.Default.CallMissed else Icons.Default.CallReceived, null)
                        }
                    )
                }
            }
        }
    }

    safety?.let {
        AlertDialog(
            onDismissRequest = { safety = null },
            title = { Text("Número de segurança") },
            text = {
                Column {
                    Text("Compara estes números com o outro telemóvel (pessoalmente ou numa chamada). Se forem iguais, ninguém está a intercetar.")
                    Spacer(Modifier.height(12.dp))
                    Text(it, fontFamily = FontFamily.Monospace)
                }
            },
            confirmButton = { TextButton({ safety = null }) { Text("OK") } }
        )
    }
}

@Composable
fun ConnDot(connected: Boolean) {
    Box(Modifier.padding(end = 16.dp).size(10.dp).background(
        if (connected) androidx.compose.ui.graphics.Color(0xFF2E7D32) else androidx.compose.ui.graphics.Color(0xFFC62828),
        RoundedCornerShape(5.dp)))
}
