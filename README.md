# Canal Privado

App Android de chamadas de voz e vídeo com encriptação de ponta a ponta, ao estilo do Signal (sem mensagens de texto).
**Quem instala só consegue falar contigo (o admin).** Os utilizadores não se veem nem podem falar entre si.

```
   Cliente A ──┐
   Cliente B ──┼──►  Servidor (só encaminha bytes cifrados)  ◄──►  Tu (admin)
   Cliente C ──┘
        ✗ A↔B, A↔C, B↔C bloqueado no servidor e na app
```

## Como funciona a segurança

| Peça | O que usa | O que o servidor vê |
|---|---|---|
| Sinalização das chamadas | Protocolo Signal oficial (`libsignal` 0.109): PQXDH (resistente a computadores quânticos) + Double Ratchet | Só bytes cifrados, quem envia a quem e quando |
| Chamadas | WebRTC com DTLS-SRTP. A negociação (SDP) vai dentro de mensagens Signal, por isso a chamada é autenticada de ponta a ponta | Nada do áudio/vídeo; o TURN só reencaminha pacotes cifrados |
| IP | As chamadas passam sempre pelo teu TURN, por isso nenhum lado fica a saber o IP do outro | — |
| Convites | Cada convite leva a impressão digital da tua chave. A app do cliente recusa-se a continuar se o servidor lhe der outra chave (proteção contra interceção) | Só o hash do código |
| Verificação | Botão 🛡 na conversa mostra um "número de segurança" para comparares com a outra pessoa | — |
| Telemóvel | Sem backups para a nuvem, capturas de ecrã bloqueadas, notificações não mostram o texto | — |

**A regra "só falam com o admin"** é imposta no servidor (`canTalk()` em `server/src/server.js`) em todos os pedidos: obter chaves, enviar mensagens e sinalização de chamadas. A app confirma-a outra vez ao receber.

## Estrutura

```
server/    Servidor Node.js (WebSocket + SQLite), ~350 linhas
  test/    Teste ponta-a-ponta com libsignal real (npm test)
deploy/    docker-compose: servidor + HTTPS automático (Caddy) + TURN (coturn)
android/   App em Kotlin + Jetpack Compose
```

## 1. Pôr o servidor a funcionar

Precisas de um VPS (ex.: Hetzner, OVH, ~5 €/mês) e de um domínio a apontar para ele.

```bash
cd deploy
cp .env.example .env
nano .env               # preenche DOMAIN, ADMIN_SETUP_CODE e TURN_SECRET
docker compose up -d
```

Abre no firewall: 80, 443 (TCP), 3478 (TCP+UDP) e 49160-49200 (UDP).
Confirma que responde em `https://o-teu-dominio/health`.

Para testar o servidor localmente: `cd server && npm install && npm test`.

## 2. Compilar a app

1. Abre a pasta `android/` no **Android Studio** (versão recente).
2. Deixa o Gradle sincronizar (descarrega a libsignal do repositório da Signal e o WebRTC).
3. **Build → Generate Signed App Bundle / APK** → APK.
4. Distribui o APK diretamente (link, Telegram, etc.). Não precisa da Play Store.

Muda o nome/ícone em `res/values/strings.xml` e `res/drawable/ic_launcher.xml`, e o `applicationId` em `app/build.gradle.kts`.

## 3. Usar

**Tu (uma vez):** abre a app → "Sou o administrador" → endereço `https://o-teu-dominio`, o teu nome e o `ADMIN_SETUP_CODE`.

**Convidar alguém:** botão **Convidar** → partilha o texto. Cada convite serve para uma pessoa e expira em 7 dias.

**A outra pessoa:** instala o APK → cola o convite → escreve o nome → fica logo numa conversa contigo. Não há lista de contactos nem forma de encontrar mais ninguém.

**Remover alguém:** pressão longa no contacto → Remover. A app dessa pessoa é desligada e os dados apagados.

## Limitações desta versão (próximos passos)

- **Notificações em segundo plano:** a app mantém uma ligação aberta através de um serviço em primeiro plano (notificação discreta "Ligado de forma segura"). Funciona sem Google, mas gasta um pouco mais de bateria. Em alguns telemóveis (Xiaomi, Huawei, Samsung) é preciso desligar a otimização de bateria para a app. Alternativa: Firebase Cloud Messaging com um "toque" sem conteúdo.
- **Base de dados local** não está cifrada em repouso (está protegida pelo sandbox do Android e pela encriptação do telemóvel). Para cifrar também o ficheiro: SQLCipher + chave no Android Keystore.
- **Só texto:** fotos, ficheiros e mensagens de voz ainda não. Mensagens apagáveis também não.
- **Um aparelho por conta:** se tu trocares de telemóvel, as sessões recomeçam e os clientes veem o aviso de que a tua chave mudou.
- **Revisão:** antes de usares com informação mesmo sensível, convém uma auditoria de segurança independente ao código.

## Nota sobre a compilação

O servidor foi testado de ponta a ponta (registo, convites, mensagens cifradas nos dois sentidos, bloqueio cliente↔cliente, entrega offline, TURN e revogação). O código de encriptação da app foi compilado contra as fontes da libsignal 0.109. O resto da app Android (interface, rede, chamadas) ainda não foi compilado nem testado num telemóvel: o primeiro build no Android Studio pode precisar de pequenos ajustes.
