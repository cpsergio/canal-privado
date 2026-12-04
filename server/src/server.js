// Canal Privado — servidor de encaminhamento.
//
// O servidor NUNCA vê conteúdo: só guarda chaves públicas e encaminha
// envelopes já encriptados (protocolo Signal) entre cada cliente e o admin.
// A regra "só falam com o admin" é aplicada aqui, em todos os pedidos.

import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { WebSocketServer } from 'ws';

const PORT = Number(process.env.PORT || 8080);
const DATA_DIR = process.env.DATA_DIR || './data';
const ADMIN_SETUP_CODE = process.env.ADMIN_SETUP_CODE || '';
const TURN_SECRET = process.env.TURN_SECRET || '';
const TURN_URLS = (process.env.TURN_URLS || '').split(',').map(s => s.trim()).filter(Boolean);
const TURN_TTL = Number(process.env.TURN_TTL || 3600);
const INVITE_TTL_MS = Number(process.env.INVITE_TTL_DAYS || 7) * 86400_000;
const QUEUE_TTL_MS = Number(process.env.QUEUE_TTL_DAYS || 30) * 86400_000;
const MAX_FRAME = 256 * 1024;
const MAX_PREKEYS = 200;

if (!ADMIN_SETUP_CODE || ADMIN_SETUP_CODE.length < 12) {
  console.error('Defina ADMIN_SETUP_CODE com pelo menos 12 caracteres.');
  process.exit(1);
}

fs.mkdirSync(DATA_DIR, { recursive: true });
const db = new DatabaseSync(path.join(DATA_DIR, 'canal.db'));
db.exec(`
  PRAGMA journal_mode = WAL;
  CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    is_admin INTEGER NOT NULL DEFAULT 0,
    token_hash TEXT NOT NULL UNIQUE,
    registration_id INTEGER NOT NULL,
    identity_key TEXT NOT NULL,
    signed_prekey TEXT NOT NULL,
    kyber_prekey TEXT NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0,
    created INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS prekeys (
    user_id TEXT NOT NULL,
    key_id INTEGER NOT NULL,
    public_key TEXT NOT NULL,
    PRIMARY KEY (user_id, key_id)
  );
  CREATE TABLE IF NOT EXISTS invites (
    code_hash TEXT PRIMARY KEY,
    created INTEGER NOT NULL,
    used_by TEXT
  );
  CREATE TABLE IF NOT EXISTS queue (
    id TEXT PRIMARY KEY,
    to_id TEXT NOT NULL,
    from_id TEXT NOT NULL,
    envelope TEXT NOT NULL,
    ts INTEGER NOT NULL
  );
  CREATE INDEX IF NOT EXISTS queue_to ON queue(to_id, ts);
`);

// ---------- utilitários ----------
const sha256 = s => crypto.createHash('sha256').update(s).digest('hex');
const newId = () => crypto.randomBytes(16).toString('hex');
const isB64 = (s, max = 4096) => typeof s === 'string' && s.length > 0 && s.length <= max && /^[A-Za-z0-9+/]+=*$/.test(s);
const isInt = n => Number.isInteger(n) && n >= 0 && n < 2 ** 31;
const safeEq = (a, b) => {
  const x = Buffer.from(sha256(a)), y = Buffer.from(sha256(b));
  return crypto.timingSafeEqual(x, y);
};

const q = {
  admin: db.prepare('SELECT * FROM users WHERE is_admin = 1 LIMIT 1'),
  userById: db.prepare('SELECT * FROM users WHERE id = ?'),
  userByToken: db.prepare('SELECT * FROM users WHERE token_hash = ?'),
  insertUser: db.prepare(`INSERT INTO users (id,name,is_admin,token_hash,registration_id,identity_key,signed_prekey,kyber_prekey,created)
                          VALUES (?,?,?,?,?,?,?,?,?)`),
  clients: db.prepare('SELECT id, name, created FROM users WHERE is_admin = 0 AND revoked = 0 ORDER BY created'),
  revoke: db.prepare('UPDATE users SET revoked = 1 WHERE id = ? AND is_admin = 0'),
  updateSigned: db.prepare('UPDATE users SET signed_prekey = ?, kyber_prekey = ? WHERE id = ?'),
  insertPrekey: db.prepare('INSERT OR REPLACE INTO prekeys (user_id,key_id,public_key) VALUES (?,?,?)'),
  takePrekey: db.prepare('SELECT key_id, public_key FROM prekeys WHERE user_id = ? ORDER BY key_id LIMIT 1'),
  delPrekey: db.prepare('DELETE FROM prekeys WHERE user_id = ? AND key_id = ?'),
  countPrekeys: db.prepare('SELECT COUNT(*) AS n FROM prekeys WHERE user_id = ?'),
  insertInvite: db.prepare('INSERT INTO invites (code_hash, created) VALUES (?, ?)'),
  getInvite: db.prepare('SELECT * FROM invites WHERE code_hash = ?'),
  useInvite: db.prepare('UPDATE invites SET used_by = ? WHERE code_hash = ? AND used_by IS NULL'),
  enqueue: db.prepare('INSERT INTO queue (id,to_id,from_id,envelope,ts) VALUES (?,?,?,?,?)'),
  pending: db.prepare('SELECT * FROM queue WHERE to_id = ? ORDER BY ts LIMIT 500'),
  ack: db.prepare('DELETE FROM queue WHERE id = ? AND to_id = ?'),
  purge: db.prepare('DELETE FROM queue WHERE ts < ?'),
  purgeInvites: db.prepare('DELETE FROM invites WHERE used_by IS NULL AND created < ?'),
};

// A regra central: uma conversa só é permitida se um dos lados for o admin.
function canTalk(a, b) {
  return !!a && !!b && a.id !== b.id && !a.revoked && !b.revoked && (a.is_admin === 1 || b.is_admin === 1);
}

function publicUser(u) {
  return { id: u.id, name: u.name, admin: u.is_admin === 1 };
}

function validKeys(k) {
  if (!k || !isInt(k.registrationId) || !isB64(k.identityKey)) return false;
  const s = k.signedPreKey, ky = k.kyberPreKey;
  if (!s || !isInt(s.id) || !isB64(s.publicKey) || !isB64(s.signature)) return false;
  if (!ky || !isInt(ky.id) || !isB64(ky.publicKey, 8192) || !isB64(ky.signature)) return false;
  if (k.preKeys && (!Array.isArray(k.preKeys) || k.preKeys.length > MAX_PREKEYS ||
      !k.preKeys.every(p => isInt(p.id) && isB64(p.publicKey)))) return false;
  return true;
}

// ---------- limite simples de tentativas de registo ----------
const attempts = new Map();
function rateLimited(ip) {
  const now = Date.now();
  const a = attempts.get(ip) || { n: 0, t: now };
  if (now - a.t > 15 * 60_000) { a.n = 0; a.t = now; }
  a.n++;
  attempts.set(ip, a);
  return a.n > 10;
}

// ---------- HTTP: só registo e verificação de estado ----------
function readJson(req) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', c => { size += c.length; if (size > MAX_FRAME) { reject(new Error('too big')); req.destroy(); } else chunks.push(c); });
    req.on('end', () => { try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8'))); } catch (e) { reject(e); } });
    req.on('error', reject);
  });
}

function send(res, code, obj) {
  res.writeHead(code, { 'content-type': 'application/json', 'cache-control': 'no-store' });
  res.end(JSON.stringify(obj));
}

function register(body) {
  const name = typeof body.name === 'string' ? body.name.trim().slice(0, 60) : '';
  if (!name) return [400, { error: 'nome em falta' }];
  if (!validKeys(body.keys)) return [400, { error: 'chaves inválidas' }];
  const admin = q.admin.get();
  let isAdmin = 0, inviteHash = null;

  if (body.adminSetupCode) {
    if (admin) return [409, { error: 'o admin já existe' }];
    if (!safeEq(String(body.adminSetupCode), ADMIN_SETUP_CODE)) return [403, { error: 'código inválido' }];
    isAdmin = 1;
  } else {
    if (!admin) return [409, { error: 'o admin ainda não foi configurado' }];
    if (typeof body.inviteCode !== 'string') return [403, { error: 'convite em falta' }];
    inviteHash = sha256(body.inviteCode);
    const inv = q.getInvite.get(inviteHash);
    if (!inv || inv.used_by || Date.now() - inv.created > INVITE_TTL_MS) return [403, { error: 'convite inválido ou expirado' }];
  }

  const id = newId();
  const token = crypto.randomBytes(32).toString('base64url');
  const k = body.keys;
  db.exec('BEGIN');
  try {
    if (inviteHash && q.useInvite.run(id, inviteHash).changes !== 1) throw new Error('convite já usado');
    q.insertUser.run(id, name, isAdmin, sha256(token), k.registrationId, k.identityKey,
      JSON.stringify(k.signedPreKey), JSON.stringify(k.kyberPreKey), Date.now());
    for (const p of k.preKeys || []) q.insertPrekey.run(id, p.id, p.publicKey);
    db.exec('COMMIT');
  } catch (e) {
    db.exec('ROLLBACK');
    return [403, { error: e.message }];
  }
  const me = q.userById.get(id);
  if (!isAdmin) notify(admin.id, { type: 'contact_added', user: publicUser(me) });
  const a = q.admin.get();
  return [200, { userId: id, token, admin: publicUser(a) }];
}

const server = http.createServer(async (req, res) => {
  try {
    if (req.method === 'GET' && req.url === '/health') return send(res, 200, { ok: true });
    if (req.method === 'POST' && req.url === '/v1/register') {
      const ip = req.headers['x-forwarded-for']?.split(',')[0].trim() || req.socket.remoteAddress;
      if (rateLimited(ip)) return send(res, 429, { error: 'demasiadas tentativas' });
      const [code, obj] = register(await readJson(req));
      return send(res, code, obj);
    }
    send(res, 404, { error: 'não encontrado' });
  } catch (e) {
    send(res, 400, { error: 'pedido inválido' });
  }
});

// ---------- WebSocket: tudo o resto ----------
const online = new Map(); // userId -> Set<ws>

function notify(userId, msg) {
  const set = online.get(userId);
  if (!set) return false;
  const data = JSON.stringify(msg);
  for (const ws of set) if (ws.readyState === 1) ws.send(data);
  return set.size > 0;
}

function bundleFor(target) {
  const pk = q.takePrekey.get(target.id);
  if (pk) q.delPrekey.run(target.id, pk.key_id);
  return {
    userId: target.id,
    deviceId: 1,
    registrationId: target.registration_id,
    identityKey: target.identity_key,
    signedPreKey: JSON.parse(target.signed_prekey),
    kyberPreKey: JSON.parse(target.kyber_prekey),
    preKey: pk ? { id: pk.key_id, publicKey: pk.public_key } : null,
  };
}

function turnCredentials(user) {
  if (!TURN_SECRET || TURN_URLS.length === 0) return { urls: [], username: '', credential: '' };
  const username = `${Math.floor(Date.now() / 1000) + TURN_TTL}:${user.id}`;
  const credential = crypto.createHmac('sha1', TURN_SECRET).update(username).digest('base64');
  return { urls: TURN_URLS, username, credential, ttl: TURN_TTL };
}

const handlers = {
  me(user) { return { user: publicUser(user) }; },

  contacts(user) {
    if (user.is_admin) return { contacts: q.clients.all().map(c => ({ id: c.id, name: c.name, admin: false })) };
    return { contacts: [publicUser(q.admin.get())] };
  },

  get_bundle(user, m) {
    const target = q.userById.get(String(m.userId || ''));
    if (!canTalk(user, target)) throw new Error('proibido');
    return { bundle: bundleFor(target) };
  },

  upload_prekeys(user, m) {
    if (!Array.isArray(m.preKeys) || m.preKeys.length > MAX_PREKEYS ||
        !m.preKeys.every(p => isInt(p.id) && isB64(p.publicKey))) throw new Error('prekeys inválidas');
    for (const p of m.preKeys) q.insertPrekey.run(user.id, p.id, p.publicKey);
    if (m.signedPreKey || m.kyberPreKey) {
      const k = { registrationId: 0, identityKey: 'AA==', signedPreKey: m.signedPreKey, kyberPreKey: m.kyberPreKey };
      if (!validKeys(k)) throw new Error('chaves assinadas inválidas');
      q.updateSigned.run(JSON.stringify(m.signedPreKey), JSON.stringify(m.kyberPreKey), user.id);
    }
    return { count: q.countPrekeys.get(user.id).n };
  },

  prekey_count(user) { return { count: q.countPrekeys.get(user.id).n }; },

  send(user, m) {
    const target = q.userById.get(String(m.to || ''));
    if (!canTalk(user, target)) throw new Error('proibido');
    const env = m.envelope;
    if (!env || ![2, 3].includes(env.type) || !isB64(env.body, MAX_FRAME)) throw new Error('envelope inválido');
    const id = newId();
    const ts = Date.now();
    const envelope = { type: env.type, body: env.body };
    const msg = { type: 'message', id, from: user.id, envelope, ts, ephemeral: !!m.ephemeral };
    if (m.ephemeral) {
      // Sinalização de chamadas: não fica guardada se o destino estiver offline.
      return { id, delivered: notify(target.id, msg) };
    }
    q.enqueue.run(id, target.id, user.id, JSON.stringify(envelope), ts);
    const delivered = notify(target.id, msg);
    return { id, delivered };
  },

  ack(user, m) {
    q.ack.run(String(m.id || ''), user.id);
    return {};
  },

  create_invite(user, m) {
    if (!user.is_admin) throw new Error('proibido');
    if (typeof m.code !== 'string' || m.code.length < 16 || m.code.length > 64) throw new Error('código inválido');
    q.insertInvite.run(sha256(m.code), Date.now());
    return {};
  },

  revoke(user, m) {
    if (!user.is_admin) throw new Error('proibido');
    q.revoke.run(String(m.userId || ''));
    for (const ws of online.get(String(m.userId)) || []) ws.close(4003, 'revogado');
    return {};
  },

  turn(user) { return turnCredentials(user); },
};

const wss = new WebSocketServer({ noServer: true, maxPayload: MAX_FRAME });

server.on('upgrade', (req, socket, head) => {
  if (!req.url.startsWith('/v1/ws')) return socket.destroy();
  const auth = req.headers['authorization'] || '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7) : '';
  const user = token ? q.userByToken.get(sha256(token)) : null;
  if (!user || user.revoked) {
    socket.write('HTTP/1.1 401 Unauthorized\r\n\r\n');
    return socket.destroy();
  }
  wss.handleUpgrade(req, socket, head, ws => wss.emit('connection', ws, user.id));
});

wss.on('connection', (ws, userId) => {
  if (!online.has(userId)) online.set(userId, new Set());
  online.get(userId).add(ws);
  ws.isAlive = true;
  ws.on('pong', () => { ws.isAlive = true; });

  // Entregar o que ficou em fila enquanto estava offline.
  for (const row of q.pending.all(userId)) {
    ws.send(JSON.stringify({ type: 'message', id: row.id, from: row.from_id, envelope: JSON.parse(row.envelope), ts: row.ts, ephemeral: false }));
  }

  ws.on('message', raw => {
    let m;
    try { m = JSON.parse(raw.toString('utf8')); } catch { return; }
    const user = q.userById.get(userId); // reler: pode ter sido revogado
    if (!user || user.revoked) return ws.close(4003, 'revogado');
    const h = handlers[m.type];
    let reply;
    try {
      if (!h) throw new Error('tipo desconhecido');
      reply = { rid: m.rid, ok: true, ...h(user, m) };
    } catch (e) {
      reply = { rid: m.rid, ok: false, error: e.message };
    }
    if (m.rid !== undefined) ws.send(JSON.stringify(reply));
  });

  ws.on('close', () => {
    const set = online.get(userId);
    if (set) { set.delete(ws); if (set.size === 0) online.delete(userId); }
  });
});

const heartbeat = setInterval(() => {
  for (const ws of wss.clients) {
    if (!ws.isAlive) { ws.terminate(); continue; }
    ws.isAlive = false;
    ws.ping();
  }
}, 30_000);

const cleanup = setInterval(() => {
  q.purge.run(Date.now() - QUEUE_TTL_MS);
  q.purgeInvites.run(Date.now() - INVITE_TTL_MS);
}, 3600_000);

server.listen(PORT, () => console.log(`Canal Privado a escutar na porta ${PORT}`));

function shutdown() {
  clearInterval(heartbeat); clearInterval(cleanup);
  wss.close(); server.close(); db.close();
  process.exit(0);
}
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
