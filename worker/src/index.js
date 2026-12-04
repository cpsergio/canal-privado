// Canal Privado — servidor de encaminhamento em Cloudflare Workers (gratuito, sem máquina virtual).
//
// Um único Durable Object ("hub") guarda chaves públicas e envelopes cifrados em SQLite
// e mantém os WebSockets. O servidor NUNCA vê conteúdo. A regra "só falam com o admin"
// é aplicada em canTalk(), em todos os pedidos.

import { DurableObject } from 'cloudflare:workers';

const MAX_FRAME = 256 * 1024;
const MAX_PREKEYS = 200;
const DAY = 86400_000;

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (url.pathname === '/health') return json(200, { ok: true });
    if (url.pathname === '/v1/register' || url.pathname.startsWith('/v1/ws')) {
      return env.HUB.get(env.HUB.idFromName('hub')).fetch(req);
    }
    return json(404, { error: 'não encontrado' });
  },
};

// ---------- utilitários ----------
function json(code, obj) {
  return new Response(JSON.stringify(obj), { status: code, headers: { 'content-type': 'application/json', 'cache-control': 'no-store' } });
}
const enc = new TextEncoder();
async function sha256(s) {
  const d = await crypto.subtle.digest('SHA-256', enc.encode(s));
  return [...new Uint8Array(d)].map(b => b.toString(16).padStart(2, '0')).join('');
}
function randomHex(n) { return [...crypto.getRandomValues(new Uint8Array(n))].map(b => b.toString(16).padStart(2, '0')).join(''); }
function randomToken() {
  const b = crypto.getRandomValues(new Uint8Array(32));
  return btoa(String.fromCharCode(...b)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
const isB64 = (s, max = 4096) => typeof s === 'string' && s.length > 0 && s.length <= max && /^[A-Za-z0-9+/]+=*$/.test(s);
const isInt = n => Number.isInteger(n) && n >= 0 && n < 2 ** 31;

function validKeys(k) {
  if (!k || !isInt(k.registrationId) || !isB64(k.identityKey)) return false;
  const s = k.signedPreKey, ky = k.kyberPreKey;
  if (!s || !isInt(s.id) || !isB64(s.publicKey) || !isB64(s.signature)) return false;
  if (!ky || !isInt(ky.id) || !isB64(ky.publicKey, 8192) || !isB64(ky.signature)) return false;
  if (k.preKeys && (!Array.isArray(k.preKeys) || k.preKeys.length > MAX_PREKEYS ||
      !k.preKeys.every(p => isInt(p.id) && isB64(p.publicKey)))) return false;
  return true;
}

// A regra central: uma conversa só é permitida se um dos lados for o admin.
function canTalk(a, b) {
  return !!a && !!b && a.id !== b.id && !a.revoked && !b.revoked && (a.is_admin === 1 || b.is_admin === 1);
}
const publicUser = u => ({ id: u.id, name: u.name, admin: u.is_admin === 1 });

export class Hub extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    this.attempts = new Map();
    this.sql.exec(`
      CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY, name TEXT NOT NULL, is_admin INTEGER NOT NULL DEFAULT 0,
        token_hash TEXT NOT NULL UNIQUE, registration_id INTEGER NOT NULL, identity_key TEXT NOT NULL,
        signed_prekey TEXT NOT NULL, kyber_prekey TEXT NOT NULL, revoked INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS prekeys (user_id TEXT NOT NULL, key_id INTEGER NOT NULL, public_key TEXT NOT NULL, PRIMARY KEY (user_id, key_id));
      CREATE TABLE IF NOT EXISTS invites (code_hash TEXT PRIMARY KEY, created INTEGER NOT NULL, used_by TEXT);
      CREATE TABLE IF NOT EXISTS queue (id TEXT PRIMARY KEY, to_id TEXT NOT NULL, from_id TEXT NOT NULL, envelope TEXT NOT NULL, ts INTEGER NOT NULL);
      CREATE INDEX IF NOT EXISTS queue_to ON queue(to_id, ts);
    `);
  }

  one(q, ...a) { return this.sql.exec(q, ...a).toArray()[0] || null; }
  all(q, ...a) { return this.sql.exec(q, ...a).toArray(); }
  run(q, ...a) { return this.sql.exec(q, ...a).rowsWritten; }

  admin() { return this.one('SELECT * FROM users WHERE is_admin = 1 LIMIT 1'); }
  user(id) { return this.one('SELECT * FROM users WHERE id = ?', String(id || '')); }

  notify(userId, msg) {
    const sockets = this.ctx.getWebSockets(userId);
    const data = JSON.stringify(msg);
    for (const ws of sockets) { try { ws.send(data); } catch {} }
    return sockets.length > 0;
  }

  async fetch(req) {
    const url = new URL(req.url);
    if (url.pathname === '/v1/register' && req.method === 'POST') return this.register(req);
    if (url.pathname.startsWith('/v1/ws')) return this.connect(req);
    return json(404, { error: 'não encontrado' });
  }

  // ---------- registo ----------
  async register(req) {
    const ip = req.headers.get('cf-connecting-ip') || 'x';
    const now = Date.now();
    const a = this.attempts.get(ip) || { n: 0, t: now };
    if (now - a.t > 15 * 60_000) { a.n = 0; a.t = now; }
    a.n++; this.attempts.set(ip, a);
    if (a.n > 10) return json(429, { error: 'demasiadas tentativas' });

    let body;
    try {
      const text = await req.text();
      if (text.length > MAX_FRAME) throw new Error();
      body = JSON.parse(text);
    } catch { return json(400, { error: 'pedido inválido' }); }

    const name = typeof body.name === 'string' ? body.name.trim().slice(0, 60) : '';
    if (!name) return json(400, { error: 'nome em falta' });
    if (!validKeys(body.keys)) return json(400, { error: 'chaves inválidas' });
    const admin = this.admin();
    let isAdmin = 0, inviteHash = null;

    if (body.adminSetupCode) {
      if (admin) return json(409, { error: 'o admin já existe' });
      const setup = this.env.ADMIN_SETUP_CODE || '';
      if (setup.length < 12) return json(500, { error: 'ADMIN_SETUP_CODE não configurado no servidor' });
      if (await sha256(String(body.adminSetupCode)) !== await sha256(setup)) return json(403, { error: 'código inválido' });
      isAdmin = 1;
    } else {
      if (!admin) return json(409, { error: 'o admin ainda não foi configurado' });
      if (typeof body.inviteCode !== 'string') return json(403, { error: 'convite em falta' });
      inviteHash = await sha256(body.inviteCode);
      const inv = this.one('SELECT * FROM invites WHERE code_hash = ?', inviteHash);
      if (!inv || inv.used_by || now - inv.created > (Number(this.env.INVITE_TTL_DAYS) || 7) * DAY) {
        return json(403, { error: 'convite inválido ou expirado' });
      }
    }

    const id = randomHex(16);
    const token = randomToken();
    const tokenHash = await sha256(token);
    const k = body.keys;
    try {
      this.ctx.storage.transactionSync(() => {
        if (inviteHash && this.run('UPDATE invites SET used_by = ? WHERE code_hash = ? AND used_by IS NULL', id, inviteHash) !== 1) {
          throw new Error('convite já usado');
        }
        this.run(`INSERT INTO users (id,name,is_admin,token_hash,registration_id,identity_key,signed_prekey,kyber_prekey,created)
                  VALUES (?,?,?,?,?,?,?,?,?)`, id, name, isAdmin, tokenHash, k.registrationId, k.identityKey,
                  JSON.stringify(k.signedPreKey), JSON.stringify(k.kyberPreKey), now);
        for (const p of k.preKeys || []) this.run('INSERT OR REPLACE INTO prekeys (user_id,key_id,public_key) VALUES (?,?,?)', id, p.id, p.publicKey);
      });
    } catch (e) {
      return json(403, { error: e.message });
    }
    if (!isAdmin) this.notify(admin.id, { type: 'contact_added', user: publicUser(this.user(id)) });
    await this.ensureAlarm();
    return json(200, { userId: id, token, admin: publicUser(this.admin()) });
  }

  // ---------- WebSocket ----------
  async connect(req) {
    if (req.headers.get('Upgrade') !== 'websocket') return json(426, { error: 'websocket necessário' });
    const auth = req.headers.get('Authorization') || '';
    const token = auth.startsWith('Bearer ') ? auth.slice(7) : '';
    const user = token ? this.one('SELECT * FROM users WHERE token_hash = ?', await sha256(token)) : null;
    if (!user || user.revoked) return new Response('Unauthorized', { status: 401 });

    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    // Hibernação: o objeto pode "adormecer" entre mensagens sem fechar as ligações (não gasta a quota).
    this.ctx.acceptWebSocket(server, [user.id]);
    server.serializeAttachment({ userId: user.id });
    for (const row of this.all('SELECT * FROM queue WHERE to_id = ? ORDER BY ts LIMIT 500', user.id)) {
      server.send(JSON.stringify({ type: 'message', id: row.id, from: row.from_id, envelope: JSON.parse(row.envelope), ts: row.ts, ephemeral: false }));
    }
    return new Response(null, { status: 101, webSocket: client });
  }

  async webSocketMessage(ws, raw) {
    if (typeof raw !== 'string' || raw.length > MAX_FRAME) return;
    let m;
    try { m = JSON.parse(raw); } catch { return; }
    const { userId } = ws.deserializeAttachment() || {};
    const user = this.user(userId);
    if (!user || user.revoked) { ws.close(4003, 'revogado'); return; }
    let reply;
    try {
      const h = this.handlers[m.type];
      if (!h) throw new Error('tipo desconhecido');
      reply = { rid: m.rid, ok: true, ...(await h.call(this, user, m)) };
    } catch (e) {
      reply = { rid: m.rid, ok: false, error: e.message };
    }
    if (m.rid !== undefined) ws.send(JSON.stringify(reply));
  }

  async webSocketClose(ws, code) { try { ws.close(code === 1005 ? 1000 : code, 'fechado'); } catch {} }
  async webSocketError(ws) { try { ws.close(1011, 'erro'); } catch {} }

  // Limpeza diária: mensagens antigas e convites expirados.
  async ensureAlarm() { if (await this.ctx.storage.getAlarm() == null) await this.ctx.storage.setAlarm(Date.now() + DAY); }
  async alarm() {
    const now = Date.now();
    this.run('DELETE FROM queue WHERE ts < ?', now - (Number(this.env.QUEUE_TTL_DAYS) || 30) * DAY);
    this.run('DELETE FROM invites WHERE used_by IS NULL AND created < ?', now - (Number(this.env.INVITE_TTL_DAYS) || 7) * DAY);
    await this.ctx.storage.setAlarm(now + DAY);
  }

  bundleFor(target) {
    const pk = this.one('SELECT key_id, public_key FROM prekeys WHERE user_id = ? ORDER BY key_id LIMIT 1', target.id);
    if (pk) this.run('DELETE FROM prekeys WHERE user_id = ? AND key_id = ?', target.id, pk.key_id);
    return {
      userId: target.id, deviceId: 1, registrationId: target.registration_id, identityKey: target.identity_key,
      signedPreKey: JSON.parse(target.signed_prekey), kyberPreKey: JSON.parse(target.kyber_prekey),
      preKey: pk ? { id: pk.key_id, publicKey: pk.public_key } : null,
    };
  }

  handlers = {
    me(user) { return { user: publicUser(user) }; },

    contacts(user) {
      if (user.is_admin) return { contacts: this.all('SELECT id, name FROM users WHERE is_admin = 0 AND revoked = 0 ORDER BY created').map(c => ({ id: c.id, name: c.name, admin: false })) };
      return { contacts: [publicUser(this.admin())] };
    },

    get_bundle(user, m) {
      const target = this.user(m.userId);
      if (!canTalk(user, target)) throw new Error('proibido');
      return { bundle: this.bundleFor(target) };
    },

    upload_prekeys(user, m) {
      if (!Array.isArray(m.preKeys) || m.preKeys.length > MAX_PREKEYS ||
          !m.preKeys.every(p => isInt(p.id) && isB64(p.publicKey))) throw new Error('prekeys inválidas');
      for (const p of m.preKeys) this.run('INSERT OR REPLACE INTO prekeys (user_id,key_id,public_key) VALUES (?,?,?)', user.id, p.id, p.publicKey);
      if (m.signedPreKey || m.kyberPreKey) {
        if (!validKeys({ registrationId: 0, identityKey: 'AA==', signedPreKey: m.signedPreKey, kyberPreKey: m.kyberPreKey })) throw new Error('chaves assinadas inválidas');
        this.run('UPDATE users SET signed_prekey = ?, kyber_prekey = ? WHERE id = ?', JSON.stringify(m.signedPreKey), JSON.stringify(m.kyberPreKey), user.id);
      }
      return this.handlers.prekey_count.call(this, user);
    },

    prekey_count(user) { return { count: this.one('SELECT COUNT(*) AS n FROM prekeys WHERE user_id = ?', user.id).n }; },

    send(user, m) {
      const target = this.user(m.to);
      if (!canTalk(user, target)) throw new Error('proibido');
      const env = m.envelope;
      if (!env || ![2, 3].includes(env.type) || !isB64(env.body, MAX_FRAME)) throw new Error('envelope inválido');
      const id = randomHex(16), ts = Date.now();
      const envelope = { type: env.type, body: env.body };
      const msg = { type: 'message', id, from: user.id, envelope, ts, ephemeral: !!m.ephemeral };
      // A sinalização de chamadas (ephemeral) não fica guardada se o destino estiver offline.
      if (!m.ephemeral) this.run('INSERT INTO queue (id,to_id,from_id,envelope,ts) VALUES (?,?,?,?,?)', id, target.id, user.id, JSON.stringify(envelope), ts);
      return { id, delivered: this.notify(target.id, msg) };
    },

    ack(user, m) { this.run('DELETE FROM queue WHERE id = ? AND to_id = ?', String(m.id || ''), user.id); return {}; },

    async create_invite(user, m) {
      if (!user.is_admin) throw new Error('proibido');
      if (typeof m.code !== 'string' || m.code.length < 16 || m.code.length > 64) throw new Error('código inválido');
      this.run('INSERT INTO invites (code_hash, created) VALUES (?, ?)', await sha256(m.code), Date.now());
      return {};
    },

    revoke(user, m) {
      if (!user.is_admin) throw new Error('proibido');
      this.run('UPDATE users SET revoked = 1 WHERE id = ? AND is_admin = 0', String(m.userId || ''));
      for (const ws of this.ctx.getWebSockets(String(m.userId))) { try { ws.close(4003, 'revogado'); } catch {} }
      return {};
    },

    // Credenciais temporárias do TURN da Cloudflare (1000 GB/mês grátis).
    async turn() {
      const { TURN_KEY_ID: id, TURN_KEY_API_TOKEN: tok } = this.env;
      if (!id || !tok) return { urls: [], username: '', credential: '' };
      const r = await fetch(`https://rtc.live.cloudflare.com/v1/turn/keys/${id}/credentials/generate-ice-servers`, {
        method: 'POST', headers: { Authorization: `Bearer ${tok}`, 'content-type': 'application/json' }, body: JSON.stringify({ ttl: 86400 }),
      });
      if (!r.ok) throw new Error('TURN indisponível');
      const data = await r.json();
      const list = Array.isArray(data.iceServers) ? data.iceServers : [data.iceServers];
      const t = list.find(s => s && s.username) || {};
      const urls = (Array.isArray(t.urls) ? t.urls : [t.urls]).filter(u => typeof u === 'string' && u.startsWith('turn'));
      return { urls, username: t.username || '', credential: t.credential || '', ttl: 86400 };
    },
  };
}
