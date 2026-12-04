// Teste ponta-a-ponta: 1 admin + 2 clientes reais com libsignal (o mesmo
// protocolo da app Android). Corre com: npm test
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import assert from 'node:assert/strict';
import WebSocket from 'ws';
import * as S from '@signalapp/libsignal-client';

const PORT = 18000 + Math.floor(Math.random() * 1000);
const BASE = `http://127.0.0.1:${PORT}`;
const SETUP = 'codigo-de-setup-de-teste-123';
const b64 = u => Buffer.from(u).toString('base64');
const unb64 = s => Buffer.from(s, 'base64');

// ---------- stores em memória (na app Android são em SQLite) ----------
class Stores {
  constructor() {
    this.idPair = S.IdentityKeyPair.generate();
    this.regId = crypto.randomInt(1, 16380);
    this.sessions = new Map(); this.identities = new Map();
    this.preKeys = new Map(); this.signed = new Map(); this.kyber = new Map();
    const self = this;
    this.session = new (class extends S.SessionStore {
      async saveSession(a, r) { self.sessions.set(a.toString(), r.serialize()); }
      async getSession(a) { const r = self.sessions.get(a.toString()); return r ? S.SessionRecord.deserialize(r) : null; }
      async getExistingSessions(as) { return as.map(a => S.SessionRecord.deserialize(self.sessions.get(a.toString()))); }
    })();
    this.identity = new (class extends S.IdentityKeyStore {
      async getIdentityKey() { return self.idPair.privateKey; }
      async getLocalRegistrationId() { return self.regId; }
      async saveIdentity(a, k) {
        const old = self.identities.get(a.name());
        self.identities.set(a.name(), k.serialize());
        return old && Buffer.compare(old, k.serialize()) !== 0 ? S.IdentityChange.ReplacedExisting : S.IdentityChange.NewOrUnchanged;
      }
      async isTrustedIdentity(a, k) { const old = self.identities.get(a.name()); return !old || Buffer.compare(old, k.serialize()) === 0; }
      async getIdentity(a) { const k = self.identities.get(a.name()); return k ? S.PublicKey.deserialize(k) : null; }
    })();
    this.pre = new (class extends S.PreKeyStore {
      async savePreKey(id, r) { self.preKeys.set(id, r); }
      async getPreKey(id) { return self.preKeys.get(id); }
      async removePreKey(id) { self.preKeys.delete(id); }
    })();
    this.spk = new (class extends S.SignedPreKeyStore {
      async saveSignedPreKey(id, r) { self.signed.set(id, r); }
      async getSignedPreKey(id) { return self.signed.get(id); }
    })();
    this.kpk = new (class extends S.KyberPreKeyStore {
      async saveKyberPreKey(id, r) { self.kyber.set(id, r); }
      async getKyberPreKey(id) { return self.kyber.get(id); }
      async markKyberPreKeyUsed() {}
    })();
  }

  publicKeys() {
    const priv = this.idPair.privateKey;
    const spkPriv = S.PrivateKey.generate();
    const spkPub = spkPriv.getPublicKey();
    const spkSig = priv.sign(spkPub.serialize());
    this.signed.set(1, S.SignedPreKeyRecord.new(1, Date.now(), spkPub, spkPriv, spkSig));
    const kem = S.KEMKeyPair.generate();
    const kemSig = priv.sign(kem.getPublicKey().serialize());
    this.kyber.set(1, S.KyberPreKeyRecord.new(1, Date.now(), kem, kemSig));
    const preKeys = [];
    for (let i = 1; i <= 5; i++) {
      const p = S.PrivateKey.generate();
      this.preKeys.set(i, S.PreKeyRecord.new(i, p.getPublicKey(), p));
      preKeys.push({ id: i, publicKey: b64(p.getPublicKey().serialize()) });
    }
    return {
      registrationId: this.regId,
      identityKey: b64(this.idPair.publicKey.serialize()),
      signedPreKey: { id: 1, publicKey: b64(spkPub.serialize()), signature: b64(spkSig) },
      kyberPreKey: { id: 1, publicKey: b64(kem.getPublicKey().serialize()), signature: b64(kemSig) },
      preKeys,
    };
  }
}

class Client {
  constructor(name) { this.name = name; this.st = new Stores(); this.inbox = []; this.waiters = []; this.rid = 0; this.pending = new Map(); }

  async register(extra) {
    const r = await fetch(`${BASE}/v1/register`, { method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ name: this.name, keys: this.st.publicKeys(), ...extra }) });
    const j = await r.json();
    if (!r.ok) throw new Error(j.error);
    Object.assign(this, { id: j.userId, token: j.token, adminId: j.admin.id });
    this.addr = S.ProtocolAddress.new(this.id, 1);
    return j;
  }

  connect() {
    return new Promise((res, rej) => {
      this.ws = new WebSocket(`ws://127.0.0.1:${PORT}/v1/ws`, { headers: { authorization: `Bearer ${this.token}` } });
      this.ws.on('open', res); this.ws.on('error', rej);
      this.ws.on('message', d => {
        const m = JSON.parse(d);
        if (m.rid !== undefined) { this.pending.get(m.rid)?.(m); this.pending.delete(m.rid); return; }
        if (m.type === 'message') { this.inbox.push(m); this.waiters.splice(0).forEach(f => f()); }
      });
    });
  }

  req(type, body = {}) {
    const rid = ++this.rid;
    return new Promise(res => { this.pending.set(rid, res); this.ws.send(JSON.stringify({ rid, type, ...body })); });
  }

  async ensureSession(peerId) {
    const peer = S.ProtocolAddress.new(peerId, 1);
    if (await this.st.session.getSession(peer)) return peer;
    const r = await this.req('get_bundle', { userId: peerId });
    if (!r.ok) throw new Error(r.error);
    const b = r.bundle;
    const bundle = S.PreKeyBundle.new(b.registrationId, b.deviceId,
      b.preKey ? b.preKey.id : null, b.preKey ? S.PublicKey.deserialize(unb64(b.preKey.publicKey)) : null,
      b.signedPreKey.id, S.PublicKey.deserialize(unb64(b.signedPreKey.publicKey)), unb64(b.signedPreKey.signature),
      S.PublicKey.deserialize(unb64(b.identityKey)),
      b.kyberPreKey.id, S.KEMPublicKey.deserialize(unb64(b.kyberPreKey.publicKey)), unb64(b.kyberPreKey.signature));
    await S.processPreKeyBundle(bundle, peer, this.addr, this.st.session, this.st.identity);
    this.lastBundleIdentity = b.identityKey;
    return peer;
  }

  async sendText(peerId, text) {
    const peer = await this.ensureSession(peerId);
    const plain = Buffer.from(JSON.stringify({ kind: 'text', body: text, ts: Date.now() }));
    const c = await S.signalEncrypt(plain, peer, this.addr, this.st.session, this.st.identity);
    return this.req('send', { to: peerId, envelope: { type: c.type(), body: b64(c.serialize()) } });
  }

  async next() {
    while (this.inbox.length === 0) await new Promise(r => this.waiters.push(r));
    const m = this.inbox.shift();
    const peer = S.ProtocolAddress.new(m.from, 1);
    const raw = unb64(m.envelope.body);
    const plain = m.envelope.type === 3
      ? await S.signalDecryptPreKey(S.PreKeySignalMessage.deserialize(raw), peer, this.addr, this.st.session, this.st.identity, this.st.pre, this.st.spk, this.st.kpk)
      : await S.signalDecrypt(S.SignalMessage.deserialize(raw), peer, this.addr, this.st.session, this.st.identity);
    await this.req('ack', { id: m.id });
    return { from: m.from, ...JSON.parse(Buffer.from(plain).toString()), raw: m.envelope.body };
  }
}

// ---------- arrancar servidor ----------
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'canal-'));
const srv = spawn('npx', ['wrangler', 'dev', '--port', String(PORT), '--ip', '127.0.0.1', '--persist-to', dir,
  '--var', `ADMIN_SETUP_CODE:${SETUP}`], { stdio: ['ignore', 'pipe', 'pipe'], detached: true });
let out = ''; srv.stdout.on('data', d => out += d); srv.stderr.on('data', d => out += d);
for (let i = 0; ; i++) {
  try { if ((await fetch(`${BASE}/health`)).ok) break; } catch {}
  if (i > 120) { console.error(out); throw new Error('wrangler dev não arrancou'); }
  await new Promise(r => setTimeout(r, 500));
}

let passed = 0;
const ok = msg => { passed++; console.log('  ✓', msg); };

try {
  // Admin
  const admin = new Client('Eu (admin)');
  await assert.rejects(admin.register({ adminSetupCode: 'errado-errado-errado' }), /código inválido/);
  await admin.register({ adminSetupCode: SETUP });
  await admin.connect();
  ok('admin registado com código de setup');

  const intruder = new Client('Intruso');
  await assert.rejects(intruder.register({ adminSetupCode: SETUP }), /já existe/);
  await assert.rejects(intruder.register({ inviteCode: 'inventado-inventado' }), /convite inválido/);
  ok('segundo admin e convites falsos recusados');

  // Convites (o código é gerado na app do admin; o servidor só guarda o hash)
  const adminFpr = crypto.createHash('sha256').update(admin.st.idPair.publicKey.serialize()).digest('base64url').slice(0, 22);
  const inv1 = crypto.randomBytes(16).toString('base64url');
  const inv2 = crypto.randomBytes(16).toString('base64url');
  assert.ok((await admin.req('create_invite', { code: inv1 })).ok);
  assert.ok((await admin.req('create_invite', { code: inv2 })).ok);

  const ana = new Client('Ana');
  await ana.register({ inviteCode: inv1 });
  await ana.connect();
  const rui = new Client('Rui');
  await rui.register({ inviteCode: inv2 });
  await rui.connect();
  await assert.rejects(new Client('Outro').register({ inviteCode: inv1 }), /convite inválido/);
  ok('clientes registados; convite não reutilizável');

  assert.equal((await ana.req('create_invite', { code: crypto.randomBytes(16).toString('base64url') })).ok, false);
  ok('cliente não pode criar convites');

  // Contactos
  const ac = await admin.req('contacts');
  assert.deepEqual(ac.contacts.map(c => c.name).sort(), ['Ana', 'Rui']);
  const anaC = await ana.req('contacts');
  assert.deepEqual(anaC.contacts.map(c => c.id), [admin.id]);
  ok('admin vê todos; cliente só vê o admin');

  // Mensagem encriptada cliente -> admin
  await ana.sendText(admin.id, 'Olá, sou a Ana');
  const fp = crypto.createHash('sha256').update(unb64(ana.lastBundleIdentity)).digest('base64url').slice(0, 22);
  assert.equal(fp, adminFpr);
  ok('identidade do admin confere com a impressão digital do convite');
  const m1 = await admin.next();
  assert.equal(m1.body, 'Olá, sou a Ana'); assert.equal(m1.from, ana.id);
  assert.ok(!Buffer.from(m1.raw, 'base64').toString('latin1').includes('Ana'));
  ok('admin desencripta a mensagem (servidor só viu bytes cifrados)');

  // Resposta admin -> cliente
  await admin.sendText(ana.id, 'Olá Ana, recebido!');
  assert.equal((await ana.next()).body, 'Olá Ana, recebido!');
  for (let i = 0; i < 3; i++) {
    await ana.sendText(admin.id, `msg ${i}`);
    assert.equal((await admin.next()).body, `msg ${i}`);
  }
  ok('conversa nos dois sentidos com double ratchet');

  // Cliente -> cliente: bloqueado no servidor
  const b = await ana.req('get_bundle', { userId: rui.id });
  assert.equal(b.ok, false); assert.equal(b.error, 'proibido');
  const s = await ana.req('send', { to: rui.id, envelope: { type: 3, body: 'AAAA' } });
  assert.equal(s.ok, false);
  ok('cliente→cliente bloqueado (chaves e envio)');

  // Mensagens offline
  rui.ws.close();
  await new Promise(r => setTimeout(r, 100));
  const r1 = await admin.sendText(rui.id, 'Estavas offline');
  assert.equal(r1.delivered, false);
  await rui.connect();
  assert.equal((await rui.next()).body, 'Estavas offline');
  ok('mensagem guardada e entregue quando o cliente volta');

  // TURN
  const t = await ana.req('turn');
  assert.ok(t.ok); assert.deepEqual(t.urls, []);
  ok('pedido TURN responde (sem chave TURN configurada em teste)');

  // Revogação
  await admin.req('revoke', { userId: rui.id });
  await new Promise(r => setTimeout(r, 100));
  assert.equal(rui.ws.readyState, WebSocket.CLOSED);
  const after = await admin.req('send', { to: rui.id, envelope: { type: 2, body: 'AAAA' } });
  assert.equal(after.ok, false);
  ok('admin revoga um cliente e a ligação é cortada');

  console.log(`\n${passed} verificações passaram.`);
} finally {
  try { process.kill(-srv.pid); } catch {}
  process.exitCode = process.exitCode || 0;
  setTimeout(() => process.exit(), 200);
}
