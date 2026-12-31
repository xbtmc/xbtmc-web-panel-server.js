'use strict';

require('dotenv').config();
const express = require('express');
const http = require('http');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const Database = require('better-sqlite3');
const admin = require('firebase-admin');
const { WebSocketServer } = require('ws');

const ROOT = __dirname;
const DATA_DIR = path.resolve(process.env.DATA_DIR || path.join(ROOT, 'data'));
const LOG_DIR = path.resolve(process.env.LOG_DIR || path.join(DATA_DIR, 'logs'));
fs.mkdirSync(DATA_DIR, { recursive: true });
fs.mkdirSync(LOG_DIR, { recursive: true });

const dbFile = process.env.DATABASE_FILE || path.join(DATA_DIR, 'webpanel.sqlite');
const db = new Database(dbFile);
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');
db.exec(`
CREATE TABLE IF NOT EXISTS accounts(
 uuid TEXT PRIMARY KEY, nick TEXT UNIQUE NOT NULL, group_name TEXT NOT NULL,
 password_hash TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, enabled INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS stats(
 uuid TEXT PRIMARY KEY, nick TEXT, kills INTEGER DEFAULT 0, deaths INTEGER DEFAULT 0,
 bans INTEGER DEFAULT 0, kicks INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS audit_events(
 id INTEGER PRIMARY KEY AUTOINCREMENT, event_type TEXT NOT NULL,
 actor_uuid TEXT, actor_nick TEXT, target_uuid TEXT, target_nick TEXT,
 message_id TEXT, details_json TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_events(created_at);
`);

const secret = process.env.API_SHARED_SECRET || '';
const app = express();
app.disable('x-powered-by');
app.use(express.json({ limit: '16kb' }));
app.use(express.static(path.join(ROOT, 'public')));

function safeEqual(a, b) {
  const x = Buffer.from(String(a));
  const y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}
function serverAuth(req, res, next) {
  if (!secret || !safeEqual(req.get('X-XBTMC-Secret') || '', secret)) return res.sendStatus(401);
  next();
}
function makePassword() { return crypto.randomBytes(12).toString('base64url'); }
function makeHash(password) {
  const salt = crypto.randomBytes(16);
  return `${salt.toString('hex')}:${crypto.scryptSync(password, salt, 64).toString('hex')}`;
}
function verify(password, encoded) {
  try {
    const [saltHex, hashHex] = encoded.split(':');
    const salt = Buffer.from(saltHex, 'hex');
    const expected = Buffer.from(hashHex, 'hex');
    const actual = crypto.scryptSync(password, salt, 64);
    return expected.length === actual.length && crypto.timingSafeEqual(actual, expected);
  } catch { return false; }
}

// The local append-only JSONL archive is independent of Firestore message retention.
// Each record is flushed to disk before the corresponding Firestore mutation completes.
function audit(eventType, actor, target, details, messageId = null) {
  const record = {
    at: new Date().toISOString(), event: eventType,
    actor: actor ? { uuid: actor.uuid || null, nick: actor.nick || null } : null,
    target: target ? { uuid: target.uuid || null, nick: target.nick || null } : null,
    messageId: messageId || null,
    details
  };
  const line = JSON.stringify(record) + '\n';
  fs.appendFileSync(path.join(LOG_DIR, 'audit.jsonl'), line, { encoding: 'utf8', flag: 'a' });
  db.prepare(`INSERT INTO audit_events(event_type,actor_uuid,actor_nick,target_uuid,target_nick,message_id,details_json)
    VALUES(?,?,?,?,?,?,?)`).run(
      eventType, actor?.uuid || null, actor?.nick || null,
      target?.uuid || null, target?.nick || null, messageId,
      JSON.stringify(details)
    );
}

// FIREBASE_SERVICE_ACCOUNT is either the key's JSON itself or a path to the key file.
// Error messages must never include the value: it contains a private key and ends up in the logs.
function loadServiceAccount() {
  const value = (process.env.FIREBASE_SERVICE_ACCOUNT || '').trim();
  if (value.startsWith('{')) {
    try { return JSON.parse(value); }
    catch { throw new Error('FIREBASE_SERVICE_ACCOUNT is not valid JSON'); }
  }
  const file = path.resolve(value || path.join(ROOT, 'firebase-service-account.json'));
  if (!fs.existsSync(file)) throw new Error('Service account file not found');
  return require(file);
}

// Firebase Admin SDK is used only by this trusted backend. Never place service credentials in the website.
let firestore;
try {
  if (!admin.apps.length) {
    admin.initializeApp({ credential: admin.credential.cert(loadServiceAccount()) });
  }
  firestore = admin.firestore();
} catch (err) {
  console.error('[XBTMC] Firebase init failed:', err.message);
  console.error('[XBTMC] Set FIREBASE_SERVICE_ACCOUNT to the service account JSON or a path to it.');
  process.exitCode = 1;
}

const sessions = new Map();
const SESSION_MS = 8 * 60 * 60 * 1000;
const wss = new WebSocketServer({ noServer: true });
const broadcast = (payload) => {
  const data = JSON.stringify(payload);
  for (const client of wss.clients) if (client.readyState === 1) client.send(data);
};
const auth = (req, res, next) => {
  const token = String(req.get('Authorization') || '').replace(/^Bearer\s+/i, '');
  const session = sessions.get(token);
  if (!session || session.expiresAt < Date.now()) {
    if (session) sessions.delete(token);
    return res.sendStatus(401);
  }
  req.user = session.user;
  next();
};
const rankOrder = `CASE lower(a.group_name)
 WHEN 'ceo' THEN 5 WHEN 'headadmin' THEN 4 WHEN 'admin' THEN 3
 WHEN 'mod' THEN 2 WHEN 'helper' THEN 1 ELSE 0 END`;

app.get('/health', (_req, res) => res.json({ ok: true, firebase: Boolean(firestore) }));

app.post('/internal/provision', serverAuth, (req, res) => {
  const uuid = String(req.body?.uuid || '').trim();
  const nick = String(req.body?.nick || '').trim();
  const group = String(req.body?.group || '').trim();
  if (!uuid || !nick || !group || nick.length > 32 || group.length > 32) return res.sendStatus(400);
  const existing = db.prepare('SELECT uuid,nick,group_name FROM accounts WHERE uuid=?').get(uuid);
  if (existing) {
    db.prepare('UPDATE accounts SET nick=?,group_name=?,updated_at=CURRENT_TIMESTAMP WHERE uuid=?').run(nick, group, uuid);
    db.prepare('INSERT OR IGNORE INTO stats(uuid,nick) VALUES(?,?)').run(uuid, nick);
    if (existing.nick !== nick || existing.group_name !== group) {
      audit('account_updated_by_server', { uuid: 'minecraft-server', nick: 'Minecraft Server' }, { uuid, nick },
        { oldNick: existing.nick, newNick: nick, oldGroup: existing.group_name, newGroup: group });
    }
    return res.json({ ok: true, created: false });
  }
  const password = makePassword();
  try {
    db.prepare('INSERT INTO accounts(uuid,nick,group_name,password_hash) VALUES(?,?,?,?)').run(uuid, nick, group, makeHash(password));
    db.prepare('INSERT OR IGNORE INTO stats(uuid,nick) VALUES(?,?)').run(uuid, nick);
    audit('account_created', { uuid: 'minecraft-server', nick: 'Minecraft Server' }, { uuid, nick }, { group });
    return res.json({ ok: true, created: true, temporaryPassword: password });
  } catch (err) {
    return res.status(409).json({ error: 'account conflict' });
  }
});

app.post('/internal/rotate-password', serverAuth, (req, res) => {
  const nick = String(req.body?.nick || '').trim();
  const row = db.prepare('SELECT uuid,nick FROM accounts WHERE nick=? COLLATE NOCASE').get(nick);
  if (!row) return res.sendStatus(404);
  const password = makePassword();
  db.prepare('UPDATE accounts SET password_hash=?,updated_at=CURRENT_TIMESTAMP WHERE uuid=?').run(makeHash(password), row.uuid);
  audit('account_password_rotated', { uuid: 'minecraft-server', nick: 'Minecraft Server' }, row, { method: 'server_command' });
  res.json({ ok: true, temporaryPassword: password });
});

app.post('/internal/event', serverAuth, (req, res) => {
  const type = String(req.body?.type || '');
  const uuid = String(req.body?.uuid || '');
  const nick = String(req.body?.nick || '');
  if (!uuid || !nick) return res.sendStatus(400);
  db.prepare('INSERT OR IGNORE INTO stats(uuid,nick) VALUES(?,?)').run(uuid, nick);
  if (type === 'kill') db.prepare('UPDATE stats SET kills=kills+1,nick=? WHERE uuid=?').run(nick, uuid);
  else if (type === 'death') db.prepare('UPDATE stats SET deaths=deaths+1,nick=? WHERE uuid=?').run(nick, uuid);
  else return res.sendStatus(400);
  res.json({ ok: true });
});

app.post('/api/login', (req, res) => {
  const nick = String(req.body?.nick || '').trim();
  const password = String(req.body?.password || '');
  const row = db.prepare('SELECT uuid,nick,group_name,password_hash,enabled FROM accounts WHERE nick=? COLLATE NOCASE').get(nick);
  if (!row || !row.enabled || !verify(password, row.password_hash)) {
    audit('login_failed', null, { uuid: row?.uuid || null, nick }, { reason: 'invalid_credentials_or_disabled' });
    return res.status(401).json({ error: 'Nieprawidłowy nick lub hasło' });
  }
  const token = crypto.randomBytes(32).toString('hex');
  const user = { uuid: row.uuid, nick: row.nick, group: row.group_name };
  sessions.set(token, { user, expiresAt: Date.now() + SESSION_MS });
  audit('login_success', user, user, {});
  res.json({ token, uuid: row.uuid, nick: row.nick, group: row.group_name });
});

app.post('/api/logout', auth, (req, res) => {
  const token = String(req.get('Authorization') || '').replace(/^Bearer\s+/i, '');
  sessions.delete(token);
  audit('logout', req.user, req.user, {});
  res.json({ ok: true });
});

app.get('/api/stats', auth, (_req, res) => {
  const rows = db.prepare(`SELECT a.uuid,a.nick,a.group_name AS groupName,
    COALESCE(s.kills,0) AS kills,COALESCE(s.deaths,0) AS deaths,
    COALESCE(s.bans,0) AS bans,COALESCE(s.kicks,0) AS kicks
    FROM accounts a LEFT JOIN stats s ON s.uuid=a.uuid
    ORDER BY ${rankOrder} DESC, a.nick COLLATE NOCASE`).all();
  res.json(rows);
});

app.get('/api/messages', auth, async (_req, res) => {
  try {
    const snap = await firestore.collection('xbtmc_chat_messages').orderBy('createdAt', 'asc').limitToLast(100).get();
    res.json(snap.docs.map(doc => ({ id: doc.id, ...doc.data(), created_at: doc.data().createdAt || null })));
  } catch (err) { console.error('[XBTMC] Message read failed:', err); res.sendStatus(503); }
});

app.post('/api/messages', auth, async (req, res) => {
  const body = String(req.body?.body || '').trim();
  if (!body || body.length > 500) return res.sendStatus(400);
  const now = new Date().toISOString();
  const ref = firestore.collection('xbtmc_chat_messages').doc();
  const message = { uuid: req.user.uuid, nick: req.user.nick, group_name: req.user.group, body, createdAt: now, edited: false };
  try {
    await ref.set(message);
    audit('message_created', req.user, req.user, { body }, ref.id);
    const output = { id: ref.id, ...message, created_at: now };
    broadcast({ type: 'message', message: output });
    res.json(output);
  } catch (err) { console.error('[XBTMC] Message create failed:', err); res.sendStatus(503); }
});

app.patch('/api/messages/:id', auth, async (req, res) => {
  const id = String(req.params.id || '');
  const body = String(req.body?.body || '').trim();
  if (!body || body.length > 500 || !/^[A-Za-z0-9_-]{10,100}$/.test(id)) return res.sendStatus(400);
  try {
    const ref = firestore.collection('xbtmc_chat_messages').doc(id);
    const snap = await ref.get();
    if (!snap.exists) return res.sendStatus(404);
    const old = snap.data();
    const isCEO = String(req.user.group).toLowerCase() === 'ceo';
    if (old.uuid !== req.user.uuid && !isCEO) return res.sendStatus(403);
    audit('message_edited', req.user, { uuid: old.uuid, nick: old.nick }, { oldBody: old.body, newBody: body }, id);
    await ref.update({ body, edited: true, editedAt: new Date().toISOString(), editedBy: req.user.uuid });
    const updated = { id, ...old, body, edited: true, created_at: old.createdAt || null };
    broadcast({ type: 'edit', message: updated });
    res.json(updated);
  } catch (err) { console.error('[XBTMC] Message edit failed:', err); res.sendStatus(503); }
});

app.delete('/api/messages/:id', auth, async (req, res) => {
  const id = String(req.params.id || '');
  if (!/^[A-Za-z0-9_-]{10,100}$/.test(id)) return res.sendStatus(400);
  try {
    const ref = firestore.collection('xbtmc_chat_messages').doc(id);
    const snap = await ref.get();
    if (!snap.exists) return res.sendStatus(404);
    const old = snap.data();
    const isCEO = String(req.user.group).toLowerCase() === 'ceo';
    if (old.uuid !== req.user.uuid && !isCEO) return res.sendStatus(403);
    // Archive original content locally BEFORE removing it from Firestore.
    audit('message_deleted', req.user, { uuid: old.uuid, nick: old.nick }, { body: old.body, originalCreatedAt: old.createdAt || null }, id);
    await ref.delete();
    broadcast({ type: 'delete', id });
    res.json({ ok: true });
  } catch (err) { console.error('[XBTMC] Message delete failed:', err); res.sendStatus(503); }
});

// Owner-only local audit export. Not exposed to normal users or the CEO panel.
app.get('/internal/audit-export', serverAuth, (req, res) => {
  const limit = Math.min(Math.max(Number(req.query.limit) || 200, 1), 1000);
  const rows = db.prepare('SELECT * FROM audit_events ORDER BY id DESC LIMIT ?').all(limit);
  res.json(rows.map(row => ({ ...row, details: JSON.parse(row.details_json) })));
});

const server = http.createServer(app);
server.on('upgrade', (req, socket, head) => {
  if (req.url?.split('?')[0] !== '/live') return socket.destroy();
  const token = new URL(req.url, 'http://localhost').searchParams.get('token');
  const session = sessions.get(token);
  if (!session || session.expiresAt < Date.now()) return socket.destroy();
  wss.handleUpgrade(req, socket, head, ws => wss.emit('connection', ws, req, session));
});
wss.on('connection', (ws, _req, session) => { ws.user = session.user; });

const port = Number(process.env.PORT || 8787);
// Railway reaches the app over the network, so loopback only is the default just for local runs.
const host = process.env.HOST || (process.env.RAILWAY_ENVIRONMENT_ID ? '0.0.0.0' : '127.0.0.1');
if (!firestore) {
  console.error('[XBTMC] API not started because Firebase is not configured.');
  process.exit(1);
}
server.listen(port, host, () => console.log(`[XBTMC] WebPanel API listening on http://${host}:${port}`));

function shutdown() {
  server.close(() => { db.close(); process.exit(0); });
  setTimeout(() => process.exit(1), 10000).unref();
}
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
