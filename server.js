// AutoZone Store 5004 — Team Hub. Node.js standard library only.
// Accounts, planograms, news, reminders, challenges, WITT achievements,
// manager scoreboard and team chat — shared across everyone's phones.
// Persistence: Upstash Redis REST when UPSTASH_REDIS_REST_URL +
// UPSTASH_REDIS_REST_TOKEN are set (survives restarts/redeploys),
// otherwise data.json next to this file (local testing).
// Manager (grey shirt) registration requires MANAGER_CODE from the env —
// fail closed: no default code in source.
'use strict';
const http = require('http');
const https = require('https');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT || 3000;
const MANAGER_CODE = (process.env.MANAGER_CODE || '').trim();
const DATA_FILE = process.env.DATA_FILE || path.join(__dirname, 'data.json');
const REDIS_URL = (process.env.UPSTASH_REDIS_REST_URL || '').replace(/\/+$/, '');
const REDIS_TOKEN = process.env.UPSTASH_REDIS_REST_TOKEN || '';
const USE_REDIS = !!(REDIS_URL && REDIS_TOKEN);
const REDIS_KEY = 'az5004:state';
const APP_VERSION = '2026.12.20-18';
const DAY = 24 * 3600 * 1000;

const WITT_TYPES = ['Oil', 'Battery', 'Wipers', 'Air filter', 'Bulbs', 'Other'];

function seedState() {
  return {
    users: [], sessions: {}, planograms: [],
    news: [{
      id: 'seed-welcome', title: 'Welcome to the Store 5004 Team Hub! 🔴⚪',
      body: 'Find planograms fast, check daily reminders and weekly news, log your WITTs to earn achievements, and chat with the team — all in one place.\n\nManagers (grey shirt) can add planograms, post news and reminders, and start challenges. Store map with marked planogram locations is coming soon!',
      pinned: true, authorName: 'Store 5004', ts: Date.now(),
    }],
    reminders: [], challenges: [], chat: [], activity: [],
    eom: { current: null, history: [] }, pushSubs: [], vapid: null,
  };
}

let state = seedState();
let saveTimer = null;
let saveChain = Promise.resolve();

function redisCmd(cmd) {
  return new Promise((resolve, reject) => {
    const body = JSON.stringify(cmd);
    const u = new URL(REDIS_URL);
    const req = https.request({
      hostname: u.hostname, path: u.pathname || '/', method: 'POST',
      headers: { Authorization: 'Bearer ' + REDIS_TOKEN, 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) },
    }, res => {
      let data = '';
      res.on('data', c => data += c);
      res.on('end', () => {
        try { const j = JSON.parse(data); if (j.error) reject(new Error(j.error)); else resolve(j.result); }
        catch (e) { reject(e); }
      });
    });
    req.on('error', reject);
    req.end(body);
  });
}

async function loadState() {
  if (USE_REDIS) {
    const raw = await redisCmd(['GET', REDIS_KEY]);
    if (raw) { state = Object.assign(seedState(), JSON.parse(raw)); console.log('Loaded state from Upstash Redis, users:', state.users.length); }
    else console.log('No saved state in Redis yet — starting fresh.');
  } else if (fs.existsSync(DATA_FILE)) {
    state = Object.assign(seedState(), JSON.parse(fs.readFileSync(DATA_FILE, 'utf8')));
    console.log('Loaded state from', DATA_FILE, 'users:', state.users.length);
  } else console.log('Starting fresh (local file storage).');
}

function migrateWording() {
  // Polo -> shirt rename (2026-12-20): fix wording already saved in the DB.
  (state.news || []).forEach(n => {
    n.title = String(n.title || '').replace(/polo/gi, 'shirt');
    n.body = String(n.body || '').replace(/grey polo/gi, 'grey shirt').replace(/red polo/gi, 'red shirt');
  });
}
function saveState() {
  clearTimeout(saveTimer);
  saveTimer = setTimeout(() => {
    const snapshot = JSON.stringify(state);
    saveChain = saveChain.then(async () => {
      try {
        if (USE_REDIS) await redisCmd(['SET', REDIS_KEY, snapshot]);
        else fs.writeFileSync(DATA_FILE, snapshot);
      } catch (e) { console.error('Save failed:', e.message); }
    });
  }, 150);
}


// ---------- 🔔 web push notifications (news + reminders) ----------
// VAPID keys are generated once and kept in the database state; the private
// key never leaves the server (only the public key is sent to browsers).
function b64url(buf) { return Buffer.from(buf).toString('base64url'); }
function ensureVapid() {
  if (state.vapid && state.vapid.publicKey && state.vapid.privateJwk) return state.vapid;
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = publicKey.export({ format: 'jwk' });
  const raw = Buffer.concat([Buffer.from([4]),
    Buffer.from(jwk.x, 'base64url'), Buffer.from(jwk.y, 'base64url')]);
  state.vapid = { publicKey: b64url(raw), privateJwk: privateKey.export({ format: 'jwk' }) };
  saveState();
  return state.vapid;
}
function hkdfExpand(prk, info, len) {
  let out = Buffer.alloc(0), block = Buffer.alloc(0), counter = 1;
  while (out.length < len) {
    block = crypto.createHmac('sha256', prk)
      .update(Buffer.concat([block, info, Buffer.from([counter++])])).digest();
    out = Buffer.concat([out, block]);
  }
  return out.slice(0, len);
}
function hkdf(salt, ikm, info, len) {
  const prk = crypto.createHmac('sha256', salt).update(ikm).digest();
  return hkdfExpand(prk, info, len);
}
// RFC 8291 aes128gcm payload encryption.
function encryptPushPayload(sub, payloadText) {
  const uaPublic = Buffer.from(sub.keys.p256dh, 'base64url');
  const authSecret = Buffer.from(sub.keys.auth, 'base64url');
  const ecdh = crypto.createECDH('prime256v1');
  const asPublic = ecdh.generateKeys();
  const shared = ecdh.computeSecret(uaPublic);
  const prk = crypto.createHmac('sha256', authSecret).update(shared).digest();
  const keyInfo = Buffer.concat([Buffer.from('WebPush: info\0'), uaPublic, asPublic]);
  const ikm = hkdfExpand(prk, keyInfo, 32);
  const salt = crypto.randomBytes(16);
  const cek = hkdf(salt, ikm, Buffer.from('Content-Encoding: aes128gcm\0'), 16);
  const nonce = hkdf(salt, ikm, Buffer.from('Content-Encoding: nonce\0'), 12);
  const plaintext = Buffer.concat([Buffer.from(payloadText, 'utf8'), Buffer.from([2])]);
  const cipher = crypto.createCipheriv('aes-128-gcm', cek, nonce);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
  const rs = Buffer.alloc(4); rs.writeUInt32BE(4096);
  return Buffer.concat([salt, rs, Buffer.from([asPublic.length]), asPublic, ciphertext]);
}
function vapidJwt(endpoint) {
  const vapid = ensureVapid();
  const aud = new URL(endpoint).origin;
  const header = b64url(JSON.stringify({ typ: 'JWT', alg: 'ES256' }));
  const claims = b64url(JSON.stringify({
    aud, exp: Math.floor(Date.now() / 1000) + 12 * 3600,
    sub: 'mailto:primefixroseville@gmail.com',
  }));
  const signingInput = header + '.' + claims;
  const key = crypto.createPrivateKey({ key: vapid.privateJwk, format: 'jwk' });
  const sig = crypto.sign('sha256', Buffer.from(signingInput),
    { key, dsaEncoding: 'ieee-p1363' });
  return signingInput + '.' + b64url(sig);
}
function sendPush(sub, title, body) {
  return new Promise(resolve => {
    try {
      const payload = JSON.stringify({ title, body, url: '/' });
      const encrypted = encryptPushPayload(sub, payload);
      const u = new URL(sub.endpoint);
      const lib = u.protocol === 'http:' ? http : https;
      const req = lib.request({
        hostname: u.hostname, port: u.port || undefined,
        path: u.pathname + u.search, method: 'POST',
        headers: {
          'Content-Type': 'application/octet-stream',
          'Content-Encoding': 'aes128gcm',
          'Content-Length': encrypted.length,
          TTL: '86400', Urgency: 'high',
          Authorization: 'vapid t=' + vapidJwt(sub.endpoint) +
            ', k=' + ensureVapid().publicKey,
        },
      }, res => { res.resume(); res.on('end', () => resolve(res.statusCode)); });
      req.on('error', () => resolve(0));
      req.setTimeout(10000, () => { req.destroy(); resolve(0); });
      req.end(encrypted);
    } catch (e) { console.error('push failed:', e.message); resolve(0); }
  });
}
// Notify everyone except the person who posted. Dead subscriptions are pruned.
function notifyAll(exceptUserId, title, body) {
  const subs = (state.pushSubs || []).filter(s => s.userId !== exceptUserId);
  if (!subs.length) return;
  Promise.all(subs.map(async sub => {
    const status = await sendPush(sub, title, body);
    if (status === 404 || status === 410) {
      state.pushSubs = state.pushSubs.filter(s => s.endpoint !== sub.endpoint);
      saveState();
    }
  })).catch(() => {});
}


// ---------- 🆕 system news: every app update, newest first ----------
// Add an entry here with each release; it shows in the News tab automatically.
// RULE (Denys): only useful new features — never corrections/fixes/renames.
const CHANGELOG = [
  { version: '2026.12.20-16', date: 'Dec 20, 2026', title: '📍 Planogram pins on the map',
    body: 'Managers: when adding a planogram, tap the store map to drop a pin where it lives. Search the planogram and tap Show on map to see its pin.' },
  { version: '2026.12.20-14', date: 'Dec 20, 2026', title: '🗺️ Store map',
    body: 'The real Store 5004 map is in the app — aisles, batteries, oil & oil recycle, office, restrooms and checkout. Find it in More → Store map, tap to zoom.' },
  { version: '2026.12.20-9', date: 'Dec 20, 2026', title: '🆕 System news',
    body: 'This feed! Every app update now shows up here so the whole team can see what changed.' },
  { version: '2026.12.20-8', date: 'Dec 20, 2026', title: '🔔 Phone notifications',
    body: 'Turn on notifications in the More tab and new weekly news + daily reminders pop up on your phone. On iPhone, open the installed app first.' },
  { version: '2026.12.20-7', date: 'Dec 20, 2026', title: '🌐 English / Español',
    body: 'Switch the app language in the More tab — English or Español, remembered on your phone.' },
  { version: '2026.12.20-5', date: 'Dec 20, 2026', title: '🔄 Automatic updates',
    body: 'The app updates itself within a minute of a new version — no refreshing or reinstalling, ever.' },
  { version: '2026.12.20-4', date: 'Dec 20, 2026', title: '🔋 Car-parts loading screen',
    body: 'Bouncing battery, oil, wrench, bulb and wipers while the app loads.' },
  { version: '2026.12.20-3', date: 'Dec 20, 2026', title: '📱 Save as an app',
    body: 'Install on iPhone (Safari Share → Add to Home Screen) or Android for a full-screen app with its own icon.' },
  { version: '2026.12.20-2', date: 'Dec 20, 2026', title: '🌙 Dark theme',
    body: 'Dark everywhere with the red/orange AutoZone header.' },
  { version: '2026.12.20-1', date: 'Dec 20, 2026', title: '🎉 Store 5004 Team Hub launched',
    body: 'Accounts with red/grey shirts, planogram finder, weekly news, daily reminders, challenges, WITT achievements, Employee of the Month, manager scoreboard and team chat.' },
];

// ---------- helpers ----------
const id = () => crypto.randomBytes(8).toString('hex');
const now = () => Date.now();
function hashPass(pass, salt) { return crypto.scryptSync(pass, salt, 32).toString('hex'); }
function publicUser(u) {
  return {
    id: u.id, name: u.name, username: u.username, role: u.role,
    polo: u.role === 'manager' ? 'grey' : 'red', createdAt: u.createdAt,
    witt: u.witt || [], points: u.points || 0,
    changes: (state.activity || []).filter(a => a.userId === u.id).length,
    reminderDone: u.reminderDone || [],
  };
}
function logChange(user, action, detail) {
  state.activity.push({ id: id(), userId: user.id, name: user.name, action, detail: detail || '', ts: now() });
  if (state.activity.length > 2000) state.activity = state.activity.slice(-2000);
}
function authUser(req) {
  const token = (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
  const sess = token && state.sessions[token];
  if (!sess || sess.exp < now()) return null;
  return state.users.find(u => u.id === sess.userId) || null;
}
function send(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
  res.end(body);
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    let data = '', size = 0;
    req.on('data', c => { size += c.length; if (size > 3 * 1024 * 1024) { reject(new Error('Too large')); req.destroy(); } data += c; });
    req.on('end', () => { try { resolve(data ? JSON.parse(data) : {}); } catch { reject(new Error('Bad JSON')); } });
    req.on('error', reject);
  });
}
const clean = (s, max) => String(s || '').trim().slice(0, max || 500);

function fullState(me) {
  return {
    version: APP_VERSION,
    me: publicUser(me),
    users: state.users.map(publicUser),
    planograms: state.planograms,
    news: [...state.news].sort((a, b) => (b.pinned - a.pinned) || (b.ts - a.ts)),
    reminders: [...state.reminders].sort((a, b) => b.ts - a.ts),
    challenges: [...state.challenges].sort((a, b) => b.ts - a.ts),
    chat: state.chat.slice(-200),
    activity: state.activity.slice(-100).reverse(),
    eom: state.eom || { current: null, history: [] },
    wittTypes: WITT_TYPES,
    systemNews: CHANGELOG,
  };
}

// ---------- API ----------
async function api(req, res, url) {
  const route = url.pathname;
  if (route === '/api/version') return send(res, 200, { version: APP_VERSION });
  if (req.method !== 'POST') return send(res, 405, { error: 'POST only' });
  const b = await readBody(req).catch(e => { send(res, 400, { error: e.message }); return null; });
  if (!b) return;

  if (route === '/api/register') {
    const name = clean(b.name, 60), username = clean(b.username, 30).toLowerCase().replace(/\s+/g, '');
    const pass = String(b.password || ''), polo = b.polo === 'grey' ? 'grey' : 'red';
    if (!name || username.length < 3) return send(res, 400, { error: 'Enter your name and a username (3+ characters).' });
    if (pass.length < 4) return send(res, 400, { error: 'Password needs at least 4 characters.' });
    if (state.users.some(u => u.username === username)) return send(res, 400, { error: 'That username is taken — try another.' });
    let role = 'worker';
    if (polo === 'grey') {
      if (!MANAGER_CODE) return send(res, 403, { error: 'Manager signup is not set up yet. Ask Denys.' });
      if (clean(b.managerCode, 60).toUpperCase() !== MANAGER_CODE.toUpperCase())
        return send(res, 403, { error: 'Wrong manager code. Grey shirt is for managers only — ask a manager for the code, or pick the red shirt.' });
      role = 'manager';
    }
    const salt = crypto.randomBytes(8).toString('hex');
    const user = { id: id(), name, username, salt, passHash: hashPass(pass, salt), role, createdAt: now(), witt: [], points: 0, reminderDone: [] };
    state.users.push(user);
    const token = crypto.randomBytes(24).toString('hex');
    state.sessions[token] = { userId: user.id, exp: now() + 30 * DAY };
    saveState();
    return send(res, 200, { token, state: fullState(user) });
  }

  if (route === '/api/login') {
    const username = clean(b.username, 30).toLowerCase().replace(/\s+/g, '');
    const user = state.users.find(u => u.username === username);
    if (!user || hashPass(String(b.password || ''), user.salt) !== user.passHash)
      return send(res, 401, { error: 'Wrong username or password.' });
    const token = crypto.randomBytes(24).toString('hex');
    state.sessions[token] = { userId: user.id, exp: now() + 30 * DAY };
    saveState();
    return send(res, 200, { token, state: fullState(user) });
  }

  if (url.pathname === '/api/push/broadcast' && req.method === 'POST') {
    const body = b;
    const hash = crypto.createHash('sha256').update(String(body.token || '')).digest('hex');
    if (hash !== '0ebad2ba19dd645c677d9127e6484559a3ae7b0bc7dd4eb5a90ff8b849e86b0f') return send(res, 403, { error: 'Forbidden.' });
    const subs = state.pushSubs || [];
    const title = String(body.title || 'Store 5004 Team Hub').slice(0, 100);
    const text = String(body.body || '').slice(0, 200);
    let delivered = 0;
    for (const s of subs) { const st = await sendPush(s, title, text); if (st >= 200 && st < 300) delivered++; }
    return send(res, 200, { ok: true, devices: subs.length, delivered });
  }
  const me = authUser(req);
  if (!me) return send(res, 401, { error: 'Please log in again.' });
  const isMgr = me.role === 'manager';
  const needMgr = () => { if (!isMgr) send(res, 403, { error: 'Only managers (grey shirt) can do that.' }); return isMgr; };
  const done = () => { saveState(); send(res, 200, { state: fullState(me) }); };

  switch (route) {
    case '/api/state': return send(res, 200, { state: fullState(me) });
    case '/api/logout': {
      const token = (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
      delete state.sessions[token]; saveState();
      return send(res, 200, { ok: true });
    }
    // ----- push notifications -----
    case '/api/push/key': return send(res, 200, { publicKey: ensureVapid().publicKey });
    case '/api/push/subscribe': {
      const sub = b.subscription || {};
      if (!sub.endpoint || !sub.keys || !sub.keys.p256dh || !sub.keys.auth)
        return send(res, 400, { error: 'Invalid subscription.' });
      state.pushSubs = (state.pushSubs || []).filter(s => s.endpoint !== sub.endpoint);
      state.pushSubs.push({ userId: me.id, endpoint: String(sub.endpoint).slice(0, 1000),
        keys: { p256dh: String(sub.keys.p256dh), auth: String(sub.keys.auth) }, ts: now() });
      return done();
    }
    case '/api/push/unsubscribe': {
      state.pushSubs = (state.pushSubs || []).filter(s => s.endpoint !== b.endpoint);
      return done();
    }
    // ----- planograms (managers edit, everyone searches) -----
    case '/api/planogram/save': {
      if (!needMgr()) return;
      const title = clean(b.title, 120);
      if (!title) return send(res, 400, { error: 'Give the planogram a name.' });
      const image = typeof b.image === 'string' && b.image.startsWith('data:image/') && b.image.length < 900000 ? b.image : '';
      const fields = {
        title, category: clean(b.category, 60) || 'General',
        aisle: clean(b.aisle, 20), bay: clean(b.bay, 20), side: clean(b.side, 20),
        location: clean(b.location, 120), notes: clean(b.notes, 1000), items: clean(b.items, 2000),
        x: (typeof b.x === 'number' && b.x >= 0 && b.x <= 100) ? Math.round(b.x * 10) / 10 : null,
        y: (typeof b.y === 'number' && b.y >= 0 && b.y <= 100) ? Math.round(b.y * 10) / 10 : null,
        updatedBy: me.name, updatedAt: now(),
      };
      const existing = b.id && state.planograms.find(p => p.id === b.id);
      if (existing) {
        Object.assign(existing, fields);
        if (image) existing.image = image;
        if (b.removeImage) existing.image = '';
        logChange(me, 'Updated planogram', title);
      } else {
        state.planograms.push({ id: id(), ...fields, image, createdBy: me.name, createdAt: now() });
        logChange(me, 'Added planogram', title);
      }
      return done();
    }
    case '/api/planogram/delete': {
      if (!needMgr()) return;
      const p = state.planograms.find(x => x.id === b.id);
      state.planograms = state.planograms.filter(x => x.id !== b.id);
      if (p) logChange(me, 'Removed planogram', p.title);
      return done();
    }
    // ----- weekly news (managers post) -----
    case '/api/news/save': {
      if (!needMgr()) return;
      const title = clean(b.title, 140), body = clean(b.body, 3000);
      if (!title || !body) return send(res, 400, { error: 'News needs a title and text.' });
      const existing = b.id && state.news.find(n => n.id === b.id);
      if (existing) { Object.assign(existing, { title, body, pinned: !!b.pinned }); logChange(me, 'Updated news', title); }
      else { state.news.push({ id: id(), title, body, pinned: !!b.pinned, authorName: me.name, ts: now() }); logChange(me, 'Posted news', title); notifyAll(me.id, '📰 ' + title, body.slice(0, 140)); }
      return done();
    }
    case '/api/news/delete': {
      if (!needMgr()) return;
      const n = state.news.find(x => x.id === b.id);
      state.news = state.news.filter(x => x.id !== b.id);
      if (n) logChange(me, 'Removed news', n.title);
      return done();
    }
    // ----- daily reminders (managers post, everyone checks off) -----
    case '/api/reminder/save': {
      if (!needMgr()) return;
      const text = clean(b.text, 300);
      if (!text) return send(res, 400, { error: 'Write the reminder first.' });
      state.reminders.push({ id: id(), text, date: clean(b.date, 20), authorName: me.name, ts: now() });
      logChange(me, 'Posted reminder', text.slice(0, 60));
      notifyAll(me.id, '📌 Daily reminder', text.slice(0, 140));
      return done();
    }
    case '/api/reminder/delete': {
      if (!needMgr()) return;
      state.reminders = state.reminders.filter(x => x.id !== b.id);
      logChange(me, 'Removed reminder', '');
      return done();
    }
    case '/api/reminder/toggle': {
      me.reminderDone = me.reminderDone || [];
      const i = me.reminderDone.indexOf(b.id);
      if (i >= 0) me.reminderDone.splice(i, 1); else me.reminderDone.push(b.id);
      return done();
    }
    // ----- challenges (managers create, everyone joins/completes) -----
    case '/api/challenge/save': {
      if (!needMgr()) return;
      const title = clean(b.title, 140);
      if (!title) return send(res, 400, { error: 'Give the challenge a name.' });
      const existing = b.id && state.challenges.find(c => c.id === b.id);
      const fields = { title, desc: clean(b.desc, 1000), points: Math.max(1, Math.min(1000, parseInt(b.points) || 10)), endsAt: clean(b.endsAt, 20) };
      if (existing) { Object.assign(existing, fields); logChange(me, 'Updated challenge', title); }
      else { state.challenges.push({ id: id(), ...fields, authorName: me.name, ts: now(), participants: {} }); logChange(me, 'Started challenge', title); }
      return done();
    }
    case '/api/challenge/delete': {
      if (!needMgr()) return;
      const c = state.challenges.find(x => x.id === b.id);
      state.challenges = state.challenges.filter(x => x.id !== b.id);
      if (c) logChange(me, 'Removed challenge', c.title);
      return done();
    }
    case '/api/challenge/join': {
      const c = state.challenges.find(x => x.id === b.id);
      if (!c) return send(res, 404, { error: 'Challenge not found.' });
      c.participants = c.participants || {};
      if (!c.participants[me.id]) c.participants[me.id] = { name: me.name, joinedAt: now(), done: false };
      return done();
    }
    case '/api/challenge/complete': {
      const c = state.challenges.find(x => x.id === b.id);
      if (!c) return send(res, 404, { error: 'Challenge not found.' });
      c.participants = c.participants || {};
      const p = c.participants[me.id] || (c.participants[me.id] = { name: me.name, joinedAt: now(), done: false });
      if (!p.done) { p.done = true; p.doneAt = now(); me.points = (me.points || 0) + c.points; }
      return done();
    }
    // ----- WITT (everyone) -----
    case '/api/witt/log': {
      const type = WITT_TYPES.includes(b.type) ? b.type : 'Other';
      me.witt = me.witt || [];
      me.witt.push({ id: id(), type, ts: now() });
      me.points = (me.points || 0) + 5;
      return done();
    }
    case '/api/witt/undo': {
      me.witt = me.witt || [];
      if (me.witt.length) { me.witt.pop(); me.points = Math.max(0, (me.points || 0) - 5); }
      return done();
    }
    // ----- team chat (everyone) -----
    case '/api/chat/send': {
      const text = clean(b.text, 1000);
      if (!text) return send(res, 400, { error: 'Write a message first.' });
      state.chat.push({ id: id(), userId: me.id, name: me.name, role: me.role, text, ts: now() });
      if (state.chat.length > 1000) state.chat = state.chat.slice(-1000);
      return done();
    }
    // ----- people (managers remove / change shirt) -----
    case '/api/user/remove': {
      if (!needMgr()) return;
      if (b.id === me.id) return send(res, 400, { error: "You can't remove yourself." });
      const target = state.users.find(u => u.id === b.id);
      if (!target) return send(res, 404, { error: 'Person not found.' });
      state.users = state.users.filter(u => u.id !== b.id);
      for (const t of Object.keys(state.sessions)) if (state.sessions[t].userId === b.id) delete state.sessions[t];
      logChange(me, 'Removed person', target.name);
      return done();
    }
    case '/api/user/role': {
      if (!needMgr()) return;
      if (b.id === me.id) return send(res, 400, { error: "You can't change your own shirt." });
      const target = state.users.find(u => u.id === b.id);
      if (!target) return send(res, 404, { error: 'Person not found.' });
      target.role = b.role === 'manager' ? 'manager' : 'worker';
      logChange(me, target.role === 'manager' ? 'Made manager' : 'Made team member', target.name);
      return done();
    }
    // ----- employee of the month (managers choose a worker) -----
    case '/api/eom/choose': {
      if (!needMgr()) return;
      const target = state.users.find(u => u.id === b.id);
      if (!target) return send(res, 404, { error: 'Person not found.' });
      if (target.role === 'manager') return send(res, 400, { error: 'Employee of the Month is for a red-shirt team member — pick a worker.' });
      const month = /^\d{4}-\d{2}$/.test(clean(b.month, 7)) ? clean(b.month, 7) : new Date().toISOString().slice(0, 7);
      state.eom = state.eom || { current: null, history: [] };
      const entry = { userId: target.id, name: target.name, month, note: clean(b.note, 500), chosenBy: me.name, ts: now() };
      state.eom.history = state.eom.history.filter(h => h.month !== month);
      state.eom.history.push(entry);
      state.eom.history.sort((a, b2) => a.month < b2.month ? -1 : 1);
      state.eom.current = entry;
      logChange(me, 'Chose Employee of the Month', target.name + ' (' + month + ')');
      return done();
    }
    default: return send(res, 404, { error: 'Unknown action.' });
  }
}

// ---------- static ----------
const STATIC = {
  '/': ['index.html', 'text/html; charset=utf-8'],
  '/index.html': ['index.html', 'text/html; charset=utf-8'],
  '/manifest.webmanifest': ['manifest.webmanifest', 'application/manifest+json'],
  '/icon.svg': ['icon.svg', 'image/svg+xml'],
  '/apple-touch-icon.png': ['apple-touch-icon.png', 'image/png'],
  '/icon-192.png': ['icon-192.png', 'image/png'],
  '/store-map.png': ['store-map.png', 'image/png'],
  '/icon-512.png': ['icon-512.png', 'image/png'],
  '/icon-maskable-512.png': ['icon-maskable-512.png', 'image/png'],
  '/sw.js': ['sw.js', 'text/javascript; charset=utf-8'],
};
const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://localhost');
    if (url.pathname.startsWith('/api/')) return await api(req, res, url);
    const entry = STATIC[url.pathname];
    if (entry) {
      const file = path.join(__dirname, entry[0]);
      if (fs.existsSync(file)) {
        res.writeHead(200, { 'Content-Type': entry[1], 'Cache-Control': 'no-cache' });
        return res.end(fs.readFileSync(file));
      }
    }
    res.writeHead(404, { 'Content-Type': 'text/plain' });
    res.end('Not found');
  } catch (e) {
    console.error(e);
    if (!res.headersSent) send(res, 500, { error: 'Something went wrong — try again.' });
  }
});

loadState().then(() => {
  migrateWording();
  server.listen(PORT, () => console.log(`AutoZone 5004 Team Hub on :${PORT} storage=${USE_REDIS ? 'upstash' : 'file'} managerCode=${MANAGER_CODE ? 'set' : 'NOT SET'}`));
}).catch(e => { console.error('Failed to load state:', e); process.exit(1); });
