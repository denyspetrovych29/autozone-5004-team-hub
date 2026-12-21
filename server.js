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
const APP_VERSION = '2026.12.20-7';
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
    eom: { current: null, history: [] },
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
    // ----- planograms (managers edit, everyone searches) -----
    case '/api/planogram/save': {
      if (!needMgr()) return;
      const title = clean(b.title, 120);
      if (!title) return send(res, 400, { error: 'Give the planogram a name.' });
      const image = typeof b.image === 'string' && b.image.startsWith('data:image/') && b.image.length < 900000 ? b.image : '';
      const fields = {
        title, category: clean(b.category, 60) || 'General',
        aisle: clean(b.aisle, 20), bay: clean(b.bay, 20), side: clean(b.side, 20),
        location: clean(b.location, 120), notes: clean(b.notes, 1000),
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
      else { state.news.push({ id: id(), title, body, pinned: !!b.pinned, authorName: me.name, ts: now() }); logChange(me, 'Posted news', title); }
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
