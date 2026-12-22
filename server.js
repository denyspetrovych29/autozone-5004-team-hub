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
const APP_VERSION = '2026.12.21-15';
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
function notifOn(userId) {
  const u = state.users.find(x => x.id === userId);
  return !u || u.notif !== false;
}
function notifyUser(userId, title, body) {
  if (!notifOn(userId)) return;
  const subs = (state.pushSubs || []).filter(s => s.userId === userId);
  subs.forEach(async sub => {
    const status = await sendPush(sub, title, body).catch(() => 0);
    if (status === 404 || status === 410) {
      state.pushSubs = state.pushSubs.filter(s => s.endpoint !== sub.endpoint);
      saveState();
    }
  });
}
function notifyAll(exceptUserId, title, body) {
  const subs = (state.pushSubs || []).filter(s => s.userId !== exceptUserId && notifOn(s.userId));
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
  { version: '2026.12.21-15', date: 'Dec 21, 2026', title: '🔔 Notifications for chats too',
    body: 'Notifications are on for everyone by default — news, reminders, Team 5004 group and private messages. Turn them off or back on in More → Notifications. First time, tap Turn on there so your phone allows pop-ups.' },
  { version: '2026.12.21-14', date: 'Dec 21, 2026', title: '💬 Unread chat dots',
    body: 'Chats with new messages now show a red dot, and the Chat tab shows how many chats have something new. Aaron can also send a private reminder to several people at once from the Chats list.' },
  { version: '2026.12.21-12', date: 'Dec 21, 2026', title: '💬 Chats like Instagram',
    body: 'The Chat tab is now a list of chats: Team 5004 group (everyone is in automatically) plus a private chat with each person. Tap a name to open your thread.' },
  { version: '2026.12.21-7', date: 'Dec 21, 2026', title: '🗂️ 82 more planograms added',
    body: 'The rest of the store planograms (PLUGWIRE to WWA24TCJ) are now in the app — 232 total. Search by POG ID, description or location code.' },
  { version: '2026.12.21-6', date: 'Dec 21, 2026', title: '📍 Multiple pins & aisles per planogram',
    body: 'A planogram can now have several pins on the map, each with its own aisle. In Adjust settings, tap the map to add pins and set the aisle for each one.' },
  { version: '2026.12.21-3', date: 'Dec 21, 2026', title: '🗺️ New store map with aisle numbers',
    body: 'The store map now matches the real store plan with aisles 1-13 numbered. Pins were reset — managers, drop fresh pins in Adjust settings.' },
  { version: '2026.12.21-1', date: 'Dec 21, 2026', title: '🗂️ All 150 planograms added',
    body: 'Every store planogram is now in the app by POG ID with its description and location code. Search by POG, description or location — managers drop the map pins in Adjust settings.' },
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


// Planograms seeded from store 5004 POG list (Dec 21, 2026): [POG ID, description, location]
const SEED_POGS = [["ACACCBR", "AC ACCESSORIES BKRM", ""], ["ACCOND", "A/C CONDENSER", "BW27T"], ["ADH08SAD", "8FT SEAL AND ADH JB SG", "G04B01"], ["AFR05RAE", "FY24 NO FS", "AR01"], ["AIRCOND", "AIR CONDITIONING", "BH02A01"], ["AIRFLT1", "FRAM & STP AIR FILTER", ""], ["AIRMANT", "AIR MANIFOLDS/SMOG PUMPS", ""], ["ALIGNMNT", "ALIGNMNT SHIM CAMBER KIT", "BH02A07T"], ["ALTRNTR", "ALTERNATOR FOG -COMBINED", "HP06B01"], ["ARF08SAC", "8FT AIR FRESHENERS", "G04A01"], ["BAC08WAE", "8FT BATTERY ACCESSORIES", "SFWS01"], ["BACKROOM", "ADDITIONAL INVENTORY", ""], ["BAT05004", "BATTERY20FT", "BAT01"], ["BATTACID", "BATTERY ACID", ""], ["BATTERY", "BATTERIES", ""], ["BEARSEAL", "BEARINGS / SEALS", "BH01B01"], ["BELTS", "BELTS", "HP06A01"], ["BKRMADHV", "ULTRA GREY CARTIRIDG", ""], ["BKRMBAGF", "BAG FEE", ""], ["BKRMBKLN", "BKRM BRAKLINE", ""], ["BKRMCHOC", "FY27 P4 COC BACKROOM", "PP01A01T"], ["BKRMLAWN", "SEASONAL LAWN GARDEN", ""], ["BKSSHADE", "BACKROOM SUNSHADES", ""], ["BOOSTERS", "BRAKE BOOSTERS", "HW12T"], ["BRAKHDWE", "BRAKE HARDWARE", "HP02B05T"], ["BRAKHOSE", "BRAKE HOSES", "HP02B06T"], ["BRAKPADS", "BRAKE PADS", "HP02A02"], ["BRAKSHOE", "BRAKE SHOES", "HP05A01T"], ["BRH16HIS", "BKRM LIGHTNG 16FT SAT", ""], ["BTENSION", "BELT TENSIONER", "HP06A01T"], ["BUG24RAD", "BUGWASH", "G02B01T"], ["CABFRESH", "CABIN AIRFRESHNER", ""], ["CALIPERS", "BRAKE CALIPERS", "HP03A01T"], ["CAR04SAC", "4 VEHICLE CARCOVERS SG", "G04A05"], ["CARDSAZ", "MERCH CD REWD GIFTCARDS", ""], ["CHM16WBC", "16 FT CHEMICALS W", "SFWP01"], ["CKOUIMYA", "YES IMPLSE NO GUM TOPPER", ""], ["CKOUTCHK", "FY27P5 CKOUT CHALLENGE", ""], ["CKTDCCAR", "HOLIDAY CARS", ""], ["CLA20TAM", "20FT CUSTOM ACCS TG", "G03B02"], ["CLOIL", "CLEARANCE OIL", ""], ["CLUTCHAC", "CABLES/FLYWHEELS/GEARS", "BH02A03T"], ["CLUTCHES", "CLUTCHES", "BH02A03"], ["COILS", "IGNITION COILS", "HP01B03T"], ["COLLISION", "COLLISION PARTS", ""], ["CROSMR12", "PRESTONE RAD STOPLK", "AR00U"], ["CROSS04R", "RAINX CROSS MERHCANDISER", "G02B01"], ["CROSS11M", "DOOR REMOVER WSHR NOZZLE", "G05A05"], ["CROSSDAI", "FD 3 TIER BASKET", "CKFD02"], ["CROSSM05", "DASH DUST", "G01A02"], ["CROSSM06", "TOOLS", "G05B04"], ["CROSSM08", "GG NEVER SLIP", "G01B03"], ["CROSSM09", "BATT ACC LADDER RACK UPD", "G01B04"], ["CROSSM10", "WRENCH CLN TOOL UPD", "BAT03U"], ["CROSSM20", "CLAY BAR FEBREZE CM20", "G03A03"], ["CROSSM24", "GLOVE TOOL", "G01B02"], ["CROSSM7T", "TOOLS AND GLOVES", "G01B04"], ["CROSSN03", "BLK NITRILE - GORIL GLV", "SFWP04"], ["CROSSN15", "CM15 FUNNELS", "OR00U"], ["CROSSN22", "HEADLIGHT ASSORTMNT CM22", "G02A01"], ["CROSSO16", "SIPHON PUMP OIL SPOUT", "SFWS07"], ["CVSHAFTS", "CV SHAFTS", "BW33"], ["DEG04WAC", "4 FT DEGR-OIL DRY WALL", "SFWS08"], ["DIESEL", "DIESEL PRODUCTS", ""], ["DISTRIB", "DISTRIBUTORS", ""], ["DRAGLINK", "DRAG LINKS", ""], ["DRUMS", "DRUMS / ROTORS", "HP02B06"], ["ELF08SAC", "8FT ELECTRICAL SG W-SFEC", "G02A05"], ["ENGMG24", "ENGINE MGMT-24\" PRODUCT", "BW18"], ["ENGMGMT", "ENGINE MANAGEMENT", "HP01A04"], ["ENGPARTS", "ENGINE PARTS", "HP01B05"], ["EXH08SAC", "8 FT EXHAUST ACCESSORIES", "G06B05"], ["EXHST24", "EXHAUST - 24IN FIXTURE", ""], ["EXHSTMAN", "EXHAUST MANIFOLDS", ""], ["FANASSY", "RADIATOR FAN ASSEMBLY", "BW22"], ["FANCLUCH", "FAN CLUTCHES", "BH01A10"], ["FANLRGBX", "FAN ASSEMBLY LARGE BOX", "BH02B06"], ["FAS04TWG", "4FT FASTENERS TG W- WING", "G05A01"], ["FDAIRFRB", "AIRFRESH FLOOR DISPLAY", "FD350"], ["FDBATLGM", "L-G- MARINE BATT TOWER", "BRFD01"], ["FDCOKE", "COKE BOX", "FD510"], ["FDCREEAB", "CREEPER FDISP TALL SIGN", "FD340"], ["FDDRNPAA", "DRAIN PAN FLRDISPLY RAK", "FD320"], ["FDHATRAK", "FD HAT RACK", "FD520"], ["FDJACKAD", "FD JACK LARGE DISPLAY", "FD330"], ["FDOILDRK", "FD OILDRY ICEMELT", "FD530"], ["FDRAMPD", "4FT HD LIFT FLR DISPLAY", "FD310"], ["FDSPCOLB", "SPECOIL 5 GAL DISPLAY", "FD360"], ["FDWINDOW", "SEASONAL WINDOW PRODUCTS", "FD540"], ["FILTAIR", "AIR FILTERS -SALES FLOOR", "SFWP06"], ["FILTOIL", "OIL FILTER - SALES FLOOR", "SFWP16"], ["FUELFILT", "FUEL FILTERS", "HP06A05"], ["FUELINJ", "FUEL INJECTORS", ""], ["FUELNECK", "FILLER NECKS", ""], ["FUELPUMP", "FUEL PUMPS & STRAINERS", "HW09"], ["FUNNELRG", "FUNNEL RING CHEM", "SFWP01"], ["GASCAPS", "GAS CAPS", ""], ["GASKETS", "GASKETS", "HW03"], ["GASKMISC", "MISCELLANEOUS GASKET", ""], ["GEN04TAI", "4FT SUREBILT TOOLS TG", "G01B06"], ["GIVEAWAY", "GIVE AWAY FOG", ""], ["HEATING", "HEATING", "BH01B06"], ["HELPBKRM", "HELP ITEMS BACKROOM STK", "BH02A04"], ["HELPHANG", "HELP BKRM HANG ITEMS", ""], ["HLP12SAB", "12FT HELP SG", "G04B04"], ["HND04WAC", "4 FT HAND CLEANER WALL", "SFWP05"], ["HOSES", "RADIATOR HOSES", "HP02B01"], ["HPE02BKL", "2 BRAKE LINE ENDCAP", "HPEC04A"], ["HPE02HAE", "2FT TEST EQUIPMENT HPEC", "HPEC01A"], ["HPE2KEYA", "2FT HPEC KEY FOBS", "HPEC02A"], ["HPEC02TC", "2FT HPEC POWER TOOL", "HPEC03A"], ["HUBBRNG", "HUB BEARINGS", "BH01B03"], ["IGNITION", "IGNITION", "HP01A06"], ["IMPULSWE", "IMPULSE ZONE", "FD105"], ["INT04SAB", "4FT INTERIOR ORG SG", "G04A06"], ["INTHOSE", "FRESH AIR INTAKE HOSE", "HP02A01T"], ["INTMANF", "INTAKE MANIFOLDS", "BW18T"], ["LIC04TAC", "4FT LICENSE TG", "G03B01"], ["LIT16SAC", "16FT HEADLIGHTS SG", "G02A01"], ["LOANHPAA", "LOAN A TOOL", ""], ["LOCKWORK", "TRUNK, DOOR & IGN LOCKS", "HP01B06T"], ["MASTRCYL", "MASTER CYLINDERS", "HP05A03T"], ["MIR04TAA", "4FT MIRRORS TG", "G05B02"], ["MIRGLASS", "MIRROR REPLACE GLASS", ""], ["MISC", "MISC BACKROOM SF ITEMS", ""], ["MISCHOSE", "MOLDED HEATER HOSE", "HP02B03"], ["MMOUNTS", "MOTOR MOUNTS", "HP04B07T"], ["MTYBKRM", "BACKROOM MIGHTY LIFTS", ""], ["MURF111V", "FY27P2 WINT 3FT MOD_110", "FD110"], ["MURF120T", "FY27 CELL MURF120", "FD120"], ["MURF1305", "FY27P2 CHEM - VOC1_130", "FD130"], ["MURF4120", "FY27P2 DIESEL - COLD_410", "FD410"], ["MURF426A", "FY27P2 TURTLE WAX_420", "FD420"], ["NABATTBR", "NON AUTO BATTERY BKRM", ""], ["NOPBATT", "NOP BATT BACKROOM", ""], ["O2SENSR", "OXYGEN SENSORS", "HP01B04T"], ["OCH04WAF", "4FT OIL CHANGE ACCES W", "SFWP15"], ["OCHGMISC", "OIL CHANGE MIS", ""], ["OIL25CAD", "25FT OIL RACK", "OR01"], ["OILCAPS", "OIL FILLER CAPS", "BH02A07"], ["OILPANS", "ENGINE OIL PANS", ""], ["OVERSTCK", "PLANOGRAM FOR THE OVERSTOCK", ""], ["PARNC2AG", "8 POD 2 BATTFLASH ADA", "PP02A01"], ["PARNC3KB", "8FT POD 3 TOOL CLAMP", "PP03A01"], ["PARNP4AD", "8FT POD 4 GLOVES", "PP04A01"], ["PER16SAF", "16FT PERFORMANCE ACC SG", "G06B01"], ["PERFCLAB", "PERFORM COOLING BKRM", "BH02A06T"], ["PLGWRBKR", "PLUGWIRE BACKROOM", ""], ["PLMHOSNS", "COMM HOSES", ""], ["PLUGS", "SPARK PLUGS", "HP01B04"]];
function seedPlanograms() {
  if (state.seededPogs20261221) return;
  const existing = new Set(state.planograms.map(p => p.title.toUpperCase()));
  let added = 0;
  for (const [pog, desc, loc] of SEED_POGS) {
    if (existing.has(pog)) continue;
    state.planograms.push({ id: id(), title: pog, category: 'General', aisle: '', bay: '',
      side: '', location: loc, notes: desc, items: '', x: null, y: null, image: '',
      createdBy: 'Store 5004', createdAt: now(), updatedBy: 'Store 5004', updatedAt: now() });
    added++;
  }
  state.seededPogs20261221 = true;
  if (added) { console.log('Seeded', added, 'planograms'); saveState(); }
}


// Planograms pages 11-16 (Dec 21, 2026): [POG ID, description, location]
const SEED_POGS_2 = [["PLUGWIRE", "SPARK PLUG WIRES", "DWP01"], ["POD1CLBR", "8FT CHECKOUT NPPD SCO", "PP01A01"], ["PSF04RAA", "4FT SF 2N1 RACK", "G05A02"], ["PSTEER", "POWER STEERING", "BH01A08"], ["PTA20TAM", "20FT PAINT TG LKD CA", "G05A02"], ["RACKPIN", "RACK AND PINION", ""], ["RAD04SAB", "4 FT RAD ACCES SHORT GON", "G04B03"], ["RADCAPS", "RADIATOR CAPS", ""], ["RADIATOR", "RADIATORS", "BH02B01"], ["REARAXLE", "REAR AXLES", ""], ["RECALL", "RECALL", ""], ["REDZONE", "REDZONE DISPLAY", "FD100"], ["RELAYCON", "RELAYS AND PIGTAILS", "HP02A01"], ["SEC04TBA", "4FT SECURITY TG", "G05B01"], ["SFEC01PP", "EC01_MOBIL1_W", "SFE01"], ["SFEC02XF", "EC02 WORKLGHT W", "SFE02"], ["SFEC03FC", "EC03_P5_CKOUT_CHAL_S", "SFE03"], ["SFEC0401", "EC04 ELECTRICAL S", "SFE04"], ["SFEC05RR", "EC05 VALVOLINE W", "SFE05"], ["SFEC06AE", "EC06 WASH ACC W", "SFE06"], ["SFEC07IC", "EC07ICE MELT S", "SFE07"], ["SFEC08BH", "EC08BUGWASH_S", "SFE08"], ["SFEC09BU", "EC09_BUCKETS W", "SFE09"], ["SFEC10RW", "EC10 TARPS W", "SFE10"], ["SFEC11P3", "EC11 SPORT BATT", "SFE11"], ["SFEC12HC", "EC12HNDCLEAN SHOPTOWEL_S", "SFE12"], ["SFG24TAA", "24 SEAT MATS SWC TG WS", "G01A01"], ["SHOCK48", "SHOCKS - 48IN FIXTURE", "BW27"], ["SHOCKS", "SHOCKS & STRUTS", "BW10"], ["SPE12WAA", "12FT SPECIALTY OIL WALL", "SFWS05"], ["SPT08TAG", "8FT SPECTL-DURALST TG", "G01B04"], ["STARTERS", "STARTERS FOG - COMBINED", "BH01A04"], ["STE08WAF", "8 FT STEREO W", "SFWS03"], ["SUSPENSN", "SUSPENSION", "BW23"], ["SUSPLGBX", "CONTROL ARM -COIL SPRING", "HW13"], ["SWITCHES", "SWITCHES", "HP01A03"], ["THRTLBDY", "THROTTLE BODY", "BH01A01"], ["TOL12TAD", "12FT DURALAST TOOLS TG", "G01B01"], ["TOW16TBB", "16FT TOWING TG", "G05B03"], ["TPMS", "TPMS SENSORS", ""], ["TRANSFIL", "TRANSMISSION FILTERS", "BH01A03"], ["TRANSKIT", "TRANSMISSION REBUILD KIT", ""], ["TRJ20SAB", "20FT TIRE REPAIR SG", "G06A02"], ["TSTAT", "THERMOSTATS", "BH01A01T"], ["TURBODSL", "TURBOS AND DIESEL PRODUC", ""], ["UJOINTS", "U-JOINTS", "BH02A06"], ["USEDBATT", "BKRM USED BATTERIES", ""], ["WATRPUMP", "WATER PUMPS", "HP05B01T"], ["WFS08SAE", "8FT WINDOW FILM SG", "G02B05"], ["WHC08SAB", "8FT WHEEL COVERS SG", "G04A03"], ["WHEELHDW", "WHEEL HARDWARE", "HP01B06"], ["WHL04SAA", "4FT WHEEL LUG SHORT", "G06A01"], ["WINLIFT", "WINDOW LIFT MOTOR & REGU", "BW16"], ["WIPERS", "WIPER BLADES & REFILLS", "G02B01"], ["WIPMTR", "WIPER MOTOR & WASHERS", "BH01A10T"], ["WIPWNTER", "WIPERS BKRM PLANOGRAM", ""], ["WNG01ASG", "W01A SUNGLASS FY23", "SFE01A"], ["WNG01BKC", "KEYCHAIN WING_FY25", "SFE01B"], ["WNG02AWT", "W02A WRKLGT", "SFE02A"], ["WNG02BWT", "W02B WRKLGT", "SFE02B"], ["WNG03AVA", "W03A VALVE CAP", "SFE03A"], ["WNG03BAC", "W03B CATACLEAN", "SFE03B"], ["WNG04AET", "W04A PRIMARY WIRE", "SFE04A"], ["WNG04BET", "W04B WIRE TIES FY23", "SFE04B"], ["WNG05AMC", "W05A MECHANIX", "SFE05A"], ["WNG05BEC", "WING05B ELECTROPLATE", "SFE05B"], ["WNG06AN0", "W06A WASH NOZZLES", "SFE06A"], ["WNG06BF2", "W06B FUEL FILT DURA", "SFE06B"], ["WNG07ASB", "W07A SUREBILT TAPE", "SFE07A"], ["WNG07BRP", "WNG07B_ROYAL PURPLE", "SFE07B"], ["WNG08AFB", "W08A FEBREEZE", "SFE08A"], ["WNG08BRI", "W08B RISLONE", "SFE08B"], ["WNG09AHH", "W09A FASTENER", "SFE09A"], ["WNG09BGB", "W09B GERBER", "SFE09B"], ["WNG10AGS", "WNG10A_GLASS WING", "SFE10A"], ["WNG10BCC", "W10B_CRC", "SFE10B"], ["WNG11AW0", "W11A LUG WRENCH", "SFE11A"], ["WNG11BPL", "W11B LETTER WING", "SFE11B"], ["WNG12AVL", "W12A_VALVOLINE", "SFE12A"], ["WNG12BEE", "W12B CRC ELECTRIC VOC", "SFE12B"], ["WSH04WAK", "4FT W WASHER CA", "SFWS09"], ["WWA24TCJ", "24 WASH AND WAX TG", "G03A01"]];
function seedPlanograms2() {
  if (state.seededPogs2_20261221) return;
  const existing = new Set(state.planograms.map(p => p.title.toUpperCase()));
  let added = 0;
  for (const [pog, desc, loc] of SEED_POGS_2) {
    if (existing.has(pog)) continue;  // skip duplicates already in the app
    state.planograms.push({ id: id(), title: pog, category: 'General', aisle: '', bay: '',
      side: '', location: loc, notes: desc, items: '', pins: [], x: null, y: null, image: '',
      createdBy: 'Store 5004', createdAt: now(), updatedBy: 'Store 5004', updatedAt: now() });
    added++;
  }
  state.seededPogs2_20261221 = true;
  if (added) { console.log('Seeded', added, 'more planograms'); }
  saveState();
}


// Pins derived from location codes on the detailed store plan (Dec 21, 2026)
const PROPOSED_PINS = [["ADH08SAD", 29.81, 25.45, "5"], ["AIRCOND", 87.62, 69.23, "11"], ["ALIGNMNT", 87.62, 42.83, "11"], ["ALTRNTR", 52.72, 27.41, "7"], ["ARF08SAC", 28.69, 25.45, "4"], ["BEARSEAL", 85.0, 68.68, "11"], ["BELTS", 52.72, 29.2, "6"], ["BRAKHDWE", 64.51, 60.27, "3"], ["BRAKHOSE", 67.46, 60.27, "3"], ["BRAKPADS", 55.67, 62.05, "2"], ["BRAKSHOE", 52.72, 37.41, "5"], ["BTENSION", 52.72, 29.2, "6"], ["BUG24RAD", 19.31, 22.32, "3"], ["CALIPERS", 52.72, 53.84, "3"], ["CAR04SAC", 28.69, 44.2, "4"], ["CLA20TAM", 24.56, 38.84, "4"], ["CLUTCHAC", 87.62, 60.43, "11"], ["CLUTCHES", 87.62, 60.43, "11"], ["COILS", 58.62, 68.48, "2"], ["CROSS04R", 19.31, 22.32, "3"], ["CROSS11M", 33.94, 41.18, "5"], ["CROSSM05", 12.94, 26.79, "1"], ["CROSSM06", 35.06, 36.5, "6"], ["CROSSM08", 14.06, 31.25, "2"], ["CROSSM09", 14.06, 35.71, "2"], ["CROSSM20", 23.44, 33.48, "3"], ["CROSSM24", 14.06, 26.79, "2"], ["CROSSM7T", 14.06, 35.71, "2"], ["CROSSN22", 18.19, 22.32, "2"], ["DRUMS", 67.46, 60.27, "3"], ["ELF08SAC", 18.19, 42.41, "2"], ["ENGMGMT", 61.56, 70.27, "1"], ["ENGPARTS", 64.51, 68.48, "2"], ["EXH08SAC", 40.31, 42.41, "7"], ["FANCLUCH", 83.88, 43.37, "10"], ["FANLRGBX", 90.38, 47.23, "12"], ["FAS04TWG", 33.94, 22.43, "5"], ["FUELFILT", 64.51, 29.2, "6"], ["GEN04TAI", 14.06, 44.64, "2"], ["HEATING", 85.0, 54.62, "11"], ["HELPBKRM", 87.62, 56.03, "11"], ["HLP12SAB", 29.81, 44.2, "5"], ["HOSES", 52.72, 60.27, "3"], ["HUBBRNG", 85.0, 63.06, "11"], ["IGNITION", 67.46, 70.27, "1"], ["INT04SAB", 28.69, 49.55, "4"], ["INTHOSE", 52.72, 62.05, "2"], ["LIC04TAC", 24.56, 22.77, "4"], ["LIT16SAC", 18.19, 29.02, "2"], ["LOCKWORK", 67.46, 68.48, "2"], ["MASTRCYL", 58.62, 37.41, "5"], ["MIR04TAA", 35.06, 27.12, "6"], ["MISCHOSE", 58.62, 60.27, "3"], ["MMOUNTS", 70.4, 43.84, "5"], ["O2SENSR", 61.56, 68.48, "2"], ["OILCAPS", 87.62, 42.83, "11"], ["PER16SAF", 40.31, 29.02, "7"], ["PERFCLAB", 87.62, 47.23, "11"], ["PLUGS", 61.56, 68.48, "2"], ["PSF04RAA", 33.94, 27.12, "5"], ["PSTEER", 83.88, 49.0, "10"], ["PTA20TAM", 33.94, 36.5, "5"], ["RAD04SAB", 29.81, 33.48, "5"], ["RADIATOR", 90.38, 69.23, "12"], ["RELAYCON", 52.72, 62.05, "2"], ["SEC04TBA", 35.06, 22.43, "6"], ["SFG24TAA", 12.94, 22.32, "1"], ["SPT08TAG", 14.06, 37.95, "2"], ["STARTERS", 83.88, 60.25, "10"], ["SWITCHES", 58.62, 70.27, "1"], ["THRTLBDY", 83.88, 68.68, "10"], ["TOL12TAD", 14.06, 26.79, "2"], ["TOW16TBB", 35.06, 38.84, "6"], ["TRANSFIL", 83.88, 63.06, "10"], ["TRJ20SAB", 39.19, 35.71, "6"], ["TSTAT", 83.88, 68.68, "10"], ["UJOINTS", 87.62, 47.23, "11"], ["WATRPUMP", 52.72, 35.62, "6"], ["WFS08SAE", 19.31, 42.41, "3"], ["WHC08SAB", 28.69, 36.16, "4"], ["WHEELHDW", 67.46, 68.48, "2"], ["WHL04SAA", 39.19, 22.32, "6"], ["WIPERS", 19.31, 22.32, "3"], ["WIPMTR", 83.88, 43.37, "10"], ["WWA24TCJ", 23.44, 22.77, "3"]];  // [POG ID, x%, y%, aisle]
function applyProposedPins() {
  return;  // Dec 21: proposed pins were wrong, removed below
  if (state.pinsFromPlan20261221) return;
  const byTitle = {};
  state.planograms.forEach(p => { byTitle[p.title.toUpperCase()] = p; });
  let added = 0;
  for (const [pog, x, y, aisle] of PROPOSED_PINS) {
    const p = byTitle[pog];
    if (!p) continue;
    if (Array.isArray(p.pins) && p.pins.length) continue;  // keep pins placed manually
    if (p.x != null) continue;
    p.pins = [{ x, y, aisle }];
    p.x = x; p.y = y;
    if (!p.aisle) p.aisle = aisle;
    added++;
  }
  state.pinsFromPlan20261221 = true;
  if (added) console.log('Placed', added, 'pins from store plan');
  saveState();
}


function removeProposedPins() {
  if (state.proposedPinsRemoved20261221) return;
  const byTitle = {};
  state.planograms.forEach(p => { byTitle[p.title.toUpperCase()] = p; });
  let removed = 0;
  for (const [pog, x, y, aisle] of PROPOSED_PINS) {
    const p = byTitle[pog];
    if (!p || !Array.isArray(p.pins)) continue;
    // only remove a pin that exactly matches the one placed from the plan
    const before = p.pins.length;
    p.pins = p.pins.filter(pin => !(pin.x === x && pin.y === y && String(pin.aisle) === String(aisle)));
    if (p.pins.length !== before) {
      removed++;
      p.x = p.pins.length ? p.pins[0].x : null;
      p.y = p.pins.length ? p.pins[0].y : null;
    }
  }
  state.proposedPinsRemoved20261221 = true;
  if (removed) console.log('Removed', removed, 'proposed pins');
  saveState();
}


function setupStoreManager() {
  const aaron = state.users.find(u => String(u.name || '').trim().toLowerCase() === 'aaron castro');
  if (!aaron || state.storeManagerSetup20261221) return;
  aaron.storeManager = true;
  aaron.role = 'manager';
  aaron.smNoticeSeen = false;
  state.dms = state.dms || [];
  state.dms.push({ id: id(), fromId: 'system', fromName: 'Store 5004 Team Hub', toIds: [aaron.id],
    text: 'Your settings have been updated. You are now set as store manager in the app. ' +
          'What changed for you: you can send private reminders to specific people you choose — only they see them (Chat tab). ' +
          'Daily reminders for the whole team can still be made by all grey shirts. Your grey shirt and manager access stay the same.',
    ts: now() });
  state.storeManagerSetup20261221 = true;
  console.log('Store manager set up:', aaron.name);
  saveState();
}


function correctStoreManagerSetup() {
  if (state.storeManagerFix20261221) return;
  const aaron = state.users.find(u => isStoreManager(u));
  if (!aaron) return;
  aaron.smNoticeSeen = false;
  state.dms = state.dms || [];
  state.dms.push({ id: id(), fromId: 'system', fromName: 'Store 5004 Team Hub', toIds: [aaron.id],
    text: 'Update to your store manager settings: daily reminders for the whole team can be made by all grey shirts. ' +
          'Your store-manager option is private reminders — send a reminder to specific people you choose and only they see it (Chat tab, tick Private reminder). ' +
          'Everyone can now also message each other privately in the Chat tab.',
    kind: 'message', doneBy: [], ts: now() });
  state.storeManagerFix20261221 = true;
  saveState();
}

// ---------- helpers ----------
const id = () => crypto.randomBytes(8).toString('hex');
const now = () => Date.now();
function hashPass(pass, salt) { return crypto.scryptSync(pass, salt, 32).toString('hex'); }
const isStoreManager = u => !!u && (u.storeManager === true ||
  String(u.name || '').trim().toLowerCase() === 'aaron castro');
function publicUser(u) {
  return {
    id: u.id, name: u.name, username: u.username, role: u.role,
    polo: u.role === 'manager' ? 'grey' : 'red', createdAt: u.createdAt,
    witt: u.witt || [], points: u.points || 0,
    changes: (state.activity || []).filter(a => a.userId === u.id).length,
    reminderDone: u.reminderDone || [], storeManager: isStoreManager(u),
    smNoticeSeen: !!u.smNoticeSeen, notif: u.notif !== false,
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
    me: { ...publicUser(me), chatSeen: me.chatSeen || {} },
    users: state.users.map(publicUser),
    planograms: state.planograms,
    news: [...state.news].sort((a, b) => (b.pinned - a.pinned) || (b.ts - a.ts)),
    reminders: [...state.reminders].sort((a, b) => b.ts - a.ts),
    challenges: [...state.challenges].sort((a, b) => b.ts - a.ts),
    chat: state.chat.slice(-200),
    dms: (state.dms || []).filter(m => m.fromId === me.id || (m.toIds || []).includes(me.id)).slice(-200),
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
    const user = { id: id(), name, username, salt, passHash: hashPass(pass, salt), role, createdAt: now(), witt: [], points: 0, reminderDone: [], chatSeen: { __init: now() } };
    state.users.push(user);
    setupStoreManager();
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
        pins: (Array.isArray(b.pins) ? b.pins : []).slice(0, 20)
          .filter(pin => pin && typeof pin.x === 'number' && typeof pin.y === 'number' &&
                          pin.x >= 0 && pin.x <= 100 && pin.y >= 0 && pin.y <= 100)
          .map(pin => ({ x: Math.round(pin.x * 10) / 10, y: Math.round(pin.y * 10) / 10,
                         aisle: clean(pin.aisle, 20) })),
        updatedBy: me.name, updatedAt: now(),
      };
      fields.x = fields.pins.length ? fields.pins[0].x : null;
      fields.y = fields.pins.length ? fields.pins[0].y : null;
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
      notifyAll(me.id, '👥 Team 5004 · ' + me.name, text.slice(0, 140));
      return done();
    }
    // ----- direct messages (store manager to chosen people) -----
    case '/api/dm/send': {
      const text = clean(b.text, 1000);
      if (!text) return send(res, 400, { error: 'Write a message first.' });
      const toIds = (Array.isArray(b.toIds) ? b.toIds : [])
        .filter(uid => state.users.some(u => u.id === uid));
      if (!toIds.length) return send(res, 400, { error: 'Choose who to send it to.' });
      state.dms = state.dms || [];
      const kind = (b.kind === 'reminder' && isStoreManager(me)) ? 'reminder' : 'message';
      state.dms.push({ id: id(), fromId: me.id, fromName: me.name, toIds, text, kind, doneBy: [], ts: now() });
      if (state.dms.length > 1000) state.dms = state.dms.slice(-1000);
      toIds.forEach(uid => notifyUser(uid, (kind === 'reminder' ? '📌 Reminder from ' : '✉️ Message from ') + me.name, text.slice(0, 140)));
      logChange(me, 'Sent direct message', toIds.length + ' people');
      return done();
    }
    case '/api/dm/toggle': {
      const m = (state.dms || []).find(x => x.id === b.id);
      if (!m || !(m.toIds || []).includes(me.id)) return send(res, 404, { error: 'Not found.' });
      m.doneBy = m.doneBy || [];
      const i = m.doneBy.indexOf(me.id);
      if (i >= 0) m.doneBy.splice(i, 1); else m.doneBy.push(me.id);
      return done();
    }
    case '/api/chat/seen': {
      const thread = clean(b.thread, 60);
      if (thread) { me.chatSeen = me.chatSeen || {}; me.chatSeen[thread] = now(); }
      return done();
    }
    case '/api/notif/toggle': {
      me.notif = b.on !== false;
      return done();
    }
    case '/api/sm-notice/seen': {
      me.smNoticeSeen = true;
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
  seedPlanograms();
  seedPlanograms2();
  if (!state.pinsReset20261221) {  // new store map Dec 21: clear pins for fresh placement
    state.planograms.forEach(p => { p.x = null; p.y = null; p.pins = []; });
    state.pinsReset20261221 = true; saveState(); console.log('Pins reset for new map');
  }
  removeProposedPins();
  state.users.forEach(u => { if (!u.chatSeen) u.chatSeen = { __init: now() }; });
  setupStoreManager();
  correctStoreManagerSetup();
  migrateWording();
  server.listen(PORT, () => console.log(`AutoZone 5004 Team Hub on :${PORT} storage=${USE_REDIS ? 'upstash' : 'file'} managerCode=${MANAGER_CODE ? 'set' : 'NOT SET'}`));
}).catch(e => { console.error('Failed to load state:', e); process.exit(1); });
