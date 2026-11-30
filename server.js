#!/usr/bin/env node
// COD Redemption Hunter: account server.
// Accounts (sign up / log in / recovery), friends, direct messages, group chats, servers with channels,
// roles and invite codes, live presence, and file storage with a folder per user, in one Node.js
// program with no packages to install.
//
// Privacy model:
//   * DMs and group chats are end-to-end encrypted by the app. This server only stores opaque, sealed
//     blobs and can't read them. The same goes for files in DMs, groups and "My files".
//   * Server channels are encrypted in transit (TLS) only, so the owner and admins can moderate them, and
//     history works on any device.
//   * Passwords never reach the server. The app derives two keys from the password: one to log in with
//     (which the server hashes again) and one that never leaves the device, used to encrypt the user's
//     key backup.
//
// Run:   node server.js            (reads config.json next to this file)
// Docs:  README.md next to this file.
'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const http = require('http');
const https = require('https');
const { createSfu } = require('./sfu');

const VERSION = '3.1.0';
const GiB = 1024 * 1024 * 1024;
const MiB = 1024 * 1024;

const DEFAULTS = {
  host: '0.0.0.0',
  port: 8443,
  tls_cert: 'certs/server.crt',
  tls_key: 'certs/server.key',
  allow_plain_http: false,         // only for local testing
  data_dir: 'data',
  quota_bytes: 25 * GiB,           // each user's storage folder
  max_file_bytes: 4 * GiB,
  min_free_disk_bytes: 2 * GiB,    // refuse uploads when the disk gets this full
  upload_chunk_max: 8 * MiB,
  admins: [],                      // usernames that can ban users and read reports
  signups_per_ip_hour: 5,
  max_line_bytes: 256 * 1024,
  history_in_memory: 20000,
  // ── WebRTC (voice channels, calls, video, screen share) ──
  webrtc: true,                    // forward media over WebRTC when node-datachannel is installed
  sfu_public_ip: '',               // this machine's public IP (setup.sh fills it in; needed on AWS)
  sfu_bind: '',                    // local address to bind the WebRTC ports to ('' = all)
  sfu_port_min: 50000,             // UDP ports for WebRTC — open them in the AWS security group
  sfu_port_max: 50200,
  stun: ['stun:stun.l.google.com:19302'],
  turn_secret: '',                 // coturn "static-auth-secret" (setup.sh makes one) — '' = no TURN
  turn_host: '',                   // public name/IP of the TURN server ('' = sfu_public_ip)
  turn_port: 3478,
  turn_tls_port: 5349,
  turn_ttl_hours: 12,
  media_kbps: 6000,                // most a single person may send (video + audio)
  ring_seconds: 45,                // how long a call rings before it counts as missed
  // ── abuse limits ──
  max_conns_per_ip: 30,            // live connections from one address
  // ── storage on the big volume (thin provisioning: quotas are limits, space is only used as people upload) ──
  disk_warn_pct: 80,               // log + alert when the data disk is this full
  disk_full_pct: 92,               // and stop new sign-ups at this point (existing users keep working)
  alert_url: '',                   // optional: POST alerts here as plain text (an ntfy.sh topic URL works)
  new_account_quota_bytes: 2 * GiB,  // storage for accounts younger than new_account_hours (0 = no limit)
  new_account_hours: 72,
};

// ── small helpers ────────────────────────────────────────────────────────────
class UserError extends Error {}
const fail = (msg) => { throw new UserError(msg); };
const now = () => Date.now();
const newId = (n = 9) => crypto.randomBytes(n).toString('base64url');
const sha256hex = (s) => crypto.createHash('sha256').update(s).digest('hex');
const isHex = (s, len) => typeof s === 'string' && s.length === len && /^[0-9a-f]+$/.test(s);
const str = (v, max, def = '') => (typeof v === 'string' ? v : def).replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, max);
const int = (v, def, lo, hi) => { const n = Number.isFinite(+v) ? Math.floor(+v) : def; return Math.max(lo, Math.min(hi, n)); };
const NAME_RE = /^[a-z0-9_.]{3,24}$/;
// Every lookup table keyed by ids, names or user input has no prototype, so a key like "__proto__" or
// "constructor" is just a missing entry (never Object.prototype, which could otherwise be written to).
const dict = () => Object.create(null);
const BAD_KEY = (k) => k === '__proto__' || k === 'constructor' || k === 'prototype';
const nullProto = (k, v) => (v && typeof v === 'object' && !Array.isArray(v) ? Object.assign(dict(), v) : v);
// requests from the network: those keys are dropped altogether
const parseRequest = (text) => JSON.parse(text, (k, v) => (BAD_KEY(k) ? undefined : v));
const ROLE_RANK = { member: 0, admin: 1, owner: 2 };

function normFolder(p) {
  if (typeof p !== 'string' || p === '' || p === '/') return '/';
  const parts = p.split('/').map((x) => str(x, 64)).filter((x) => x && x !== '.' && x !== '..');
  if (parts.length > 8) fail('Folders can be at most 8 levels deep.');
  return parts.length ? '/' + parts.join('/') : '/';
}
function safeName(n) {
  const s = str(n, 200).replace(/[\\/:*?"<>|]/g, '_');
  return s && s !== '.' && s !== '..' ? s : 'file';
}
function bucket(map, key, ratePerSec, burst) {
  const t = now();
  let b = map.get(key);
  if (!b) { b = { tokens: burst, at: t }; map.set(key, b); }
  b.tokens = Math.min(burst, b.tokens + ((t - b.at) / 1000) * ratePerSec);
  b.at = t;
  if (b.tokens < 1) return false;
  b.tokens -= 1;
  return true;
}
function scryptAsync(secret, salt) {
  return new Promise((res, rej) =>
    crypto.scrypt(secret, salt, 32, { N: 16384, r: 8, p: 1, maxmem: 64 * MiB }, (e, k) => (e ? rej(e) : res(k))));
}
function ed25519Verify(pubHex, msg, sigHex) {
  try {
    const der = Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(pubHex, 'hex')]);
    const key = crypto.createPublicKey({ key: der, format: 'der', type: 'spki' });
    return crypto.verify(null, Buffer.from(msg, 'utf8'), key, Buffer.from(sigHex, 'hex'));
  } catch (_) { return false; }
}

// ── storage: one JSON state file (written atomically) + an append-only log per conversation ─────────
// Everything lives in one master folder (data_dir, on the big volume):
//   accounts/<user id>.json     login data (only hashes and sealed key backups), friends, storage used   (private)
//   profiles/<user id>.json     public profile: name, display name, about, keys, status
//   storage/<user id>/files/    that user's own files (25 GB each by default)
//   database/state.json         servers, chats, invites, sessions and the file index
//   database/messages/*.jsonl   message history, one file per chat or channel
const PROFILE_KEYS = new Set(['id', 'name', 'display', 'about', 'created', 'lastSeen', 'edPub', 'xPub', 'bot', 'owner', 'status', 'card']);
const SUBDIRS = ['accounts', 'profiles', 'storage', 'database', 'database/messages'];

function writeAtomic(file, text, mode) {
  const tmp = file + '.tmp';
  fs.writeFileSync(tmp, text, { mode });
  fs.renameSync(tmp, file);
}

class Store {
  constructor(dir, historyCap) {
    this.dir = dir;
    this.historyCap = historyCap;
    fs.mkdirSync(dir, { recursive: true });
    this.upgradeLayout();
    for (const d of SUBDIRS) fs.mkdirSync(path.join(dir, d), { recursive: true });
    this.file = path.join(dir, 'database', 'state.json');
    const empty = { users: dict(), names: dict(), keys: dict(), sessions: dict(), friends: dict(), convs: dict(), dms: dict(),
                    servers: dict(), invites: dict(), files: dict(), bots: dict(), hooks: dict(), reports: [] };
    this.s = empty;
    if (fs.existsSync(this.file)) this.s = Object.assign(empty, JSON.parse(fs.readFileSync(this.file, 'utf8'), nullProto));
    this.written = new Map();  // file → the text last written there (only changed files are written again)
    this.loadPeople();
    this.dirty = false;
    this.logs = new Map();  // convKey → [messages]
    this.timer = setInterval(() => this.flush(), 2000);
    this.timer.unref();
  }
  // servers before 3.1 kept db/ and users/: move them into the new folders (a rename, nothing is copied)
  upgradeLayout() {
    const at = (x) => path.join(this.dir, x);
    if (fs.existsSync(at('db')) && !fs.existsSync(at('database'))) fs.renameSync(at('db'), at('database'));
    if (fs.existsSync(at('users'))) {
      fs.mkdirSync(at('storage'), { recursive: true });
      for (const uid of fs.readdirSync(at('users'))) {
        const to = path.join(at('storage'), uid);
        if (!fs.existsSync(to)) fs.renameSync(path.join(at('users'), uid), to);
      }
      try { fs.rmdirSync(at('users')); } catch (_) { /* something left behind: keep it */ }
    }
  }
  loadPeople() {
    const S = this.s;
    const read = (sub) => {
      const out = new Map();
      for (const f of fs.readdirSync(path.join(this.dir, sub))) {
        if (!f.endsWith('.json')) continue;
        const file = path.join(this.dir, sub, f);
        try {
          const text = fs.readFileSync(file, 'utf8');
          out.set(f.slice(0, -5), JSON.parse(text, nullProto));
          this.written.set(file, text);
        } catch (e) {
          console.error('Could not read ' + file + ': ' + e.message);
        }
      }
      return out;
    };
    const accounts = read('accounts'), profiles = read('profiles');
    for (const uid of new Set([...accounts.keys(), ...profiles.keys()])) {
      const a = accounts.get(uid) || {}, p = profiles.get(uid) || {};
      S.users[uid] = Object.assign(dict(), S.users[uid] || {}, p, a.account || {});
      if (a.friends) S.friends[uid] = a.friends;
    }
    for (const [uid, u] of Object.entries(S.users)) {  // the name and key indexes always match the account files
      if (u.name && !S.names[u.name]) S.names[u.name] = uid;
      if (u.edPub && !S.keys[u.edPub]) S.keys[u.edPub] = uid;
    }
  }
  mark() { this.dirty = true; }
  flush() {
    if (!this.dirty) return;
    this.dirty = false;
    try {
      const S = this.s;
      const keep = new Set();
      const put = (file, text, mode) => {
        keep.add(file);
        if (this.written.get(file) === text) return;
        writeAtomic(file, text, mode);
        this.written.set(file, text);
      };
      // 1. each person's own files
      for (const [uid, u] of Object.entries(S.users)) {
        const prof = {}, acct = {};
        for (const [k, v] of Object.entries(u)) (PROFILE_KEYS.has(k) ? prof : acct)[k] = v;
        put(path.join(this.dir, 'profiles', uid + '.json'), JSON.stringify(prof, null, 1), 0o644);
        put(path.join(this.dir, 'accounts', uid + '.json'), JSON.stringify({ account: acct, friends: S.friends[uid] || null }, null, 1), 0o600);
      }
      // 2. everything else
      const rest = Object.assign({}, S, { users: undefined, friends: undefined, layout: 2 });
      writeAtomic(this.file, JSON.stringify(rest), 0o600);
      // 3. people who are gone (deleted bots)
      for (const file of [...this.written.keys()]) {
        if (keep.has(file)) continue;
        const bin = path.join(path.dirname(file), '.removed');  // kept aside, never deleted outright
        try { fs.mkdirSync(bin, { recursive: true }); fs.renameSync(file, path.join(bin, Date.now() + '-' + path.basename(file))); } catch (_) {}
        this.written.delete(file);
      }
    } catch (e) {
      this.dirty = true;  // try again in 2 s (disk full, say); nothing is lost from memory
      console.error('Saving failed: ' + e.message);
    }
  }
  close() { clearInterval(this.timer); this.flush(); }
  userDir(uid) { return path.join(this.dir, 'storage', uid); }
  blobPath(f) { return path.join(this.userDir(f.owner), 'files', f.id + '.bin'); }
  logFile(key) { return path.join(this.dir, 'database', 'messages', key.replace(/[^A-Za-z0-9_-]/g, '_') + '.jsonl'); }
  history(key) {
    let list = this.logs.get(key);
    if (list) return list;
    list = [];
    const f = this.logFile(key);
    if (fs.existsSync(f)) {
      const gone = new Set();
      const all = [];
      const byId = new Map();
      for (const line of fs.readFileSync(f, 'utf8').split('\n')) {
        if (!line) continue;
        try {
          const m = JSON.parse(line, nullProto);
          if (m.del) gone.add(m.del);
          else if (m.upd) { const t = byId.get(m.upd); if (t) Object.assign(t, m.set); }
          else { all.push(m); byId.set(m.id, m); }
        } catch (_) { /* torn last line after a crash */ }
      }
      list = all.filter((m) => !gone.has(m.id)).slice(-this.historyCap);
    }
    this.logs.set(key, list);
    return list;
  }
  append(key, msg) {
    const list = this.history(key);
    list.push(msg);
    if (list.length > this.historyCap) list.splice(0, list.length - this.historyCap);
    fs.appendFileSync(this.logFile(key), JSON.stringify(msg) + '\n');
  }
  remove(key, id) {
    const list = this.history(key);
    const i = list.findIndex((m) => m.id === id);
    if (i >= 0) list.splice(i, 1);
    fs.appendFileSync(this.logFile(key), JSON.stringify({ del: id }) + '\n');
  }
  update(key, id, patch) {  // edits, reactions, pins: appended, applied again on load
    const m = this.history(key).find((x) => x.id === id);
    if (m) Object.assign(m, patch);
    fs.appendFileSync(this.logFile(key), JSON.stringify({ upd: id, set: patch }) + '\n');
  }
  dropLog(key) {
    this.logs.delete(key);
    try { fs.unlinkSync(this.logFile(key)); } catch (_) {}
  }
}

// ── the server ───────────────────────────────────────────────────────────────
function createServer(options = {}) {
  const cfg = Object.assign({}, DEFAULTS, options);
  const base = cfg.base_dir || __dirname;
  const dataDir = path.resolve(base, cfg.data_dir);
  const db = new Store(dataDir, cfg.history_in_memory);
  const S = db.s;
  const online = new Map();       // uid → Set<Client>
  const opBuckets = new Map(), msgBuckets = new Map(), ipBuckets = new Map();
  const loginFails = new Map();   // key → [times]
  const admins = new Set((cfg.admins || []).map((n) => String(n).toLowerCase()));

  // ── people ──
  const user = (uid) => S.users[uid];
  const fr = (uid) => (S.friends[uid] = S.friends[uid] || { friends: [], in: [], out: [], blocked: [] });
  const isFriend = (a, b) => fr(a).friends.includes(b);
  const blocks = (a, b) => fr(a).blocked.includes(b);
  const isOnline = (uid) => online.has(uid) && (user(uid) || {}).status !== 'invisible';
  function profile(uid, viewer) {
    const u = user(uid);
    if (!u) return null;
    const p = { id: u.id, name: u.name, display: u.display, about: u.about || '', edPub: u.edPub, xPub: u.xPub, bot: !!u.bot,
                online: isOnline(uid), status: isOnline(uid) ? (u.status || 'online') : 'offline',
                lastSeen: isOnline(uid) ? now() : (u.status === 'invisible' ? 0 : u.lastSeen || 0) };
    if (viewer && (viewer === uid || isFriend(viewer, uid)) && u.card) p.card = u.card;
    return p;
  }
  function serversOf(uid) { return Object.values(S.servers).filter((sv) => sv.members[uid]); }
  function watchers(uid) {  // who gets told when uid comes online / goes offline
    const set = new Set(fr(uid).friends);
    for (const sv of serversOf(uid)) for (const m of Object.keys(sv.members)) set.add(m);
    set.delete(uid);
    return set;
  }
  function sendTo(uid, msg) { const cs = online.get(uid); if (cs) for (const c of cs) c.send(msg); }
  function sendMany(uids, msg) { for (const u of uids) sendTo(u, msg); }
  function presence(uid) {
    const u = user(uid);
    const p = { ev: 'presence', id: uid, online: isOnline(uid), status: isOnline(uid) ? (u.status || 'online') : 'offline' };
    sendMany(watchers(uid), p);
    sendTo(uid, p);
  }

  // ── conversations (DMs & groups) ──
  function convFor(uid, cid) {
    const cv = S.convs[cid];
    if (!cv || !cv.members.includes(uid)) fail('That chat does not exist.');
    return cv;
  }
  function convView(cv, viewer) {
    const hist = db.history('c_' + cv.id);
    const last = hist.length ? hist[hist.length - 1] : null;
    return { id: cv.id, kind: cv.kind, name: cv.name || '', owner: cv.owner || '', created: cv.created,
             members: cv.members.map((m) => profile(m, viewer)).filter(Boolean),
             last: last ? last.ts : cv.created, lastFrom: last ? last.from : '' };
  }

  // ── servers: roles, permissions, categories, channels (modelled on Discord) ──
  // Permissions are bit flags. A member's server permissions are @everyone's plus all their roles'
  // (owner and ADMINISTRATOR = everything). Then per-channel overwrites apply in order: @everyone,
  // then the member's roles together, then the member themself.
  const P = {
    VIEW_CHANNEL: 1 << 0, SEND_MESSAGES: 1 << 1, READ_HISTORY: 1 << 2, ATTACH_FILES: 1 << 3, ADD_REACTIONS: 1 << 4,
    MENTION_EVERYONE: 1 << 5, CREATE_INVITE: 1 << 6, CHANGE_NICKNAME: 1 << 7, MANAGE_MESSAGES: 1 << 8,
    MANAGE_CHANNELS: 1 << 9, MANAGE_ROLES: 1 << 10, MANAGE_SERVER: 1 << 11, MANAGE_WEBHOOKS: 1 << 12,
    KICK_MEMBERS: 1 << 13, BAN_MEMBERS: 1 << 14, MODERATE_MEMBERS: 1 << 15, VIEW_AUDIT_LOG: 1 << 16,
    MANAGE_NICKNAMES: 1 << 17, USE_COMMANDS: 1 << 18,
    CONNECT: 1 << 20, SPEAK: 1 << 21, MUTE_MEMBERS: 1 << 22, MOVE_MEMBERS: 1 << 23,  // voice channels
    STREAM: 1 << 24,  // camera & screen share in voice channels
    ADMINISTRATOR: 1 << 30,
  };
  const ALL = 0x7fffffff;
  const DEFAULT_PERMS = P.VIEW_CHANNEL | P.SEND_MESSAGES | P.READ_HISTORY | P.ATTACH_FILES | P.ADD_REACTIONS |
                        P.CREATE_INVITE | P.CHANGE_NICKNAME | P.USE_COMMANDS | P.CONNECT | P.SPEAK | P.STREAM;
  const MOD_PERMS = P.MANAGE_MESSAGES | P.KICK_MEMBERS | P.BAN_MEMBERS | P.MODERATE_MEMBERS | P.VIEW_AUDIT_LOG | P.MANAGE_NICKNAMES |
                    P.MUTE_MEMBERS | P.MOVE_MEMBERS;
  const has = (p, bit) => (p & bit) === bit;
  const permBits = (v) => int(v, 0, 0, ALL) & ALL;
  const HEX = /^#[0-9a-fA-F]{6}$/;

  function newRole(name, perms, position, extra) {
    return Object.assign({ id: 'r' + newId(6), name, color: '', perms, position, hoist: false, mentionable: false }, extra || {});
  }
  function freshServer(name, owner) {
    const sid = 's' + newId(8);
    const cat = { id: 'k' + newId(6), name: 'Text channels', position: 0, overwrites: [] };
    const sv = { id: sid, name, owner, created: now(), members: dict(), bans: [], description: '', icon: '', color: '', banner: '',
                 tags: [], public: false, rules: '', vanity: '', categories: [cat], channels: [], roles: [],
                 welcome: { enabled: false, channel: '', text: 'Welcome {user} to {server}! 👋' }, autoRoles: [],
                 minAccountAgeMin: 0, automod: { rules: [], alertChannel: '' }, audit: [], webhooks: dict() };
    sv.roles.push({ id: sid, name: '@everyone', color: '', perms: DEFAULT_PERMS, position: 0, hoist: false, mentionable: false });
    sv.roles.push(newRole('Moderator', MOD_PERMS, 1, { color: '#3498db', hoist: true }));
    sv.roles.push(newRole('Admin', P.ADMINISTRATOR, 2, { color: '#e74c3c', hoist: true }));
    sv.channels.push({ id: 'c' + newId(6), name: 'general', topic: '', kind: 'text', parent: cat.id, position: 0, slowmode: 0, overwrites: [] });
    const vcat = { id: 'k' + newId(6), name: 'Voice channels', position: 1, overwrites: [] };
    sv.categories.push(vcat);
    sv.channels.push({ id: 'c' + newId(6), name: 'Lobby', topic: '', kind: 'voice', parent: vcat.id, position: 0, slowmode: 0, userLimit: 0, overwrites: [] });
    sv.voiceV1 = true;
    sv.videoV1 = true;
    sv.members[owner] = { roles: [], joined: now(), nick: '' };
    return sv;
  }
  function roleOf0(sv) { return sv.roles.find((r) => r.id === sv.id); }
  function upgradeServer(sv) {  // servers made by server 1.0 (owner/admin/member) get roles & categories
    if (sv.roles) return;
    const tmp = freshServer(sv.name, sv.owner);
    sv.roles = tmp.roles.map((r) => (r.id === tmp.id ? Object.assign({}, r, { id: sv.id }) : r));
    const admin = sv.roles.find((r) => r.name === 'Admin');
    for (const m of Object.values(sv.members)) { m.roles = m.role === 'admin' ? [admin.id] : []; delete m.role; m.nick = ''; }
    const cat = tmp.categories[0];
    sv.categories = [cat];
    sv.channels = sv.channels.map((ch, i) => Object.assign({ kind: 'text', parent: cat.id, position: i, slowmode: 0, overwrites: [] }, ch));
    for (const k of ['description', 'icon', 'color', 'banner', 'rules', 'vanity']) sv[k] = sv[k] || '';
    sv.tags = []; sv.public = false; sv.welcome = tmp.welcome; sv.autoRoles = []; sv.minAccountAgeMin = 0;
    sv.automod = { rules: [], alertChannel: '' }; sv.audit = []; sv.webhooks = dict();
    if (sv.membersInvite === false) sv.roles[0].perms &= ~P.CREATE_INVITE;
    delete sv.membersInvite;
  }
  for (const sv of Object.values(S.servers)) {
    upgradeServer(sv);
    if (!sv.voiceV1) {  // servers from before voice: everyone may join & talk, moderators may mute & move
      sv.voiceV1 = true;
      roleOf0(sv).perms |= P.CONNECT | P.SPEAK;
      for (const r of sv.roles) if (r.name === 'Moderator' && !r.managed) r.perms |= P.MUTE_MEMBERS | P.MOVE_MEMBERS;
      db.mark();
    }
    if (!sv.videoV1) {  // servers from before video: everyone may turn on their camera / share their screen
      sv.videoV1 = true;
      roleOf0(sv).perms |= P.STREAM;
      db.mark();
    }
  }
  S.bots = S.bots || dict();
  S.hooks = S.hooks || dict();

  const roleOf = (sv, id) => sv.roles.find((r) => r.id === id);
  function basePerms(sv, uid) {
    if (sv.owner === uid) return ALL;
    const m = sv.members[uid];
    if (!m) return 0;
    let p = roleOf(sv, sv.id).perms;
    for (const rid of m.roles || []) { const r = roleOf(sv, rid); if (r) p |= r.perms; }
    return has(p, P.ADMINISTRATOR) ? ALL : p;
  }
  const timedOut = (sv, uid) => { const m = sv.members[uid]; return !!(m && m.timeoutUntil && m.timeoutUntil > now()); };
  function overwritesOf(sv, ch) {  // a channel without its own overwrites follows its category ("synced")
    if (ch.overwrites && ch.overwrites.length) return ch.overwrites;
    const cat = sv.categories.find((k) => k.id === ch.parent);
    return cat && cat.overwrites ? cat.overwrites : [];
  }
  function channelPerms(sv, uid, ch) {
    let p = basePerms(sv, uid);
    if (p === ALL) return ALL;
    if (!sv.members[uid]) return 0;
    const ow = overwritesOf(sv, ch);
    const ev = ow.find((o) => o.type === 'role' && o.id === sv.id);
    if (ev) { p &= ~ev.deny; p |= ev.allow; }
    let allow = 0, deny = 0;
    const mine = sv.members[uid].roles || [];
    for (const o of ow) if (o.type === 'role' && o.id !== sv.id && mine.includes(o.id)) { allow |= o.allow; deny |= o.deny; }
    p &= ~deny; p |= allow;
    const me = ow.find((o) => o.type === 'member' && o.id === uid);
    if (me) { p &= ~me.deny; p |= me.allow; }
    if (!has(p, P.VIEW_CHANNEL)) return 0;
    if (ch.kind === 'announcement' && has(p, P.MANAGE_MESSAGES)) p |= P.SEND_MESSAGES;  // staff post announcements
    if (timedOut(sv, uid)) p &= P.VIEW_CHANNEL | P.READ_HISTORY;
    return p;
  }
  const canView = (sv, uid, ch) => has(channelPerms(sv, uid, ch), P.VIEW_CHANNEL);
  const viewers = (sv, ch) => Object.keys(sv.members).filter((u) => canView(sv, u, ch));
  function topPosition(sv, uid) {
    if (sv.owner === uid) return Infinity;
    let top = 0;
    for (const rid of (sv.members[uid] || {}).roles || []) { const r = roleOf(sv, rid); if (r && r.position > top) top = r.position; }
    return top;
  }
  const above = (sv, actor, target) => target !== sv.owner && topPosition(sv, actor) > topPosition(sv, target);
  const isPrivate = (sv, ch) => overwritesOf(sv, ch).some((o) => o.type === 'role' && o.id === sv.id && has(o.deny, P.VIEW_CHANNEL));

  function serverFor(uid, sid) {
    const sv = S.servers[sid];
    if (!sv || !sv.members[uid]) fail('You are not in that server.');
    return sv;
  }
  function need(sv, uid, bit, ch) {
    const p = ch ? channelPerms(sv, uid, ch) : basePerms(sv, uid);
    if (!has(p, bit)) {
      const name = Object.keys(P).find((k) => P[k] === bit) || 'permission';
      fail("You don't have the " + name.toLowerCase().replace(/_/g, ' ') + ' permission here.');
    }
    return p;
  }
  function channelOf(sv, chid) {
    const ch = sv.channels.find((c) => c.id === chid);
    if (!ch) fail('That channel does not exist.');
    return ch;
  }
  function legacyRole(sv, uid) {  // for apps from before roles: owner / admin / member
    if (sv.owner === uid) return 'owner';
    return has(basePerms(sv, uid), P.MANAGE_SERVER) ? 'admin' : 'member';
  }
  function audit(sv, by, action, target, detail) {
    sv.audit.push({ at: now(), by, action, target: target || '', detail: detail || '' });
    if (sv.audit.length > 500) sv.audit.splice(0, sv.audit.length - 500);
  }
  function serverSummary(sv) {
    return { id: sv.id, name: sv.name, description: sv.description, icon: sv.icon, color: sv.color, banner: sv.banner,
             tags: sv.tags, public: !!sv.public, memberCount: Object.keys(sv.members).length,
             onlineCount: Object.keys(sv.members).filter(isOnline).length, created: sv.created };
  }
  function serverView(sv, viewer, full) {
    const perms = basePerms(sv, viewer);
    const manage = has(perms, P.MANAGE_SERVER);
    const v = Object.assign(serverSummary(sv), {
      owner: sv.owner, role: legacyRole(sv, viewer), perms, rules: sv.rules, vanity: sv.vanity,
      membersInvite: has(roleOf(sv, sv.id).perms, P.CREATE_INVITE),
      categories: sv.categories.slice().sort((a, b) => a.position - b.position)
        .map((k) => ({ id: k.id, name: k.name, position: k.position, overwrites: has(perms, P.MANAGE_ROLES) ? k.overwrites : undefined })),
      channels: sv.channels.filter((ch) => canView(sv, viewer, ch)).sort((a, b) => a.position - b.position).map((ch) => ({
        id: ch.id, name: ch.name, topic: ch.topic || '', kind: ch.kind, parent: ch.parent, position: ch.position,
        slowmode: ch.slowmode || 0, private: isPrivate(sv, ch), perms: channelPerms(sv, viewer, ch),
        userLimit: ch.userLimit || 0, voice: ch.kind === 'voice' ? voiceList(sv.id + '|' + ch.id) : undefined,
        overwrites: has(perms, P.MANAGE_ROLES) ? ch.overwrites : undefined })),
      roles: sv.roles.slice().sort((a, b) => b.position - a.position)
        .map((r) => ({ id: r.id, name: r.name, color: r.color, perms: r.perms, position: r.position, hoist: !!r.hoist,
                       mentionable: !!r.mentionable, managed: r.managed || '' })),
      myRoles: (sv.members[viewer] || {}).roles || [], myTop: topPosition(sv, viewer) === Infinity ? 1e9 : topPosition(sv, viewer),
    });
    if (manage) Object.assign(v, { welcome: sv.welcome, autoRoles: sv.autoRoles, minAccountAgeMin: sv.minAccountAgeMin, automod: sv.automod });
    if (full) {
      v.members = Object.entries(sv.members).map(([id, m]) => Object.assign(profile(id, viewer) || { id }, {
        roles: m.roles || [], nick: m.nick || '', joined: m.joined, role: legacyRole(sv, id), timeoutUntil: m.timeoutUntil || 0 }));
    }
    return v;
  }
  function serverEvent(sv, what, extra) {
    for (const id of Object.keys(sv.members)) sendTo(id, Object.assign({ ev: 'server', what, server: serverView(sv, id, false) }, extra || {}));
  }
  function botsIn(sv) { return Object.keys(sv.members).filter((u) => (user(u) || {}).bot); }
  function removeMember(sv, uid, why) {
    voiceLeaveServer(sv.id, uid, why);
    delete sv.members[uid];
    sv.roles = sv.roles.filter((r) => !(r.managed && r.managed === uid));  // a bot's own role goes with it
    db.mark();
    sendTo(uid, { ev: 'server', what: 'removed', id: sv.id, reason: why });
    sendMany(botsIn(sv), { ev: 'member.leave', server: sv.id, id: uid, reason: why });
    serverEvent(sv, 'members');
  }
  function deleteServer(sv) {
    for (const ch of sv.channels) voiceEmpty(sv, ch, 'deleted');
    for (const id of Object.keys(sv.members)) sendTo(id, { ev: 'server', what: 'removed', id: sv.id, reason: 'deleted' });
    for (const ch of sv.channels) db.dropLog('s_' + sv.id + '_' + ch.id);
    for (const [code, inv] of Object.entries(S.invites)) if (inv.server === sv.id) delete S.invites[code];
    for (const id of Object.keys(sv.webhooks || {})) delete S.hooks[id];
    delete S.servers[sv.id];
    db.mark();
  }
  function systemMessage(sv, ch, text) {
    const m = { id: 'm' + newId(9), ts: now(), from: 'system', text: str(text, 2000), system: true };
    db.append('s_' + sv.id + '_' + ch.id, m);
    sendMany(viewers(sv, ch), { ev: 'msg', msg: m, server: sv.id, channel: ch.id });
  }
  function joinMember(sv, uid, via) {
    if (sv.members[uid]) return;
    if (sv.bans.includes(uid)) fail('You are banned from that server.');
    if (Object.keys(sv.members).length >= 5000) fail('That server is full.');
    const u = user(uid);
    if (!u.bot && serversOf(uid).length >= 100) fail('You are in 100 servers already.');
    if (!u.bot && sv.minAccountAgeMin && now() - u.created < sv.minAccountAgeMin * 60000)
      fail('Your account is too new for this server. Try again later.');
    sv.members[uid] = { roles: (sv.autoRoles || []).filter((r) => roleOf(sv, r)), joined: now(), nick: '' };
    audit(sv, uid, 'member.join', uid, via);
    db.mark();
    sendTo(uid, { ev: 'server', what: 'added', server: serverView(sv, uid, false) });
    sendMany(botsIn(sv).filter((b) => b !== uid), { ev: 'member.join', server: sv.id, user: profile(uid, null) });
    serverEvent(sv, 'members');
    const w = sv.welcome || {};
    const wch = w.enabled && sv.channels.find((c) => c.id === w.channel);
    if (wch && !u.bot) systemMessage(sv, wch, (w.text || 'Welcome {user}!').replace(/\{user\}/g, '<@' + uid + '>').replace(/\{server\}/g, sv.name));
  }

  // ── files ──
  function freeDisk() {
    try { const st = fs.statfsSync(dataDir); return st.bavail * st.bsize; } catch (_) { return Infinity; }
  }
  // each user's limit: their own (set by an admin) or the default; new accounts start smaller
  function quotaOf(u) {
    const full = u && u.quota > 0 ? u.quota : cfg.quota_bytes;
    const young = u && !u.quota && cfg.new_account_quota_bytes && now() - (u.created || 0) < cfg.new_account_hours * 3600000;
    return young ? Math.min(full, cfg.new_account_quota_bytes) : full;
  }
  function storageReport() {
    let total = 0, avail = 0;
    try { const st = fs.statfsSync(dataDir); total = st.blocks * st.bsize; avail = st.bavail * st.bsize; } catch (_) {}
    let users = 0, used = 0, promised = 0, active = 0;
    for (const u of Object.values(S.users)) {
      if (u.bot) continue;
      users++;
      used += u.used || 0;
      promised += u.quota > 0 ? u.quota : cfg.quota_bytes;
      if ((u.used || 0) > 0) active++;
    }
    const diskUsed = total - avail;
    const pct = total ? Math.round((diskUsed / total) * 1000) / 10 : 0;
    const perUser = users ? used / users : 0;
    const room = Math.max(0, avail - cfg.min_free_disk_bytes);
    return {
      dataDir, users, usersStoringFiles: active, filesBytes: used, promisedBytes: promised, diskBytes: total, diskFreeBytes: avail,
      diskUsedPct: pct, overcommit: total ? Math.round((promised / total) * 100) / 100 : 0,
      averagePerUserBytes: Math.round(perUser), quotaBytes: cfg.quota_bytes,
      // at today's average use, how many more people fit before the disk is full
      roomForUsers: perUser > 0 ? Math.floor(room / perUser) : null,
      guaranteedUsers: cfg.quota_bytes ? Math.floor(total / cfg.quota_bytes) : 0,
      signupsOpen: pct < cfg.disk_full_pct,
      level: pct >= cfg.disk_full_pct ? 'full' : pct >= cfg.disk_warn_pct ? 'warn' : 'ok',
    };
  }
  // watch the disk: alert when it crosses the warning / full lines (and once a day while it stays there)
  let diskLevel = 'ok', diskAlertAt = 0;
  function alert(text) {
    console.error(new Date().toISOString(), 'STORAGE', text);
    if (!cfg.alert_url) return;
    try {
      const u = new URL(cfg.alert_url);
      const mod = u.protocol === 'http:' ? http : https;
      const req = mod.request(u, { method: 'POST', headers: { 'Content-Type': 'text/plain; charset=utf-8', Title: 'COD Hunter server', Priority: 'high' }, timeout: 10000 });
      req.on('error', () => {});
      req.on('timeout', () => req.destroy());
      req.end(text);
    } catch (_) {}
  }
  function checkDisk() {
    const r = storageReport();
    if (!r.diskBytes) return r;
    const changed = r.level !== diskLevel;
    if ((changed && r.level !== 'ok') || (r.level !== 'ok' && now() - diskAlertAt > 24 * 3600000)) {
      diskAlertAt = now();
      const gb = (b) => (b / GiB).toFixed(0) + ' GB';
      alert((r.level === 'full' ? 'Data disk is ' + r.diskUsedPct + '% full: NEW SIGN-UPS ARE PAUSED. '
                                : 'Data disk is ' + r.diskUsedPct + '% full. ') +
            gb(r.diskFreeBytes) + ' free of ' + gb(r.diskBytes) + ', ' + r.users + ' users, ' + gb(r.filesBytes) + ' of files. ' +
            'Grow the EBS volume (EC2 → Volumes → Modify), then on the server: sudo xfs_growfs "$(df --output=target ' + dataDir + ' | tail -1)"');
    } else if (changed && r.level === 'ok' && diskLevel !== 'ok') {
      alert('Data disk back to ' + r.diskUsedPct + '% full: all good.');
    }
    diskLevel = r.level;
    return r;
  }
  checkDisk();
  const diskTimer = setInterval(checkDisk, 10 * 60000);
  diskTimer.unref();
  function canRead(uid, f) {
    if (f.owner === uid) return true;
    for (const g of f.grants || []) {
      if (g.conv && S.convs[g.conv] && S.convs[g.conv].members.includes(uid)) return true;
      const sv = g.server && S.servers[g.server];
      if (sv && sv.members[uid]) {
        const ch = g.channel ? sv.channels.find((x) => x.id === g.channel) : null;
        if (!g.channel || (ch && canView(sv, uid, ch))) return true;
      }
    }
    return false;
  }
  function deleteFile(f) {
    try { fs.unlinkSync(db.blobPath(f)); } catch (_) {}
    const u = user(f.owner);
    if (u) u.used = Math.max(0, (u.used || 0) - f.size);
    delete S.files[f.id];
    db.mark();
  }
  function fileView(f) {
    return { id: f.id, name: f.name, size: f.size, received: f.received, done: f.received === f.size, folder: f.folder,
             mime: f.mime, enc: !!f.enc, meta: f.meta || '', created: f.created, owner: f.owner };
  }
  function attachFiles(uid, ids, grant) {
    const out = [];
    for (const id of (Array.isArray(ids) ? ids : []).slice(0, 10)) {
      const f = S.files[id];
      if (!f || f.owner !== uid) fail('You can only attach your own files.');
      if (f.received !== f.size) fail('"' + f.name + '" has not finished uploading.');
      f.grants = f.grants || [];
      if (!f.grants.some((g) => g.conv === grant.conv && g.server === grant.server && g.channel === grant.channel)) f.grants.push(grant);
      out.push({ id: f.id, name: f.name, size: f.size, mime: f.mime, enc: !!f.enc });
    }
    db.mark();
    return out;
  }

  // ── sessions ──
  function newSession(uid, device) {
    const token = crypto.randomBytes(32).toString('base64url');
    S.sessions[sha256hex(token)] = { user: uid, created: now(), used: now(), device: str(device, 60) };
    const mine = Object.entries(S.sessions).filter(([, v]) => v.user === uid).sort((a, b) => a[1].used - b[1].used);
    while (mine.length > 20) delete S.sessions[mine.shift()[0]];
    db.mark();
    return token;
  }
  function sessionUser(token) {
    if (typeof token !== 'string' || token.length > 100) return null;
    const s = S.sessions[sha256hex(token)];
    if (!s) return null;
    if (!(user(s.user) || {}).bot && now() - s.used > 60 * 86400000) { delete S.sessions[sha256hex(token)]; db.mark(); return null; }
    const u = user(s.user);
    if (!u || u.banned) return null;
    if (now() - s.used > 3600000) { s.used = now(); db.mark(); }
    return u;
  }
  function tooManyFails(keys) {
    const t = now();
    for (const [k, max] of keys) {
      const list = (loginFails.get(k) || []).filter((x) => t - x < 15 * 60000);
      loginFails.set(k, list);
      if (list.length >= max) return true;
    }
    return false;
  }
  function noteFail(keys) { for (const [k] of keys) loginFails.get(k).push(now()); }
  const DUMMY = { salt: crypto.randomBytes(16).toString('hex'), hash: crypto.randomBytes(32).toString('hex') };
  async function checkSecret(secretHex, rec) {
    // unknown users and malformed keys take as long as a real check, so timing doesn't reveal who has an account
    const r = rec || DUMMY;
    const h = await scryptAsync(isHex(secretHex, 64) ? secretHex : '0'.repeat(64), Buffer.from(r.salt, 'hex'));
    return !!rec && isHex(secretHex, 64) && crypto.timingSafeEqual(h, Buffer.from(r.hash, 'hex'));
  }
  async function makeSecret(secretHex) {
    const salt = crypto.randomBytes(16);
    return { salt: salt.toString('hex'), hash: (await scryptAsync(secretHex, salt)).toString('hex') };
  }
  function blob(v, max) {
    if (typeof v !== 'string' || !v || v.length > max || !/^[A-Za-z0-9+/=_-]+$/.test(v)) fail('Bad key backup.');
    return v;
  }
  function kick(uid, why) {
    const cs = online.get(uid);
    if (cs) for (const c of [...cs]) { c.send({ ev: 'logout', reason: why }); c.close(); }
  }

  // ── operations ───────────────────────────────────────────────────────────
  const ops = dict();
  const open = (name, fn) => { ops[name] = { auth: false, fn }; };
  const auth = (name, fn) => { ops[name] = { auth: true, fn }; };

  open('ping', async () => ({ pong: now() }));
  open('hello', async () => ({ version: VERSION, quota: cfg.quota_bytes, maxFile: cfg.max_file_bytes, chunk: cfg.upload_chunk_max }));

  open('signup', async (c, a) => {
    const name = str(a.name, 40).toLowerCase();
    if (!NAME_RE.test(name)) fail('Usernames are 3–24 characters: letters, numbers, _ and .');
    if (S.names[name]) fail('That username is taken.');
    if (!bucket(ipBuckets, 'signup|' + c.ip, cfg.signups_per_ip_hour / 3600, cfg.signups_per_ip_hour)) fail('Too many new accounts from your network. Try again later.');
    if (diskLevel === 'full') fail('The server is full right now, so new accounts are paused. Please try again in a few days.');
    if (!isHex(a.authKey, 64) || !isHex(a.recAuth, 64)) fail('Bad sign-up data.');
    if (!isHex(a.edPub, 64) || !isHex(a.xPub, 64) || !isHex(a.sig, 128)) fail('Bad chat keys.');
    if (!ed25519Verify(a.edPub, 'codh-signup|' + name + '|' + a.edPub + '|' + a.xPub, a.sig)) fail('The chat keys did not check out.');
    if (S.keys[a.edPub]) fail('This device is already linked to the account "' + (user(S.keys[a.edPub]) || {}).name + '". Log in instead.');
    const backup = blob(a.backup, 4096), recBackup = blob(a.recBackup, 4096);
    const [authRec, recRec] = await Promise.all([makeSecret(a.authKey), makeSecret(a.recAuth)]);
    if (S.names[name]) fail('That username is taken.');  // someone else got it while we were hashing
    const uid = 'u' + newId(8);
    S.users[uid] = { id: uid, name, display: str(a.display, 32) || name, about: '', created: now(), lastSeen: now(),
                     auth: authRec, recovery: recRec, backup, recBackup, edPub: a.edPub, xPub: a.xPub,
                     used: 0, folders: ['/'], status: 'online' };
    S.names[name] = uid;
    S.keys[a.edPub] = uid;
    fs.mkdirSync(path.join(db.userDir(uid), 'files'), { recursive: true });  // this user's own storage folder
    db.mark();
    db.flush();  // their account and profile files exist straight away
    const token = newSession(uid, a.device);
    c.login(S.users[uid], token);
    return { token, me: profile(uid, uid), quota: quotaOf(user(uid)) };
  });

  open('login', async (c, a) => {
    const name = str(a.name, 40).toLowerCase();
    // wrong passwords are counted per name *and network* (10), per network (40) and per name from anywhere (200):
    // a stranger can't lock you out, and a botnet still can't guess for long
    const keys = [['n|' + name + '|' + c.ip, 10], ['ip|' + c.ip, 40], ['n|' + name, 200]];
    if (tooManyFails(keys)) fail('Too many wrong passwords. Wait 15 minutes and try again.');
    const u = user(S.names[name]);
    if (!(await checkSecret(a.authKey, u && u.auth)) || !u) { noteFail(keys); fail('Wrong username or password.'); }
    if (u.banned) fail('This account has been banned.');
    const token = newSession(u.id, a.device);
    c.login(u, token);
    return { token, me: profile(u.id, u.id), backup: u.backup, quota: quotaOf(u), used: u.used || 0 };
  });

  open('resume', async (c, a) => {
    const u = sessionUser(a.token);
    if (!u) fail('Please log in again.');
    c.login(u, a.token);
    return { me: profile(u.id, u.id), quota: quotaOf(u), used: u.used || 0 };
  });

  // recovery code: step 1 gets the key backup (sealed with the recovery code), step 2 sets a new password
  open('recover.fetch', async (c, a) => {
    const name = str(a.name, 40).toLowerCase();
    const keys = [['r|' + name + '|' + c.ip, 5], ['ip|' + c.ip, 40], ['r|' + name, 100]];
    if (tooManyFails(keys)) fail('Too many tries. Wait 15 minutes.');
    const u = user(S.names[name]);
    if (!(await checkSecret(a.recAuth, u && u.recovery)) || !u) { noteFail(keys); fail('That recovery code is not right.'); }
    return { recBackup: u.recBackup };
  });
  open('recover.reset', async (c, a) => {
    const name = str(a.name, 40).toLowerCase();
    const keys = [['r|' + name + '|' + c.ip, 5], ['ip|' + c.ip, 40], ['r|' + name, 100]];
    if (tooManyFails(keys)) fail('Too many tries. Wait 15 minutes.');
    const u = user(S.names[name]);
    if (!(await checkSecret(a.recAuth, u && u.recovery)) || !u) { noteFail(keys); fail('That recovery code is not right.'); }
    if (!isHex(a.authKey, 64)) fail('Bad new password.');
    u.auth = await makeSecret(a.authKey);
    u.backup = blob(a.backup, 4096);
    if (a.newRecAuth !== undefined) {  // a used recovery code can be replaced with a fresh one at the same time
      if (!isHex(a.newRecAuth, 64)) fail('Bad recovery code.');
      u.recovery = await makeSecret(a.newRecAuth);
      u.recBackup = blob(a.newRecBackup, 4096);
    }
    for (const [k, s] of Object.entries(S.sessions)) if (s.user === u.id) delete S.sessions[k];
    kick(u.id, 'password reset');
    db.mark();
    const token = newSession(u.id, a.device);
    c.login(u, token);
    return { token, me: profile(u.id, u.id), quota: quotaOf(u), used: u.used || 0 };
  });

  auth('password.change', async (c, a) => {
    const u = c.user;
    if (!(await checkSecret(a.oldAuthKey, u.auth))) fail('Your current password is wrong.');
    if (!isHex(a.authKey, 64)) fail('Bad new password.');
    u.auth = await makeSecret(a.authKey);
    u.backup = blob(a.backup, 4096);
    if (a.recAuth) {  // a fresh recovery code at the same time
      if (!isHex(a.recAuth, 64)) fail('Bad recovery code.');
      u.recovery = await makeSecret(a.recAuth);
      u.recBackup = blob(a.recBackup, 4096);
    }
    for (const [k, s] of Object.entries(S.sessions)) if (s.user === u.id && k !== c.sessionKey) delete S.sessions[k];
    db.mark();
    return { ok: true };
  });
  auth('logout', async (c, a) => {
    if (a.everywhere) {
      for (const [k, s] of Object.entries(S.sessions)) if (s.user === c.user.id) delete S.sessions[k];
      db.mark();
      kick(c.user.id, 'logged out everywhere');
    } else if (typeof a.token === 'string') {
      delete S.sessions[sha256hex(a.token)];
      db.mark();
    }
    return { ok: true };
  });

  // ── you ──
  auth('me.update', async (c, a) => {
    const u = c.user;
    if (a.display !== undefined) u.display = str(a.display, 32) || u.name;
    if (a.about !== undefined) u.about = str(a.about, 190);
    if (a.status !== undefined) {
      if (!['online', 'idle', 'dnd', 'invisible'].includes(a.status)) fail('Unknown status.');
      u.status = a.status;
    }
    if (a.card !== undefined) {  // the P2P contact card, so friends can reach you directly / over Tor
      if (a.card !== '' && !(typeof a.card === 'string' && a.card.startsWith('chc1:') && a.card.length <= 2048)) fail('Bad contact card.');
      u.card = a.card;
    }
    db.mark();
    presence(u.id);
    for (const f of fr(u.id).friends) sendTo(f, { ev: 'profile', user: profile(u.id, f) });
    return { me: profile(u.id, u.id) };
  });
  auth('user.get', async (c, a) => {
    const uid = a.id ? a.id : S.names[str(a.name, 40).toLowerCase()];
    const p = profile(uid, c.user.id);
    if (!p) fail('No such user.');
    return { user: p };
  });
  auth('user.search', async (c, a) => {
    const q = str(a.q, 24).toLowerCase();
    if (q.length < 3) return { users: [] };
    if (!bucket(opBuckets, 'search|' + c.user.id, 1, 10)) fail('Searching too fast. Wait a moment.');  // no bulk listing of accounts
    const out = [];
    for (const [n, id] of Object.entries(S.names)) {
      if (n.startsWith(q) && id !== c.user.id && !blocks(id, c.user.id)) out.push(profile(id, c.user.id));
      if (out.length >= 20) break;
    }
    return { users: out };
  });

  // ── friends ──
  function friendsView(uid) {
    const f = fr(uid);
    const list = (ids) => ids.map((x) => profile(x, uid)).filter(Boolean);
    return { friends: list(f.friends), incoming: list(f.in), outgoing: list(f.out), blocked: list(f.blocked) };
  }
  function pushFriends(uid) { sendTo(uid, Object.assign({ ev: 'friends' }, friendsView(uid))); }
  const without = (arr, x) => { const i = arr.indexOf(x); if (i >= 0) arr.splice(i, 1); };
  function befriend(a, b) {
    const fa = fr(a), fb = fr(b);
    without(fa.in, b); without(fa.out, b); without(fb.in, a); without(fb.out, a);
    if (!fa.friends.includes(b)) fa.friends.push(b);
    if (!fb.friends.includes(a)) fb.friends.push(a);
  }
  auth('friend.list', async (c) => friendsView(c.user.id));
  auth('friend.request', async (c, a) => {
    const me = c.user.id;
    const to = a.id || S.names[str(a.name, 40).toLowerCase()];
    if (!user(to)) fail('There is no user with that name.');
    if (to === me) fail("That's you!");
    if (user(to).bot || c.user.bot) fail("Bots can't be friends. Add bots to a server instead.");
    if (isFriend(me, to)) fail('You are already friends.');
    if (blocks(me, to)) fail('Unblock them first.');
    const fm = fr(me), ft = fr(to);
    if (fm.out.length >= 200) fail('You have too many friend requests waiting.');
    if (fm.in.includes(to)) befriend(me, to);           // they already asked you: you're friends now
    else if (!blocks(to, me) && !ft.in.includes(me)) { ft.in.push(me); fm.out.push(to); }
    else if (!fm.out.includes(to)) fm.out.push(to);     // blocked: looks sent, never arrives
    db.mark();
    pushFriends(me); pushFriends(to);
    if (isFriend(me, to)) { presence(me); presence(to); }
    return { friend: isFriend(me, to) };
  });
  auth('friend.accept', async (c, a) => {
    const me = c.user.id;
    if (!user(a.id)) fail('No such user.');
    if (!fr(me).in.includes(a.id)) fail('No friend request from them.');
    befriend(me, a.id);
    db.mark();
    pushFriends(me); pushFriends(a.id);
    return { ok: true };
  });
  auth('friend.decline', async (c, a) => {
    const me = c.user.id;
    if (!user(a.id)) fail('No such user.');
    without(fr(me).in, a.id); without(fr(a.id).out, me);
    without(fr(me).out, a.id); without(fr(a.id).in, me);  // also cancels your own request
    db.mark();
    pushFriends(me); pushFriends(a.id);
    return { ok: true };
  });
  auth('friend.remove', async (c, a) => {
    const me = c.user.id;
    if (!user(a.id)) fail('No such user.');
    without(fr(me).friends, a.id); without(fr(a.id).friends, me);
    db.mark();
    pushFriends(me); pushFriends(a.id);
    return { ok: true };
  });
  auth('friend.block', async (c, a) => {
    const me = c.user.id;
    if (!user(a.id) || a.id === me) fail('No such user.');
    const fm = fr(me), ft = fr(a.id);
    without(fm.friends, a.id); without(ft.friends, me); without(fm.in, a.id); without(ft.out, me);
    without(fm.out, a.id); without(ft.in, me);
    if (!fm.blocked.includes(a.id)) fm.blocked.push(a.id);
    db.mark();
    const dm = S.dms[[me, a.id].sort().join('|')];
    if (dm && calls.has(dm)) callEnd(dm, 'ended');
    pushFriends(me); pushFriends(a.id);
    return { ok: true };
  });
  auth('friend.unblock', async (c, a) => {
    without(fr(c.user.id).blocked, a.id);
    db.mark();
    pushFriends(c.user.id);
    return { ok: true };
  });

  // ── DMs & groups (end-to-end encrypted by the app) ──
  auth('conv.list', async (c) => {
    if (c.user.bot) fail("Bots can't use DMs or group chats.");
    const me = c.user.id;
    const list = Object.values(S.convs).filter((cv) => cv.members.includes(me)).map((cv) => convView(cv, me));
    list.sort((x, y) => y.last - x.last);
    return { convs: list };
  });
  auth('conv.self', async (c) => {
    if (c.user.bot) fail("Bots can't use DMs or group chats.");  // "Saved messages": a chat with just you (notes, testing)
    const me = c.user.id;
    const key = me + '|self';
    let cid = S.dms[key];
    if (!cid || !S.convs[cid]) {
      cid = 'n' + newId(8);
      S.convs[cid] = { id: cid, kind: 'self', name: 'Saved messages', members: [me], created: now() };
      S.dms[key] = cid;
      db.mark();
    }
    return { conv: convView(S.convs[cid], me) };
  });
  auth('conv.dm', async (c, a) => {
    if (c.user.bot) fail("Bots can't use DMs or group chats.");
    const me = c.user.id;
    if (!user(a.id) || a.id === me) fail('No such user.');
    if (!isFriend(me, a.id)) fail('You can only message friends. Send them a friend request first.');
    const key = [me, a.id].sort().join('|');
    let cid = S.dms[key];
    if (!cid || !S.convs[cid]) {
      cid = 'd' + newId(8);
      S.convs[cid] = { id: cid, kind: 'dm', members: [me, a.id], created: now() };
      S.dms[key] = cid;
      db.mark();
    }
    return { conv: convView(S.convs[cid], me) };
  });
  auth('group.create', async (c, a) => {
    if (c.user.bot) fail("Bots can't use DMs or group chats.");
    const me = c.user.id;
    const ids = [...new Set((Array.isArray(a.members) ? a.members : []).filter((x) => x !== me))];
    if (ids.length < 1) fail('Pick at least one friend.');
    if (ids.length > 49) fail('Groups can have up to 50 people.');
    for (const id of ids) if (!isFriend(me, id)) fail('You can only add friends to a group.');
    const cid = 'g' + newId(8);
    const cv = { id: cid, kind: 'group', name: str(a.name, 60) || 'Group', owner: me, members: [me, ...ids], created: now() };
    S.convs[cid] = cv;
    db.mark();
    for (const m of cv.members) sendTo(m, { ev: 'conv', what: 'added', conv: convView(cv, m) });
    return { conv: convView(cv, me) };
  });
  auth('group.add', async (c, a) => {
    const me = c.user.id;
    const cv = convFor(me, a.conv);
    if (cv.kind !== 'group') fail('That is not a group.');
    if (!isFriend(me, a.id)) fail('You can only add friends.');
    if (cv.members.includes(a.id)) fail('They are already in the group.');
    if (cv.members.length >= 50) fail('Groups can have up to 50 people.');
    cv.members.push(a.id);
    db.mark();
    for (const m of cv.members) sendTo(m, { ev: 'conv', what: m === a.id ? 'added' : 'updated', conv: convView(cv, m) });
    return { conv: convView(cv, me) };
  });
  auth('group.kick', async (c, a) => {
    const me = c.user.id;
    const cv = convFor(me, a.conv);
    if (cv.kind !== 'group' || cv.owner !== me) fail('Only the group owner can remove people.');
    if (!cv.members.includes(a.id) || a.id === me) fail('They are not in the group.');
    callDrop(cv.id, a.id);
    without(cv.members, a.id);
    db.mark();
    sendTo(a.id, { ev: 'conv', what: 'removed', id: cv.id });
    for (const m of cv.members) sendTo(m, { ev: 'conv', what: 'updated', conv: convView(cv, m) });
    return { ok: true };
  });
  auth('group.rename', async (c, a) => {
    const cv = convFor(c.user.id, a.conv);
    if (cv.kind !== 'group') fail('That is not a group.');
    cv.name = str(a.name, 60) || cv.name;
    db.mark();
    for (const m of cv.members) sendTo(m, { ev: 'conv', what: 'updated', conv: convView(cv, m) });
    return { conv: convView(cv, c.user.id) };
  });
  auth('group.leave', async (c, a) => {
    const me = c.user.id;
    const cv = convFor(me, a.conv);
    if (cv.kind !== 'group') fail('You can only leave groups.');
    callDrop(cv.id, me);
    without(cv.members, me);
    if (!cv.members.length) { delete S.convs[cv.id]; db.dropLog('c_' + cv.id); }
    else {
      if (cv.owner === me) cv.owner = cv.members[0];
      for (const m of cv.members) sendTo(m, { ev: 'conv', what: 'updated', conv: convView(cv, m) });
    }
    db.mark();
    return { ok: true };
  });

  // ── voice channels & calls ──
  // Everyone in a voice channel (key "server|channel") or a call (key "call|conv") is in one "room".
  // Audio/video packets reach the server over WebRTC (sfu.js) or, as a fallback, the TLS connection,
  // and are forwarded to the rest of the room. Apps from before 7.0 send µ-law "voice.audio" instead;
  // that is still relayed so old and new apps hear each other in voice channels.
  const voice = new Map();    // room key → Map(uid → {c, slot, media, muted, deafened, serverMuted, video, screen, at})
  const voiceOf = new Map();  // uid → room key
  const voiceBuckets = new Map(), mediaBuckets = new Map();
  const calls = new Map();    // conv id → {conv, from, video, key, started, ringing:Set, answered:Set, timer}
  const isCallKey = (key) => key.startsWith('call|');
  const K = { AUDIO: 1, VIDEO: 2, SCREEN: 3, CTRL: 4 };  // first byte of every media packet
  const sfu = cfg.webrtc ? createSfu({
    log: (m) => console.log(m), publicIp: cfg.sfu_public_ip, bindAddress: cfg.sfu_bind || undefined,
    portRangeBegin: cfg.sfu_port_min, portRangeEnd: cfg.sfu_port_max, iceServers: cfg.stun,
  }, options.webrtcModule) : null;

  function voiceList(key) {
    const room = voice.get(key);
    if (!room) return [];
    return [...room.entries()].map(([id, v]) => ({ id, slot: v.slot, media: v.media, muted: v.muted, deafened: v.deafened, serverMuted: v.serverMuted,
                                                   video: v.video, screen: v.screen, at: v.at }));
  }
  function freeSlot(room) {
    const used = new Set([...room.values()].map((v) => v.slot));
    let n = 1;
    while (used.has(n)) n++;
    return n;
  }
  function voiceBroadcast(sid, chid) {
    if (sid === 'call') return callBroadcast(chid);
    const sv = S.servers[sid];
    const ch = sv && sv.channels.find((x) => x.id === chid);
    if (!ch) return;
    sendMany(viewers(sv, ch), { ev: 'voice.state', server: sid, channel: chid, members: voiceList(sid + '|' + chid) });
  }
  function roomJoin(c, key, extra) {  // put c's user into a room (leaving any other)
    const me = c.user.id;
    if (voiceOf.get(me) && voiceOf.get(me) !== key) voiceLeave(me, 'switched');
    const room = voice.get(key) || new Map();
    const prev = room.get(me);
    if (prev && prev.c !== c) {
      const [a, b] = key.split('|');
      prev.c.send(a === 'call' ? { ev: 'call.left', conv: b, reason: 'joined on another device' }
                               : { ev: 'voice.left', server: a, channel: b, reason: 'joined on another device' });
    }
    const v = Object.assign({ c, slot: prev ? prev.slot : freeSlot(room), media: false, muted: false, deafened: false,
                              serverMuted: false, video: false, screen: false, at: now() }, prev ? { serverMuted: prev.serverMuted, at: prev.at } : {}, extra, { c });
    if (v.deafened) v.muted = true;
    room.set(me, v);
    voice.set(key, room);
    voiceOf.set(me, key);
    return v;
  }
  function voiceLeave(uid, why) {
    const key = voiceOf.get(uid);
    if (!key) return;
    voiceOf.delete(uid);
    const room = voice.get(key);
    const me = room && room.get(uid);
    if (room) { room.delete(uid); if (!room.size) voice.delete(key); }
    const [sid, chid] = key.split('|');
    if (me && why !== 'self') me.c.send(sid === 'call' ? { ev: 'call.left', conv: chid, reason: why } : { ev: 'voice.left', server: sid, channel: chid, reason: why });
    if (sid === 'call' && !voice.has(key)) return callEnd(chid, 'ended');
    voiceBroadcast(sid, chid);
  }
  function voiceLeaveConn(c) {  // the connection that joined went away
    const key = c.user && voiceOf.get(c.user.id);
    const room = key && voice.get(key);
    if (room && room.get(c.user.id) && room.get(c.user.id).c === c) voiceLeave(c.user.id, 'self');
  }
  function voiceLeaveServer(sid, uid, why) {
    const key = voiceOf.get(uid);
    if (key && key.startsWith(sid + '|')) voiceLeave(uid, why);
  }
  function voiceEmpty(sv, ch, why) {
    const room = voice.get(sv.id + '|' + ch.id);
    if (room) for (const uid of [...room.keys()]) voiceLeave(uid, why);
  }
  function voiceChannel(c, a) {
    const sv = serverFor(c.user.id, a.server);
    const ch = channelOf(sv, a.channel);
    if (ch.kind !== 'voice') fail('That is not a voice channel.');
    return { sv, ch };
  }
  function voiceTarget(c, a, bit) {
    const sv = serverFor(c.user.id, a.server);
    need(sv, c.user.id, bit);
    const key = voiceOf.get(a.id);
    if (!key || !key.startsWith(sv.id + '|')) fail("They aren't in a voice channel here.");
    if (a.id !== c.user.id && !above(sv, c.user.id, a.id)) fail('You cannot do that to someone with the same or a higher role.');
    return { sv, key };
  }

  // calls in DMs and group chats
  function callView(call) {
    return { conv: call.conv, from: call.from, video: call.video, key: call.key, started: call.started,
             ringing: [...call.ringing], members: voiceList('call|' + call.conv) };
  }
  function callBroadcast(conv) {
    const cv = S.convs[conv], call = calls.get(conv);
    if (cv && call) sendMany(cv.members, { ev: 'call.state', conv, call: callView(call) });
  }
  function callEnd(conv, why) {
    const call = calls.get(conv);
    if (!call) return;
    calls.delete(conv);
    clearTimeout(call.timer);
    const room = voice.get('call|' + conv);
    if (room) for (const uid of [...room.keys()]) voiceLeave(uid, why);
    const cv = S.convs[conv];
    if (cv) sendMany(cv.members, { ev: 'call.ended', conv, reason: why });
  }
  function callDrop(conv, uid) {  // someone left / was removed from the group
    const call = calls.get(conv);
    if (!call) return;
    if (voiceOf.get(uid) === 'call|' + conv) voiceLeave(uid, 'removed from the chat');
    if (call.ringing.delete(uid)) { sendTo(uid, { ev: 'call.ring.stop', conv }); callBroadcast(conv); }
  }
  function ringTimeout(conv) {
    const call = calls.get(conv);
    if (!call) return;
    const missed = [...call.ringing];
    call.ringing.clear();
    for (const uid of missed) sendTo(uid, { ev: 'call.ring.stop', conv, missed: true });
    const room = voice.get('call|' + conv);
    if (!call.answered.size && (!room || room.size <= 1)) return callEnd(conv, 'no answer');
    callBroadcast(conv);
  }
  function callJoin(c, cv, call, a) {
    const me = c.user.id;
    const v = roomJoin(c, 'call|' + cv.id, { media: true, muted: !!a.muted, deafened: !!a.deafened, video: !!a.video });
    if (me !== call.from) call.answered.add(me);
    if (call.ringing.delete(me)) sendTo(me, { ev: 'call.ring.stop', conv: cv.id, answered: true });
    callBroadcast(cv.id);
    return { call: callView(call), slot: v.slot, media: mediaInfo(c.user) };
  }

  // media: what the app needs to connect (TURN credentials expire, so it asks each time)
  function mediaInfo(u) {
    const ice = (cfg.stun || []).map((x) => ({ url: String(x) }));
    const host = cfg.turn_host || cfg.sfu_public_ip;
    if (cfg.turn_secret && host) {
      const username = Math.floor(now() / 1000 + cfg.turn_ttl_hours * 3600) + ':' + u.id;
      const password = crypto.createHmac('sha1', cfg.turn_secret).update(username).digest('base64');
      ice.push({ host, port: cfg.turn_port, user: username, pass: password, relay: 'udp' });
      ice.push({ host, port: cfg.turn_port, user: username, pass: password, relay: 'tcp' });
      if (cfg.turn_tls_port) ice.push({ host, port: cfg.turn_tls_port, user: username, pass: password, relay: 'tls' });
    }
    return { sfu: !!sfu, relay: true, ice, maxKbps: cfg.media_kbps };
  }
  function byteBudget(uid, n) {  // token bucket counted in bytes
    const rate = cfg.media_kbps * 125, t = now();
    let b = mediaBuckets.get(uid);
    if (!b) { b = { tokens: rate * 2, at: t }; mediaBuckets.set(uid, b); }
    b.tokens = Math.min(rate * 2, b.tokens + ((t - b.at) / 1000) * rate);
    b.at = t;
    if (b.tokens < n) return false;
    b.tokens -= n;
    return true;
  }
  function allowed(key, me, v, bit) {  // permission check, cached for 2 s (packets arrive 50×/s)
    const [sid, chid] = key.split('|');
    if (sid === 'call') return true;
    const t = now();
    if (!v.permAt || t - v.permAt > 2000) {
      const sv = S.servers[sid];
      const ch = sv && sv.channels.find((x) => x.id === chid);
      v.perms = ch ? channelPerms(sv, me, ch) : 0;
      v.permAt = t;
    }
    return has(v.perms, bit);
  }
  // One packet from c: [kind][payload]. Others get [kind][slot hi][slot lo][payload].
  function mediaIn(c, buf) {
    const me = c.user && c.user.id;
    if (!me || buf.length < 2 || buf.length > 65536) return;
    const key = voiceOf.get(me);
    const room = key && voice.get(key);
    const v = room && room.get(me);
    if (!v || v.c !== c) return;
    const kind = buf[0];
    if (kind === K.AUDIO) { if (v.muted || v.serverMuted || !allowed(key, me, v, P.SPEAK)) return; }
    else if (kind === K.VIDEO || kind === K.SCREEN) { if (!(kind === K.VIDEO ? v.video : v.screen) || !allowed(key, me, v, P.STREAM)) return; }
    else if (kind !== K.CTRL || buf.length > 512) return;
    if (!byteBudget(me, buf.length)) return;
    const out = Buffer.allocUnsafe(buf.length + 2);
    out[0] = kind;
    out.writeUInt16BE(v.slot, 1);
    buf.copy(out, 3, 1);
    const label = kind === K.VIDEO || kind === K.SCREEN ? 'v' : 'a';
    let b64 = null;
    for (const [uid, x] of room) {
      if (uid === me || !x.media || (kind === K.AUDIO && x.deafened)) continue;
      if (x.c.peer && x.c.peer.send(label, out)) continue;
      const sock = x.c.sock;  // fallback: over the TLS connection
      if (sock.destroyed || sock.writableLength > (label === 'a' ? 256 * 1024 : 128 * 1024)) continue;
      if (b64 === null) b64 = JSON.stringify({ ev: 'media', d: out.toString('base64') }) + '\n';
      sock.write(b64);
    }
  }

  // ── messages: DMs/groups (sealed body) and server channels (plain text over TLS) ──
  const noBots = (c) => { if (c.user.bot) fail("Bots can't use DMs or group chats."); };
  function target(c, a) {
    const me = c.user.id;
    if (a.conv) {
      noBots(c);
      const cv = convFor(me, a.conv);
      if (cv.kind === 'dm') {
        const other = cv.members.find((m) => m !== me);
        if (!isFriend(me, other)) fail('You are no longer friends with them.');
      }
      return { key: 'c_' + cv.id, members: cv.members, grant: { conv: cv.id }, where: { conv: cv.id }, perms: ALL };
    }
    const sv = serverFor(me, a.server);
    const ch = channelOf(sv, a.channel);
    const perms = channelPerms(sv, me, ch);
    if (!has(perms, P.VIEW_CHANNEL)) fail('That channel does not exist.');
    return { key: 's_' + sv.id + '_' + ch.id, members: viewers(sv, ch), grant: { server: sv.id, channel: ch.id },
             where: { server: sv.id, channel: ch.id }, sv, ch, perms };
  }
  function findMsg(t, id) {
    const m = db.history(t.key).find((x) => x.id === id);
    if (!m) fail('That message is gone.');
    return m;
  }
  function changed(t, m) {
    sendMany(t.members, Object.assign({ ev: 'msg.updated', msg: m }, t.where));
  }

  // AutoMod: returns null, or { rule, action } for the first rule the message breaks
  const lastMsgs = new Map();  // uid|server → [{text, at}]
  const slowSends = new Map();  // channel|uid → last send
  function automodHit(sv, ch, uid, text, mentionCount) {
    if (!sv.automod || !sv.automod.rules.length) return null;
    const p = basePerms(sv, uid);
    if (has(p, P.MANAGE_SERVER) || (user(uid) || {}).bot) return null;
    const lower = text.toLowerCase();
    const mine = (sv.members[uid] || {}).roles || [];
    for (const r of sv.automod.rules) {
      if (r.enabled === false) continue;
      if ((r.exemptRoles || []).some((x) => mine.includes(x)) || (r.exemptChannels || []).includes(ch.id)) continue;
      let hit = false;
      if (r.type === 'keyword') {
        hit = (r.keywords || []).some((k) => {
          const w = k.toLowerCase().trim();
          if (!w) return false;
          if (w.startsWith('*') || w.endsWith('*')) return lower.includes(w.replace(/\*/g, ''));
          return new RegExp('(^|[^\\p{L}\\p{N}])' + w.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '($|[^\\p{L}\\p{N}])', 'u').test(lower);
        });
      } else if (r.type === 'mention_spam') hit = mentionCount > (r.limit || 5);
      else if (r.type === 'links') {
        const links = text.match(/https?:\/\/[^\s<>]+/gi) || [];
        hit = links.some((l) => !(r.allow || []).some((d) => { try { return new URL(l).hostname.endsWith(d); } catch (_) { return false; } }));
      } else if (r.type === 'invites') hit = /codh:\/\/invite\/[A-Za-z0-9]+/i.test(text);
      else if (r.type === 'caps') {
        const letters = text.replace(/[^A-Za-z]/g, '');
        hit = letters.length >= 12 && letters.replace(/[^A-Z]/g, '').length / letters.length >= 0.7;
      } else if (r.type === 'spam') {
        const k = uid + '|' + sv.id;
        const recent = (lastMsgs.get(k) || []).filter((x) => now() - x.at < 30000);
        hit = recent.filter((x) => x.text === lower).length >= (r.limit || 3) - 1;
      }
      if (hit) return r;
    }
    return null;
  }
  function parseMentions(sv, text, perms) {
    const users = new Set(), roles = new Set();
    for (const m of text.matchAll(/<@([A-Za-z0-9_-]{4,20})>/g)) if (sv.members[m[1]]) users.add(m[1]);
    for (const m of text.matchAll(/<@&([A-Za-z0-9_-]{4,20})>/g)) {
      const r = roleOf(sv, m[1]);
      if (r && (r.mentionable || has(perms, P.MENTION_EVERYONE))) roles.add(r.id);
    }
    const everyone = /(^|\s)@(everyone|here)\b/.test(text) && has(perms, P.MENTION_EVERYONE);
    return { mentions: [...users], roleMentions: [...roles], everyone };
  }

  // slash commands that bots registered: "/roll 2d6" in a channel goes to the bot, not the channel
  const interactions = new Map();  // id → {bot, user, server, channel, name, at, replies}
  function routeCommand(c, t, text) {
    const mm = /^\/([a-z0-9_-]{1,32})(?:\s+([\s\S]*))?$/i.exec(text.trim());
    if (!mm) return null;
    const name = mm[1].toLowerCase();
    for (const b of botsIn(t.sv)) {
      const cmds = (S.bots[b] || {}).commands || [];
      if (!cmds.some((x) => x.name === name) || !canView(t.sv, b, t.ch)) continue;
      if (!has(t.perms, P.USE_COMMANDS)) fail("You can't use commands in this channel.");
      if (!online.has(b)) fail(((user(b) || {}).display || 'That bot') + ' is offline right now.');
      const id = 'i' + newId(9);
      const it = { id, bot: b, user: c.user.id, server: t.sv.id, channel: t.ch.id, name, args: (mm[2] || '').slice(0, 2000), at: now(), replies: 0 };
      interactions.set(id, it);
      sendTo(b, { ev: 'command', interaction: Object.assign({}, it, { userProfile: profile(c.user.id, null) }) });
      return { command: true, interaction: id, bot: b };
    }
    return null;
  }

  auth('msg.send', async (c, a) => {
    const me = c.user.id;
    if (!bucket(msgBuckets, me, 5, 15)) fail('Slow down a little.');
    const t = target(c, a);
    const m = { id: 'm' + newId(9), ts: now(), from: me };
    if (a.reply) m.reply = str(a.reply, 20);
    if (a.conv) {
      if (!a.body || typeof a.body !== 'object') fail('Missing message.');
      if (JSON.stringify(a.body).length > 65536) fail('That message is too long.');
      m.body = a.body;
    } else {
      need(t.sv, me, P.SEND_MESSAGES, t.ch);
      m.text = typeof a.text === 'string' ? a.text.replace(/\u0000/g, '').slice(0, 4000) : '';
      if (a.files && a.files.length) need(t.sv, me, P.ATTACH_FILES, t.ch);
      // slowmode
      const slow = t.ch.slowmode || 0;
      if (slow && !has(t.perms, P.MANAGE_MESSAGES) && !has(t.perms, P.MANAGE_CHANNELS)) {
        const sk = t.ch.id + '|' + me;
        const last = slowSends.get(sk) || 0;
        if (now() - last < slow * 1000) fail('Slowmode is on: wait ' + Math.ceil((slow * 1000 - (now() - last)) / 1000) + ' s.');
        slowSends.set(sk, now());
      }
      const cmd = m.text && m.text.startsWith('/') && !a.files ? routeCommand(c, t, m.text) : null;
      if (cmd) return cmd;
      const men = parseMentions(t.sv, m.text, t.perms);
      Object.assign(m, men);
      const rule = automodHit(t.sv, t.ch, me, m.text, men.mentions.length + men.roleMentions.length);
      const k = me + '|' + t.sv.id;
      lastMsgs.set(k, (lastMsgs.get(k) || []).filter((x) => now() - x.at < 30000).concat([{ text: m.text.toLowerCase(), at: now() }]).slice(-10));
      if (rule) {
        const alertCh = t.sv.channels.find((x) => x.id === t.sv.automod.alertChannel);
        if (alertCh) systemMessage(t.sv, alertCh, '🛡 AutoMod (' + rule.name + ') ' + (rule.action === 'alert' ? 'flagged' : 'blocked') +
                                   ' a message from <@' + me + '> in #' + t.ch.name + ': ' + m.text.slice(0, 300));
        audit(t.sv, 'automod', 'automod.' + rule.action, me, rule.name);
        if (rule.action === 'timeout') {
          t.sv.members[me].timeoutUntil = now() + int(rule.timeoutMinutes, 10, 1, 40320) * 60000;
          serverEvent(t.sv, 'members');
        }
        db.mark();
        if (rule.action !== 'alert') fail('🛡 AutoMod blocked this message (' + rule.name + ').');
      }
    }
    if (a.files) m.files = attachFiles(me, a.files, t.grant);
    if (!m.text && !m.body && !(m.files && m.files.length)) fail('Empty message.');
    db.append(t.key, m);
    sendMany(t.members, Object.assign({ ev: 'msg', msg: m }, t.where));
    return { id: m.id, ts: m.ts };
  });
  auth('msg.history', async (c, a) => {
    const t = target(c, a);
    if (t.sv && !has(t.perms, P.READ_HISTORY)) return { msgs: [], more: false };
    const list = db.history(t.key);
    const before = +a.before || Infinity;
    const lim = int(a.limit, 50, 1, 100);
    let end = list.length;
    while (end > 0 && list[end - 1].ts >= before) end--;
    return { msgs: list.slice(Math.max(0, end - lim), end), more: end > lim };
  });
  auth('msg.edit', async (c, a) => {
    const t = target(c, a);
    const m = findMsg(t, a.id);
    if (m.from !== c.user.id) fail('You can only edit your own messages.');
    const patch = { edited: now() };
    if (a.conv) {
      if (!a.body || typeof a.body !== 'object' || JSON.stringify(a.body).length > 65536) fail('Bad message.');
      patch.body = a.body;
    } else {
      patch.text = typeof a.text === 'string' ? a.text.replace(/\u0000/g, '').slice(0, 4000) : '';
      if (!patch.text) fail('Empty message.');
      Object.assign(patch, parseMentions(t.sv, patch.text, t.perms));
      const rule = automodHit(t.sv, t.ch, c.user.id, patch.text, patch.mentions.length);
      if (rule && rule.action !== 'alert') fail('🛡 AutoMod blocked this edit (' + rule.name + ').');
    }
    db.update(t.key, m.id, patch);
    changed(t, m);
    return { ok: true };
  });
  auth('msg.react', async (c, a) => {
    const t = target(c, a);
    if (t.sv) need(t.sv, c.user.id, P.ADD_REACTIONS, t.ch);
    const m = findMsg(t, a.id);
    const emoji = str(a.emoji, 16);
    if (!emoji) fail('Pick an emoji.');
    const reactions = Object.assign(dict(), m.reactions || {});
    const list = new Set(reactions[emoji] || []);
    if (a.on === false) list.delete(c.user.id); else list.add(c.user.id);
    if (list.size) reactions[emoji] = [...list]; else delete reactions[emoji];
    if (Object.keys(reactions).length > 20) fail('Too many different reactions on this message.');
    db.update(t.key, m.id, { reactions });
    changed(t, m);
    return { ok: true };
  });
  auth('msg.pin', async (c, a) => {
    const t = target(c, a);
    if (t.sv) need(t.sv, c.user.id, P.MANAGE_MESSAGES, t.ch);
    const m = findMsg(t, a.id);
    if (a.on !== false && db.history(t.key).filter((x) => x.pinned).length >= 50) fail('This channel has 50 pins already.');
    db.update(t.key, m.id, { pinned: a.on !== false });
    changed(t, m);
    if (t.sv) audit(t.sv, c.user.id, a.on === false ? 'msg.unpin' : 'msg.pin', m.id, t.ch.name);
    return { ok: true };
  });
  auth('msg.pins', async (c, a) => {
    const t = target(c, a);
    return { msgs: db.history(t.key).filter((x) => x.pinned) };
  });
  auth('msg.delete', async (c, a) => {
    const me = c.user.id;
    const t = target(c, a);
    const m = findMsg(t, a.id);
    const mod = t.sv && has(t.perms, P.MANAGE_MESSAGES);
    if (m.from !== me && !mod) fail('You can only delete your own messages.');
    db.remove(t.key, m.id);
    if (t.sv && m.from !== me) audit(t.sv, me, 'msg.delete', m.from, '#' + t.ch.name);
    sendMany(t.members, Object.assign({ ev: 'msg.deleted', id: m.id }, t.where));
    return { ok: true };
  });
  auth('typing', async (c, a) => {
    if (!bucket(opBuckets, 'typing|' + c.user.id, 1, 3)) return { ok: true };
    const t = target(c, a);
    sendMany(t.members.filter((m) => m !== c.user.id), Object.assign({ ev: 'typing', from: c.user.id }, t.where));
    return { ok: true };
  });

  // ── servers ──
  auth('server.list', async (c) => ({ servers: serversOf(c.user.id).map((sv) => serverView(sv, c.user.id, false)) }));
  auth('server.create', async (c, a) => {
    const me = c.user.id;
    if (c.user.bot) fail("Bots can't create servers.");
    const name = str(a.name, 60);
    if (!name) fail('Give the server a name.');
    if (Object.values(S.servers).filter((sv) => sv.owner === me).length >= 20) fail('You can own up to 20 servers.');
    if (serversOf(me).length >= 100) fail('You are in 100 servers already.');
    const sv = freshServer(name, me);
    if (a.icon) sv.icon = str(a.icon, 8);
    S.servers[sv.id] = sv;
    audit(sv, me, 'server.create', sv.id, name);
    db.mark();
    sendTo(me, { ev: 'server', what: 'added', server: serverView(sv, me, false) });
    return { server: serverView(sv, me, true) };
  });
  auth('server.get', async (c, a) => ({ server: serverView(serverFor(c.user.id, a.server), c.user.id, true) }));
  auth('server.update', async (c, a) => {
    const me = c.user.id;
    const sv = serverFor(me, a.server);
    need(sv, me, P.MANAGE_SERVER);
    const changes = [];
    if (a.name !== undefined) { sv.name = str(a.name, 60) || sv.name; changes.push('name'); }
    if (a.description !== undefined) { sv.description = str(a.description, 300); changes.push('description'); }
    if (a.icon !== undefined) { sv.icon = str(a.icon, 8); changes.push('icon'); }
    if (a.color !== undefined) { if (a.color && !HEX.test(a.color)) fail('Colors look like #ff4500.'); sv.color = a.color; changes.push('color'); }
    if (a.banner !== undefined) { if (a.banner && !HEX.test(a.banner)) fail('Colors look like #ff4500.'); sv.banner = a.banner; changes.push('banner'); }
    if (a.tags !== undefined) {
      sv.tags = [...new Set((Array.isArray(a.tags) ? a.tags : []).map((x) => str(x, 20).toLowerCase()).filter(Boolean))].slice(0, 5);
      changes.push('tags');
    }
    if (a.rules !== undefined) { sv.rules = typeof a.rules === 'string' ? a.rules.slice(0, 4000) : ''; changes.push('rules'); }
    if (a.public !== undefined) {
      if (a.public && !sv.description) fail('Add a description first: it shows in Find servers.');
      sv.public = !!a.public;
      changes.push(sv.public ? 'made public' : 'made private');
    }
    if (a.welcome !== undefined) {
      const w = a.welcome || {};
      if (w.channel && !sv.channels.find((x) => x.id === w.channel)) fail('Pick a channel for the welcome message.');
      sv.welcome = { enabled: !!w.enabled, channel: str(w.channel, 20), text: str(w.text, 300) || 'Welcome {user}!' };
      changes.push('welcome');
    }
    if (a.autoRoles !== undefined) {
      const ids = (Array.isArray(a.autoRoles) ? a.autoRoles : []).filter((r) => roleOf(sv, r) && r !== sv.id);
      for (const r of ids) if (roleOf(sv, r).position >= topPosition(sv, me)) fail('You can only auto-give roles below your own.');
      sv.autoRoles = ids.slice(0, 10);
      changes.push('auto roles');
    }
    if (a.minAccountAgeMin !== undefined) { sv.minAccountAgeMin = int(a.minAccountAgeMin, 0, 0, 10080); changes.push('verification'); }
    if (a.vanity !== undefined) {
      const v = str(a.vanity, 24).toLowerCase();
      if (v && !/^[a-z0-9-]{3,24}$/.test(v)) fail('Vanity links are 3–24 letters, numbers or dashes.');
      if (v && S.invites[v] && S.invites[v].server !== sv.id) fail('That vanity link is taken.');
      if (sv.vanity && S.invites[sv.vanity]) delete S.invites[sv.vanity];
      sv.vanity = v;
      if (v) S.invites[v] = { code: v, server: sv.id, by: me, created: now(), expires: 0, maxUses: 0, uses: 0, vanity: true };
      changes.push('vanity link');
    }
    if (a.membersInvite !== undefined) {  // older apps' switch = @everyone's Create invite
      const ev = roleOf(sv, sv.id);
      ev.perms = a.membersInvite ? ev.perms | P.CREATE_INVITE : ev.perms & ~P.CREATE_INVITE;
      changes.push('invites');
    }
    audit(sv, me, 'server.update', sv.id, changes.join(', '));
    db.mark();
    serverEvent(sv, 'updated');
    return { server: serverView(sv, me, true) };
  });
  auth('server.delete', async (c, a) => {
    const sv = serverFor(c.user.id, a.server);
    if (sv.owner !== c.user.id) fail('Only the owner can delete the server.');
    deleteServer(sv);
    return { ok: true };
  });
  auth('server.leave', async (c, a) => {
    const sv = serverFor(c.user.id, a.server);
    if (sv.owner === c.user.id) fail('You own this server. Give it to someone else first, or delete it.');
    audit(sv, c.user.id, 'member.leave', c.user.id);
    removeMember(sv, c.user.id, 'left');
    return { ok: true };
  });
  auth('server.transfer', async (c, a) => {
    const sv = serverFor(c.user.id, a.server);
    if (sv.owner !== c.user.id) fail('Only the owner can give the server away.');
    if (!sv.members[a.id] || (user(a.id) || {}).bot) fail('They are not in the server.');
    sv.owner = a.id;
    audit(sv, c.user.id, 'server.transfer', a.id);
    db.mark();
    serverEvent(sv, 'members');
    return { ok: true };
  });

  // Find servers: everything that's public
  auth('server.discover', async (c, a) => {
    const q = str(a.q, 60).toLowerCase();
    const tag = str(a.tag, 20).toLowerCase();
    let list = Object.values(S.servers).filter((sv) => sv.public && !sv.bans.includes(c.user.id));
    if (q) list = list.filter((sv) => (sv.name + ' ' + sv.description + ' ' + sv.tags.join(' ')).toLowerCase().includes(q));
    if (tag) list = list.filter((sv) => sv.tags.includes(tag));
    const sort = a.sort === 'new' ? (x, y) => y.created - x.created
      : a.sort === 'online' ? (x, y) => y.onlineCount - x.onlineCount : (x, y) => y.memberCount - x.memberCount;
    const views = list.map((sv) => Object.assign(serverSummary(sv), { joined: !!sv.members[c.user.id] })).sort(sort);
    const page = int(a.page, 0, 0, 1000);
    const tags = dict();
    for (const sv of Object.values(S.servers)) if (sv.public) for (const t of sv.tags) tags[t] = (tags[t] || 0) + 1;
    return { servers: views.slice(page * 30, page * 30 + 30), total: views.length,
             tags: Object.entries(tags).sort((x, y) => y[1] - x[1]).slice(0, 20).map(([t]) => t) };
  });
  auth('server.join', async (c, a) => {  // joining a public server needs no invite
    const sv = S.servers[a.server];
    if (!sv || !sv.public) fail('That server is private: you need an invite.');
    joinMember(sv, c.user.id, 'discovery');
    return { server: serverView(sv, c.user.id, true) };
  });

  // ── categories & channels ──
  function reorder(list) { list.sort((x, y) => x.position - y.position).forEach((x, i) => { x.position = i; }); }
  function checkOverwrites(sv, list) {
    if (!Array.isArray(list)) fail('Bad permissions.');
    if (list.length > 100) fail('Too many permission entries.');
    return list.map((o) => {
      const type = o.type === 'member' ? 'member' : 'role';
      if (type === 'role' ? !roleOf(sv, o.id) : !sv.members[o.id]) fail('Unknown role or member in the permissions.');
      return { type, id: o.id, allow: permBits(o.allow) & ~P.ADMINISTRATOR, deny: permBits(o.deny) & ~P.ADMINISTRATOR };
    });
  }
  auth('category.create', async (c, a) => {
    const sv = serverFor(c.user.id, a.server);
    need(sv, c.user.id, P.MANAGE_CHANNELS);
    if (sv.categories.length >= 50) fail('Servers can have up to 50 categories.');
    const k = { id: 'k' + newId(6), name: str(a.name, 40) || 'New category', position: sv.categories.length, overwrites: [] };
    sv.categories.push(k);
    audit(sv, c.user.id, 'category.create', k.id, k.name);
    db.mark();
    serverEvent(sv, 'channels');
    return { category: k };
  });
  auth('category.update', async (c, a) => {
    const sv = serverFor(c.user.id, a.server);
    need(sv, c.user.id, P.MANAGE_CHANNELS);
    const k = sv.categories.find((x) => x.id === a.category);
    if (!k) fail('No such category.');
    if (a.name !== undefined) k.name = str(a.name, 40) || k.name;
    if (a.move) { k.position += a.move > 0 ? 1.5 : -1.5; reorder(sv.categories); }
    if (a.overwrites !== undefined) { need(sv, c.user.id, P.MANAGE_ROLES); k.overwrites = checkOverwrites(sv, a.overwrites); }
    audit(sv, c.user.id, 'category.update', k.id, k.name);
    db.mark();
    serverEvent(sv, 'channels');
    return { ok: true };
  });
  auth('category.delete', async (c, a) => {
    const sv = serverFor(c.user.id, a.server);
    need(sv, c.user.id, P.MANAGE_CHANNELS);
    sv.categories = sv.categories.filter((x) => x.id !== a.category);
    for (const ch of sv.channels) if (ch.parent === a.category) ch.parent = '';
    audit(sv, c.user.id, 'category.delete', a.category);
    db.mark();
    serverEvent(sv, 'channels');
    return { ok: true };
  });
  const chanName = (n) => str(n, 40).toLowerCase().replace(/\s+/g, '-').replace(/[^\p{L}\p{N}_-]/gu, '');
  auth('channel.create', async (c, a) => {
    const me = c.user.id;
    const sv = serverFor(me, a.server);
    need(sv, me, P.MANAGE_CHANNELS);
    if (sv.channels.length >= 200) fail('Servers can have up to 200 channels.');
    const name = chanName(a.name);
    if (!name) fail('Give the channel a name.');
    const parent = a.parent && sv.categories.find((k) => k.id === a.parent) ? a.parent : '';
    const kind = ['announcement', 'voice'].includes(a.kind) ? a.kind : 'text';
    const ch = { id: 'c' + newId(6), name: kind === 'voice' ? str(a.name, 40) : name, topic: str(a.topic, 300), kind, parent,
                 position: sv.channels.filter((x) => x.parent === parent).length, slowmode: 0, userLimit: int(a.userLimit, 0, 0, 99), overwrites: [] };
    const ow = [];
    if (a.private) {
      ow.push({ type: 'role', id: sv.id, allow: 0, deny: P.VIEW_CHANNEL });
      for (const r of Array.isArray(a.allowRoles) ? a.allowRoles : [])
        if (roleOf(sv, r)) ow.push({ type: 'role', id: r, allow: P.VIEW_CHANNEL | P.SEND_MESSAGES | P.READ_HISTORY, deny: 0 });
      ow.push({ type: 'member', id: me, allow: P.VIEW_CHANNEL | P.SEND_MESSAGES | P.READ_HISTORY | P.CONNECT | P.SPEAK, deny: 0 });
      for (const o of ow) if (o.type === 'role' && o.id !== sv.id) o.allow |= P.CONNECT | P.SPEAK;
    }
    if (ch.kind === 'announcement') {  // everyone reads, only people who manage messages post
      const ev = ow.find((o) => o.type === 'role' && o.id === sv.id);
      if (ev) ev.deny |= P.SEND_MESSAGES; else ow.push({ type: 'role', id: sv.id, allow: 0, deny: P.SEND_MESSAGES });
    }
    if (ow.length || a.private || ch.kind === 'announcement') {
      // a channel with its own overwrites doesn't follow its category: copy the category's first
      const cat = sv.categories.find((k) => k.id === parent);
      ch.overwrites = (cat && cat.overwrites ? cat.overwrites.filter((o) => !ow.some((x) => x.type === o.type && x.id === o.id)) : []).concat(ow);
    }
    sv.channels.push(ch);
    audit(sv, me, 'channel.create', ch.id, '#' + name + (a.private ? ' (private)' : ''));
    db.mark();
    serverEvent(sv, 'channels');
    return { channel: { id: ch.id, name: ch.name }, server: serverView(sv, me, false) };
  });
  auth('channel.update', async (c, a) => {
    const me = c.user.id;
    const sv = serverFor(me, a.server);
    const ch = channelOf(sv, a.channel);
    need(sv, me, P.MANAGE_CHANNELS, ch);
    if (a.name !== undefined) ch.name = chanName(a.name) || ch.name;
    if (a.topic !== undefined) ch.topic = str(a.topic, 300);
    if (a.slowmode !== undefined) ch.slowmode = int(a.slowmode, 0, 0, 21600);
    if (a.kind !== undefined && ch.kind !== 'voice' && a.kind !== 'voice') ch.kind = a.kind === 'announcement' ? 'announcement' : 'text';
    if (a.userLimit !== undefined) ch.userLimit = int(a.userLimit, 0, 0, 99);
    if (a.name !== undefined && ch.kind === 'voice') ch.name = str(a.name, 40) || ch.name;  // voice names keep spaces & capitals
    if (a.parent !== undefined) ch.parent = sv.categories.find((k) => k.id === a.parent) ? a.parent : '';
    if (a.move) {
      const sib = sv.channels.filter((x) => x.parent === ch.parent);
      ch.position += a.move > 0 ? 1.5 : -1.5;
      reorder(sib);
    }
    if (a.overwrites !== undefined) { need(sv, me, P.MANAGE_ROLES); ch.overwrites = checkOverwrites(sv, a.overwrites); }
    if (a.private !== undefined) {  // shortcut: hide from @everyone (or show again)
      need(sv, me, P.MANAGE_ROLES);
      if (!ch.overwrites.length) ch.overwrites = overwritesOf(sv, ch).map((o) => Object.assign({}, o));
      let ev = ch.overwrites.find((o) => o.type === 'role' && o.id === sv.id);
      if (!ev) { ev = { type: 'role', id: sv.id, allow: 0, deny: 0 }; ch.overwrites.push(ev); }
      if (a.private) {
        ev.deny |= P.VIEW_CHANNEL; ev.allow &= ~P.VIEW_CHANNEL;
        for (const r of Array.isArray(a.allowRoles) ? a.allowRoles : []) {
          if (!roleOf(sv, r)) continue;
          let o = ch.overwrites.find((x) => x.type === 'role' && x.id === r);
          if (!o) { o = { type: 'role', id: r, allow: 0, deny: 0 }; ch.overwrites.push(o); }
          o.allow |= P.VIEW_CHANNEL | P.SEND_MESSAGES | P.READ_HISTORY;
        }
      } else ev.deny &= ~P.VIEW_CHANNEL;
    }
    audit(sv, me, 'channel.update', ch.id, '#' + ch.name);
    db.mark();
    serverEvent(sv, 'channels');
    return { server: serverView(sv, me, false) };
  });
  auth('channel.delete', async (c, a) => {
    const sv = serverFor(c.user.id, a.server);
    const ch = channelOf(sv, a.channel);
    need(sv, c.user.id, P.MANAGE_CHANNELS, ch);
    if (sv.channels.length <= 1) fail('A server needs at least one channel.');
    voiceEmpty(sv, ch, 'channel deleted');
    sv.channels = sv.channels.filter((x) => x.id !== a.channel);
    db.dropLog('s_' + sv.id + '_' + a.channel);
    for (const [id, h] of Object.entries(sv.webhooks)) if (h.channel === a.channel) { delete sv.webhooks[id]; delete S.hooks[id]; }
    audit(sv, c.user.id, 'channel.delete', a.channel, '#' + ch.name);
    db.mark();
    serverEvent(sv, 'channels');
    return { ok: true };
  });

  // ── roles ──
  function manageableRole(sv, me, rid) {
    const r = roleOf(sv, rid);
    if (!r) fail('No such role.');
    if (r.id !== sv.id && r.position >= topPosition(sv, me)) fail('You can only change roles below your highest role.');
    return r;
  }
  auth('role.create', async (c, a) => {
    const me = c.user.id;
    const sv = serverFor(me, a.server);
    const mine = need(sv, me, P.MANAGE_ROLES);
    if (sv.roles.length >= 100) fail('Servers can have up to 100 roles.');
    if (a.color && !HEX.test(a.color)) fail('Colors look like #ff4500.');
    for (const r of sv.roles) if (r.id !== sv.id) r.position++;  // like Discord: new roles start at the bottom
    const r = newRole(str(a.name, 40) || 'new role', permBits(a.perms) & mine, 1,
                      { color: a.color || '', hoist: !!a.hoist, mentionable: !!a.mentionable });
    sv.roles.push(r);
    audit(sv, me, 'role.create', r.id, r.name);
    db.mark();
    serverEvent(sv, 'roles');
    return { role: r };
  });
  auth('role.update', async (c, a) => {
    const me = c.user.id;
    const sv = serverFor(me, a.server);
    const mine = need(sv, me, P.MANAGE_ROLES);
    const r = manageableRole(sv, me, a.role);
    if (a.name !== undefined && r.id !== sv.id) r.name = str(a.name, 40) || r.name;
    if (a.color !== undefined) { if (a.color && !HEX.test(a.color)) fail('Colors look like #ff4500.'); r.color = a.color; }
    if (a.hoist !== undefined) r.hoist = !!a.hoist;
    if (a.mentionable !== undefined) r.mentionable = !!a.mentionable;
    if (a.perms !== undefined) {  // you can't hand out permissions you don't have yourself
      const want = permBits(a.perms);
      r.perms = (want & mine) | (r.perms & ~mine);
    }
    if (a.move && r.id !== sv.id) {
      const want = r.position + (a.move > 0 ? 1 : -1);
      const other = sv.roles.find((x) => x.position === want && x.id !== sv.id);
      if (want >= 1 && other && want < topPosition(sv, me)) { other.position = r.position; r.position = want; }
    }
    audit(sv, me, 'role.update', r.id, r.name);
    db.mark();
    serverEvent(sv, 'roles');
    return { role: r };
  });
  auth('role.delete', async (c, a) => {
    const me = c.user.id;
    const sv = serverFor(me, a.server);
    need(sv, me, P.MANAGE_ROLES);
    const r = manageableRole(sv, me, a.role);
    if (r.id === sv.id) fail("@everyone can't be deleted.");
    if (r.managed) fail("A bot's own role goes away when the bot is removed.");
    sv.roles = sv.roles.filter((x) => x.id !== r.id);
    reorder(sv.roles);
    for (const m of Object.values(sv.members)) m.roles = (m.roles || []).filter((x) => x !== r.id);
    for (const ch of sv.channels) ch.overwrites = ch.overwrites.filter((o) => o.id !== r.id);
    sv.autoRoles = sv.autoRoles.filter((x) => x !== r.id);
    audit(sv, me, 'role.delete', r.id, r.name);
    db.mark();
    serverEvent(sv, 'roles');
    return { ok: true };
  });

  // ── members ──
  auth('member.roles', async (c, a) => {
    const me = c.user.id;
    const sv = serverFor(me, a.server);
    need(sv, me, P.MANAGE_ROLES);
    const m = sv.members[a.id];
    if (!m) fail('They are not in the server.');
    if (a.id !== me && !above(sv, me, a.id) && sv.owner !== me) fail('You can only change roles of people below you.');
    const want = new Set((Array.isArray(a.roles) ? a.roles : []).filter((r) => roleOf(sv, r) && r !== sv.id));
    const now_ = new Set(m.roles || []);
    for (const r of new Set([...want, ...now_])) {
      if (want.has(r) === now_.has(r)) continue;
      const role = roleOf(sv, r);
      if (role && role.position >= topPosition(sv, me)) fail('You can only give or take roles below your highest role.');
      if (role && role.managed) fail("Bot roles can't be given to people.");
    }
    m.roles = [...want];
    audit(sv, me, 'member.roles', a.id, m.roles.map((r) => (roleOf(sv, r) || {}).name).join(', '));
    db.mark();
    serverEvent(sv, 'members');
    return { ok: true };
  });
  auth('member.nick', async (c, a) => {
    const me = c.user.id;
    const sv = serverFor(me, a.server);
    const id = a.id || me;
    if (!sv.members[id]) fail('They are not in the server.');
    if (id === me) need(sv, me, P.CHANGE_NICKNAME);
    else { need(sv, me, P.MANAGE_NICKNAMES); if (!above(sv, me, id)) fail('You can only rename people below you.'); }
    sv.members[id].nick = str(a.nick, 32);
    db.mark();
    serverEvent(sv, 'members');
    return { ok: true };
  });
  function moderate(c, a, bit) {
    const me = c.user.id;
    const sv = serverFor(me, a.server);
    need(sv, me, bit);
    if (!sv.members[a.id] || a.id === me) fail('They are not in the server.');
    if (!above(sv, me, a.id)) fail('You cannot do that to someone with the same or a higher role.');
    return sv;
  }
  auth('member.kick', async (c, a) => {
    const sv = moderate(c, a, P.KICK_MEMBERS);
    audit(sv, c.user.id, 'member.kick', a.id, str(a.reason, 200));
    removeMember(sv, a.id, 'kicked');
    return { ok: true };
  });
  auth('member.ban', async (c, a) => {
    const sv = moderate(c, a, P.BAN_MEMBERS);
    if (!sv.bans.includes(a.id)) sv.bans.push(a.id);
    audit(sv, c.user.id, 'member.ban', a.id, str(a.reason, 200));
    removeMember(sv, a.id, 'banned');
    return { ok: true };
  });
  auth('member.unban', async (c, a) => {
    const sv = serverFor(c.user.id, a.server);
    need(sv, c.user.id, P.BAN_MEMBERS);
    without(sv.bans, a.id);
    audit(sv, c.user.id, 'member.unban', a.id);
    db.mark();
    return { ok: true };
  });
  auth('ban.list', async (c, a) => {
    const sv = serverFor(c.user.id, a.server);
    need(sv, c.user.id, P.BAN_MEMBERS);
    return { bans: sv.bans.map((id) => profile(id, c.user.id) || { id, name: '(deleted)' }) };
  });
  auth('member.timeout', async (c, a) => {
    const sv = moderate(c, a, P.MODERATE_MEMBERS);
    const minutes = int(a.minutes, 0, 0, 40320);
    sv.members[a.id].timeoutUntil = minutes ? now() + minutes * 60000 : 0;
    audit(sv, c.user.id, minutes ? 'member.timeout' : 'member.untimeout', a.id, minutes ? minutes + ' min' : '');
    db.mark();
    serverEvent(sv, 'members');
    return { ok: true };
  });
  auth('member.role', async (c, a) => {  // older apps: owner hand-over, or Admin on/off
    const me = c.user.id;
    const sv = serverFor(me, a.server);
    if (sv.owner !== me) fail('Only the owner can do that.');
    if (!sv.members[a.id] || a.id === me) fail('They are not in the server.');
    if (a.role === 'owner') { sv.owner = a.id; audit(sv, me, 'server.transfer', a.id); }
    else {
      const admin = sv.roles.find((r) => r.name === 'Admin' && has(r.perms, P.ADMINISTRATOR) && !r.managed);
      if (!admin) fail('This server has no Admin role.');
      const m = sv.members[a.id];
      m.roles = (m.roles || []).filter((r) => r !== admin.id);
      if (a.role === 'admin') m.roles.push(admin.id);
    }
    db.mark();
    serverEvent(sv, 'members');
    return { ok: true };
  });
  auth('audit.list', async (c, a) => {
    const sv = serverFor(c.user.id, a.server);
    need(sv, c.user.id, P.VIEW_AUDIT_LOG);
    return { entries: sv.audit.slice(-200).reverse() };
  });

  // ── invites ──
  auth('invite.create', async (c, a) => {
    const me = c.user.id;
    const sv = serverFor(me, a.server);
    need(sv, me, P.CREATE_INVITE);
    const mine = Object.values(S.invites).filter((i) => i.server === sv.id);
    if (mine.length >= 100) fail('This server has too many invite links. Revoke some first.');
    let code;
    do code = crypto.randomBytes(6).toString('base64url').replace(/[-_]/g, 'x'); while (S.invites[code]);
    const hours = int(a.hours, 24 * 7, 0, 24 * 365);
    S.invites[code] = { code, server: sv.id, by: me, created: now(), expires: hours ? now() + hours * 3600000 : 0,
                        maxUses: int(a.maxUses, 0, 0, 10000), uses: 0 };
    audit(sv, me, 'invite.create', code);
    db.mark();
    return { invite: S.invites[code], link: 'codh://invite/' + code };
  });
  function liveInvite(code) {
    const inv = S.invites[str(code, 60).replace(/^codh:\/\/invite\//, '').replace(/\/$/, '')];
    if (!inv || !S.servers[inv.server]) fail('That invite is not valid.');
    if ((inv.expires && now() > inv.expires) || (inv.maxUses && inv.uses >= inv.maxUses)) fail('That invite has expired.');
    return inv;
  }
  auth('invite.info', async (c, a) => {
    const inv = liveInvite(a.code);
    const sv = S.servers[inv.server];
    return { server: Object.assign(serverSummary(sv), { joined: !!sv.members[c.user.id] }), by: profile(inv.by, c.user.id) };
  });
  auth('invite.join', async (c, a) => {
    const me = c.user.id;
    const inv = liveInvite(a.code);
    const sv = S.servers[inv.server];
    if (sv.members[me]) return { server: serverView(sv, me, true) };
    joinMember(sv, me, 'invite ' + inv.code);
    inv.uses++;
    db.mark();
    return { server: serverView(sv, me, true) };
  });
  auth('invite.list', async (c, a) => {
    const sv = serverFor(c.user.id, a.server);
    const all = has(basePerms(sv, c.user.id), P.MANAGE_SERVER);
    return { invites: Object.values(S.invites).filter((i) => i.server === sv.id && (all || i.by === c.user.id)) };
  });
  auth('invite.revoke', async (c, a) => {
    const inv = S.invites[a.code];
    if (!inv) fail('No such invite.');
    const sv = serverFor(c.user.id, inv.server);
    if (inv.by !== c.user.id) need(sv, c.user.id, P.MANAGE_SERVER);
    if (inv.vanity) sv.vanity = '';
    delete S.invites[a.code];
    audit(sv, c.user.id, 'invite.revoke', a.code);
    db.mark();
    return { ok: true };
  });

  // ── AutoMod ──
  const RULE_TYPES = ['keyword', 'mention_spam', 'links', 'invites', 'caps', 'spam'];
  auth('automod.set', async (c, a) => {
    const me = c.user.id;
    const sv = serverFor(me, a.server);
    need(sv, me, P.MANAGE_SERVER);
    const rules = (Array.isArray(a.rules) ? a.rules : []).slice(0, 20).map((r) => {
      if (!RULE_TYPES.includes(r.type)) fail('Unknown AutoMod rule type.');
      return {
        id: str(r.id, 20) || 'a' + newId(5), name: str(r.name, 60) || r.type, type: r.type, enabled: r.enabled !== false,
        keywords: (Array.isArray(r.keywords) ? r.keywords : []).map((k) => str(k, 60)).filter(Boolean).slice(0, 200),
        allow: (Array.isArray(r.allow) ? r.allow : []).map((d) => str(d, 100).toLowerCase()).filter(Boolean).slice(0, 50),
        limit: int(r.limit, r.type === 'spam' ? 3 : 5, 1, 50),
        action: ['block', 'alert', 'timeout'].includes(r.action) ? r.action : 'block',
        timeoutMinutes: int(r.timeoutMinutes, 10, 1, 40320),
        exemptRoles: (Array.isArray(r.exemptRoles) ? r.exemptRoles : []).filter((x) => roleOf(sv, x)),
        exemptChannels: (Array.isArray(r.exemptChannels) ? r.exemptChannels : []).filter((x) => sv.channels.some((ch) => ch.id === x)),
      };
    });
    const alert = a.alertChannel && sv.channels.find((x) => x.id === a.alertChannel) ? a.alertChannel : '';
    sv.automod = { rules, alertChannel: alert };
    audit(sv, me, 'automod.update', sv.id, rules.length + ' rules');
    db.mark();
    return { automod: sv.automod };
  });

  // ── bots: accounts you make, with a token, that join servers and answer slash commands ──
  const BOT_NAME = /^[a-z0-9_.]{3,24}$/;
  function myBot(c, id) {
    const b = S.bots[id];
    if (!b || b.owner !== c.user.id) fail('No such bot.');
    return b;
  }
  function botView(id) {
    const u = user(id), b = S.bots[id];
    return { id, name: u.name, display: u.display, about: u.about || '', commands: b.commands || [], created: b.created,
             online: online.has(id), servers: serversOf(id).map((sv) => ({ id: sv.id, name: sv.name })) };
  }
  function botToken(id) {
    for (const [k, s] of Object.entries(S.sessions)) if (s.user === id) delete S.sessions[k];
    kick(id, 'new token');
    return newSession(id, 'bot');
  }
  auth('bot.create', async (c, a) => {
    if (c.user.bot) fail("Bots can't make bots.");
    const name = str(a.name, 40).toLowerCase();
    if (!BOT_NAME.test(name)) fail('Bot names are 3–24 characters: letters, numbers, _ and .');
    if (S.names[name]) fail('That name is taken.');
    if (Object.values(S.bots).filter((b) => b.owner === c.user.id).length >= 10) fail('You can have up to 10 bots.');
    const id = 'b' + newId(8);
    S.users[id] = { id, name, display: str(a.display, 32) || name, about: str(a.about, 190), created: now(), lastSeen: 0,
                    bot: true, owner: c.user.id, used: 0, folders: ['/'], status: 'online' };
    S.names[name] = id;
    S.bots[id] = { owner: c.user.id, created: now(), commands: [] };
    db.mark();
    return { bot: botView(id), token: botToken(id) };
  });
  auth('bot.list', async (c) => ({ bots: Object.keys(S.bots).filter((id) => S.bots[id].owner === c.user.id).map(botView) }));
  auth('bot.update', async (c, a) => {
    myBot(c, a.id);
    const u = user(a.id);
    if (a.display !== undefined) u.display = str(a.display, 32) || u.name;
    if (a.about !== undefined) u.about = str(a.about, 190);
    db.mark();
    return { bot: botView(a.id) };
  });
  auth('bot.token', async (c, a) => { myBot(c, a.id); db.mark(); return { token: botToken(a.id) }; });
  auth('bot.delete', async (c, a) => {
    myBot(c, a.id);
    for (const sv of serversOf(a.id)) removeMember(sv, a.id, 'bot deleted');
    for (const [k, s] of Object.entries(S.sessions)) if (s.user === a.id) delete S.sessions[k];
    kick(a.id, 'deleted');
    delete S.names[user(a.id).name];
    delete S.users[a.id];
    delete S.bots[a.id];
    db.mark();
    return { ok: true };
  });
  auth('server.add_bot', async (c, a) => {
    const me = c.user.id;
    const sv = serverFor(me, a.server);
    const mine = need(sv, me, P.MANAGE_SERVER);
    const id = a.bot && S.bots[a.bot] ? a.bot : S.names[str(a.bot, 40).toLowerCase()];
    if (!id || !S.bots[id]) fail('There is no bot with that name.');
    if (sv.members[id]) fail('That bot is already in the server.');
    joinMember(sv, id, 'added by ' + c.user.name);
    const top = Math.min(topPosition(sv, me), sv.roles.length);
    for (const r of sv.roles) if (r.id !== sv.id && r.position >= top) r.position++;
    const role = newRole(user(id).display, permBits(a.perms === undefined ? DEFAULT_PERMS : a.perms) & mine,
                         Math.max(1, top), { color: '#9b59b6', managed: id });
    sv.roles.push(role);
    sv.members[id].roles.push(role.id);
    audit(sv, me, 'bot.add', id, user(id).name);
    db.mark();
    serverEvent(sv, 'members');
    return { server: serverView(sv, me, true) };
  });
  // as the bot:
  const asBot = (c) => { if (!c.user.bot) fail('Only bots can do that.'); return S.bots[c.user.id]; };
  auth('commands.set', async (c, a) => {
    const b = asBot(c);
    b.commands = (Array.isArray(a.commands) ? a.commands : []).slice(0, 50).map((x) => {
      const name = str(x.name, 32).toLowerCase();
      if (!/^[a-z0-9_-]{1,32}$/.test(name)) fail('Command names are 1–32 letters, numbers, _ or -.');
      return { name, description: str(x.description, 100), usage: str(x.usage, 100) };
    });
    db.mark();
    for (const sv of serversOf(c.user.id)) serverEvent(sv, 'commands');
    return { commands: b.commands };
  });
  auth('commands.list', async (c, a) => {
    const sv = serverFor(c.user.id, a.server);
    const out = [];
    for (const b of botsIn(sv)) for (const x of (S.bots[b] || {}).commands || []) out.push(Object.assign({ bot: b, botName: user(b).display }, x));
    return { commands: out };
  });
  auth('interaction.reply', async (c, a) => {
    asBot(c);
    const it = interactions.get(a.interaction);
    if (!it || it.bot !== c.user.id || now() - it.at > 15 * 60000) fail('That command has expired.');
    if (++it.replies > 5) fail('Too many replies to one command.');
    const text = typeof a.text === 'string' ? a.text.slice(0, 4000) : '';
    if (!text) fail('Empty reply.');
    if (a.ephemeral) {  // only the person who used the command sees it
      sendTo(it.user, { ev: 'ephemeral', server: it.server, channel: it.channel, from: c.user.id, text, command: it.name });
      return { ok: true };
    }
    const sv = S.servers[it.server];
    const ch = sv && sv.channels.find((x) => x.id === it.channel);
    if (!ch || !sv.members[c.user.id]) fail('The channel is gone.');
    const m = { id: 'm' + newId(9), ts: now(), from: c.user.id, text, command: { name: it.name, by: it.user, args: it.args.slice(0, 200) } };
    Object.assign(m, parseMentions(sv, text, channelPerms(sv, c.user.id, ch)));
    db.append('s_' + sv.id + '_' + ch.id, m);
    sendMany(viewers(sv, ch), { ev: 'msg', msg: m, server: sv.id, channel: ch.id });
    return { id: m.id };
  });

  // ── webhooks: post into a channel from anything that can send an HTTP request ──
  auth('webhook.create', async (c, a) => {
    const me = c.user.id;
    const sv = serverFor(me, a.server);
    const ch = channelOf(sv, a.channel);
    need(sv, me, P.MANAGE_WEBHOOKS, ch);
    if (Object.keys(sv.webhooks).length >= 30) fail('Up to 30 webhooks per server.');
    const id = 'w' + newId(8);
    const token = crypto.randomBytes(24).toString('base64url');
    sv.webhooks[id] = { id, channel: ch.id, name: str(a.name, 40) || 'Webhook', tokenHash: sha256hex(token), created: now(), by: me };
    S.hooks[id] = sv.id;
    audit(sv, me, 'webhook.create', id, '#' + ch.name);
    db.mark();
    return { webhook: { id, name: sv.webhooks[id].name, channel: ch.id }, path: '/hooks/' + id + '/' + token };
  });
  auth('webhook.list', async (c, a) => {
    const sv = serverFor(c.user.id, a.server);
    need(sv, c.user.id, P.MANAGE_WEBHOOKS);
    return { webhooks: Object.values(sv.webhooks).map((h) => ({ id: h.id, name: h.name, channel: h.channel, created: h.created, by: h.by })) };
  });
  auth('webhook.delete', async (c, a) => {
    const sv = serverFor(c.user.id, a.server);
    need(sv, c.user.id, P.MANAGE_WEBHOOKS);
    if (!sv.webhooks[a.id]) fail('No such webhook.');
    delete sv.webhooks[a.id];
    delete S.hooks[a.id];
    audit(sv, c.user.id, 'webhook.delete', a.id);
    db.mark();
    return { ok: true };
  });
  function runWebhook(id, token, body) {
    const sv = S.servers[S.hooks[id]];
    const h = sv && sv.webhooks[id];
    if (!h || !crypto.timingSafeEqual(Buffer.from(sha256hex(String(token))), Buffer.from(h.tokenHash))) return [404, { error: 'unknown webhook' }];
    if (!bucket(opBuckets, 'hook|' + id, 2, 10)) return [429, { error: 'slow down' }];
    const ch = sv.channels.find((x) => x.id === h.channel);
    if (!ch) return [404, { error: 'the channel is gone' }];
    const text = typeof body.content === 'string' ? body.content : typeof body.text === 'string' ? body.text : '';
    if (!text.trim()) return [400, { error: 'send {"content": "..."}' }];
    const m = { id: 'm' + newId(9), ts: now(), from: 'wh:' + id, text: text.replace(/\u0000/g, '').slice(0, 4000),
                author: { name: str(body.username, 32) || h.name, webhook: true }, mentions: [], roleMentions: [], everyone: false };
    for (const mm of m.text.matchAll(/<@([A-Za-z0-9_-]{4,20})>/g)) if (sv.members[mm[1]]) m.mentions.push(mm[1]);
    db.append('s_' + sv.id + '_' + ch.id, m);
    sendMany(viewers(sv, ch), { ev: 'msg', msg: m, server: sv.id, channel: ch.id });
    return [200, { id: m.id }];
  }


  // ── voice ──
  auth('voice.join', async (c, a) => {
    const me = c.user.id;
    const { sv, ch } = voiceChannel(c, a);
    const p = need(sv, me, P.CONNECT, ch);
    const key = sv.id + '|' + ch.id;
    const room = voice.get(key);
    if ((!room || !room.has(me)) && ch.userLimit && room && room.size >= ch.userLimit && !has(p, P.MOVE_MEMBERS)) fail('That voice channel is full.');
    const prev = room && room.get(me);
    const v = roomJoin(c, key, { media: !!a.media, muted: !!a.muted || (prev ? prev.muted : false), deafened: !!a.deafened,
                                 video: !!a.video && has(p, P.STREAM), at: now() });
    voiceBroadcast(sv.id, ch.id);
    const out = { members: voiceList(key), rate: 16000, canSpeak: has(p, P.SPEAK), canStream: has(p, P.STREAM), slot: v.slot };
    if (a.media) out.media = mediaInfo(c.user);
    return out;
  });
  auth('voice.leave', async (c) => {
    const key = voiceOf.get(c.user.id);
    if (key && !isCallKey(key)) voiceLeave(c.user.id, 'self');
    return { ok: true };
  });
  function mediaUpdate(c, a, key, isCall) {
    const v = key && voice.get(key) && voice.get(key).get(c.user.id);
    if (!v) fail(isCall ? "You aren't in this call." : "You aren't in a voice channel.");
    if (a.muted !== undefined) v.muted = !!a.muted;
    if (a.deafened !== undefined) { v.deafened = !!a.deafened; if (v.deafened) v.muted = true; }
    for (const k of ['video', 'screen']) {
      if (a[k] === undefined) continue;
      if (a[k] && !isCallKey(key)) {
        const [sid, chid] = key.split('|');
        const sv = S.servers[sid];
        const ch = sv && sv.channels.find((x) => x.id === chid);
        if (!ch || !has(channelPerms(sv, c.user.id, ch), P.STREAM)) fail("You don't have permission to use video here.");
      }
      v[k] = !!a[k];
    }
    const [sid, chid] = key.split('|');
    voiceBroadcast(sid, chid);
    return { ok: true };
  }
  auth('voice.update', async (c, a) => {
    const key = voiceOf.get(c.user.id);
    return mediaUpdate(c, a, key && !isCallKey(key) ? key : null);
  });
  auth('voice.audio', async (c, a) => {  // apps before 7.0: µ-law over the TLS connection, no reply
    const me = c.user.id;
    const key = voiceOf.get(me);
    const room = key && voice.get(key);
    const v = room && room.get(me);
    if (!v || v.c !== c || v.muted || v.serverMuted || isCallKey(key)) return {};
    if (typeof a.a !== 'string' || a.a.length > 6000) return {};
    if (!bucket(voiceBuckets, me, 60, 120)) return {};
    const [sid, chid] = key.split('|');
    const sv = S.servers[sid];
    const ch = sv && sv.channels.find((x) => x.id === chid);
    if (!ch || !has(channelPerms(sv, me, ch), P.SPEAK)) return {};
    const out = JSON.stringify({ ev: 'voice.audio', server: sid, channel: chid, from: me, seq: int(a.seq, 0, 0, 2 ** 31), rate: int(a.rate, 16000, 8000, 48000), a: a.a });
    for (const [uid, x] of room) if (uid !== me && !x.deafened && !x.c.sock.destroyed && x.c.sock.writableLength < 512 * 1024) x.c.sock.write(out + '\n');
    return {};
  });
  auth('voice.moderate', async (c, a) => {  // server mute (they can't talk until a moderator unmutes them)
    const { sv, key } = voiceTarget(c, a, P.MUTE_MEMBERS);
    voice.get(key).get(a.id).serverMuted = !!a.serverMute;
    audit(sv, c.user.id, a.serverMute ? 'voice.mute' : 'voice.unmute', a.id);
    db.mark();
    const [sid, chid] = key.split('|');
    voiceBroadcast(sid, chid);
    return { ok: true };
  });
  auth('voice.disconnect', async (c, a) => {
    const { sv } = voiceTarget(c, a, P.MOVE_MEMBERS);
    audit(sv, c.user.id, 'voice.disconnect', a.id);
    db.mark();
    voiceLeave(a.id, 'disconnected by a moderator');
    return { ok: true };
  });
  auth('voice.move', async (c, a) => {
    const { sv, key } = voiceTarget(c, a, P.MOVE_MEMBERS);
    const ch = channelOf(sv, a.channel);
    if (ch.kind !== 'voice') fail('That is not a voice channel.');
    if (!canView(sv, a.id, ch)) fail("They can't see that channel.");
    const v = voice.get(key).get(a.id);
    voiceLeave(a.id, 'moved');
    const nk = sv.id + '|' + ch.id;
    const room = voice.get(nk) || new Map();
    room.set(a.id, Object.assign({}, v, { at: now(), slot: freeSlot(room), permAt: 0, video: false, screen: false }));
    voice.set(nk, room);
    voiceOf.set(a.id, nk);
    v.c.send({ ev: 'voice.moved', server: sv.id, channel: ch.id, slot: room.get(a.id).slot });
    audit(sv, c.user.id, 'voice.move', a.id, '→ ' + ch.name);
    db.mark();
    voiceBroadcast(sv.id, ch.id);
    return { ok: true };
  });

  // ── calls (DMs & group chats): ring, answer, leave — media is end-to-end encrypted by the apps ──
  auth('call.start', async (c, a) => {
    noBots(c);
    const me = c.user.id;
    const cv = convFor(me, a.conv);
    const others = cv.members.filter((m) => m !== me);
    if (cv.kind === 'dm' && (blocks(others[0], me) || blocks(me, others[0]) || !isFriend(me, others[0]))) fail("You can't call them.");
    let call = calls.get(cv.id);
    if (!call) {
      if (!bucket(opBuckets, 'call|' + me, 0.2, 6)) fail('Too many calls. Wait a moment.');
      if (!a.key || typeof a.key !== 'object' || JSON.stringify(a.key).length > 32768) fail('Missing call key.');
      call = { conv: cv.id, from: me, video: !!a.video, key: a.key, started: now(), ringing: new Set(), answered: new Set() };
      for (const m of others) if (!blocks(m, me)) call.ringing.add(m);
      call.timer = setTimeout(() => ringTimeout(cv.id), cfg.ring_seconds * 1000);
      if (call.timer.unref) call.timer.unref();
      calls.set(cv.id, call);
      const ring = { ev: 'call.ring', conv: cv.id, from: profile(me, null), video: call.video, kind: cv.kind, name: cv.name || '', started: call.started };
      sendMany(call.ringing, ring);
    }
    return callJoin(c, cv, call, a);
  });
  auth('call.join', async (c, a) => {
    noBots(c);
    const cv = convFor(c.user.id, a.conv);
    const call = calls.get(cv.id);
    if (!call) fail('That call has ended.');
    return callJoin(c, cv, call, a);
  });
  auth('call.decline', async (c, a) => {
    const me = c.user.id;
    const cv = convFor(me, a.conv);
    const call = calls.get(cv.id);
    if (!call) return { ok: true };
    call.ringing.delete(me);
    sendTo(me, { ev: 'call.ring.stop', conv: cv.id });
    sendTo(call.from, { ev: 'call.declined', conv: cv.id, by: me });
    const room = voice.get('call|' + cv.id);
    if (cv.kind === 'dm' || (!call.ringing.size && !call.answered.size && (!room || room.size <= 1))) callEnd(cv.id, 'declined');
    else callBroadcast(cv.id);
    return { ok: true };
  });
  auth('call.leave', async (c, a) => {
    const me = c.user.id;
    const cv = convFor(me, a.conv);
    if (voiceOf.get(me) === 'call|' + cv.id) {
      voiceLeave(me, 'self');
      const room = voice.get('call|' + cv.id);  // a 1-to-1 call ends when either person hangs up
      if (cv.kind === 'dm' && calls.has(cv.id) && (!room || !calls.get(cv.id).ringing.size)) callEnd(cv.id, 'ended');
    }
    return { ok: true };
  });
  auth('call.update', async (c, a) => {
    const cv = convFor(c.user.id, a.conv);
    return mediaUpdate(c, a, voiceOf.get(c.user.id) === 'call|' + cv.id ? 'call|' + cv.id : null, true);
  });
  auth('call.list', async (c) => {  // calls going on in my chats (after the app restarts)
    const out = [];
    for (const call of calls.values()) { const cv = S.convs[call.conv]; if (cv && cv.members.includes(c.user.id)) out.push(callView(call)); }
    return { calls: out };
  });

  // ── WebRTC signalling & the media fallback ──
  auth('rtc.config', async (c) => mediaInfo(c.user));
  auth('rtc.offer', async (c, a) => {
    if (!sfu) fail('WebRTC is not available on this server — using the TLS relay.');
    if (typeof a.sdp !== 'string' || a.sdp.length > 20000) fail('Bad offer.');
    if (!bucket(opBuckets, 'rtc|' + c.user.id, 0.5, 5)) fail('Too many connection attempts.');
    if (c.peer) c.peer.close();
    const peer = sfu.open({
      onSignal: (sig) => c.send(Object.assign({ ev: 'rtc.signal' }, sig)),
      onPacket: (_label, buf) => mediaIn(c, buf),
      onState: (s) => c.send({ ev: 'rtc.state', state: s }),
    });
    c.peer = peer;
    try { peer.remote(a.sdp, a.type || 'offer'); } catch (e) { peer.close(); c.peer = null; fail('Bad offer.'); }
    return { ok: true };
  });
  auth('rtc.candidate', async (c, a) => { if (c.peer && bucket(opBuckets, 'cand|' + c.user.id, 20, 100)) { try { c.peer.candidate(String(a.cand || ''), a.mid); } catch (_) {} } return {}; });
  auth('rtc.close', async (c) => { if (c.peer) { c.peer.close(); c.peer = null; } return { ok: true }; });
  auth('media', async (c, a) => {  // the fallback: one base64 packet over the TLS connection, no reply
    if (typeof a.d === 'string' && a.d.length <= 90000) mediaIn(c, Buffer.from(a.d, 'base64'));
    return {};
  });

  // ── files: each user's own folder on this server ──
  auth('file.create', async (c, a) => {
    const u = c.user;
    const size = int(a.size, -1, -1, Number.MAX_SAFE_INTEGER);
    if (size < 0) fail('Bad file size.');
    if (size > cfg.max_file_bytes) fail('Files can be up to ' + Math.round(cfg.max_file_bytes / GiB) + ' GB.');
    const quota = quotaOf(u);
    const young = quota < (u.quota > 0 ? u.quota : cfg.quota_bytes);
    if ((u.used || 0) + size > quota)
      fail('Not enough space left in your storage (' + (quota / GiB).toFixed(quota < GiB ? 1 : 0) + ' GB' +
           (young ? ' for new accounts; it grows to ' + Math.round(cfg.quota_bytes / GiB) + ' GB after ' + cfg.new_account_hours + ' hours' : '') + ').');
    if (freeDisk() - size < cfg.min_free_disk_bytes) { checkDisk(); fail('The server is out of space right now. Try a smaller file later.'); }
    const folder = normFolder(a.folder);
    if (!u.folders.includes(folder)) fail('That folder does not exist.');
    if (typeof a.meta === 'string' && a.meta.length > 2048) fail('Bad file info.');
    const id = 'f' + newId(12);
    const f = { id, owner: u.id, name: safeName(a.name), size, received: 0, folder, mime: /^[a-z0-9.+-]+\/[a-z0-9.+-]+$/i.test(str(a.mime, 100)) ? str(a.mime, 100) : 'application/octet-stream',
                enc: !!a.enc, meta: typeof a.meta === 'string' ? a.meta : '', created: now(), grants: [] };
    fs.mkdirSync(path.join(db.userDir(u.id), 'files'), { recursive: true });
    fs.writeFileSync(db.blobPath(f), Buffer.alloc(0));
    S.files[id] = f;
    u.used = (u.used || 0) + size;  // reserved now, so parallel uploads can't go over the quota
    db.mark();
    return { file: fileView(f), chunk: cfg.upload_chunk_max };
  });
  auth('file.status', async (c, a) => {
    const f = S.files[a.id];
    if (!f || !canRead(c.user.id, f)) fail('No such file.');
    return { file: fileView(f) };
  });
  auth('file.list', async (c, a) => {
    const u = c.user;
    const folder = normFolder(a.folder);
    const depth = folder === '/' ? 1 : folder.split('/').length;
    const folders = u.folders.filter((p) => p !== '/' && p.split('/').length === depth + 1 && p.startsWith(folder === '/' ? '/' : folder + '/'));
    const files = Object.values(S.files).filter((f) => f.owner === u.id && f.folder === folder).map(fileView);
    files.sort((x, y) => y.created - x.created);
    return { folder, folders, files, used: u.used || 0, quota: quotaOf(u) };
  });
  auth('folder.create', async (c, a) => {
    const u = c.user;
    const p = normFolder(a.path);
    if (p === '/') fail('Give the folder a name.');
    if (u.folders.length >= 500) fail('You have too many folders.');
    const parts = p.split('/').slice(1);
    for (let i = 1; i <= parts.length; i++) {  // make the parents too
      const sub = '/' + parts.slice(0, i).join('/');
      if (!u.folders.includes(sub)) u.folders.push(sub);
    }
    db.mark();
    return { folder: p };
  });
  auth('folder.delete', async (c, a) => {
    const u = c.user;
    const p = normFolder(a.path);
    if (p === '/') fail('You cannot delete your main folder.');
    const inside = (x) => x === p || x.startsWith(p + '/');
    for (const f of Object.values(S.files)) if (f.owner === u.id && inside(f.folder)) deleteFile(f);
    u.folders = u.folders.filter((x) => !inside(x));
    db.mark();
    return { ok: true, used: u.used };
  });
  auth('file.move', async (c, a) => {
    const f = S.files[a.id];
    if (!f || f.owner !== c.user.id) fail('No such file.');
    const folder = normFolder(a.folder);
    if (!c.user.folders.includes(folder)) fail('That folder does not exist.');
    f.folder = folder;
    if (a.name) f.name = safeName(a.name);
    db.mark();
    return { file: fileView(f) };
  });
  auth('file.delete', async (c, a) => {
    const f = S.files[a.id];
    if (!f || f.owner !== c.user.id) fail('No such file.');
    deleteFile(f);
    return { ok: true, used: c.user.used };
  });

  // ── safety ──
  auth('report', async (c, a) => {
    if (!bucket(opBuckets, 'report|' + c.user.id, 20 / 3600, 20)) fail('You have sent a lot of reports. Try later.');
    S.reports.push({ at: now(), by: c.user.id, kind: str(a.kind, 20), id: str(a.id, 40), server: str(a.server, 20),
                     channel: str(a.channel, 20), conv: str(a.conv, 20), reason: str(a.reason, 500) });
    if (S.reports.length > 10000) S.reports.splice(0, S.reports.length - 10000);
    db.mark();
    return { ok: true };
  });
  const isAdmin = (c) => admins.has(c.user.name);
  auth('admin.reports', async (c) => { if (!isAdmin(c)) fail('Admins only.'); return { reports: S.reports.slice(-500) }; });
  auth('admin.ban', async (c, a) => {
    if (!isAdmin(c)) fail('Admins only.');
    const u = user(S.names[str(a.name, 40).toLowerCase()]);
    if (!u) fail('No such user.');
    u.banned = !a.unban;
    if (u.banned) {
      for (const [k, s] of Object.entries(S.sessions)) if (s.user === u.id) delete S.sessions[k];
      kick(u.id, 'banned');
    }
    db.mark();
    return { ok: true };
  });
  auth('admin.storage', async (c) => { if (!isAdmin(c)) fail('Admins only.'); return { storage: checkDisk() }; });
  auth('admin.quota', async (c, a) => {  // a bigger (or smaller) limit for one person; gb 0 = back to the default
    if (!isAdmin(c)) fail('Admins only.');
    const u = user(S.names[str(a.name, 40).toLowerCase()]);
    if (!u) fail('No such user.');
    const gb = Number(a.gb);
    if (!Number.isFinite(gb) || gb < 0 || gb > 100000) fail('Give the size in GB (0 = the default).');
    if (gb) u.quota = Math.round(gb * GiB); else delete u.quota;
    db.mark();
    return { name: u.name, quota: quotaOf(u), used: u.used || 0 };
  });
  auth('admin.delete_server', async (c, a) => {
    if (!isAdmin(c)) fail('Admins only.');
    const sv = S.servers[a.server];
    if (!sv) fail('No such server.');
    deleteServer(sv);
    return { ok: true };
  });

  // ── live connection: one JSON object per line, both ways ─────────────────
  class Client {
    constructor(sock, ip) {
      this.sock = sock;
      this.ip = ip;
      this.user = null;
      this.buf = '';
      this.seen = now();
      this.opened = now();
      sock.setNoDelay(true);
      sock.on('data', (d) => this.onData(d));
      sock.on('error', () => {});
      sock.on('end', () => sock.destroy());  // the HTTP server keeps half-open sockets: close ours too
      sock.on('close', () => this.gone());
    }
    send(o) {
      if (this.sock.destroyed) return;
      if (this.sock.writableLength > 8 * MiB) { this.close(); return; }  // not reading: drop them
      this.sock.write(JSON.stringify(o) + '\n');
    }
    close() { this.sock.destroy(); }
    login(u, token) {
      if (this.user && this.user.id !== u.id) this.gone();
      this.user = u;
      this.sessionKey = token ? sha256hex(token) : null;
      let set = online.get(u.id);
      const first = !set;
      if (!set) online.set(u.id, (set = new Set()));
      set.add(this);
      if (first) presence(u.id);
    }
    gone() {
      if (!this.user) return;
      voiceLeaveConn(this);
      if (this.peer) { this.peer.close(); this.peer = null; }
      const set = online.get(this.user.id);
      if (set) {
        set.delete(this);
        if (!set.size) {
          online.delete(this.user.id);
          this.user.lastSeen = now();
          db.mark();
          presence(this.user.id);
        }
      }
      this.user = null;
    }
    onData(d) {
      this.seen = now();
      this.buf += d.toString('utf8');
      if (this.buf.length > cfg.max_line_bytes && this.buf.indexOf('\n') < 0) { this.close(); return; }
      let i;
      while ((i = this.buf.indexOf('\n')) >= 0) {
        const line = this.buf.slice(0, i).trim();
        this.buf = this.buf.slice(i + 1);
        if (line) this.handle(line);
      }
    }
    async handle(line) {
      let req;
      try { req = parseRequest(line); } catch (_) { this.close(); return; }
      const re = req.id;
      const op = ops[req.op];
      try {
        if (!op) fail('Unknown request.');
        if (op.auth && !this.user) fail('Please log in.');
        if (!QUIET_OPS.has(req.op) && !bucket(opBuckets, this.user ? this.user.id : 'ip|' + this.ip, 20, 60)) fail('Too many requests. Slow down.');
        const out = await op.fn(this, req.args || {});
        if (re !== undefined) this.send(Object.assign({ re, ok: true }, out));
      } catch (e) {
        if (!(e instanceof UserError)) console.error(new Date().toISOString(), req.op, e);
        if (re !== undefined) this.send({ re, ok: false, error: e instanceof UserError ? e.message : 'Server error, try again.' });
      }
    }
  }
  const QUIET_OPS = new Set(['voice.audio', 'media', 'rtc.candidate']);  // streamed, limited separately
  const LIVE_ONLY = /^(rtc\.|call\.|media$|voice\.(join|leave|update|audio)$)/;  // need the live connection, not the HTTP API
  const clients = new Set();
  const reaper = setInterval(() => {
    const t = now();
    for (const c of clients) {
      if (t - c.seen > 95000) c.close();                        // the app pings every 30 s
      else if (!c.user && t - c.opened > 60000) c.close();      // connected but never logged in
    }
    for (const f of Object.values(S.files))  // abandoned uploads give their space back after a day
      if (f.received < f.size && t - f.created > 86400000) deleteFile(f);
    for (const [k, list] of loginFails) if (!list.length || t - list[list.length - 1] > 15 * 60000) loginFails.delete(k);
  }, 30000);
  reaper.unref();

  // ── HTTP: health, file upload and download ───────────────────────────────
  function bearer(req) {
    const h = req.headers.authorization || '';
    return h.startsWith('Bearer ') ? sessionUser(h.slice(7).trim()) : null;
  }
  function reply(res, code, obj) {
    const body = JSON.stringify(obj);
    res.writeHead(code, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body),
                          'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'no-store' });
    res.end(body);
  }
  function onRequest(req, res) {
    try { return handleRequest(req, res); } catch (e) {
      console.error(new Date().toISOString(), 'http', e);
      try { if (!res.headersSent) reply(res, 500, { error: 'Server error, try again.' }); else res.destroy(); } catch (_) {}
      return undefined;
    }
  }
  function handleRequest(req, res) {
    const url = new URL(req.url, 'http://x');
    if (url.pathname === '/health') return reply(res, 200, { ok: true, app: 'cod-hunter-accounts', version: VERSION });
    const hook = /^\/hooks\/(w[A-Za-z0-9_-]{8,16})\/([A-Za-z0-9_-]{20,64})$/.exec(url.pathname);
    const api = /^\/api\/([a-z_.]{2,40})$/.exec(url.pathname);
    if ((hook || api) && req.method === 'POST') {  // small JSON bodies: webhooks and the bot HTTP API
      let raw = '', big = false;
      req.on('data', (d) => { raw += d; if (raw.length > 70000) { big = true; req.destroy(); } });
      req.on('end', async () => {
        if (big) return;
        let body;
        try { body = raw ? parseRequest(raw) : {}; } catch (_) { return reply(res, 400, { error: 'send JSON' }); }
        if (hook) { const [code, out] = runWebhook(hook[1], hook[2], body); return reply(res, code, out); }
        const u = bearer(req);
        if (!u) return reply(res, 401, { error: 'Please log in (Authorization: Bearer <token>).' });
        const op = ops[api[1]];
        if (!op || !op.auth || LIVE_ONLY.test(api[1])) return reply(res, 404, { error: 'Unknown request.' });
        if (!bucket(opBuckets, u.id, 20, 60)) return reply(res, 429, { error: 'Too many requests. Slow down.' });
        const pseudo = { user: u, ip: (req.socket.remoteAddress || '').replace(/^::ffff:/, ''), send() {}, close() {}, login() {} };
        try { reply(res, 200, Object.assign({ ok: true }, await op.fn(pseudo, body))); }
        catch (e) {
          if (!(e instanceof UserError)) console.error(new Date().toISOString(), 'api', api[1], e);
          reply(res, e instanceof UserError ? 400 : 500, { ok: false, error: e instanceof UserError ? e.message : 'Server error, try again.' });
        }
      });
      return undefined;
    }
    const m = /^\/files\/(f[A-Za-z0-9_-]{16})$/.exec(url.pathname);
    if (!m) return reply(res, 404, { error: 'not found' });
    const u = bearer(req);
    if (!u) return reply(res, 401, { error: 'Please log in.' });
    const f = S.files[m[1]];
    if (req.method === 'PUT') {
      if (!f || f.owner !== u.id) return reply(res, 404, { error: 'No such file.' });
      const offset = int(url.searchParams.get('offset'), -1, -1, Number.MAX_SAFE_INTEGER);
      if (offset !== f.received) return reply(res, 409, { error: 'Wrong offset.', received: f.received });
      const max = Math.min(cfg.upload_chunk_max, f.size - f.received);
      const declared = +req.headers['content-length'];
      if (!(declared >= 0) || declared > max || (declared === 0 && f.size > 0)) return reply(res, 413, { error: 'Bad chunk size.', max });
      if (f.uploading) return reply(res, 409, { error: 'Already uploading.', received: f.received });
      f.uploading = true;
      const fd = fs.openSync(db.blobPath(f), 'r+');
      let got = 0, broken = false;
      req.on('data', (d) => {
        if (broken) return;
        if (got + d.length > declared) { broken = true; return; }
        fs.writeSync(fd, d, 0, d.length, offset + got);
        got += d.length;
      });
      let finished = false;
      const finish = (ok) => {
        if (finished) return;
        finished = true;
        f.uploading = false;
        fs.closeSync(fd);
        if (ok && !broken && got === declared) {
          f.received = offset + got;
          db.mark();
          if (f.received === f.size) sendTo(u.id, { ev: 'file.ready', file: fileView(f) });
          reply(res, 200, { received: f.received, done: f.received === f.size });
        } else {
          try { fs.truncateSync(db.blobPath(f), f.received); } catch (_) {}
          if (!res.headersSent) reply(res, 400, { error: 'Upload interrupted.', received: f.received });
        }
      };
      req.on('end', () => finish(true));
      req.on('aborted', () => finish(false));
      return undefined;
    }
    if (req.method === 'GET') {
      if (!f || !canRead(u.id, f)) return reply(res, 404, { error: 'No such file.' });
      if (f.received !== f.size) return reply(res, 409, { error: 'Still uploading.' });
      let start = 0;
      const range = /^bytes=(\d+)-$/.exec(req.headers.range || '');
      if (range) start = Math.min(+range[1], f.size);
      const headers = { 'Content-Type': f.enc ? 'application/octet-stream' : f.mime, 'Content-Length': f.size - start,
                        'Accept-Ranges': 'bytes', 'X-Content-Type-Options': 'nosniff',
                        'Content-Disposition': "attachment; filename=\"" + f.id + "\"; filename*=UTF-8''" + encodeURIComponent(f.enc ? f.id : f.name) };
      if (range) headers['Content-Range'] = 'bytes ' + start + '-' + (f.size - 1) + '/' + f.size;
      res.writeHead(range ? 206 : 200, headers);
      if (f.size - start === 0) return res.end();
      fs.createReadStream(db.blobPath(f), { start }).pipe(res);
      return undefined;
    }
    return reply(res, 405, { error: 'method not allowed' });
  }
  function onUpgrade(req, sock, head) {
    sock.on('error', () => {});
    if (req.url !== '/live' || String(req.headers.upgrade).toLowerCase() !== 'codh-live') { sock.destroy(); return; }
    const ip = (sock.remoteAddress || '').replace(/^::ffff:/, '');
    let n = 0;
    for (const x of clients) if (x.ip === ip) n++;
    if (n >= cfg.max_conns_per_ip) { sock.end('HTTP/1.1 429 Too Many Requests\r\nConnection: close\r\n\r\n'); return; }
    sock.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: codh-live\r\nConnection: Upgrade\r\n\r\n');
    const c = new Client(sock, ip);
    clients.add(c);
    sock.on('close', () => clients.delete(c));
    if (head && head.length) c.onData(head);  // bytes sent right after the request
  }

  let srv;
  const certFile = path.resolve(base, cfg.tls_cert), keyFile = path.resolve(base, cfg.tls_key);
  if (fs.existsSync(certFile) && fs.existsSync(keyFile)) {
    srv = https.createServer({ cert: fs.readFileSync(certFile), key: fs.readFileSync(keyFile), minVersion: 'TLSv1.2' }, onRequest);
  } else if (cfg.allow_plain_http) {
    srv = http.createServer(onRequest);
  } else {
    throw new Error('No TLS certificate at ' + certFile + ' — run setup.sh (or set allow_plain_http for local tests).');
  }
  srv.on('upgrade', onUpgrade);
  srv.requestTimeout = 0;  // big uploads take a while; each chunk is limited instead
  srv.headersTimeout = 30000;

  return {
    listen() {
      return new Promise((res, rej) => {
        const onErr = (e) => rej(e);
        srv.once('error', onErr);
        srv.listen(cfg.port, cfg.host, () => { srv.off('error', onErr); res(srv.address().port); });
      });
    },
    storage: () => storageReport(),
    webrtc: !!sfu,
    close() {
      clearInterval(reaper);
      for (const call of calls.values()) clearTimeout(call.timer);
      clearInterval(diskTimer);
      if (sfu) sfu.close();
      for (const c of clients) c.close();
      db.close();
      return new Promise((res) => srv.close(() => res()));
    },
    state: S,
    dataDir,
  };
}

module.exports = { createServer, VERSION };

// a startup problem, said plainly (the service log shows this line), instead of a stack trace
function explainStartup(e, where) {
  const p = e && e.path ? ' ' + e.path : '';
  switch (e && e.code) {
    case 'EACCES':
    case 'EPERM':
      return 'No permission to ' + (e.syscall || 'use') + p + '. The server runs as the user "codhunter": run setup.sh again, or ' +
             'sudo chown -R codhunter:codhunter' + (p || ' <folder>') + '.';
    case 'EROFS':
      return p.trim() + ' is read-only for the service. Everything it writes must be in the data folder; run setup.sh again ' +
             '(it lists that folder under ReadWritePaths in /etc/systemd/system/codhunter-server.service).';
    case 'ENOENT':
      return 'Missing:' + p + '. Run setup.sh again (it creates the certificate and folders).';
    case 'ENOSPC':
      return 'The disk is full' + p + '. Grow the EBS volume or free some space.';
    case 'EADDRINUSE':
      return 'Port ' + (e.port || '') + ' is already used by another program. See which: sudo ss -ltnp | grep ' + (e.port || '8443');
    case 'ERR_OSSL_PEM_NO_START_LINE':
    case 'ERR_OSSL_UNSUPPORTED':
      return 'The TLS certificate or key in certs/ is damaged. Move certs/ aside and run setup.sh again (then update server_pin.txt).';
    default:
      return (where ? where + ': ' : '') + (e && e.message ? e.message : String(e));
  }
}

if (require.main === module) {
  const fatal = (msg) => { console.error('STARTUP FAILED: ' + msg); process.exit(2); };
  const file = path.join(__dirname, 'config.json');
  let conf = {};
  try {
    if (fs.existsSync(file)) conf = JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (e) {
    fatal(e instanceof SyntaxError ? 'config.json is not valid JSON (' + e.message + '). Fix it, or copy config.example.json over it.' : explainStartup(e));
  }
  let server;
  try { server = createServer(conf); } catch (e) { fatal(explainStartup(e, 'starting')); }
  const gb = (b) => (b / GiB).toFixed(b < 10 * GiB ? 1 : 0) + ' GB';
  if (process.argv.includes('--check') || process.argv.includes('--storage')) {
    // a quick look without starting: folders, permissions, the disk, and how many people fit
    const r = server.storage();
    try {
      const probe = path.join(server.dataDir, 'database', '.write-test');
      fs.writeFileSync(probe, 'ok');
      fs.unlinkSync(probe);
    } catch (e) { fatal('The data folder can\'t be written: ' + explainStartup(e)); }
    console.log('COD Hunter account server ' + VERSION);
    console.log('  master folder:   ' + r.dataDir + '  (accounts/ profiles/ storage/ database/)');
    console.log('  disk:            ' + gb(r.diskBytes) + ', ' + gb(r.diskFreeBytes) + ' free (' + r.diskUsedPct + '% used)');
    console.log('  users:           ' + r.users + ' (' + r.usersStoringFiles + ' storing files), ' + gb(r.filesBytes) + ' of files');
    console.log('  per user:        ' + gb(r.quotaBytes) + ' limit; ' + r.guaranteedUsers + ' users would fit if everyone filled theirs');
    console.log('  promised:        ' + gb(r.promisedBytes) + ' in total = ' + r.overcommit + '× the disk (overselling: space is only used as people upload)');
    console.log('  average use:     ' + gb(r.averagePerUserBytes) + ' per user' + (r.roomForUsers !== null ? '; room for about ' + r.roomForUsers + ' more at that rate' : ''));
    console.log('  new sign-ups:    ' + (r.signupsOpen ? 'open' : 'PAUSED (disk over ' + (conf.disk_full_pct || 92) + '%)'));
    console.log('  WebRTC:          ' + (server.webrtc ? 'yes' : 'no (node-datachannel not installed: calls use the TLS relay)'));
    server.close().then(() => process.exit(0));
  } else {
    server.listen().then((port) => console.log('COD Hunter account server ' + VERSION + ' listening on ' + port + ' — master folder ' + server.dataDir))
      .catch((e) => { e.port = e.port || conf.port || 8443; fatal(explainStartup(e, 'listening')); });
    const stop = () => server.close().then(() => process.exit(0));
    process.on('SIGINT', stop);
    process.on('SIGTERM', stop);
    // one bad request must never take everyone offline: log it and keep serving
    process.on('uncaughtException', (e) => console.error(new Date().toISOString(), 'uncaught', e));
    process.on('unhandledRejection', (e) => console.error(new Date().toISOString(), 'unhandled', e));
  }
}
