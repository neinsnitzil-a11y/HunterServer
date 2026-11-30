#!/usr/bin/env node
// Example bot for the COD Hunter account server. Runs anywhere Node 18+ runs (your PC, the AWS box…).
//
//   1. In the app: Social hub → ⚙ Account → 🤖 My bots → New bot. Copy the token.
//   2. Add the bot to your server (same screen → Add to server) and give it a role.
//   3. Run:  CODH_TOKEN=<token> node example_bot.js
//      (Windows PowerShell:  $env:CODH_TOKEN="<token>"; node example_bot.js)
//
// Optional settings:
//   CODH_HOST (default 3.132.216.62), CODH_PORT (8443),
//   CODH_PIN (the server's certificate fingerprint from setup.sh; strongly recommended),
//   CODH_PLAIN=1 (no TLS: only for a local test server).
//
// The bot answers /ping, /roll, /flip, /loadout and /help. Add your own in COMMANDS below: each gets
// { args, user, server, channel } and returns a reply, or { text, ephemeral: true } so only that person sees it.
'use strict';
const net = require('net');
const tls = require('tls');
const crypto = require('crypto');

const HOST = process.env.CODH_HOST || '3.132.216.62';
const PORT = +(process.env.CODH_PORT || 8443);
const TOKEN = process.env.CODH_TOKEN || '';
const PIN = (process.env.CODH_PIN || '').replace(/:/g, '').toLowerCase();
const PLAIN = process.env.CODH_PLAIN === '1';
if (!TOKEN) { console.error('Set CODH_TOKEN to your bot token (Social hub → My bots).'); process.exit(1); }

const pick = (list) => list[Math.floor(Math.random() * list.length)];
const COMMANDS = {
  help: { description: 'What I can do', run: () => Object.entries(COMMANDS).map(([n, c]) => '/' + n + ' — ' + c.description).join('\n') },
  ping: { description: 'Check I am alive', run: () => '🏓 Pong!' },
  roll: {
    description: 'Roll dice, e.g. /roll 2d6',
    usage: '[count]d[sides]',
    run: ({ args }) => {
      const m = /^(\d{1,2})?d(\d{1,4})$/i.exec(args.trim() || 'd6');
      if (!m) return { text: 'Try /roll 2d6', ephemeral: true };
      const n = Math.max(1, Math.min(20, +(m[1] || 1))), sides = Math.max(2, +m[2]);
      const rolls = Array.from({ length: n }, () => 1 + crypto.randomInt(sides));
      return '🎲 ' + rolls.join(' + ') + (n > 1 ? ' = **' + rolls.reduce((a, b) => a + b, 0) + '**' : '');
    },
  },
  flip: { description: 'Heads or tails', run: () => (crypto.randomInt(2) ? '🪙 Heads' : '🪙 Tails') },
  loadout: {
    description: 'A random loadout to try',
    run: () => '🎯 Try: **' + pick(['an AR', 'an SMG', 'a sniper', 'an LMG', 'a shotgun', 'a marksman rifle']) + '** with ' +
      pick(['a suppressor', 'an extended mag', 'a long barrel', 'a laser', 'a fast-ADS stock']) + ', perks: ' +
      pick(['Ghost', 'Ninja', 'Quick fix', 'Tracker']) + ' + ' + pick(['Lightweight', 'Cold-blooded', 'Fast hands', 'Gung-ho']),
  },
};

let sock, buf = '', nextId = 0, retry = 2;
const waiting = new Map();
function call(op, args) {
  return new Promise((resolve, reject) => {
    const id = ++nextId;
    waiting.set(id, (m) => (m.ok ? resolve(m) : reject(new Error(m.error))));
    sock.write(JSON.stringify({ id, op, args }) + '\n');
  });
}

async function onCommand(it) {
  const cmd = COMMANDS[it.name];
  if (!cmd) return;
  let out;
  try { out = await cmd.run({ args: it.args || '', user: it.userProfile || { id: it.user }, server: it.server, channel: it.channel }); }
  catch (e) { out = { text: 'Something went wrong: ' + e.message, ephemeral: true }; }
  const reply = typeof out === 'string' ? { text: out } : out;
  await call('interaction.reply', { interaction: it.id, text: reply.text, ephemeral: !!reply.ephemeral })
    .catch((e) => console.error('reply failed:', e.message));
}

function handle(m) {
  if (m.re !== undefined) { const w = waiting.get(m.re); waiting.delete(m.re); if (w) w(m); return; }
  if (m.ev === 'command') onCommand(m.interaction);
  else if (m.ev === 'member.join') console.log('new member in', m.server + ':', m.user && m.user.display);
  else if (m.ev === 'logout') { console.error('Logged out:', m.reason, '(token reset?)'); process.exit(1); }
}

function connect() {
  const opts = { host: HOST, port: PORT };
  sock = PLAIN ? net.connect(opts) : tls.connect(Object.assign(opts, { rejectUnauthorized: false, servername: 'codhunter' }));
  sock.once(PLAIN ? 'connect' : 'secureConnect', () => {
    if (!PLAIN) {
      const fp = crypto.createHash('sha256').update(sock.getPeerCertificate().raw).digest('hex');
      if (PIN && fp !== PIN) { console.error('Certificate mismatch: not your server. Expected', PIN, 'got', fp); process.exit(1); }
      if (!PIN) console.warn('Tip: set CODH_PIN=' + fp + ' so the bot only ever talks to your server.');
    }
    sock.write('GET /live HTTP/1.1\r\nHost: ' + HOST + '\r\nUpgrade: codh-live\r\nConnection: Upgrade\r\n\r\n');
  });
  let upgraded = false;
  buf = '';
  sock.on('data', async (d) => {
    buf += d.toString('utf8');
    if (!upgraded) {
      const i = buf.indexOf('\r\n\r\n');
      if (i < 0) return;
      if (!buf.startsWith('HTTP/1.1 101')) { console.error('Not a COD Hunter account server.'); process.exit(1); }
      buf = buf.slice(i + 4);
      upgraded = true;
      try {
        const r = await call('resume', { token: TOKEN });
        await call('commands.set', { commands: Object.entries(COMMANDS).map(([name, c]) => ({ name, description: c.description, usage: c.usage || '' })) });
        retry = 2;
        console.log('Online as', r.me.display, '— commands:', Object.keys(COMMANDS).map((n) => '/' + n).join(' '));
      } catch (e) { console.error('Login failed:', e.message); process.exit(1); }
    }
    let i;
    while ((i = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, i).trim();
      buf = buf.slice(i + 1);
      if (line) { try { handle(JSON.parse(line)); } catch (_) {} }
    }
  });
  const ping = setInterval(() => { if (upgraded) call('ping', {}).catch(() => {}); }, 30000);
  sock.on('error', (e) => console.error('connection:', e.message));
  sock.on('close', () => {
    clearInterval(ping);
    for (const w of waiting.values()) w({ ok: false, error: 'disconnected' });
    waiting.clear();
    console.log('Disconnected — reconnecting in', retry, 's');
    setTimeout(connect, retry * 1000);
    retry = Math.min(retry * 2, 60);
  });
}
connect();
