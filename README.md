# Account server (Social hub)

This is the server behind the app's **Social hub**. It handles:

- **Accounts:** sign up, log in, and a recovery code if you forget your password.
- **Friends and messages:** friend requests, DMs and group chats.
- **Servers:** channels, roles (owner, admin, member), kicks and bans, and invite links (`codh://invite/…`).
- **Presence:** online, away, do not disturb, invisible.
- **Storage:** a **folder for every user** (25 GB each by default) for "My files" and anything sent in chats.

It's one Node.js file (plus `sfu.js` for WebRTC). It runs next to your IRC relay on the AWS box. The only optional
package is `node-datachannel` for WebRTC, and `setup.sh` installs it together with coturn.

## Servers, bots and webhooks (server 2.0)

Servers work like Discord: roles with permission bits, categories, private channels with per-role overrides,
announcement channels, slowmode, AutoMod, timeouts, bans, welcome messages, auto-roles, vanity invites, an audit log,
and **Find servers** for servers their owners made public.

**Bots** are accounts a program logs in as. Make one in the app (Social hub → ⚙ Account → 🤖 My bots), then run
`backend/bots/example_bot.js`:

    CODH_TOKEN=<token> CODH_PIN=<fingerprint> node example_bot.js

A bot connects like the app (TLS, `GET /live`, `{"op":"resume","args":{"token":…}}`), registers commands with
`commands.set`, gets `command` events when someone types `/name args` and answers with `interaction.reply` (add
`"ephemeral": true` so only that person sees it). It also gets `msg`, `member.join` and `member.leave` events, and can
use any request its role allows (`msg.send`, `msg.react`, `member.timeout`…). Scripts can call the same requests over
plain HTTP: `POST /api/<request>` with `Authorization: Bearer <token>` and the arguments as JSON.

**Voice channels** relay audio through this server: `voice.join` / `voice.leave` / `voice.update` (mute, deafen),
then `voice.audio` packets (µ-law, 16 kHz, 40 ms, base64, no reply) that go to everyone else in the room. Moderators use
`voice.moderate` (mute for everyone), `voice.move` and `voice.disconnect`. Each person talking uses about 20 KB/s per
listener. A room of 10 people all talking is roughly 2 MB/s through the server, so keep busy rooms on a decent instance.

## WebRTC: voice channels, calls, video and screen share (server 3.0)

Apps from 7.0 open **one WebRTC connection to this server** (`rtc.offer` → `rtc.signal` answer and candidates →
`rtc.candidate`) with two data channels: `a` for Opus audio (no retransmits) and `v` for camera/screen frames
(dropped after 250 ms). `sfu.js` forwards every packet to the other people in the same voice channel or call: it is a
small **SFU** (selective forwarding unit), it never decodes anything, and each person uploads their stream once
however many people are listening.

- **Packets:** `[kind][payload]` from the app; others get `[kind][slot hi][slot lo][payload]`. Kinds: 1 audio,
  2 camera, 3 screen, 4 control. The slot number of each person is in `voice.state` / `call.state`.
- **No UDP? Still works:** if WebRTC can't connect (or `node-datachannel` isn't installed), the app sends the same
  packets as `{"op":"media","args":{"d":"<base64>"}}` over its TLS connection and gets `{"ev":"media"}` back.
  WebRTC and fallback users hear and see each other.
- **TURN:** `rtc.config` hands out short-lived coturn credentials (the `use-auth-secret` scheme: username
  `expiry:user`, password `HMAC-SHA1(turn_secret, username)`), so people behind strict firewalls can reach the
  SFU through TCP 3478 or TLS 5349.
- **Calls** in DMs and group chats: `call.start` (rings everyone: `call.ring`), `call.join`, `call.decline`,
  `call.leave`, `call.update` (mute, deafen, camera, screen), `call.list`. A call rings for `ring_seconds`; a 1-to-1
  call ends when either person hangs up, a group call when the last person leaves. The caller makes a random call key
  and seals it for every member with their account keys (like DMs), so **call audio and video are end-to-end
  encrypted**: the server only sees sealed packets.
- **Voice channels** gain camera and screen share, controlled by the new **Video** permission (on for everyone by
  default; existing servers get it on update). Apps older than 7.0 keep using the µ-law relay and still hear people.
- **Bandwidth:** audio is ~4 KB/s per speaker per listener, camera ~40–120 KB/s, screen ~60–200 KB/s. `media_kbps`
  (6000) caps what one person may send. A room of 5 people with cameras on is about 2–3 MB/s through the server.

### AWS ports for WebRTC

Add these inbound rules to the instance's security group (source `0.0.0.0/0`):

| Rule | Ports | For |
|---|---|---|
| Custom TCP | 8443 | the app's connection (needed) |
| Custom UDP | 50000–50200 | WebRTC to the SFU |
| Custom UDP + Custom TCP | 3478 | TURN (coturn) |
| Custom TCP | 5349 | TURN over TLS |
| Custom UDP | 49160–49200 | TURN relay ports |

Without the UDP rules everything still works through the TLS relay, only with more delay.

**Webhooks** (Server settings → Integrations) give you a secret address: `POST https://<server>:8443/hooks/<id>/<token>`
with `{"content": "text", "username": "Patch feed"}` posts into the channel.

## Who can read what

| What | Encryption | The server owner (you) can read it? |
|---|---|---|
| DMs, group chats | end-to-end (each message sealed for every member's keys and signed by the sender) | **No** |
| Files in DMs/groups and "My files" | end-to-end (sealed in 1 MiB chunks on the device) | **No** |
| Server channels | TLS in transit, stored as plain text | Yes, so channels can be moderated and history works anywhere |
| Calls in DMs / groups (voice, camera, screen) | end-to-end: each packet sealed with the call key, which is sealed for each member | **No** |
| Voice channels (voice, camera, screen) | DTLS (WebRTC) or TLS in transit, never stored | Could in principle, like Discord; nothing is recorded |
| Files posted in server channels | TLS in transit | Yes |
| Passwords | never sent: the app derives a login key (hashed again here with scrypt) and a separate key that stays on the device | **No** |

Your chat keys (the same ones the peer-to-peer Chat & calls page uses) are backed up on the server, sealed
with your password-derived key, so logging in on a new device gets them back. A second copy is sealed with
the recovery code. Calls between friends in the Social hub go through this server (above). Big direct transfers still go peer to peer, or over Tor, on the Chat & calls
page. Friends from your account show up there automatically.

## Install on the AWS box (once)

1. Copy this folder to the server, for example:
   `scp -r backend/server ec2-user@3.132.216.62:~/codhunter-server`
2. Install it as a service:
   `ssh ec2-user@3.132.216.62`, then `cd codhunter-server && sudo bash setup.sh`

   This installs Node.js if needed and creates `/opt/codhunter-server`. It also installs `node-datachannel`
   (WebRTC) and coturn (TURN), writes `/etc/coturn/turnserver.conf` with a random secret, and fills in
   `sfu_public_ip` and `turn_secret` in `config.json`. It also makes a TLS certificate
   (self-signed, so no domain is needed) and starts the `codhunter-server` service on **port 8443**, which
   restarts by itself after a reboot.
3. Open **TCP 8443** in the instance's **security group** (EC2 → Security → Edit inbound rules), plus the
   [WebRTC ports](#aws-ports-for-webrtc) for the best call quality.
4. The script prints a **certificate fingerprint**. Paste it on its own line into
   [`server_pin.txt`](server_pin.txt), then build the app. Every copy of the app then trusts exactly your
   server, so nobody can sit in the middle. **This is required:** the app won't build without it (a test build can
   use `-DHUNTER_DEV_TRUST_FIRST_CERT=ON`, which trusts the first certificate it sees; don't hand that copy out).
   Get it again any time on the server with `sudo bash /opt/codhunter-server/show_pin.sh`. Planning a new
   certificate? Put its fingerprint on a second line, ship that app update, then switch the server.
5. Edit `/opt/codhunter-server/config.json`: put your username in `"admins"` so you can ban users and read
   reports. Then run `sudo systemctl restart codhunter-server`.

To update later, copy the new `server.js` and `sfu.js` and run `sudo bash setup.sh` again. Your data, config and
certificate are kept.

## Settings (`/opt/codhunter-server/config.json`)

| Key | Default | |
|---|---|---|
| `port` | 8443 | TCP port (open it in the security group) |
| `quota_bytes` | 26843545600 (25 GB) | storage per user (a limit, not reserved up front) |
| `disk_warn_pct` / `disk_full_pct` | 80 / 92 | warn, then pause new sign-ups, at this disk use |
| `alert_url` | `""` | where to POST storage alerts (an ntfy.sh topic URL works) |
| `max_file_bytes` | 4294967296 (4 GB) | largest single file |
| `min_free_disk_bytes` | 2147483648 (2 GB) | uploads are refused when the disk gets this full |
| `admins` | `[]` | usernames that can ban accounts and read reports |
| `signups_per_ip_hour` | 5 | limits mass sign-ups from one network |
| `webrtc` | true | forward calls over WebRTC when `node-datachannel` is installed |
| `sfu_public_ip` | `""` | this machine's public IP (setup.sh fills it in; needed on AWS) |
| `sfu_port_min` / `sfu_port_max` | 50000 / 50200 | UDP ports for WebRTC |
| `turn_secret` / `turn_host` | `""` | coturn's `static-auth-secret` and address (`""` host = `sfu_public_ip`) |
| `media_kbps` | 6000 | most one person may send |
| `ring_seconds` | 45 | how long a call rings |

The app side is `data/config.json` → `"account": { "host": "3.132.216.62", "port": 8443 }`.

## Disk space: the 18 TB server

The account server runs on the big machine, **3.132.216.62** (private 172.31.16.179). Everything it knows is kept in
**one master folder** on its 18 TB volume (`/srv/codhunter/data`). The server creates the folder and everything in it
when it starts:

| Folder | What's in it |
|---|---|
| `accounts/<user id>.json` | login data (password *hashes* and sealed key backups only), friends, storage used, limit. Server-only (0600). |
| `profiles/<user id>.json` | the public profile: username, display name, about, status, public keys |
| `storage/<user id>/files/` | that person's own files: **25 GB each by default** |
| `database/state.json` | servers, chats, invites, sessions, the file index |
| `database/messages/*.jsonl` | message history, one file per chat or channel |

A person's three entries are made the moment they sign up. Older data folders (`db/`, `users/`) are moved into this
layout automatically on the first start.

**Overselling (thin provisioning).** The 25 GB is a *limit*, not a reservation: a new account takes no real space
until files are uploaded. 18 TB ÷ 25 GB = ~730 people if everyone filled their space completely. Real use is a small
fraction, so the same disk can hold thousands of accounts, as long as someone watches the disk:
- `sudo bash /opt/codhunter-server/storage_report.sh` shows disk use, users, GB actually used vs promised, the
  average per person, and how many more people fit at that rate.
- The server checks every 10 minutes. At **80%** full it logs a warning. At **92%** it pauses *new* sign-ups
  (everyone else keeps working) and says so in the app. Set `alert_url` in config.json to an ntfy.sh topic
  (for example `https://ntfy.sh/your-secret-topic`) to get these alerts on your phone.
- Uploads stop before the disk is completely full (`min_free_disk_bytes`, 0.5% of the disk).
- To add space: EC2 → Volumes → Modify (bigger, online, no downtime), then `sudo xfs_growfs /srv/codhunter`.
- Give one person more (or less): the admin request `admin.quota {name, gb}` (gb 0 = back to 25 GB). New accounts get
  2 GB for their first 72 hours.

**Set it up** (on 3.132.216.62, from the unzipped `codhunter-server` folder):
1. Find the big volume: `lsblk` (an 18T disk with nothing under it, usually `/dev/nvme1n1`).
2. `sudo bash setup.sh --format-volume /dev/nvme1n1`. It formats **only** an empty, unmounted disk (it refuses
   anything with a filesystem), mounts it at `/srv/codhunter` (also after reboots), and puts the data in
   `/srv/codhunter/data`. If the volume is already formatted and mounted, plain `sudo bash setup.sh` finds it.
   It also fills in this machine's public IP for WebRTC/TURN and keeps 0.5% of the disk free (max 100 GB).
3. Open the ports from [AWS ports for WebRTC](#aws-ports-for-webrtc) in **this** instance's security group.

**Move your existing accounts from the old server** (18.188.145.207), also on the new machine:
1. Copy your `.pem` key to the new machine, and allow SSH from 3.132.216.62 in the old instance's security group.
2. `sudo bash migrate.sh 18.188.145.207 /home/ec2-user/your-key.pem`

It stops the old server (a few minutes of downtime), copies accounts, chats, servers, files, settings and the
**certificate** (so `server_pin.txt` keeps the same fingerprint), starts the new one and checks it. The old server is
left switched off with its data untouched; the script prints the command to switch it back on.
Skip this if there's nothing to keep: then paste the new machine's fingerprint (`show_pin.sh`) into `server_pin.txt`.

Apps 7.0.2 and later connect to 3.132.216.62 (older copies that still have the old address in their settings are moved
over automatically). The P2P relay (your IRC server, port 6667) stays on 18.188.145.207 unless you move it too.

Uploads stop cleanly when the disk is nearly full, and unfinished uploads give their space back after 24 hours.
Back up with **EBS snapshots of the data volume** (Data Lifecycle Manager can take one every night).

## Where things are

- The master folder (`/srv/codhunter/data`): `accounts/`, `profiles/`, `storage/`, `database/`, see
  [Disk space](#disk-space-the-18-tb-server). Changes are saved every 2 s; only changed files are rewritten.
- `/opt/codhunter-server`: `server.js`, `sfu.js`, `config.json`, `certs/` and the helper scripts.

Back up the data folder (`/srv/codhunter/data` on the big server), for example with nightly EBS snapshots. The certificate's private key is in `certs/`: never
share it.

## Moderation

- Server owners and admins delete messages, kick and ban in their own servers.
- Reports from the app go to `admin.reports`. Admins listed in `config.json` can ban whole accounts.
- Rate limits: 20 requests/s per user, 5 messages/s, 20 reports/hour, 10 wrong passwords per 15 minutes per
  account, and limits on sign-ups per network.

Running a public chat and file service makes you responsible for what's hosted on it. Read and act on
reports, and follow the AWS acceptable-use policy.

## Protocol (for the curious)

The protocol is one TLS port:

- `GET /live` with `Upgrade: codh-live` opens a line-based JSON connection for requests
  (`{"id","op","args"}` → `{"re","ok",…}`) and live events (`{"ev":…}`).
- `PUT /files/<id>?offset=N` uploads a chunk, and `GET /files/<id>` downloads (with `Range`), both with
  `Authorization: Bearer <session>`.

`tests/account_server_test.js`, `tests/server_v2_test.js` and `tests/voice_test.js` run the whole thing against a local copy.
