# Security notes: Social hub, account server and cloud

This file records what has been checked and fixed, and what an independent reviewer should look at before
public sign-ups are opened. **It is an internal review, not a substitute for an external audit.**

## What protects what

| Asset | Protection |
|---|---|
| Connection to the account server | TLS; the app accepts **only** the certificate whose SHA-256 fingerprint is built in (`backend/server/server_pin.txt`). Release builds refuse to compile without one and never fall back to plain TCP. The pin is checked on every connection, including HTTPS file transfers, even when the system would trust the certificate (company proxies). |
| Passwords | Never sent. The app derives an auth key and an encryption key with scrypt (per-user salt = username); the server stores scrypt(auth key). |
| Chat keys | Sealed with the password-derived key (and separately with the recovery-code key) before upload; the server can't open them. |
| DMs, group chats, their files | End-to-end encrypted and signed by the sender; the server stores ciphertext only. |
| Calls (DM/group) | Each packet sealed with a random per-call key, itself sealed for each member. |
| Server channels, voice channels | TLS / DTLS in transit; readable by the server (needed for moderation and history). |
| Session / bot tokens | 256-bit random; stored as SHA-256 hashes; sessions expire after 60 idle days. |

## Fixed in this review (7.0.0, server 3.0)

1. **Certificate pinning is mandatory.** Empty `server_pin.txt` now stops the build with instructions.
   Several fingerprints are allowed, so you can roll to a new certificate without stranding users.
   Trust-on-first-use is only possible in a build made with `-DHUNTER_DEV_TRUST_FIRST_CERT=ON`, which prints a
   warning. Release builds also ignore `account.tls: false`.
2. **Pins on HTTPS file transfers** were only checked when the certificate was untrusted. Now they're also checked
   right after the handshake, before the login token is sent.
3. **Prototype pollution (critical).** Ids such as `__proto__` reached `Object.prototype`. Any logged-in user could,
   for example, set a timeout on every member of every server through `member.timeout`. All lookup tables are
   now prototype-free (also when loaded from disk), `__proto__`/`constructor`/`prototype` keys are removed from
   every request, and request names are looked up the same way.
4. **Account enumeration by timing.** Login and recovery attempts for unknown accounts returned immediately. They
   now do the same scrypt work and return the same message.
5. **Lockout of other people.** Ten wrong passwords for a *name* used to lock that account for everyone. Limits are
   now 10 per name and network, 40 per network, and 200 per name from anywhere.
6. **Bulk account listing.** User search needs 3 characters and is limited to 1 per second (burst 10).
7. **HTTP API resource abuse.** `rtc.*`, `call.*`, `media` and `voice.join/leave/update/audio` are refused over the
   HTTP API. Each `rtc.offer` there used to open a WebRTC port that was never closed.
8. **Connection floods.** At most 30 live connections per address (`max_conns_per_ip`). Refused before the protocol
   switch. Connections that never log in are closed after 60 s.
9. **Storage abuse by throwaway accounts.** Accounts younger than 72 h get 2 GB (`new_account_quota_bytes`,
   `new_account_hours`), then the normal 10 GB.
10. **Upload content type** must look like `type/subtype`; anything else is stored as `application/octet-stream`.
    Downloads are always `attachment` with `nosniff`.
11. **Recovery codes are single use.** A password reset replaces the code and shows the new one.
12. **Key-change warnings.** The app remembers each contact's signing key. If the server ever hands out a different
    one, it warns you and marks the chat "security key changed: verify" until you compare safety numbers. Chats you
    verified show "✔ verified".
13. **File shared in two channels** only recorded the first share. Not a leak, but people in the second channel
    couldn't open it.

Regression tests: `node tests/security_test.js` (135 checks) plus the existing server suites (account 88, servers 70,
voice 29, WebRTC 67, cloud 18).

## Known limits (accepted for now)

- **The server can serve a wrong key to a *new* contact.** End-to-end encryption assumes the key the server gives you
  the first time is real. Comparing safety numbers closes this gap, and key changes are flagged afterwards. There is
  no key transparency log.
- **Server and voice channels aren't end-to-end encrypted**, by design (moderation, history). The server admin can
  read them.
- **Usernames are public** (friend requests, mentions). Signing up with a taken name says so, as on Discord.
- **Metadata** (who talks to whom, when, sizes) is visible to the server.
- **A file stays readable by a chat or channel after its message is deleted**, until the owner deletes the file.
- **Self-signed certificate**: pinning makes this safe, but a stolen `server.key` means every app must be updated.
  Keep it private and plan rotation via a second pin line.
- **Rate limits are per process.** One server process is assumed; behind several, limits need a shared store.
- **Bot tokens don't expire**; revoke them in the app if leaked.

## Checklist for the external review

- Authentication: `signup`, `login`, `resume`, `recover.*`, `password.change`, session handling, the scrypt parameters
  in `core/accounts.cpp` (client) and `scryptAsync` (server).
- Authorization: `channelPerms`/`basePerms`/`above` (role hierarchy), every `auth(...)` op's checks, `canRead` for
  files, bots and webhooks (`/hooks/<id>/<token>`), the HTTP API (`/api/<op>`).
- Crypto: `core/accounts.cpp` (backup sealing, sealForMany/openForMe, file chunk sealing), `core/media.cpp` (call key
  sealing, per-sender keys, nonces), `core/p2p.cpp` (AEAD, HKDF, signatures).
- Uploads: resumable `PUT /files/<id>?offset=`, quotas, disk-full handling, path handling (`blobPath`).
- Abuse: AutoMod, reports, rate limits, connection caps, WebRTC (`sfu.js`) and coturn config (`setup.sh`:
  denied peer ranges, quotas).
- Infrastructure: the systemd unit's sandboxing, firewall rules, the AWS security group, backups of `data/`.
- Multi-user testing under load: many accounts, large servers, many simultaneous calls.

## Reporting a problem

Send it privately to the project owner, not as a public issue.
