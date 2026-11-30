'use strict';
// WebRTC media forwarder ("SFU") for the account server.
//
// Each app connection opens ONE WebRTC peer connection to this server with two data channels:
//   "a"  audio   — unordered, no retransmits (late audio is useless)
//   "v"  video   — unordered, packets dropped after 250 ms
// The server never decodes anything: it forwards each packet to the other people in the same
// voice channel or call (calls are end-to-end encrypted by the apps, so it couldn't anyway).
//
// node-datachannel (libdatachannel for Node) is optional. Without it the server still works and
// the apps send the same packets over their normal TLS connection instead (slower, but it works
// everywhere). setup.sh installs it.

const net = require('net');

function loadModule(log) {
  try {
    const m = require('node-datachannel');
    return m.PeerConnection ? m : (m.default && m.default.PeerConnection ? m.default : null);
  } catch (e) {
    if (log) log('WebRTC: node-datachannel is not installed (' + String(e.message || e).split('\n')[0] + ') — calls use the TLS relay');
    return null;
  }
}

function isPrivateIp(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split('.').map(Number);
    return a === 10 || a === 127 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254) || (a === 100 && b >= 64 && b <= 127);
  }
  return false;  // leave IPv6 alone
}

// "candidate:1 1 UDP 2122317823 172.31.5.6 50001 typ host" → the same with the public address
// (AWS gives the machine a private address and maps the public one onto it 1:1).
function rewriteCandidate(cand, publicIp) {
  if (!publicIp) return cand;
  const pre = cand.startsWith('a=') ? 'a=' : '';
  const parts = cand.slice(pre.length).split(' ');
  if (parts.length < 8 || parts[6] !== 'typ' || parts[7] !== 'host' || !isPrivateIp(parts[4])) return cand;
  parts[4] = publicIp;
  return pre + parts.join(' ');
}
function rewriteSdp(sdp, publicIp) {
  if (!publicIp) return sdp;
  return sdp.split(/\r?\n/).map((l) => (l.startsWith('a=candidate:') ? rewriteCandidate(l, publicIp) : l)).join('\r\n');
}

const LABELS = { a: { unordered: true, maxRetransmits: 0 }, v: { unordered: true, maxPacketLifeTime: 250 } };

function createSfu(opts = {}, mod) {
  const log = opts.log || (() => {});
  const ndc = mod === undefined ? loadModule(log) : mod;
  if (!ndc) return null;
  const peers = new Set();
  const conf = {
    iceServers: opts.iceServers || ['stun:stun.l.google.com:19302'],
    portRangeBegin: opts.portRangeBegin || 50000,
    portRangeEnd: opts.portRangeEnd || 50200,
    enableIceTcp: false,
    maxMessageSize: 262144,
  };
  if (opts.bindAddress) conf.bindAddress = opts.bindAddress;
  let n = 0;

  function open({ onSignal, onPacket, onState }) {
    const pc = new ndc.PeerConnection('codh-' + (++n), conf);
    const chans = {};
    let closed = false;
    const peer = {
      state: 'new',
      remote(sdp, type) {
        if (closed) return;
        const t = String(type || '').toLowerCase();
        if (t !== 'offer') throw new Error('expected an offer');
        pc.setRemoteDescription(String(sdp), t);
      },
      candidate(cand, mid) {
        if (closed || typeof cand !== 'string' || !cand) return;
        pc.addRemoteCandidate(cand, String(mid || '0'));
      },
      ready(label) { const dc = chans[label]; return !!(dc && dc.isOpen()); },
      send(label, buf) {
        const dc = chans[label];
        if (!dc || !dc.isOpen()) return false;
        if (dc.bufferedAmount() > (label === 'a' ? 64 * 1024 : 512 * 1024)) return true;  // congested: drop, but don't fall back
        try { return dc.sendMessageBinary(buf); } catch (_) { return false; }
      },
      close() {
        if (closed) return;
        closed = true;
        peers.delete(peer);
        for (const dc of Object.values(chans)) { try { dc.close(); } catch (_) {} }
        try { pc.close(); } catch (_) {}
        peer.state = 'closed';
      },
      stats() { try { return { rtt: pc.rtt(), sent: pc.bytesSent(), received: pc.bytesReceived() }; } catch (_) { return {}; } },
    };
    pc.onLocalDescription((sdp, type) => { if (!closed) onSignal({ sdp: rewriteSdp(sdp, opts.publicIp), type: String(type).toLowerCase() }); });
    pc.onLocalCandidate((cand, mid) => { if (!closed) onSignal({ cand: rewriteCandidate(cand, opts.publicIp), mid }); });
    pc.onStateChange((s) => {
      peer.state = String(s).toLowerCase();
      if (onState) onState(peer.state);
      if (peer.state === 'failed' || peer.state === 'closed') peer.close();
    });
    pc.onDataChannel((dc) => {
      const label = dc.getLabel();
      if (!LABELS[label] || chans[label]) { try { dc.close(); } catch (_) {} return; }
      chans[label] = dc;
      dc.onMessage((m) => { if (!closed && Buffer.isBuffer(m)) onPacket(label, m); });
      dc.onClosed(() => { if (chans[label] === dc) delete chans[label]; });
      if (dc.onError) dc.onError(() => {});
    });
    peers.add(peer);
    return peer;
  }

  return {
    open,
    count: () => peers.size,
    close() { for (const p of [...peers]) p.close(); if (ndc.cleanup) { try { ndc.cleanup(); } catch (_) {} } },
  };
}

module.exports = { createSfu, rewriteCandidate, rewriteSdp, isPrivateIp, LABELS };
