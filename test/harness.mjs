// The relay bundle's guest program, as relay.skb carries it, in a realm of its own behind a
// host that stands in for seedkernel's: links that record what the relay writes, a clock
// the test moves, and the host calls the relay makes (`identity/sign` and `identity/verify` under
// the link scope with the relay's own key, SHA-256, AES-256-GCM, X25519, entropy,
// the ML-KEM module, and the ws module's masking and accept value). Slow readers, exact
// budget boundaries and timeouts are deterministic this way; test/relay.test.mjs also runs
// the bin over real sockets.

import assert from "node:assert/strict";
import vm from "node:vm";
import { readFileSync } from "node:fs";
import { createHash, randomBytes } from "node:crypto";
import { verifyBundle } from "seedkernel-wasm/bundle";
import { DOMAIN_LINK_SCOPE, mlkem, sodium } from "./channel.mjs";
import { OpArgs } from "seedkernel-wasm/op-frame";
import { DEFAULT_LIMITS, parseOptions, RELAY_BUNDLE, relayConfig } from "../relay.mjs";

const CONTACT_TAG = Buffer.from("seedkernel-contact-secret-v1\0");
const WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const u32 = (v) => Buffer.from([v >>> 24, (v >>> 16) & 255, (v >>> 8) & 255, v & 255]);
const settle = () => new Promise((r) => setImmediate(r));
const { guestSource: source, manifest } = verifyBundle(sodium, readFileSync(RELAY_BUNDLE));

/** What seedkernel's ws.wasm answers: a frame masked under the key its header carries, or
 *  the accept value for a key. */
function wsModule(req) {
  if (req[0] === 2) return Buffer.from(createHash("sha1").update(Buffer.from(req.subarray(1)).toString() + WS_GUID).digest("base64"));
  const f = Buffer.from(req.subarray(1)), len7 = f[1] & 0x7f, head = (len7 === 127 ? 10 : len7 === 126 ? 4 : 2) + 4;
  for (let i = head; i < f.length; i++) f[i] ^= f[head - 4 + ((i - head) & 3)];
  return f;
}

/** One socket as the relay sees it, and what the test does to it. `backlog` is what its
 *  reader has not yet taken: a reader keeping up takes each write at once, and one behind
 *  holds it too. `full` is a reader that has stopped well behind. A `halfOpen` client
 *  keeps its side open once the relay ends the socket, which lingers until `finish`. What a
 *  client sends while the relay has the link paused is held until it is read again. */
class Link {
  writes = [];
  closed = false;
  destroyed = false;
  ended = false;
  paused = false;
  halfOpen = false;
  backlog = 0;
  held = [];
  constructor(relay, linkId) { this.relay = relay; this.linkId = linkId; }
  set full(on) { this.backlog = on ? 128 * 1024 : 0; }
  /** Bytes from the client. */
  data(bytes) { this.held.push(bytes); return this.deliver(); }
  /** What the client sent goes to the relay, a read at a time, for as long as it reads. */
  async deliver() {
    while (!this.paused && this.held.length > 0) await this.relay.event(new OpArgs("linkBytes").u32(this.linkId).blob(this.held.shift()));
  }
  /** The reader catches up. */
  drain() { this.backlog = 0; }
  /** A socket the relay ended goes: the client closed its side, or the linger ran out. */
  finish() {
    return this.relay.event(new OpArgs("linkClosed").u32(this.linkId));
  }
  /** The client goes. */
  destroy() {
    if (this.closed) return settle();
    this.closed = this.destroyed = true;
    return this.relay.event(new OpArgs("linkClosed").u32(this.linkId));
  }
}

/** A relay started with `args` on the command line. */
export async function relayRealm(args = []) {
  const options = parseOptions(args);
  const logs = [], links = new Map(), sent = [];
  let now = 0, wakeAt = Infinity, nextId = 0, nextSocket = 0;
  const id = sodium.crypto_sign_keypair();
  /** `[npub 12][key 32][adLen u32][ad][msg]`, as seedkernel's guest seam reads it. */
  const aead = (a) => {
    const adLen = a.readUInt32BE(44);
    return { npub: a.subarray(0, 12), key: a.subarray(12, 44), ad: adLen ? a.subarray(48, 48 + adLen) : null, msg: a.subarray(48 + adLen) };
  };
  const answer = (bytes) => Promise.resolve(new Uint8Array(bytes));
  const calls = {
    "link/send": (a) => {
      const link = links.get(a.readUInt32BE(0)), bytes = a.subarray(4);
      if (!link || link.closed) return answer(u32(0));
      if (bytes.length > 0) link.writes.push(Buffer.from(bytes));
      if (link.backlog > 0) link.backlog += bytes.length;
      return answer(u32(link.backlog));
    },
    "link/pause": (a) => { const link = links.get(a.readUInt32BE(0)); if (link) { link.paused = a[4] === 1; void link.deliver(); } return answer([]); },
    "link/close": (a) => {
      const link = links.get(a.readUInt32BE(0));
      if (link && !link.closed) {
        link.closed = true;
        if (a[4] === 1) link.ended = true; else link.destroyed = true;
        // An ended socket is gone once its client closes its side too.
        if (!link.ended || !link.halfOpen) queueMicrotask(() => link.finish());
      }
      return answer([]);
    },
    "link/status": (a) => { logs.push(a.toString()); return answer([]); },
    "link/udpBind": (a) => answer(Buffer.concat([u32(++nextSocket), a.subarray(0, 2)])),
    "link/udpSend": (a) => { sent.push(Buffer.from(a)); return answer([]); },
    "timer/arm": (a) => { wakeAt = now + a.readUInt32BE(0); return answer([]); },
    "identity/sign": (a) => answer(sodium.crypto_sign_detached(Buffer.concat([DOMAIN_LINK_SCOPE, a]), id.privateKey)),
    "identity/verify": (a) => answer([sodium.crypto_sign_verify_detached(a.subarray(32, 96), Buffer.concat([DOMAIN_LINK_SCOPE, a.subarray(96)]), a.subarray(0, 32)) ? 1 : 0]),
    "crypto/sha256": (a) => answer(sodium.sha256(a)),
    "crypto/aes256gcm/seal": (a) => {
      const { npub, key, ad, msg } = aead(a);
      return answer(sodium.aesGcmSeal(key, npub, ad ?? Buffer.alloc(0), msg));
    },
    "crypto/aes256gcm/open": (a) => {
      const { npub, key, ad, msg } = aead(a);
      const pt = sodium.aesGcmOpen(key, npub, ad ?? Buffer.alloc(0), msg);
      return answer(pt === null ? [0] : Buffer.concat([Buffer.of(1), pt]));
    },
    "crypto/x25519/dh": (a) => {
      try { return answer(Buffer.concat([Buffer.of(1), sodium.crypto_scalarmult(a.subarray(0, 32), a.subarray(32, 64))])); }
      catch { return answer([0]); }
    },
    mlkem: (a) => mlkem(a),
    "crypto/random": (a) => answer(randomBytes(a.readUInt32BE(0))),
    // On a later turn, as a module answers, so other events may come in between.
    ws: async (a) => { await settle(); return answer(wsModule(a)); },
  };
  // As seedkernel's host writes them in front of a guest: HOST, APP and LOCAL.
  const asBuffer = (b) => (ArrayBuffer.isView(b) ? Buffer.from(b.buffer, b.byteOffset, b.byteLength) : Buffer.from(b));
  const preamble = (name, value) => `const ${name} = JSON.parse(${JSON.stringify(JSON.stringify(value))});\n`;
  const context = vm.createContext({
    performance: { now: () => now },
    // Bytes, or an array of them laid back to back, as seedkernel's realm takes them.
    host: { call: (name, bytes) => calls[name](Array.isArray(bytes) ? Buffer.concat(bytes.map(asBuffer)) : asBuffer(bytes)) },
  });
  vm.runInContext(preamble("HOST", { identity: Buffer.from(id.publicKey).toString("hex") }) + preamble("APP", manifest.guest.config) + preamble("LOCAL", relayConfig(options)) + source, context);
  // The event the relay is answering, which the next one waits for.
  let turn = Promise.resolve();

  const relay = {
    logs, links, sent,
    /** The relay's key, which a relay link is pinned to. */
    pk: Buffer.from(id.publicKey),
    /** The contact secret a node presents, hex, as its URL carries it: the operator's
     *  first, or the one the relay derives from its key, a hash of its signature over a
     *  fixed tag (seedkernel's `keySecret`), worked out here apart from the guest; null
     *  for an open relay. */
    secret: options.open ? null : options.secrets[0] ?? Buffer.from(sodium.sha256(
      Buffer.concat([CONTACT_TAG, sodium.crypto_sign_detached(Buffer.concat([DOMAIN_LINK_SCOPE, CONTACT_TAG]), id.privateKey)]))).toString("hex"),
    /** Hand the relay one event from the host, let everything it set off finish, and give
     *  its answer. One at a time, as seedkernel runs a realm's invocations: an event waits
     *  until the one before it has answered. */
    async event(args) {
      const out = turn.then(() => context.onHost(args.build()));
      turn = out.then(() => {}, () => {});
      const answer = await out;
      await settle();
      return answer;
    },
    /** A TCP socket accepted from `address`. */
    async tcp(address = "127.0.0.1") {
      const link = new Link(relay, ++nextId);
      links.set(link.linkId, link);
      await relay.event(new OpArgs("linkOpen").u32(link.linkId).u8(1).text("ws").u32(0).text(address));
      return link;
    },
    /** The host's `start`, `close` and `contact`, on the relay's service id: the answer. */
    call: (op) => relay.event(new OpArgs(op)),
    /** A datagram on the first STUN socket from `ip`:`port`: the relay's answer, or null. */
    async stun(msg, ip, port) {
      const bytes = ip.includes(":") ? ipv6(ip) : Buffer.from(ip.split(".").map(Number));
      const batch = Buffer.concat([Buffer.of(bytes.length), bytes, Buffer.from([port >> 8, port & 255, msg.length >> 8, msg.length & 255]), msg]);
      const before = sent.length;
      await relay.event(new OpArgs("datagrams").u32(1).blob(batch));
      if (sent.length === before) return null;
      // One socket's group, `[socket u32][len u32]`, holding the one answer.
      const out = sent.at(-1);
      assert.equal(out.readUInt32BE(0), 1, "the answer goes from the socket the request came in on");
      assert.equal(out.readUInt32BE(4), out.length - 8, "in one group");
      const p = 8 + 1 + out[8];
      return out.subarray(p + 4);
    },
    /** Move the clock on, waking the relay at each time it asked to be woken by then. */
    async advance(ms) {
      const until = now + ms;
      while (wakeAt <= until) {
        now = Math.max(now, wakeAt);
        wakeAt = Infinity;
        await relay.event(new OpArgs("wake"));
      }
      now = until;
    },
    /** Move the clock to the next heartbeat. */
    beat() { return relay.advance(options.limits.heartbeatSecs * 1000 - (now % (options.limits.heartbeatSecs * 1000))); },
  };
  options.limits = { ...DEFAULT_LIMITS, ...options.limits };
  return relay;
}

/** The sixteen bytes of an IPv6 address. */
function ipv6(text) {
  const [head, tail] = text.split("::");
  const groups = (part) => (part ? part.split(":").map((g) => parseInt(g, 16)) : []);
  const front = groups(head), back = groups(tail);
  const all = tail === undefined ? front : [...front, ...new Array(8 - front.length - back.length).fill(0), ...back];
  return Buffer.from(all.flatMap((w) => [w >> 8, w & 255]));
}
