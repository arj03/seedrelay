import test from "node:test";
import assert from "node:assert/strict";
import { once } from "node:events";
import { createHash, randomBytes } from "node:crypto";
import { fileURLToPath } from "node:url";
import { request } from "node:http";
import { spawn, spawnSync } from "node:child_process";
import { createSocket } from "node:dgram";
import { setTimeout as sleep } from "node:timers/promises";
import { bootShell } from "seedkernel-wasm/shell-core";
import { nodeChannels } from "seedkernel-wasm/shell-node";
import { transportBundleBytes } from "seedkernel-wasm/transport-bundle";
import { OpArgs } from "seedkernel-wasm/op-frame";
import { parseOptions } from "../relay.mjs";
import { checkRoomProof, roomClient, roomId as roomIdOf, roomProof } from "../rooms.mjs";
import { relayRealm } from "./harness.mjs";
import { identity, relayLink, sodium } from "./channel.mjs";

const SERVER = fileURLToPath(new URL("../server.mjs", import.meta.url));
const WS_KEY = "AAAAAAAAAAAAAAAAAAAAAA==";
const SECRET = "11".repeat(32), OTHER_SECRET = "22".repeat(32);

/** Resolves once `pred()` holds, or throws after `ms`: the relay answers a msg1 only once
 *  the ML-KEM module has, which is real time, not the harness clock. */
async function waitFor(pred, ms = 5000) {
  const end = Date.now() + ms;
  while (!pred()) {
    if (Date.now() > end) throw new Error("waitFor: timed out");
    await sleep(2);
  }
}

/** A relay (test/harness.mjs) with the sockets the tests open on it. */
async function fixture(args = []) {
  const relay = await relayRealm(args);
  async function upgrade(s, { path = "/v1/", headers = {}, head } = {}) {
    const all = { host: "relay.test", connection: "Upgrade", upgrade: "websocket", "sec-websocket-version": "13",
      "sec-websocket-key": WS_KEY, ...headers };
    let text = `GET ${path} HTTP/1.1\r\n`;
    for (const [name, value] of Object.entries(all)) {
      if (value !== undefined) text += `${name}: ${value}\r\n`;
    }
    await s.data(Buffer.concat([Buffer.from(text + "\r\n"), head ?? Buffer.alloc(0)]));
    return s;
  }
  const join = async (options, address) => upgrade(await relay.tcp(address), options);
  /** Run the handshake on relay link `s` as `id`, pinned to `pk` (the relay's by default)
   *  and presenting `secret` (hex; by default the one the relay's URL carries, none for an
   *  open relay). Resolves true once registered; false when the relay never answered msg1,
   *  or answered it as a key other than `pk`. */
  async function register(s, id, secret, pk = relay.pk) {
    const ch = await relayLink(id, pk, Buffer.from(secret ?? relay.secret ?? "00".repeat(32), "hex"));
    s.id = id;
    s.sent = [ch.msg1];
    await s.data(frame(2, ch.msg1));
    try { await waitFor(() => s.closed || binary(s).length > 0, 500); } catch { return false; }
    const w3 = s.closed ? null : await ch.msg3(binary(s)[0]);
    if (!w3) return false;
    s.ch = ch;
    s.opened = [];
    s.read = 0;
    s.sent.push(w3);
    /** One record to the relay, kept in `sent` as it crossed. */
    s.send = (pt) => {
      const ct = ch.seal(pt);
      s.sent.push(ct);
      return s.data(frame(2, ct));
    };
    await s.data(frame(2, w3));
    await waitFor(() => s.closed || typed(s).length > 0);
    return typed(s)[0]?.[0] === 0x01;
  }
  /** A relay link that has registered `id` (a fresh one by default), presenting `secret`
   *  if given. */
  async function member({ secret, ...options } = {}, id = identity(), address) {
    const s = await join(options, address);
    s.id = id;
    if (!s.closed) await register(s, id, secret);
    return s;
  }
  /** A member that has joined `room`, or no room for null. */
  async function roomMember({ room = "room", ...options } = {}, id = identity(), address) {
    const s = await member(options, id, address);
    if (room !== null && !s.closed) await s.send(joinRoom(room));
    return s;
  }
  /** Call `b` from `a` and open both ends of the splice: [the caller's, the callee's]. */
  async function splice(a, b, { callerAddress, calleeAddress } = {}) {
    const ticket = randomBytes(16);
    await a.send(call(b.id.pk, ticket));
    return [await join({ path: splicePath(ticket.toString("hex")) }, callerAddress),
      await join({ path: splicePath(calleeTicket(b)) }, calleeAddress)];
  }
  return { relay, logs: relay.logs, tcp: relay.tcp, upgrade, join, register, member, roomMember, splice,
    beat: relay.beat, advance: relay.advance };
}
/** A client frame: masked, as RFC 6455 requires. */
function frame(opcode, payload = Buffer.alloc(0), mask = Buffer.from([1, 2, 3, 4])) {
  const h = Buffer.alloc(payload.length < 126 ? 6 : payload.length < 65536 ? 8 : 14);
  h[0] = 0x80 | opcode;
  h[1] = 0x80 | (h.length === 6 ? payload.length : h.length === 8 ? 126 : 127);
  if (h.length === 8) h.writeUInt16BE(payload.length, 2);
  if (h.length === 14) h.writeBigUInt64BE(BigInt(payload.length), 2);
  mask.copy(h, h.length - 4);
  const body = Buffer.from(payload);
  for (let i = 0; i < body.length; i++) body[i] ^= mask[i & 3];
  return Buffer.concat([h, body]);
}
/** The server frames whole in `bytes`, and how many bytes they take. */
function parseFrames(bytes) {
  const frames = [];
  let off = 0;
  while (off + 2 <= bytes.length) {
    const len7 = bytes[off + 1] & 0x7f, h = len7 === 126 ? 4 : len7 === 127 ? 10 : 2;
    if (off + h > bytes.length) break;
    const len = len7 === 126 ? bytes.readUInt16BE(off + 2) : len7 === 127 ? Number(bytes.readBigUInt64BE(off + 2)) : len7;
    if (off + h + len > bytes.length) break;
    frames.push({ b0: bytes[off], opcode: bytes[off] & 0x0f, payload: bytes.subarray(off + h, off + h + len) });
    off += h + len;
  }
  return { frames, used: off };
}
/** The server frames written to a socket after its 101 response. */
const serverFrames = (sock) => parseFrames(Buffer.concat(sock.writes.slice(1))).frames;
const status = (sock) => Number(/^HTTP\/1\.1 (\d+)/.exec(sock.writes[0]?.toString() ?? "")?.[1]);
const binary = (sock) => serverFrames(sock).filter((f) => f.opcode === 2).map((f) => f.payload);
/** What the relay sent: on a registered relay link its records, each opened once and a
 *  tell as the message inside it (rooms' types are none of the relay wire's), less the
 *  channel's keepalives; on any other socket the binary payloads. */
function typed(sock) {
  if (!sock.ch) return binary(sock);
  const frames = binary(sock).slice(1);
  for (; sock.read < frames.length; sock.read++) {
    const r = sock.ch.open(frames[sock.read]);
    if (r && r.length === 1 && (r[0] === 0xff || r[0] === 0xfe)) continue;
    sock.opened.push(r && r[0] === 0x08 ? r.subarray(1) : r);
  }
  return sock.opened;
}
const ofType = (sock, type) => typed(sock).filter((p) => p[0] === type);
const calleeTicket = (sock) => ofType(sock, 0x05).at(-1).subarray(33).toString("hex");
const splicePath = (hex) => `/v1/?splice=${hex}`;
const closeCode = (sock) => serverFrames(sock).filter((f) => f.opcode === 8).map((f) => f.payload.readUInt16BE(0)).at(-1);

const call = (to, ticket) => Buffer.concat([Buffer.of(5), to, ticket]);
/** A room's id, as a node would name it: any 32 bytes do. */
const roomId = (name) => createHash("sha256").update(name).digest();
const joinRoom = (name) => Buffer.concat([Buffer.of(8, 2), roomId(name)]);
const leaveRoom = (name) => Buffer.concat([Buffer.of(8, 3), roomId(name)]);
/** A members, joined or left message for `room`. */
const roomFrame = (type, room, ...pks) => Buffer.concat([Buffer.of(type), roomId(room), ...pks]);

test("a node registers by proving its key in the channel handshake, pinned to the relay's", async () => {
  const f = await fixture(), id = identity();
  const good = await f.join({ headers: { host: "Relay.Test:443" } });
  assert.equal(status(good), 101);
  assert.equal(serverFrames(good).length, 0, "the relay says nothing before a msg1");
  assert.equal(await f.register(good, id), true);
  assert.deepEqual([...typed(good)[0]], [0x01], "registered, in a record");

  const posing = await f.join();
  assert.equal(await f.register(posing, identity(), undefined, identity().pk), false,
    "a relay that cannot sign as the pinned key is never told who calls");
  const silent = await f.join();
  await silent.data(frame(2, randomBytes(1233)));
  assert.equal(binary(silent).length, 0, "a msg1 that does not open draws silence");
  assert.equal(silent.closed, false, "and no close");
  const late = await f.join();
  await f.advance(10_000);
  assert.equal(late.destroyed && silent.destroyed, true, "no handshake in time");
});

test("nothing a relay link carries names a key", async () => {
  const f = await fixture();
  const a = await f.roomMember(), b = await f.roomMember();
  await a.send(call(b.id.pk, randomBytes(16)));
  assert.equal(ofType(b, 0x05).length, 1, "a call crossed");
  const wire = Buffer.concat([...a.writes, ...b.writes, ...a.sent, ...b.sent]);
  for (const pk of [a.id.pk, b.id.pk, f.relay.pk]) {
    assert.equal(wire.includes(pk), false, "no key in what either side put on the wire");
  }
});

test("a relay takes only nodes that hold the secret its URL carries, its key's own by default", async () => {
  const f = await fixture(["--register-rate", "0"]);
  assert.match(f.relay.secret, /^[0-9a-f]{64}$/);
  const none = await f.member({ secret: "00".repeat(32) }), wrong = await f.member({ secret: "33".repeat(32) });
  assert.equal(typed(none).length + typed(wrong).length, 0, "no secret, or another, draws silence");
  assert.equal(ofType(await f.member(), 0x01).length, 1, "the relay's own registers");
  assert.equal(Buffer.from(await f.relay.call("contact")).toString("hex"), f.relay.secret, "contact answers it, for the native CLI to print");
});

test("an open relay takes any node, and a relay with --open takes no secret", async () => {
  const f = await fixture(["--open"]);
  assert.equal(f.relay.secret, null);
  assert.equal(ofType(await f.member({ secret: "00".repeat(32) }), 0x01).length, 1, "a node with no secret registers");
  assert.equal((await f.relay.call("contact")).length, 0, "contact answers none");
  assert.throws(() => parseOptions(["--open", "--secret", SECRET]), /--open takes no --secret/);
});

test("a relay with secrets registers only nodes that hold one, which never crosses the wire", async () => {
  const f = await fixture(["--secret", SECRET, "--secret", OTHER_SECRET, "--register-rate", "0"]);
  const none = await f.member({ secret: "00".repeat(32) }), wrong = await f.member({ secret: "33".repeat(32) });
  assert.equal(typed(none).length + typed(wrong).length, 0, "no secret, or another, draws silence");
  assert.equal(ofType(await f.member({ secret: SECRET }), 0x01).length, 1, "registered");
  assert.equal(ofType(await f.member({ secret: OTHER_SECRET }), 0x01).length, 1, "under either secret");
  assert.equal(Buffer.from(await f.relay.call("contact")).toString("hex"), SECRET, "contact answers the first");
  assert.equal(f.logs.join("\n").includes(SECRET), false);
  // Splice sockets need only their tickets, which only registered links are given.
  const caller = await f.member({ secret: SECRET }), callee = await f.member({ secret: SECRET });
  const [sa, sb] = await f.splice(caller, callee);
  await sa.data(frame(2, Buffer.from("through")));
  assert.deepEqual(typed(sb).at(-1), Buffer.from("through"));

  for (const bad of ["too short", "zz".repeat(32), `${SECRET},${OTHER_SECRET}`]) {
    assert.throws(() => parseOptions(["--secret", bad]), /64 hex/, bad);
  }
  assert.deepEqual(parseOptions([], { RELAY_SECRETS: `${SECRET}, ${OTHER_SECRET.toUpperCase()}` }).secrets, [SECRET, OTHER_SECRET]);
});

test("malformed or unknown options fail at startup instead of falling back", () => {
  for (const args of [["--max-conns", "lots"], ["--max-conns", "-1"], ["--max-conns", "1.5"], ["--max-conns"],
    ["--ipv6-prefix", "129"], ["--port", "70000"], ["--max-per-room", "1025"], ["--frobnicate"], ["--trust-proxy"],
    ["--trusted-proxy", "bogus"], ["--authority", "relay.example"]]) {
    assert.throws(() => parseOptions(args), Error, args.join(" "));
  }
  assert.throws(() => parseOptions([], { RELAY_MAX_CONNS: "many" }), /RELAY_MAX_CONNS/);
  const o = parseOptions(["9000", "--splice-rate", "0.5"], { RELAY_MAX_CONNS: "10" });
  assert.equal(o.port, 9000);
  assert.equal(o.limits.spliceRate, 0.5);
  assert.equal(o.limits.maxConns, 10);
  assert.equal(parseOptions(["--host", ""]).host, "", "every interface");
  assert.equal(parseOptions(["--host", "[::1]"]).host, "::1", "a host loses its URL brackets");
  assert.equal(parseOptions(["--host", "::"]).host, "::");
  for (const args of [["--register-rate", " "], ["--splice-rate", " "], ["--heartbeat-secs", " "], ["--port", " "]]) {
    assert.throws(() => parseOptions(args), Error, `whitespace ${args.join(" ")}`);
  }
  for (const env of [{ RELAY_REGISTER_RATE: " " }, { RELAY_SPLICE_RATE: " " }, { RELAY_HEARTBEAT_SECS: " " }]) {
    assert.throws(() => parseOptions([], env), /RELAY_/);
  }
  for (const value of ["", "   ", ",,,"]) {
    assert.throws(() => parseOptions([], { RELAY_SECRETS: value }), /RELAY_SECRETS/);
  }
  assert.deepEqual(parseOptions(["--secret", SECRET], { RELAY_SECRETS: "" }).secrets,
    [SECRET], "a --secret flag can supply what an empty variable did not");
  assert.equal(parseOptions(["--key", "relay-id.key"]).key, "relay-id.key");
  assert.equal(parseOptions([]).stun, 3478, "on by default");
  assert.equal(parseOptions(["--stun", "4000"]).stun, 4000);
  assert.equal(parseOptions(["--stun", "off"]).stun, null);
  assert.equal(parseOptions([], { RELAY_STUN: "off" }).stun, null);
  assert.throws(() => parseOptions(["--stun", "65535"]), /--stun/, "it takes the next port too");
  assert.throws(() => parseOptions(["--stun", "0.0.0.0:3478"]), /--stun/, "on every interface, so no host");
  const bin = spawnSync(process.execPath, [SERVER, "--max-conns", "lots"], { encoding: "utf8", windowsHide: true });
  assert.equal(bin.status, 2);
  assert.match(bin.stderr, /--max-conns/);
});

test("relay.skb is the bundle of guest/relay.js and the signed defaults, as this checkout has them", () => {
  const build = fileURLToPath(new URL("../scripts/build.mjs", import.meta.url));
  const out = spawnSync(process.execPath, [build, "--check"], { encoding: "utf8", windowsHide: true });
  assert.equal(out.status, 0, out.stderr);
});

test("--print-config gives a native node the settings the flags make", () => {
  const out = spawnSync(process.execPath, [SERVER, "9000", "--max-conns", "10", "--stun", "off", "--print-config"],
    { encoding: "utf8", windowsHide: true });
  assert.equal(out.status, 0, out.stderr);
  assert.deepEqual(JSON.parse(out.stdout), { limits: { maxConns: 10 }, trustedProxies: [], secrets: [], open: false, stun: null });
});

test("a path outside the wire version this relay speaks is refused", async () => {
  const f = await fixture();
  for (const path of ["/", "/room", "/v2/", "/v1/room", "/v1/rooms", "/v1x", `/?splice=${"00".repeat(16)}`]) {
    const s = await f.join({ path });
    assert.equal(s.closed, true, path);
    assert.equal(status(s), 404, path);
  }
  assert.equal((await f.join({ path: "/v1" })).closed, false);
  assert.equal((await f.join({ path: "/v1/" })).closed, false);
});

test("a plain HTTP request is told to upgrade, and a malformed one is refused", async () => {
  const f = await fixture();
  const plain = await f.tcp();
  await plain.data(Buffer.from("GET / HTTP/1.1\r\nHost: relay.test\r\n\r\n"));
  assert.equal(status(plain), 426);
  assert.equal(plain.ended, true);
  const bad = await f.tcp();
  await bad.data(Buffer.from("GET /\r\n\r\n"));
  assert.equal(status(bad), 400);
  const huge = await f.tcp();
  await huge.data(Buffer.alloc(17 * 1024, 0x41));
  assert.equal(status(huge), 431);
  const late = await f.tcp();
  await late.data(Buffer.from("GET /v1/ HTTP/1.1\r\nHost: relay.test\r\nX-Pad: "));
  await late.data(Buffer.from("A".repeat(20 * 1024) + "\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n" +
    `Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: ${WS_KEY}\r\n\r\n`));
  assert.equal(status(late), 431, "a head that ends in the chunk that takes it past the limit is refused too");
  const slow = await f.tcp();
  await slow.data(Buffer.from("GET /v1/ HTTP/1.1\r\n"));
  await f.advance(10_000);
  assert.equal(slow.destroyed, true, "a head that never ends is given up on");
});

/** An upgrade request's text, with `pad` as one more header. */
const upgradeText = (pad = "") => "GET /v1/ HTTP/1.1\r\nHost: relay.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n" +
  `Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: ${WS_KEY}\r\n${pad}\r\n`;

test("a head is read whole however it is split, and what follows it is the first frame", async () => {
  const f = await fixture(), text = Buffer.from(upgradeText());
  const byByte = await f.tcp();
  for (const b of text) await byByte.data(Buffer.of(b));
  assert.equal(status(byByte), 101, "a byte at a time");
  for (let cut = 1; cut <= 4; cut++) {
    const s = await f.tcp();
    await s.data(text.subarray(0, text.length - cut));
    await s.data(Buffer.concat([text.subarray(text.length - cut), frame(9, Buffer.from("p"))]));
    assert.equal(status(s), 101, `the end split ${cut} bytes from its last`);
    assert.deepEqual(serverFrames(s).filter((x) => x.opcode === 0xA).map((x) => x.payload.toString()), ["p"],
      "the ping that came with the end is answered");
  }
  const exact = await f.tcp();
  await exact.data(Buffer.from(upgradeText(`X-Pad: ${"A".repeat(16 * 1024 - Buffer.byteLength(upgradeText("X-Pad: \r\n")))}\r\n`)));
  assert.equal(status(exact), 101, "a head of exactly the limit is read");
  const full = await f.tcp();
  await full.data(Buffer.alloc(8 * 1024, 0x41));
  await full.data(Buffer.alloc(8 * 1024, 0x41));
  assert.equal(full.writes.length, 0, "an unended head of exactly the limit is still waited on");
  await full.data(Buffer.from("\r\n\r\n"));
  assert.equal(status(full), 431, "and refused once a byte more comes, even the end");
});

test("header values lose the spaces and tabs around them, in time linear in their length", async () => {
  const f = await fixture();
  const padded = await f.tcp();
  await padded.data(Buffer.from(upgradeText().replace(`: ${WS_KEY}`, `: \t ${WS_KEY} \t `)));
  assert.equal(status(padded), 101);
  // A run of spaces inside a value made the old trim regex retry from each one: about
  // 300 ms for a head this size, against well under a millisecond now.
  const spaces = await f.tcp(), t = performance.now();
  await spaces.data(Buffer.from(upgradeText(`X-Pad: a${" ".repeat(15 * 1024)}b\r\n`)));
  assert.equal(status(spaces), 101);
  assert.ok(performance.now() - t < 50, `took ${(performance.now() - t).toFixed(1)} ms`);
});

test("text frames drop a relay link, and so do records the wire has no use for", async () => {
  for (const bytes of [frame(1, Buffer.from("hi")), frame(2, Buffer.alloc(0))]) {
    const f = await fixture(), s = await f.join();
    await s.data(bytes);
    if (bytes[0] === 0x81) assert.equal(s.destroyed, true, "a text frame");
  }
  for (const record of [Buffer.of(9), Buffer.of(5, 1, 2), Buffer.concat([Buffer.of(8, 9), roomId("room")])]) {
    const f = await fixture(), s = await f.member();
    await s.send(record);
    assert.equal(s.destroyed, true, record.toString("hex"));
  }
  const f = await fixture(), s = await f.member();
  await s.data(frame(2, randomBytes(64)));
  assert.equal(s.destroyed, true, "a record that does not open");
});

test("a room's members are the keys joined to it, announced as they join and leave", async () => {
  const f = await fixture();
  const a = await f.roomMember(), b = await f.roomMember(), outsider = await f.roomMember({ room: "other" });
  const roomless = await f.roomMember({ room: null });
  assert.deepEqual(typed(b).at(-1), roomFrame(0x02, "room", a.id.pk), "the newcomer gets the room");
  assert.deepEqual(typed(a).at(-1), roomFrame(0x03, "room", b.id.pk), "the room gets the newcomer");
  assert.equal(typed(outsider).length, 2, "another room hears nothing");
  assert.equal(typed(roomless).length, 1, "a link in no room gets no members");
  const heard = typed(a).length;
  const b2 = await f.roomMember({}, b.id);
  assert.equal(typed(a).length, heard, "a second link for the same key is not a new member");
  await b.destroy();
  assert.equal(typed(a).length, heard, "the key is still in the room");
  await b2.destroy();
  assert.deepEqual(typed(a).at(-1), roomFrame(0x04, "room", b.id.pk));
});

test("a full room's members reach its newest member in one record, past the cap on what a node sends", async () => {
  const n = 70; // a members record of 70 keys is over 2 KiB
  const f = await fixture(["--max-per-room", String(n)]);
  const seated = [];
  for (let i = 1; i < n; i++) seated.push(await f.roomMember({}, identity(), `192.0.2.${i}`));
  const last = await f.roomMember({}, identity(), "198.51.100.1");
  assert.deepEqual(typed(last).at(-1), roomFrame(0x02, "room", ...seated.map((s) => s.id.pk)));
  assert.equal(last.closed, false);
});

test("rooms and calls share a node's one relay link", async () => {
  const f = await fixture(), a = await f.roomMember(), b = await f.roomMember();
  await a.send(call(b.id.pk, randomBytes(16)));
  assert.equal(ofType(b, 0x05).length, 1, "a key in a room is called on the link it joined on");
  assert.deepEqual(ofType(b, 0x02).at(-1), roomFrame(0x02, "room", a.id.pk), "and hears its room there");
});

test("one socket joins and leaves several rooms", async () => {
  const f = await fixture(), a = await f.roomMember(), b = await f.roomMember({ room: "other" });
  await a.send(joinRoom("other"));
  assert.deepEqual(typed(a).at(-1), roomFrame(0x02, "other", b.id.pk), "a second room's members");
  assert.deepEqual(typed(b).at(-1), roomFrame(0x03, "other", a.id.pk));
  await a.send(joinRoom("other"));
  assert.deepEqual(typed(a).at(-1), roomFrame(0x02, "other", b.id.pk), "joining again is nothing new");
  await a.send(leaveRoom("other"));
  assert.deepEqual(typed(b).at(-1), roomFrame(0x04, "other", a.id.pk));
  assert.equal(a.closed, false);
  for (let i = 0; i < 16; i++) await a.send(joinRoom(`r${i}`));
  assert.deepEqual(typed(a).at(-1), roomFrame(0x07, "r15"), "a seventeenth room is refused");
  assert.equal(a.closed, false, "and only the join");
});

test("a call rings only the callee, with a ticket of its own, and joins the two ends", async () => {
  const f = await fixture();
  const a = await f.member(), b = await f.member(), c = await f.member();
  const ticket = randomBytes(16), hex = ticket.toString("hex");
  await a.send(call(b.id.pk, ticket));
  const ring = ofType(b, 0x05).at(-1);
  assert.deepEqual(ring.subarray(0, 33), Buffer.concat([Buffer.of(0x05), a.id.pk]));
  assert.equal(ring.length, 49);
  assert.notEqual(calleeTicket(b), hex, "the callee's ticket is not the caller's");
  assert.equal(ofType(c, 0x05).length, 0, "no one else sees a ticket");

  const sa = await f.join({ path: splicePath(hex), head: frame(2, Buffer.from("msg1")) });
  assert.equal(sa.paused, true, "a lone end waits");
  assert.equal(status(await f.join({ path: splicePath(hex) })), 409, "a ticket opens its own end, once");
  const sb = await f.join({ path: splicePath(calleeTicket(b)) });
  assert.equal(sa.paused, false);
  assert.deepEqual(serverFrames(sb).map((x) => x.payload.toString()), ["msg1"], "what came early is forwarded");
  await sb.data(frame(2, Buffer.from("msg2")));
  assert.deepEqual(serverFrames(sa).at(-1).payload.toString(), "msg2");
  const late = async (path) => {
    const s = await f.join({ path });
    await f.advance(1000);
    return status(s);
  };
  assert.equal(await late(splicePath(hex)), 404, "a joined splice's tickets are spent");
  assert.equal(await late(splicePath("00".repeat(16))), 404, "a ticket nobody was given is refused");
  assert.equal(status(await f.join({ path: "/v1/?splice=zz" })), 400, "a malformed ticket is refused");
});

test("a splice socket here before its call waits for it, and goes once the call is refused", async () => {
  const f = await fixture(), a = await f.member(), b = await f.member();
  for (const [to, code] of [[b.id.pk, 101], [identity().pk, 404]]) {
    const ticket = randomBytes(16);
    const early = await f.join({ path: splicePath(ticket.toString("hex")) });
    await f.advance(100);
    assert.equal(early.writes.length, 0, "no answer yet");
    assert.equal(status(await f.join({ path: splicePath(ticket.toString("hex")) })), 409, "a waiting socket holds its ticket's end");
    await a.send(call(to, ticket));
    await waitFor(() => early.writes.length);
    assert.equal(status(early), code);
  }
  // The call of a key that is not here is refused first, as it mostly is: its socket too.
  const ticket = randomBytes(16);
  await a.send(call(identity().pk, ticket));
  assert.equal(status(await f.join({ path: splicePath(ticket.toString("hex")) })), 404);
});

test("an unknown callee, the caller's own key or a reused ticket is unreachable at once", async () => {
  const f = await fixture();
  const a = await f.member(), b = await f.member(), ticket = randomBytes(16);
  await a.send(call(identity().pk, ticket));
  assert.equal(typed(a).at(-1)[0], 0x06);
  await a.send(call(a.id.pk, ticket));
  assert.equal(typed(a).at(-1)[0], 0x06, "a node cannot call itself");
  const a2 = await f.member({}, a.id);
  await a.send(call(a.id.pk, ticket));
  assert.equal(typed(a).at(-1)[0], 0x06, "nor its own key on another socket");
  assert.equal(ofType(a2, 0x05).length, 0);
  await a.send(call(b.id.pk, ticket));
  await a.send(call(b.id.pk, ticket));
  assert.deepEqual(typed(a).at(-1), Buffer.concat([Buffer.of(0x06), b.id.pk, ticket]));
  assert.equal(a.closed, false);
});

test("the latest registration of a key takes its calls, and the one before takes over", async () => {
  const f = await fixture(), id = identity(), a = await f.member();
  const old = await f.member({}, id), latest = await f.member({}, id);
  await a.send(call(id.pk, randomBytes(16)));
  assert.equal(typed(latest).at(-1)[0], 0x05);
  await latest.destroy();
  await a.send(call(id.pk, randomBytes(16)));
  assert.equal(typed(old).at(-1)[0], 0x05);
});

test("splice frames stream through with any size, unmasked, fragments and all", async () => {
  const f = await fixture(), [sa, sb] = await f.splice(await f.member(), await f.member());
  const big = randomBytes(300 * 1024);
  const bytes = frame(2, big);
  for (let off = 0; off < bytes.length; off += 7777) await sa.data(Buffer.from(bytes.subarray(off, off + 7777)));
  await sa.data(Buffer.concat([frame(0, Buffer.from("ab")).fill(0x02, 0, 1), frame(0, Buffer.from("cd"))]));
  const got = serverFrames(sb);
  assert.deepEqual(got[0].payload, big);
  assert.equal(got[1].b0, 0x02, "a fragment keeps its FIN and opcode");
  assert.deepEqual(got.slice(1).map((x) => x.payload.toString()), ["ab", "cd"]);
});

test("splice control frames stay on the hop, and a close ends both ends", async () => {
  const f = await fixture(), [sa, sb] = await f.splice(await f.member(), await f.member());
  await sa.data(frame(9, Buffer.from("p")));
  assert.equal(serverFrames(sa).at(-1).opcode, 0xA, "a ping is answered by the relay");
  assert.equal(serverFrames(sb).length, 0, "and not forwarded");
  await sa.data(frame(8, Buffer.from([3, 232])));
  assert.equal(serverFrames(sb).at(-1).opcode, 8);
  assert.equal(sa.ended && sb.ended, true);
  const [sc, sd] = await f.splice(await f.member(), await f.member());
  await sc.data(frame(9, Buffer.alloc(200)));
  assert.equal(sc.destroyed && sd.destroyed, true, "an oversize control frame fails the splice");
});

test("a splice's frames are metered as well as its bytes, and a chunk's pings get one pong", async () => {
  const f = await fixture(["--splice-rate", "1"]), [sa, sb] = await f.splice(await f.member(), await f.member());
  await sa.data(Buffer.concat(Array.from({ length: 3 }, (_, i) => frame(9, Buffer.from([i])))));
  assert.deepEqual(serverFrames(sa).filter((x) => x.opcode === 0xA).map((x) => [...x.payload]), [[2]], "the last ping is answered");
  assert.equal(sa.paused, false, "within the two-second burst");
  await sa.data(Buffer.concat([frame(2), frame(2)]));
  assert.equal(sa.paused, true, "five tiny frames are past it");
  assert.equal(sa.closed, false);
  assert.equal(serverFrames(sb).length, 2, "what it sent was forwarded");
});

test("one end closing ends the other, and an unjoined call expires", async () => {
  const f = await fixture(), a = await f.member(), b = await f.member();
  const [sa, sb] = await f.splice(a, b);
  const t2 = randomBytes(16);
  await a.send(call(b.id.pk, t2));
  await sa.destroy();
  assert.equal(sb.ended, true);
  await f.advance(10_000);
  const late = await f.join({ path: splicePath(t2.toString("hex")) });
  await f.advance(1000);
  assert.equal(status(late), 404, "the call expired unjoined");
});

test("a splice that ends with its upgrade gives back its sockets and its call", async () => {
  const early = { close: frame(8, Buffer.from([3, 232])), invalid: Buffer.from([0x82, 0]) };
  for (const [kind, head] of Object.entries(early)) {
    for (const late of ["callee", "caller"]) {
      const f = await fixture(["--max-conns", "8"]), a = await f.member(), b = await f.member();
      // Eight splices to one key, past the 7 splice sockets 7/8 of 8 leaves, each ended by
      // what one end sent with its upgrade: the end that joins it, or the one waiting.
      for (let i = 0; i < 8; i++) {
        const ticket = randomBytes(16);
        await a.send(call(b.id.pk, ticket));
        const paths = { caller: splicePath(ticket.toString("hex")), callee: splicePath(calleeTicket(b)) };
        const first = late === "callee" ? "caller" : "callee";
        const s1 = await f.join({ path: paths[first], head: late === "callee" ? undefined : head });
        const s2 = await f.join({ path: paths[late], head: late === "callee" ? head : undefined });
        assert.equal(s1.closed && s2.closed, true, `${kind} from the ${late === "callee" ? "joining" : "waiting"} end, splice ${i}`);
      }
      const [sa, sb] = await f.splice(a, b);
      assert.equal(sa.closed || sb.closed, false, `${kind}, ${late}: the splices that ended are given back`);
    }
  }
});

test("calls are charged to the caller's address: a room's worth waiting, eight splices to a key", async () => {
  const f = await fixture(), a = await f.member(), b = await f.member();
  const rings = () => ofType(b, 0x05).length;
  for (let i = 0; i < 9; i++) await a.send(call(b.id.pk, randomBytes(16)));
  assert.equal(rings(), 8);
  assert.equal(typed(a).at(-1)[0], 0x06, "a ninth call to one key from one address is unreachable");
  await (await f.member({}, identity(), "192.0.2.7")).send(call(b.id.pk, randomBytes(16)));
  assert.equal(rings(), 9, "another address still gets through");

  const g = await fixture(), c = await g.member(), d = await g.member();
  const splices = [];
  for (let i = 0; i < 8; i++) splices.push(await g.splice(c, d));
  await c.send(call(d.id.pk, randomBytes(16)));
  assert.equal(typed(c).at(-1)[0], 0x06, "joined splices count as waiting calls do");
  for (const end of splices[0]) await end.destroy();
  await c.send(call(d.id.pk, randomBytes(16)));
  assert.equal(ofType(d, 0x05).length, 9, "a splice both ends have left is given back");

  const h = await fixture(["--max-per-room", "2"]), e = await h.member(), k = await h.member(), m = await h.member();
  await e.send(call(k.id.pk, randomBytes(16)));
  await m.send(call(k.id.pk, randomBytes(16)));
  await e.send(call(m.id.pk, randomBytes(16)));
  assert.equal(typed(e).at(-1)[0], 0x06, "the address has a room's worth of calls waiting, over all its sockets");
  await h.advance(10_000);
  await e.send(call(m.id.pk, randomBytes(16)));
  assert.equal(typed(m).at(-1)[0], 0x05, "calls that expired are given back");
});

test("both ends of a splice are charged to the caller's address, so calls cannot fill the callee's", async () => {
  const V = "192.0.2.1", X = "192.0.2.2";
  const f = await fixture(["--max-per-ip", "4"]);
  const victim = await f.member({}, identity(), V), attacker = await f.member({}, identity(), X);
  const [, first] = await f.splice(attacker, victim, { callerAddress: X, calleeAddress: V });
  assert.equal(first.closed, false);
  const [, second] = await f.splice(attacker, victim, { callerAddress: X, calleeAddress: V });
  assert.equal(status(second), 429, "the caller's address is full, so the callee's end is refused");
  for (let i = 0; i < 3; i++) assert.equal((await f.join({}, V)).closed, false, "the callee's address keeps its whole share");
});

/** Open `n` sockets from `address`, each closed by its client at once: how many the relay took. */
async function connectMany(f, n, address) {
  let taken = 0;
  for (let i = 0; i < n; i++) {
    const s = await f.tcp(address);
    if (!s.destroyed) taken++;
    await s.destroy();
  }
  return taken;
}

test("an address opens sockets at the connect rate, so what the relay does before a head is paid for", async () => {
  const A = "192.0.2.5", f = await fixture();
  assert.equal(await connectMany(f, 80, A), 72, "its share of sockets at once, even closed as soon as opened");
  assert.ok(f.logs.some((line) => line.includes("refused connection: connect rate")));
  assert.equal(await connectMany(f, 1, "192.0.2.6"), 1, "another address is not held up");
  await f.advance(1000);
  assert.equal(await connectMany(f, 20, A), 16, "then 16 a second");
  const g = await fixture(["--max-per-ip", "1"]);
  assert.equal(await connectMany(g, 40, A), 32, "two seconds' worth when its share is smaller");
});

test("a callee's splice socket is a connect of its caller's, so calls cannot spend the callee's rate", async () => {
  const V = "192.0.2.1", X = "192.0.2.2", f = await fixture(["--max-per-ip", "40"]);
  const victim = await f.member({}, identity(), V), attacker = await f.member({}, identity(), X);
  for (let i = 0; i < 8; i++) await f.splice(attacker, victim, { callerAddress: X, calleeAddress: V });
  // The victim's registration is its one connect; its 8 callee ends were the attacker's.
  assert.equal(await connectMany(f, 40, V), 39, "the callee keeps the rest of its burst");
  assert.equal(await connectMany(f, 40, X), 40 - 1 - 2 * 8, "and the caller paid for both ends of each call");
});

test("a trusted proxy's clients each pay their own connect rate", async () => {
  const f = await fixture(["--trusted-proxy", "127.0.0.1"]);
  const via = async (client) => {
    const s = await f.tcp("127.0.0.1");
    await s.data(Buffer.from(`GET / HTTP/1.1\r\nHost: relay.test\r\nX-Forwarded-For: ${client}\r\n\r\n`));
    await s.finish();
    return status(s);
  };
  for (let i = 0; i < 72; i++) assert.equal(await via("192.0.2.7"), 426);
  assert.equal(await via("192.0.2.7"), 429, "a forwarded client past its rate");
  assert.equal(await via("192.0.2.8"), 426, "while the proxy's other clients are not held up");
});

test("splices take at most their share of the relay, so nodes can still register", async () => {
  const f = await fixture(["--max-conns", "32"]), a = await f.member(), b = await f.member(), c = await f.member();
  for (let i = 0; i < 8; i++) await f.splice(a, b);
  for (let i = 0; i < 6; i++) await f.splice(a, c);
  const [caller, callee] = await f.splice(a, c);
  assert.equal(status(caller), 503, "a 29th splice socket is past 7/8 of 32");
  assert.equal(callee.closed, true, "and so is its call's other end");
  assert.equal((await f.member()).closed, false, "a control socket still fits");
});

test("a splice ended gracefully keeps its place in the splice share until its sockets are gone", async () => {
  const f = await fixture(["--max-conns", "48", "--max-per-ip", "100"]);
  const a = await f.member(), b = await f.member(), c = await f.member(), d = await f.member();
  const splices = [];
  for (let i = 0; i < 8; i++) splices.push(await f.splice(a, b));
  for (let i = 0; i < 8; i++) splices.push(await f.splice(a, c));
  for (let i = 0; i < 5; i++) splices.push(await f.splice(a, d));
  // 42 splice sockets (all the share of 48 leaves) and 4 relay links: 46 conns.
  const [x, y] = splices[0];
  x.halfOpen = y.halfOpen = true;
  await x.data(frame(8, Buffer.from([3, 232])));
  assert.equal(x.ended && y.ended, true);
  const [caller, callee] = await f.splice(a, d);
  assert.equal(status(caller), 503, "lingering ends still hold the share");
  assert.equal(callee.closed, true, "and their call's other end is refused too");
  const newcomer = await f.member();
  assert.equal(newcomer.closed, false, "so a control socket still fits");
  assert.equal(typed(newcomer)[0]?.[0], 0x01);
});

/** A STUN Binding request with `txid`. */
const binding = (txid = randomBytes(12)) => Buffer.concat([Buffer.from([0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42]), txid]);
/** The address and port a Binding response's XOR-MAPPED-ADDRESS names. */
function mapped(res) {
  res = Buffer.from(res);
  assert.equal(res.readUInt16BE(0), 0x0101);
  assert.equal(res.readUInt16BE(20), 0x0020);
  const port = res.readUInt16BE(26) ^ 0x2112;
  const bytes = Buffer.from(res.subarray(28).map((b, i) => b ^ res[4 + i]));
  if (res[25] === 1) return [[...bytes].join("."), port];
  const groups = [];
  for (let i = 0; i < 16; i += 2) groups.push(bytes.readUInt16BE(i).toString(16));
  return [groups.join(":"), port];
}

test("STUN: a Binding request learns the address it came from, and nothing else is answered", async () => {
  const f = await fixture(), txid = randomBytes(12);
  await f.tcp();
  const res = await f.relay.stun(binding(txid), "192.0.2.1", 54321);
  assert.deepEqual(mapped(res), ["192.0.2.1", 54321]);
  assert.deepEqual(Buffer.from(res.subarray(8, 20)), txid, "the transaction id comes back");
  assert.deepEqual(mapped(await f.relay.stun(binding(), "2001:db8::7", 9)), ["2001:db8:0:0:0:0:0:7", 9]);
  const request = binding();
  for (const bad of [request.subarray(0, 19), Buffer.concat([request, Buffer.alloc(4)]),
    Buffer.from(request).fill(0x11, 1, 2), Buffer.from(request).fill(0, 4, 5)]) {
    assert.equal(await f.relay.stun(bad, "192.0.2.1", 1), null, bad.toString("hex"));
  }
  // A UDP source port is 1..65535; a raw packet with port 0 must not reach a sender that
  // would throw on it.
  assert.equal(await f.relay.stun(request, "192.0.2.1", 0), null, "source port 0");
  let answered = 0;
  for (let i = 0; i < 100; i++) if (await f.relay.stun(binding(), "192.0.2.8", 7)) answered++;
  assert.equal(answered, 40, "at most two seconds' worth to one address");

  // Forged sources are taken at most STUN_NEW_RATE a second, two seconds' worth at once,
  // so a flood of them is not remembered; an address already known is still answered.
  const g = await fixture(), known = "198.51.100.1";
  await g.tcp();
  await g.relay.stun(binding(), known, 7);
  let fresh = 0;
  for (let i = 0; i < 1000; i++) if (await g.relay.stun(binding(), `10.0.${i >> 8}.${i & 255}`, 7)) fresh++;
  assert.equal(fresh, 511);
  assert.ok(await g.relay.stun(binding(), known, 7));
});

test("malformed STUN requests are refused before they spend any budget", async () => {
  const f = await fixture();
  const bad = binding().subarray(0, 19);
  for (let i = 0; i < 600; i++) assert.equal(await f.relay.stun(bad, `10.1.${i >> 8}.${i & 255}`, 7), null);
  assert.ok(await f.relay.stun(binding(), "192.0.2.50", 7), "a new address still has its share");
  for (let i = 0; i < 100; i++) assert.equal(await f.relay.stun(bad, "192.0.2.51", 7), null);
  let answered = 0;
  for (let i = 0; i < 100; i++) if (await f.relay.stun(binding(), "192.0.2.51", 7)) answered++;
  assert.equal(answered, 40, "and its requests still have their own burst");
});

test("one address takes only a few of a room's seats: past them a join is refused, not the socket", async () => {
  const f = await fixture(["--max-per-room-ip", "2"]);
  assert.equal(ofType(await f.roomMember(), 0x07).length, 0);
  assert.equal(ofType(await f.roomMember(), 0x07).length, 0);
  const third = await f.roomMember();
  assert.deepEqual(typed(third).at(-1), roomFrame(0x07, "room"), "a third from the address is refused");
  assert.equal(third.closed, false, "and stays registered");
  assert.equal(ofType(await f.roomMember({}, identity(), "192.0.2.7"), 0x07).length, 0, "another address still fits");
  assert.equal(ofType(await f.roomMember({ room: "other" }), 0x07).length, 0, "and the address fits in another room");
});

test("splice traffic is metered per address: past its budget a sender is paused, not cut", async () => {
  const f = await fixture(["--splice-rate", "1"]), [sa, sb] = await f.splice(await f.member(), await f.member());
  await sa.data(frame(2, randomBytes(1024)));
  assert.equal(sa.paused, false, "within the two-second burst");
  await sa.data(frame(2, randomBytes(2048)));
  assert.equal(sa.paused, true, "past it, the sender is not read");
  assert.equal(sa.closed, false);
  assert.equal(serverFrames(sb).length, 2, "what it sent was forwarded");
  await f.advance(2000);
  assert.equal(sa.paused, false, "read again once the debt is paid back");
});

test("what a splice carries is metered even when the same bytes end it", async () => {
  const f = await fixture(["--splice-rate", "1"]), a = await f.member(), b = await f.member();
  const ticket = randomBytes(16);
  await a.send(call(b.id.pk, ticket));
  const sb = await f.join({ path: splicePath(calleeTicket(b)) });
  const sa = await f.join({ path: splicePath(ticket.toString("hex")), head: Buffer.concat([frame(2, randomBytes(4096)), frame(8, Buffer.from([3, 232]))]) });
  assert.equal(sa.closed && sb.closed, true);
  assert.equal(serverFrames(sb)[0].payload.length, 4096, "forwarded");
  const [sa2] = await f.splice(a, b);
  await sa2.data(frame(2, Buffer.from("x")));
  assert.equal(sa2.paused, true, "the address still owes for it");
});

test("a splice socket's early bytes are charged even before the splice joins", async () => {
  const f = await fixture(["--splice-rate", "0.1"]), a = await f.member(), b = await f.member();
  const ticket = randomBytes(16);
  await a.send(call(b.id.pk, ticket));
  const waiting = await f.join({ path: splicePath(ticket.toString("hex")), head: frame(2, randomBytes(4096)) });
  assert.equal(waiting.closed, false, "the call still waits for its other end");
  const [sa] = await f.splice(a, b);
  await sa.data(frame(2, Buffer.from("x")));
  assert.equal(sa.paused, true, "the address still owes for the early bytes");
});

test("a far end that cannot keep up pauses only the splice it is on", async () => {
  const f = await fixture(), a = await f.member(), b = await f.member(), c = await f.member();
  const [ab, ba] = await f.splice(a, b), [ac, ca] = await f.splice(a, c);
  ba.full = true;
  await ab.data(frame(2, Buffer.from("to b")));
  assert.equal(ab.paused, true, "a sender whose far end is full is not read");
  await ac.data(frame(2, Buffer.from("to c")));
  assert.equal(ac.paused, false, "its splice to another peer still is");
  assert.equal(serverFrames(ca).at(-1).payload.toString(), "to c");
  ba.drain();
  await f.advance(100);
  assert.equal(ab.paused, false, "read again once the far end drains");
});

/** `n` heartbeats, each answered by the sockets in `live`. */
async function beats(f, n, ...live) {
  for (let i = 0; i < n; i++) {
    await f.beat();
    for (const s of live) await s.data(frame(10));
  }
}

test("a sender paused by a full receiver survives the heartbeat, then gives up", async () => {
  const f = await fixture(), a = await f.member(), b = await f.member();
  const [sa, sb] = await f.splice(a, b);
  sb.full = true;
  await sa.data(frame(2, Buffer.alloc(16 * 1024)));
  assert.equal(sa.paused, true, "the sender is paused, not gone");
  await beats(f, 3, a, b, sb);
  assert.equal(sa.closed, false, "a paused sender cannot answer a ping, so it is not reaped");
  await beats(f, 1, a, b, sb);
  assert.equal(sa.destroyed && sb.destroyed, true, "a receiver that never drains ends the splice");
});

test("a sender paused by its splice-rate debt is not reaped by the heartbeat", async () => {
  const f = await fixture(["--splice-rate", "0.1"]), a = await f.member(), b = await f.member();
  const [sa, sb] = await f.splice(a, b);
  await sa.data(frame(2, Buffer.alloc(16 * 1024)));
  assert.equal(sa.paused, true);
  await beats(f, 2, a, b, sb);
  assert.equal(sa.closed, false, "the debt is not silence");
  await beats(f, 4, a, b, sb);
  assert.equal(sa.paused, false, "the meter resumes it once the debt is paid");
  assert.equal(sa.closed, false);
});

test("invalid control sizes, RSV, fragmentation, masking and lengths are rejected", async () => {
  const invalid = [frame(9, Buffer.alloc(126)), frame(10, Buffer.alloc(65535)), frame(2, Buffer.alloc(3000)),
    Buffer.from([0xc1, 0x80, 0, 0, 0, 0]), Buffer.from([0x01, 0x80, 0, 0, 0, 0]),
    Buffer.from([0x82, 0]), Buffer.from([0x82, 0xfe, 0, 1, 0, 0, 0, 0, 65]),
    Buffer.from([0x82, 0xff, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 65])];
  for (const bytes of invalid) {
    const f = await fixture(), s = await f.join();
    await s.data(bytes);
    assert.equal(s.destroyed, true, bytes.toString("hex"));
  }
});

test("splices hold lengths to their shortest encoding too", async () => {
  for (const bytes of [Buffer.from([0x82, 0xfe, 0, 1, 0, 0, 0, 0, 65]),
    Buffer.from([0x82, 0xff, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 65])]) {
    const f = await fixture(), [sa, sb] = await f.splice(await f.member(), await f.member());
    await sa.data(bytes);
    assert.equal(sa.destroyed && sb.destroyed, true, bytes.toString("hex"));
  }
});

test("a splice end is not pinged inside a frame whose rest is still being unmasked", async () => {
  const f = await fixture(), [sa, sb] = await f.splice(await f.member(), await f.member());
  const payload = randomBytes(1000), bytes = frame(2, payload);
  await sa.data(bytes.subarray(0, 500));
  await f.advance(29_999); // the clock starts at 0, so the first heartbeat is 1 ms away
  // The rest is parsed and waits on the ws module while the heartbeat comes due; the wake
  // waits for that read, as seedkernel runs one event at a time.
  await Promise.all([sa.data(bytes.subarray(500)), f.advance(1)]);
  const got = serverFrames(sb);
  assert.deepEqual(got[0].payload, payload, "the frame arrives whole");
  assert.deepEqual(got.map((g) => g.opcode), [2, 9], "and the ping comes after it, not inside it");
  await sa.data(frame(10)); // the sender answers the ping it was sent
  await f.beat();
  assert.equal(serverFrames(sb).at(-1).opcode, 9, "the next heartbeat pings it");
});

test("pong, announcement and heartbeat writes respect the backlog cap", async () => {
  for (const kind of ["pong", "announcement", "heartbeat"]) {
    const f = await fixture(), s = kind === "announcement" ? await f.roomMember() : await f.member();
    s.backlog = 256 * 1024 - 1;
    if (kind === "pong") await s.data(frame(9));
    if (kind === "heartbeat") await f.beat();
    if (kind === "announcement") await f.roomMember();
    assert.equal(s.destroyed, true, kind);
  }
  const f = await fixture(), s = await f.join();
  await s.data(frame(9, Buffer.from("ping")));
  assert.equal(s.writes.at(-1).toString("hex"), "8a0470696e67");
  const t = await f.roomMember({ room: null });
  t.backlog = 256 * 1024 - 1;
  await t.send(joinRoom("lonely"));
  assert.equal(t.destroyed, true);
  const u = await f.roomMember({ room: "lonely" });
  assert.deepEqual(typed(u).at(-1), roomFrame(0x02, "lonely"), "a join it could not answer leaves no one behind");
});

test("the heartbeat reaps a socket that missed a pong, and pings a splice only between frames", async () => {
  const f = await fixture(), a = await f.member(), b = await f.member();
  const [sa, sb] = await f.splice(a, b);
  await f.beat();
  await a.data(frame(10));
  await sa.data(frame(2, Buffer.from("x")));
  await sb.data(Buffer.from(frame(2, Buffer.alloc(10)).subarray(0, 8)));
  const pings = serverFrames(sa).filter((x) => x.opcode === 9).length;
  await f.beat();
  assert.equal(a.closed, false, "answered");
  assert.equal(b.destroyed, true, "silent");
  assert.equal(sa.closed, false, "a splice end that sent something is alive");
  assert.equal(serverFrames(sa).filter((x) => x.opcode === 9).length, pings, "not pinged inside a frame");
});

test("null Origin is rejected by default and requires explicit opt-in", async () => {
  const f = await fixture();
  assert.equal(status(await f.join({ headers: { origin: "null" } })), 403);
  assert.equal(status(await f.join({ headers: { origin: "https://evil.test" } })), 403);
  assert.equal((await f.join({ headers: { origin: "http://localhost:3000" } })).closed, false);
  assert.equal((await f.join()).closed, false);
  assert.equal((await (await fixture(["--allow-origin", "null"])).join({ headers: { origin: "null" } })).closed, false);
});

test("XFF cannot spoof clients through a trusted appending proxy", async () => {
  const f = await fixture(["--trusted-proxy", "127.0.0.1", "--max-per-ip", "1"]);
  assert.equal((await f.join({ headers: { "x-forwarded-for": "1.1.1.1, 192.0.2.1" } })).closed, false);
  assert.equal((await f.join({ headers: { "x-forwarded-for": "2.2.2.2, 192.0.2.1" } })).closed, true);
  assert.equal((await f.join({ headers: { "x-forwarded-for": "192.0.2.2" } })).closed, false);
  assert.equal((await f.join({ headers: { "x-forwarded-for": "bogus" } })).closed, true);
  assert.equal((await f.join({ headers: { "x-forwarded-for": "fe80::1%eth0" } })).closed, true);
  assert.equal((await f.join()).closed, true);
});

test("explicitly trusted proxy chains use canonical IPv6 addresses", async () => {
  const f = await fixture(["--trusted-proxy", "127.0.0.1", "--trusted-proxy", "2001:db8::1", "--max-per-ip", "1"]);
  assert.equal((await f.join({ headers: { "x-forwarded-for": "192.0.2.1, 2001:0db8:0:0:0:0:0:1" } })).closed, false);
  assert.equal((await f.join({ headers: { "x-forwarded-for": "192.0.2.1, 2001:db8::1" } })).closed, true);
});

test("direct clients cannot opt into proxy trust, and mapped IPs share limits", async () => {
  const f = await fixture(["--trusted-proxy", "192.0.2.10", "--max-per-ip", "1"]);
  const s = await f.join({ headers: { "x-forwarded-for": "1.1.1.1" } });
  assert.equal(s.closed, false);
  assert.equal((await f.join({ headers: { "x-forwarded-for": "2.2.2.2" } }, "::ffff:127.0.0.1")).closed, true);
  await s.destroy();
  assert.equal((await f.join({}, "::ffff:7f00:1")).closed, false);
});

test("IPv6 clients are accounted by their /64, or the prefix given", async () => {
  const f = await fixture(["--max-per-ip", "1"]);
  assert.equal((await f.tcp("2001:db8:1:2::1")).closed, false);
  assert.equal((await f.tcp("2001:db8:1:2:ffff::9")).closed, true, "another address in the same /64");
  assert.equal((await f.tcp("2001:db8:1:3::1")).closed, false, "another /64");
  const g = await fixture(["--max-per-ip", "1", "--ipv6-prefix", "48"]);
  assert.equal((await g.tcp("2001:db8:1:2::1")).closed, false);
  assert.equal((await g.tcp("2001:db8:1:3::1")).closed, true, "the same /48");
  const h = await fixture(["--trusted-proxy", "127.0.0.1", "--max-per-ip", "1"]);
  assert.equal((await h.join({ headers: { "x-forwarded-for": "2001:db8::1" } })).closed, false);
  assert.equal((await h.join({ headers: { "x-forwarded-for": "2001:db8::2" } })).closed, true, "forwarded ones too");
});

test("TCP caps cover incomplete handshakes and release slots on close", async () => {
  const f = await fixture(["--max-conns", "2", "--max-per-ip", "1"]);
  const first = await f.tcp("192.0.2.1");
  assert.equal((await f.tcp("192.0.2.1")).closed, true);
  const second = await f.tcp("192.0.2.2");
  assert.equal((await f.tcp("192.0.2.3")).closed, true);
  await first.destroy();
  const third = await f.tcp("192.0.2.3");
  assert.equal(third.closed, false);
  await f.upgrade(third);
  assert.equal(await f.register(third, identity()), true);
  await f.advance(10_000);
  assert.equal(second.destroyed, true);
  assert.equal(third.closed, false);
});

test("a socket ended gracefully keeps its slot until it is gone, so a half-open client cannot pile them up", async () => {
  const f = await fixture(["--max-conns", "2", "--max-per-ip", "1"]);
  const plain = await f.tcp("192.0.2.1");
  plain.halfOpen = true;
  await plain.data(Buffer.from("GET / HTTP/1.1\r\nHost: relay.test\r\n\r\n"));
  assert.equal(status(plain), 426);
  assert.equal(plain.ended, true);
  assert.equal((await f.tcp("192.0.2.1")).destroyed, true, "its address still has its share");
  const other = await f.tcp("192.0.2.2");
  assert.equal(other.closed, false);
  assert.equal((await f.tcp("192.0.2.3")).destroyed, true, "the relay is still full");
  await plain.finish();
  assert.equal((await f.tcp("192.0.2.1")).closed, false);
});

test("a trusted proxy's plain request is charged to the forwarded client", async () => {
  const f = await fixture(["--trusted-proxy", "127.0.0.1", "--max-conns", "8", "--max-per-ip", "1"]);
  const plain = await f.tcp();
  plain.halfOpen = true;
  await plain.data(Buffer.from("GET / HTTP/1.1\r\nHost: relay.test\r\nX-Forwarded-For: 192.0.2.1\r\n\r\n"));
  assert.equal(status(plain), 426);
  const same = await f.join({ headers: { "x-forwarded-for": "192.0.2.1" } });
  assert.equal(status(same), 429, "the plain request still holds the client's share");
  const other = await f.join({ headers: { "x-forwarded-for": "192.0.2.2" } });
  assert.equal(other.closed, false, "another client has its own share");
  await plain.finish();
  const again = await f.join({ headers: { "x-forwarded-for": "192.0.2.1" } });
  assert.equal(again.closed, false, "and the client gets its share back when the socket is gone");
});

test("frame and input byte floods disconnect their sender", async () => {
  const f = await fixture(), s = await f.join();
  await s.data(Buffer.concat(Array.from({ length: 257 }, () => frame(10))));
  assert.equal(s.destroyed, true);
  const large = await f.join();
  await large.data(Buffer.alloc(600 * 1024));
  assert.equal(large.destroyed, true, "bytes are charged before they are parsed");
});

test("an address opens control sockets at the registration rate", async () => {
  const f = await fixture(["--register-rate", "1"]);
  assert.equal((await f.join()).closed, false);
  assert.equal((await f.join()).closed, false);
  assert.equal(status(await f.join()), 429, "past the two-second burst");
  assert.equal((await f.join({}, "192.0.2.7")).closed, false, "another address has its own");
  await f.advance(1000);
  assert.equal((await f.join()).closed, false, "and the rate refills");
});

test("an address joins rooms at the registration rate, so leaving and joining again cannot make a room announce", async () => {
  const f = await fixture(["--register-rate", "1"]);
  const app = await f.roomMember({ room: null }), seated = await f.roomMember({}, identity(), "192.0.2.7");
  for (let i = 0; i < 40; i++) {
    await app.send(joinRoom("room"));
    await app.send(leaveRoom("room"));
  }
  assert.equal(ofType(seated, 0x03).length, 32, "two sockets' worth of rooms at once");
  assert.equal(ofType(app, 0x07).length, 8, "then each join past it is refused");
  assert.equal(app.closed, false, "and only the join");
  await f.advance(1000);
  await app.send(joinRoom("room"));
  assert.equal(ofType(seated, 0x03).length, 33, "and the rate refills");
});

test("a join refused for want of a seat still spends the join rate", async () => {
  const f = await fixture(["--register-rate", "1", "--max-per-room", "1"]);
  const seated = await f.roomMember({}, identity(), "192.0.2.7");
  const app = await f.roomMember({ room: null });
  for (let i = 0; i < 32; i++) await app.send(joinRoom("room"));
  assert.equal(ofType(app, 0x07).length, 32, "a full room refuses each");
  await seated.destroy();
  await app.send(joinRoom("room"));
  assert.equal(ofType(app, 0x07).length, 33, "and the refusals spent the address's joins");
  await f.advance(1000);
  await app.send(joinRoom("room"));
  assert.equal(ofType(app, 0x07).length, 33, "until the rate refills");
});

test("refusals any client can cause are logged at a bounded rate, and the rest counted", async () => {
  const f = await fixture();
  for (let i = 0; i < 30; i++) await f.join({ headers: { origin: "https://elsewhere.test" } });
  assert.equal(f.logs.filter((line) => line.includes("origin not allowed")).length, 16, "two seconds' worth");
  await f.advance(1000);
  await f.join({ headers: { origin: "https://elsewhere.test" } });
  assert.match(f.logs.at(-1), /origin not allowed \(and 14 more not logged\)/);
});

test("closing the relay tells every socket it is restarting", async () => {
  const f = await fixture(), a = await f.member(), b = await f.member(), handshaking = await f.tcp();
  await a.send(joinRoom("room"));
  await b.send(joinRoom("room"));
  const [sa, sb] = await f.splice(a, b);
  await f.relay.call("close");
  for (const s of [a, b, sa, sb]) {
    assert.equal(s.ended, true);
    assert.equal(closeCode(s), 1012);
    const frames = serverFrames(s);
    assert.equal(frames.slice(frames.findIndex((x) => x.opcode === 8) + 1).length, 0, "nothing follows the close frame");
  }
  assert.equal(handshaking.destroyed, true, "a socket still mid-handshake is dropped");
});

test("room ids, keys and request headers never appear in event logs", async () => {
  const f = await fixture(["--max-per-room", "1"]), secret = "secret-capability";
  const s = await f.roomMember({ room: secret });
  await f.roomMember({ room: secret });
  await s.destroy();
  await f.join({ path: `/v1/${secret}?${secret}` });
  await f.join({ headers: { origin: `https://${secret}.test` } });
  await f.join({ headers: { host: `${secret}.test` } });
  assert.ok(f.logs.some((line) => line.includes("room full")));
  const logs = f.logs.join("\n");
  assert.equal(logs.includes(secret) || logs.includes(roomId(secret).toString("hex")), false);
  assert.equal(logs.includes(s.id.pk.toString("hex")), false);
});

test("a msg1 split across the upgrade head and later reads is answered", async () => {
  const f = await fixture(), id = identity();
  const ch = await relayLink(id, f.relay.pk, Buffer.from(f.relay.secret, "hex"));
  const packet = frame(2, ch.msg1);
  const s = await f.join({ head: packet.subarray(0, 3) });
  await s.data(packet.subarray(3));
  await waitFor(() => binary(s).length > 0);
  assert.ok(await ch.msg3(binary(s)[0]), "the relay's msg2 verifies under its key");
});

/** Run the bin on a free port with `args` and `env`, and none of this shell's RELAY_
 *  variables, until its banner is out and it has printed each of `more`: what it printed,
 *  the port it listens on, and its URL. */
async function startRelay(t, args = [], env = {}, ...more) {
  const clean = Object.fromEntries(Object.entries(process.env).filter(([key]) => !key.startsWith("RELAY_")));
  // STUN off unless asked for, so relays started one after another never race for 3478.
  const stun = args.includes("--stun") ? [] : ["--stun", "off"];
  const child = spawn(process.execPath, [SERVER, "0", ...stun, ...args],
    { env: { ...clean, ...env }, stdio: ["ignore", "pipe", "pipe"], windowsHide: true });
  t.after(() => child.kill());
  const output = await new Promise((resolve, reject) => {
    let output = "";
    child.stdout.on("data", (data) => {
      output += data;
      if ([/heartbeat: /, ...more].every((re) => re.test(output))) resolve(output);
    });
    child.once("error", reject);
    child.once("exit", (code) => reject(new Error(`server exited ${code}`)));
  });
  const [url, port] = /listening on (ws:\/\/[0-9a-f]{64}(?:\.[0-9a-f]{64})?@127\.0\.0\.1:(\d+))/.exec(output).slice(1);
  return { output, port: Number(port), url };
}

/** A seedkernel node on real sockets, with the shipped transport, closed when `t` ends:
 *  `net(op)` calls its transport, and every status it says is handed to `onStatus`. */
async function node(t) {
  const id = sodium.crypto_sign_keypair(), n = { id, key: Buffer.from(id.publicKey).toString("hex"), statuses: [] };
  const { shell } = await bootShell({ sodium, identity: id, services: { transport: {
    bundle: transportBundleBytes(), channels: nodeChannels(), suppressLinkLog: true,
    onStatus: (s) => { n.statuses.push(s); n.onStatus?.(s); },
  } } });
  t.after(() => shell.close());
  n.net = (op) => shell.call("_net", op.build());
  n.relay = async (url) => (await n.net(new OpArgs("relay").text(url)))[0];
  return n;
}

/** A rooms.mjs client on node `n`, wired to its transport as an embedder wires it. */
function roomsOn(n, onMember) {
  const client = roomClient({ tell: async (bytes) => (await n.net(new OpArgs("tell").blob(bytes)))[0] === 1, onMember });
  n.onStatus = (s) => client.status(s);
  return client;
}

test("a room proof holds for its room, its prover and its verifier only, in that order", async () => {
  const a = randomBytes(32).toString("hex"), b = randomBytes(32).toString("hex"), c = randomBytes(32).toString("hex");
  const proof = await roomProof("room", a, b);
  assert.equal(proof.length, 32);
  assert.deepEqual(proof, await roomProof("room", a, b), "a proof is the same each time");
  assert.equal(await checkRoomProof("room", a, b, proof), true);
  assert.equal(await checkRoomProof("room", a, b, proof.subarray(1)), false, "a short proof");
  assert.equal(await checkRoomProof("other", a, b, proof), false, "another room");
  assert.equal(await checkRoomProof("room", b, a, proof), false, "handed back to its prover");
  assert.equal(await checkRoomProof("room", a, c, proof), false, "passed on to a third key");
  assert.equal(await checkRoomProof("room", a.toUpperCase(), b, proof), true, "keys in either case");
  await assert.rejects(roomProof("room", a.slice(2), b), TypeError, "a key that is not 32 bytes");
});

/** `n` room clients with no relay or transport beneath them: `link` and `seat` say to one
 *  what a transport and a relay would, and what one `send`s reaches the other's `fromPeer`,
 *  unless it is `deaf`. `sent` keeps `[from, to, bytes]`, and each node's `mates` what its
 *  `onMate` heard, as "room key". */
function roomNodes(n) {
  const nodes = [], sent = [], deaf = new Set();
  for (let i = 0; i < n; i++) {
    const node = { me: randomBytes(32).toString("hex"), mates: new Set() };
    node.c = roomClient({
      me: node.me, tell: async () => true, onMember: () => {},
      send: async (key, bytes) => {
        sent.push([node.me, key, bytes]);
        if (!deaf.has(key)) nodes.find((x) => x.me === key)?.c.fromPeer(node.me, bytes);
      },
      onMate: (room, key, present) => node.mates[present ? "add" : "delete"](`${room} ${key}`),
    });
    nodes.push(node);
  }
  return { nodes, sent, deaf };
}
const link = (node, ...keys) =>
  node.c.status(Buffer.concat([Buffer.of(0, 1), ...keys.map((k) => Buffer.concat([Buffer.from(k, "hex"), Buffer.of(0)]))]));
const seat = async (node, room, ...keys) =>
  node.c.status(Buffer.concat([Buffer.of(1, 0x03), Buffer.from(await roomIdOf(room), "hex"), ...keys.map((k) => Buffer.from(k, "hex"))]));
const unseat = async (node, room, key) =>
  node.c.status(Buffer.concat([Buffer.of(1, 0x04), Buffer.from(await roomIdOf(room), "hex"), Buffer.from(key, "hex")]));

test("the room client counts a key a room-mate once it proves the room's name, and one the relay seats never", async () => {
  const { nodes: [a, b, p], sent } = roomNodes(3);
  for (const n of [a, b]) { await n.c.join("secret-room"); await n.c.join("global"); }
  await p.c.join("global");
  link(a, b.me, p.me); link(b, a.me, p.me); link(p, a.me, b.me);
  await seat(a, "global", b.me, p.me); await seat(b, "global", a.me, p.me); await seat(p, "global", a.me, b.me);
  // The relay seats p in the room a and b share, and tells them so.
  await seat(a, "secret-room", b.me, p.me); await seat(b, "secret-room", a.me, p.me);
  await waitFor(() => a.mates.has(`secret-room ${b.me}`) && b.mates.has(`secret-room ${a.me}`) && a.mates.has(`global ${p.me}`));
  assert.equal(a.mates.has(`secret-room ${p.me}`), false, "a key the relay seated is no room-mate");

  // p hands a back the proof a sent it, then one of its own making: neither holds.
  const id = Buffer.from(await roomIdOf("secret-room"), "hex");
  const mine = sent.find(([from, to, bytes]) => from === a.me && to === p.me && Buffer.from(bytes).indexOf(id) === 1);
  assert.ok(mine, "a proves the room to every key the relay lists in it");
  const reflected = Buffer.from(mine[2].subarray(1 + 32, 1 + 64));
  for (const proof of [reflected, randomBytes(32), Buffer.from(await roomProof("guess", p.me, a.me))]) {
    assert.equal(a.c.fromPeer(p.me, Buffer.concat([Buffer.of(0), id, proof])), true);
  }
  await sleep(50);
  assert.equal(a.mates.has(`secret-room ${p.me}`), false, "a proof of another name, or for another key, is none");
  const answered = sent.some(([from, to, bytes]) => from === a.me && to === p.me && bytes[0] === 1 && Buffer.from(bytes).indexOf(id) >= 1);
  assert.equal(answered, false, "and an ask with one draws no answer");
  assert.equal(a.c.fromPeer(p.me, Buffer.from('{"peer":true}')), false, "bytes not the client's are left to the app");

  await unseat(a, "secret-room", b.me);
  assert.equal(a.mates.has(`secret-room ${b.me}`), false, "a room-mate the relay says left");
  await a.c.leave("global");
  assert.equal([...a.mates].some((m) => m.startsWith("global ")), false, "and every room-mate of a room left");
});

test("the room client asks for a room once a link, again on a new link or a join, and answers every ask", async () => {
  const { nodes: [a, b], sent } = roomNodes(2);
  for (const n of [a, b]) await n.c.join("room");
  const ASK = 0, ANSWER = 1;
  const from = (x, y, type) => sent.filter(([f, t, bytes]) => f === x.me && t === y.me && bytes[0] === type).length;
  link(a, b.me); link(b, a.me);
  // Only a hears from the relay that b is in the room; b answers its ask all the same.
  await seat(a, "room", b.me);
  await waitFor(() => a.mates.has(`room ${b.me}`));
  assert.deepEqual([from(a, b, ASK), from(b, a, ANSWER), from(b, a, ASK)], [1, 1, 0]);
  // b hears it too, and asks, since a may have lost what b sent; a answers, and that is all.
  await seat(b, "room", a.me);
  assert.equal(b.mates.has(`room ${a.me}`), true, "a proved already");
  await waitFor(() => from(a, b, ANSWER) === 1);
  link(a, b.me);
  await sleep(50);
  assert.equal(from(b, a, ANSWER), 1, "an answer is not answered");
  assert.equal(from(a, b, ASK), 1, "a status with the same link asks nothing");
  // b leaves and comes back while the link stays up: it is asked again, and is a
  // room-mate again without proving anew.
  await unseat(a, "room", b.me);
  await seat(a, "room", b.me);
  assert.equal(a.mates.has(`room ${b.me}`), true);
  await waitFor(() => from(a, b, ASK) === 2);
  // The link goes, and the next is asked afresh.
  link(a); link(a, b.me);
  await waitFor(() => from(a, b, ASK) === 3);
});

test("the room client answers every ask, so a peer that lost its proofs unseen gets them back", async () => {
  const { nodes: [a, b] } = roomNodes(2);
  for (const n of [a, b]) await n.c.join("room");
  link(a, b.me); link(b, a.me);
  await seat(a, "room", b.me); await seat(b, "room", a.me);
  await waitFor(() => a.mates.has(`room ${b.me}`) && b.mates.has(`room ${a.me}`));
  // a redials its relay, which drops its seat, while b leaves the room and joins it again:
  // a never hears b go, so it has nothing to send b again, and b has lost a's proof.
  a.c.status(Buffer.concat([Buffer.of(0, 2), Buffer.from(b.me, "hex"), Buffer.of(0)]));
  await unseat(b, "room", a.me);
  await b.c.leave("room");
  await b.c.join("room");
  link(a, b.me);
  await seat(b, "room", a.me);
  await waitFor(() => b.mates.has(`room ${a.me}`));
  assert.equal(a.mates.has(`room ${b.me}`), true);
});

test("the room client sends more than a link's sixteen proof rooms in batches", async () => {
  const PROOF_LEN = 64;
  const { nodes: [a, b], sent } = roomNodes(2);
  const rooms = Array.from({ length: 17 }, (_, i) => `r${i}`);
  for (const name of rooms) { await a.c.join(name); await b.c.join(name); }
  for (const name of rooms) await seat(a, name, b.me);
  link(a, b.me); link(b, a.me);
  await waitFor(() => a.mates.size === 17);
  const batches = sent.filter(([from, to, bytes]) => from === a.me && to === b.me && bytes[0] === 0)
    .map(([, , bytes]) => (bytes.length - 1) / PROOF_LEN);
  assert.deepEqual(batches.sort((x, y) => y - x), [16, 1], "one message of sixteen proofs and one of the rest");
});

test("the room client sends a peer that does not take proofs one a link, and without send, none", async () => {
  const { nodes: [a, old], sent, deaf } = roomNodes(2);
  deaf.add(old.me);
  await a.c.join("room");
  link(a, old.me);
  await seat(a, "room", old.me);
  link(a, old.me);
  await sleep(50);
  assert.equal(sent.length, 1);
  assert.equal(a.mates.size, 0);
  const plain = roomClient({ tell: async () => true, onMember: () => {} });
  await plain.join("room");
  plain.status(Buffer.concat([Buffer.of(0, 1), Buffer.from(old.me, "hex"), Buffer.of(0)]));
  plain.status(Buffer.concat([Buffer.of(1, 0x03), Buffer.from(await roomIdOf("room"), "hex"), Buffer.from(old.me, "hex")]));
});

test("real sockets: nodes register, meet in a room and link through a running relay", { timeout: 30000 }, async (t) => {
  const { output, url } = await startRelay(t, ["--stun", "0"], {}, /STUN on udp port/);
  const stunPort = Number(/STUN on udp port (\d+)/.exec(output)[1]);
  const a = await node(t), b = await node(t);
  const heard = [];
  const rooms = (n) => roomsOn(n, (room, key, present) => heard.push([n.key, room, key, present]));
  const ra = rooms(a), rb = rooms(b);
  assert.equal(await a.relay(url), 1, "a registers");
  assert.equal(await b.relay(url), 1, "b registers");
  assert.equal(await ra.join("lobby"), true);
  assert.equal(await rb.join("lobby"), true);
  const saw = (who, key, present) => heard.some(([w, room, k, p]) => w === who && room === "lobby" && k === key && p === present);
  await waitFor(() => saw(a.key, b.key, true) && saw(b.key, a.key, true));
  // a calls b through the relay, the channel handshake running end to end in the splice,
  // under the contact secret b's address carries, by default its key's own.
  const bSecret = await b.net(new OpArgs("contact"));
  assert.equal(bSecret.length, 32, "a node has a contact secret by default");
  await a.net(new OpArgs("addr").blob(b.id.publicKey).blob(bSecret).text("relay+" + url));
  assert.deepEqual([...(await a.net(new OpArgs("dial").blob(b.id.publicKey).u32(10_000)))], [1], "linked");
  await rb.leave("lobby");
  await waitFor(() => saw(a.key, b.key, false));

  const udp = createSocket("udp4");
  t.after(() => udp.close());
  udp.bind(0, "127.0.0.1");
  await once(udp, "listening");
  udp.send(binding(), stunPort, "127.0.0.1");
  const [res] = await once(udp, "message");
  assert.deepEqual(mapped(res), ["127.0.0.1", udp.address().port], "the relay answers STUN");
});

test("real sockets: a relay started with a secret registers only a node that holds it", { timeout: 30000 }, async (t) => {
  const { output, url } = await startRelay(t, [], { RELAY_SECRETS: SECRET });
  assert.match(output, /registration: needs a contact secret/);
  assert.ok(url.includes(`.${SECRET}@`), "the URL it prints carries the secret");
  const a = await node(t), b = await node(t);
  assert.equal(await a.relay(url), 1, "the secret in the URL registers");
  assert.equal(await b.relay(url.replace(`.${SECRET}`, "")), 2, "without it the relay is silent, and the node redials");
});

test("real sockets: --key keeps the relay's identity, and so its URL, across starts", { timeout: 30000 }, async (t) => {
  const key = fileURLToPath(new URL(`../.test-relay-${process.pid}.key`, import.meta.url));
  t.after(async () => (await import("node:fs")).rmSync(key, { force: true }));
  const first = await startRelay(t, ["--key", key]);
  const second = await startRelay(t, ["--key", key]);
  const userinfo = (url) => url.slice(0, url.indexOf("@"));
  assert.equal(userinfo(first.url), userinfo(second.url), "the key, and the secret derived from it");
  const fresh = await startRelay(t);
  assert.notEqual(fresh.url.slice(5, 69), first.url.slice(5, 69));
  assert.match(fresh.output, /new this run/);
});

/** A WebSocket upgrade request to `path` on `host`:`port`. */
const upgradeRequest = (host, port, path) => request({ host, port, path, headers: {
  Connection: "Upgrade", Upgrade: "websocket", "Sec-WebSocket-Version": "13", "Sec-WebSocket-Key": WS_KEY,
} });
