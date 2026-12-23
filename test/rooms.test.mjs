// The room client and its proofs (rooms.mjs), with no relay or transport beneath them.

import test from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { setTimeout as sleep } from "node:timers/promises";
import { checkRoomProof, roomClient, roomId as roomIdOf, roomProof } from "../rooms.mjs";
import { waitFor } from "./util.mjs";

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

/** One rooms message from the relay to client `c`: `type`, the room named `room`, and keys. */
const told = async (c, type, room, ...keys) =>
  c.status(Buffer.concat([Buffer.of(1, type), Buffer.from(await roomIdOf(room), "hex"), ...keys.map((k) => Buffer.from(k, "hex"))]));

test("the room client asks again for a minute for a room it had a seat in, and leaves one it never had at once", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const MEMBERS = 0x02, REFUSED = 0x07, key = randomBytes(32).toString("hex");
  const refused = [], gone = [];
  let asked = 0;
  const c = roomClient({ tell: async () => { asked++; return true; }, onRefused: (room) => refused.push(room),
    onMember: (room, k, present) => { if (!present) gone.push(room); } });
  await c.join("full");
  await told(c, REFUSED, "full");
  assert.deepEqual(refused, ["full"], "never seated");

  await c.join("held");
  const refuse12 = async () => {
    asked = 0;
    for (let i = 1; i <= 12; i++) {
      await told(c, REFUSED, "held");
      assert.equal(asked, i - 1, "not at once");
      t.mock.timers.tick(5000);
      assert.equal(asked, i);
    }
  };
  await told(c, MEMBERS, "held", key);
  await refuse12();
  await told(c, MEMBERS, "held", key);
  await refuse12();
  assert.deepEqual([refused, gone], [["full"], []], "a seat got back starts the minute afresh, and no member is heard leaving");
  await told(c, REFUSED, "held");
  assert.deepEqual([refused, gone], [["full", "held"], ["held"]], "then the room is left");
});

test("the room client asks for a refused room one try at a time, a minute from the last time it registered", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const refused = [];
  let asked = 0;
  const c = roomClient({ tell: async () => { asked++; return true; }, onRefused: (room) => refused.push(room), onMember: () => {} });
  const relay = (state) => c.status(Buffer.of(0, state));
  relay(1);
  await c.join("room");
  await told(c, 0x02, "room");
  // The relay restarts, and again twice while a refused join waits to be asked again.
  for (let i = 0; i < 3; i++) {
    relay(2); relay(1);
    await told(c, 0x07, "room");
    t.mock.timers.tick(3000);
  }
  t.mock.timers.tick(2000);
  asked = 0;
  for (let i = 1; i < 12; i++) {
    await told(c, 0x07, "room");
    t.mock.timers.tick(5000);
    assert.equal(asked, i, "one try each five seconds");
  }
  assert.deepEqual(refused, []);
  await told(c, 0x07, "room");
  assert.deepEqual(refused, ["room"], "then the room is left");

  await c.join("other");
  await told(c, 0x02, "other");
  await told(c, 0x07, "other");
  await c.leave("other");
  asked = 0;
  t.mock.timers.tick(5000);
  assert.equal(asked, 0, "a room left is not asked for");
});

test("the room client outlives a transport that fails a tell or a send no caller waits on", async (t) => {
  const failed = [], peer = randomBytes(32).toString("hex");
  const onFailure = (err) => failed.push(err.message);
  process.on("unhandledRejection", onFailure);
  t.after(() => process.off("unhandledRejection", onFailure));
  let up = true, tells = 0, sends = 0;
  const c = roomClient({ me: randomBytes(32).toString("hex"), onMember: () => {},
    tell: async () => { tells++; if (!up) throw new Error("tell"); return true; },
    send: async () => { sends++; throw new Error("send"); } });
  await c.join("room");
  up = false;
  link({ c }, peer);                 // registered: the room is asked for again
  await told(c, 0x03, "room", peer); // and the peer is asked to prove it
  await waitFor(() => tells === 2 && sends === 1);
  await sleep(20);
  assert.deepEqual(failed, []);
});
