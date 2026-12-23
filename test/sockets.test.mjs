// The bin and the shipped transport over real sockets.

import test from "node:test";
import assert from "node:assert/strict";
import { once } from "node:events";
import { fileURLToPath } from "node:url";
import { spawn } from "node:child_process";
import { createSocket } from "node:dgram";
import { bootShell } from "seedkernel-wasm/shell-core";
import { nodeChannels } from "seedkernel-wasm/shell-node";
import { transportBundleBytes } from "seedkernel-wasm/transport-bundle";
import { OpArgs } from "seedkernel-wasm/op-frame";
import { parseOptions, startRelay as runRelay } from "../relay.mjs";
import { roomClient } from "../rooms.mjs";
import { sodium } from "./channel.mjs";
import { binding, mapped, waitFor } from "./util.mjs";

const SERVER = fileURLToPath(new URL("../server.mjs", import.meta.url));
const SECRET = "11".repeat(32);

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

test("real sockets: a relay closes as soon as its nodes have gone, and one restarted has them back at their first redial", { timeout: 30000 }, async (t) => {
  const key = fileURLToPath(new URL(`../.test-restart-${process.pid}.key`, import.meta.url));
  t.after(async () => (await import("node:fs")).rmSync(key, { force: true }));
  const run = (port) => runRelay(parseOptions([String(port), "--stun", "off", "--key", key]), () => {});
  const first = await run(0), url = first.url(`127.0.0.1:${first.port}`);
  const nodes = [await node(t), await node(t)];
  for (const n of nodes) {
    assert.equal(await n.relay(url), 1);
    n.states = [];
    n.onStatus = (s) => { if (s[0] === 0 && s[1] !== n.states.at(-1)) n.states.push(s[1]); };
  }
  const start = Date.now();
  await first.close();
  assert.ok(Date.now() - start < 900, "gone before the first node redials");
  const second = await run(first.port);
  t.after(() => second.close());
  await waitFor(() => nodes.every((n) => n.states.at(-1) === 1), 10_000);
  for (const n of nodes) assert.deepEqual(n.states, [2, 1], "lost once, and registered on the new relay");
});
