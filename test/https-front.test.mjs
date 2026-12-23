// scripts/https-front.mjs, run as its own process in front of a stand-in for the relay.

import test, { after, before } from "node:test";
import assert from "node:assert/strict";
import { once } from "node:events";
import { spawn, spawnSync } from "node:child_process";
import { generateKeyPairSync, sign } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { request } from "node:https";
import { connect as tcpConnect, createServer } from "node:net";
import { tmpdir } from "node:os";
import { setTimeout as sleep } from "node:timers/promises";
import { join } from "node:path";
import { connect } from "node:tls";
import { fileURLToPath } from "node:url";
import { waitFor } from "./util.mjs";

const FRONT = fileURLToPath(new URL("../scripts/https-front.mjs", import.meta.url));

/** A key and a self-signed certificate for it, PEM. Node makes keys but no certificates, so
 *  the certificate is written out here as DER. */
function selfSigned() {
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const der = (tag, ...parts) => {
    const body = Buffer.concat(parts), n = body.length;
    return Buffer.concat([Buffer.from(n < 128 ? [tag, n] : n < 256 ? [tag, 0x81, n] : [tag, 0x82, n >> 8, n & 255]), body]);
  };
  const oid = (hex) => der(0x06, Buffer.from(hex, "hex")), time = (s) => der(0x17, Buffer.from(s));
  const ecdsaSha256 = der(0x30, oid("2a8648ce3d040302"));
  const name = der(0x30, der(0x31, der(0x30, oid("550403"), der(0x0c, Buffer.from("localhost")))));
  const body = der(0x30, der(0x02, Buffer.of(1)), ecdsaSha256, name, der(0x30, time("250101000000Z"), time("491231235959Z")),
    name, publicKey.export({ type: "spki", format: "der" }));
  const cert = der(0x30, body, ecdsaSha256, der(0x03, Buffer.of(0), sign("sha256", body, privateKey)));
  return { key: privateKey.export({ type: "pkcs8", format: "pem" }),
    cert: `-----BEGIN CERTIFICATE-----\n${cert.toString("base64").replace(/.{64}/g, "$&\n")}\n-----END CERTIFICATE-----\n` };
}

let dir, front, port, relay, output = "";
const seen = [];  // what each connection to the stand-in relay sent it

before(async () => {
  dir = mkdtempSync(join(tmpdir(), "seedrelay-front-"));
  const { key, cert } = selfSigned();
  writeFileSync(join(dir, "key.pem"), key);
  writeFileSync(join(dir, "cert.pem"), cert);
  mkdirSync(join(dir, "root"));
  writeFileSync(join(dir, "root", "index.html"), "<p>page</p>");
  writeFileSync(join(dir, "root", "app.wasm"), "wasm");
  // It answers a request's head, and echoes what follows it.
  relay = createServer((sock) => {
    const conn = { text: "" };
    seen.push(conn);
    sock.on("error", () => {});
    sock.on("data", (d) => {
      const upgraded = conn.text.includes("\r\n\r\n");
      conn.text += d;
      sock.write(upgraded ? d : "HTTP/1.1 101 Switching Protocols\r\n\r\n");
    });
  }).listen(0, "127.0.0.1");
  await once(relay, "listening");
  front = spawn(process.execPath, [FRONT, "--cert", join(dir, "cert.pem"), "--key", join(dir, "key.pem"), "--root", join(dir, "root"),
    "--host", "127.0.0.1", "--port", "0", "--relay", `127.0.0.1:${relay.address().port}`], { stdio: ["ignore", "pipe", "inherit"], windowsHide: true });
  front.stdout.on("data", (d) => { output += d; });
  await waitFor(() => /listening on https:.*:(\d+)\//.test(output), 10_000);
  port = Number(/listening on https:.*:(\d+)\//.exec(output)[1]);
});

after(async () => {
  relay?.close();
  if (front?.exitCode === null) {
    front.kill();
    await once(front, "exit");
  }
  rmSync(dir, { recursive: true, force: true });
});

/** The answer to a request for `path`, which goes out as it is spelled. */
async function get(path, { method = "GET", headers = {}, localAddress } = {}) {
  const req = request({ host: "127.0.0.1", port, path, method, headers, localAddress, rejectUnauthorized: false, agent: false }).end();
  const [res] = await once(req, "response");
  let body = "";
  for await (const chunk of res) body += chunk;
  return { status: res.statusCode, headers: res.headers, body };
}

/** A TLS socket to the front that has sent `text`; `got` is what came back. */
async function raw(t, text) {
  const s = connect({ host: "127.0.0.1", port, rejectUnauthorized: false });
  t.after(() => s.destroy());
  s.got = "";
  s.on("data", (d) => { s.got += d; });
  s.on("error", () => {});
  await once(s, "secureConnect");
  s.write(text);
  return s;
}
const upgrade = (path, extra = "") => `GET ${path} HTTP/1.1\r\nHost: relay.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n${extra}\r\n`;

test("it serves the files under its root, and sends one that has not changed only once", async () => {
  const page = await get("/");
  assert.deepEqual([page.status, page.body, page.headers["content-type"]], [200, "<p>page</p>", "text/html; charset=utf-8"]);
  assert.equal((await get("/app.wasm?v=1")).headers["content-type"], "application/wasm");
  const again = await get("/", { headers: { "If-None-Match": page.headers.etag } });
  assert.deepEqual([again.status, again.body], [304, ""]);
  const head = await get("/", { method: "HEAD" });
  assert.deepEqual([head.status, head.headers["content-length"], head.body], [200, "11", ""]);
  assert.equal((await get("/", { method: "POST" })).status, 405);
  assert.equal((await get("/nothing")).status, 404);
});

test("no spelling of a path leaves the root", async () => {
  for (const path of ["/../key.pem", "/%2e%2e/key.pem", "/..%2fkey.pem", "/..%5ckey.pem", "/x/..%2f..%2fkey.pem"]) {
    const res = await get(path);
    assert.equal(res.status, 404, path);
    assert.equal(res.body, "", path);
  }
  assert.equal((await get("/%00")).status, 400);
  assert.equal((await get("/%")).status, 400);
});

test("an upgrade under /v1/ goes to the relay as it came, but for the visitor's address", async (t) => {
  seen.length = 0;
  const s = await raw(t, upgrade("/v1/?splice=00", "X-Forwarded-For: 203.0.113.9\r\nx-forwarded-for: 203.0.113.10\r\nOrigin: https://app.example\r\n"));
  await waitFor(() => s.got.includes("101 Switching Protocols\r\n\r\n"));
  assert.equal(seen[0].text, upgrade("/v1/?splice=00", "Origin: https://app.example\r\nX-Forwarded-For: 127.0.0.1\r\n"));
  s.write("frames");
  await waitFor(() => s.got.endsWith("\r\n\r\nframes"));
});

test("one address holds at most 80 sockets, whatever they are for, and gets each back once it closes", async (t) => {
  // Every other one is an upgrade the relay has answered; the rest never say a word.
  const open = async (i) => {
    if (i % 2 === 0) {
      const s = await raw(t, upgrade("/v1/"));
      await waitFor(() => s.got.includes("101 Switching Protocols"));
      return s;
    }
    const s = tcpConnect(port, "127.0.0.1").on("error", () => {}).resume();
    t.after(() => s.destroy());
    await once(s, "connect");
    return s;
  };
  const fill = async () => {
    const opened = await Promise.allSettled(Array.from({ length: 80 }, (_, i) => open(i)));
    const socks = opened.filter((o) => o.status === "fulfilled").map((o) => o.value);
    try {
      const extra = await open(1);
      await waitFor(() => extra.closed);
      assert.equal(socks.filter((s) => !s.closed).length, 80, "the 81st is refused, and no other");
      // macOS has no second loopback address.
      if (process.platform !== "darwin") assert.equal((await get("/", { localAddress: "127.0.0.2" })).status, 200, "another address is served");
    } finally {
      for (const s of socks) s.destroy();
    }
  };
  await fill();
  // The front hears that they are gone a moment later.
  for (let tries = 1; ; tries++) {
    try { await fill(); break; } catch (err) { if (tries === 20) throw err; }
    await sleep(50);
  }
  assert.equal(output.split("! refused connection: per-ip cap").length - 1, 1, "said once a minute");
});

test("an upgrade elsewhere never reaches the relay", async (t) => {
  seen.length = 0;
  const s = await raw(t, upgrade("/"));
  await waitFor(() => s.closed);
  assert.deepEqual([s.got, seen.length], ["", 0]);
});

test("a client that never finishes its handshake or its headers is dropped after ten seconds", { timeout: 30_000 }, async (t) => {
  const start = Date.now(), took = {};
  const silent = { "no handshake": tcpConnect(port, "127.0.0.1"),
    "no request": connect({ host: "127.0.0.1", port, rejectUnauthorized: false }), "half a request": await raw(t, "GET / HTTP/1.1\r\n") };
  for (const [name, s] of Object.entries(silent)) {
    t.after(() => s.destroy());
    s.on("error", () => {}).on("close", () => { took[name] = Date.now() - start; }).resume();
  }
  await waitFor(() => Object.keys(took).length === 3, 20_000);
  for (const [name, ms] of Object.entries(took)) assert.ok(ms > 9000 && ms < 15_000, `${name}: ${ms} ms`);
});

test("a front missing what it needs does not start", () => {
  for (const [args, why] of [[["--root", "."], /--cert is required/], [["--frobnicate", "1"], /unknown option/], [["--cert"], /needs a value/]]) {
    const out = spawnSync(process.execPath, [FRONT, ...args], { encoding: "utf8", windowsHide: true });
    assert.equal(out.status, 2);
    assert.match(out.stderr, why);
  }
});
