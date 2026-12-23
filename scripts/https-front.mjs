#!/usr/bin/env node
// A TLS front for a relay and a page, for a server with a certificate and no proxy: it
// serves the files under --root over HTTPS and passes WebSocket upgrades under /v1/ to the
// relay, so https://NAME:PORT/ is the page and wss://NAME:PORT the relay. No third-party
// dependencies.
//
// Run: node scripts/https-front.mjs --cert FILE --key FILE --root DIR [options]
//   --cert FILE        the certificate chain, PEM (Let's Encrypt's fullchain.pem)
//   --key FILE         its private key, PEM (Let's Encrypt's privkey.pem)
//   --root DIR         the directory to serve
//   --port N           port to listen on (default 8443)
//   --host HOST        interface to bind (default every one)
//   --index FILE       the file served for / (default index.html)
//   --relay HOST:PORT  where the relay listens (default 127.0.0.1:8080)
//   --user USER        the user to run as once bound; required when started as root
//   --group GROUP      the group to run as (default USER's primary group)
//
// The relay sees this front as its client, so it needs the address this front dials it
// from (127.0.0.1) in trustedProxies to read the visitor's own from X-Forwarded-For, and
// https://NAME:PORT in allowOrigins for the page (on Node: --trusted-proxy and
// --allow-origin). It holds at most 256 sockets, 80 of them from one address (an IPv6 one
// counts by its /64, as on the relay), and gives a client 10 seconds for its TLS handshake,
// 10 for its headers and 60 for its request.
//
// The certificate is read once: restart the front after it renews. It is read, and the
// port bound, before the front drops to --user, so --root must be readable by that user.

import { execFileSync } from "node:child_process";
import { createServer } from "node:https";
import { connect } from "node:net";
import { userInfo } from "node:os";
import { readFileSync, statSync } from "node:fs";
import { open } from "node:fs/promises";
import { extname, resolve, sep } from "node:path";
import { pipeline } from "node:stream";

function fail(message) {
  console.error(`https-front: ${message}`);
  process.exit(2);
}

const options = { cert: null, key: null, root: null, port: "8443", host: null, index: "index.html", relay: "127.0.0.1:8080",
  user: null, group: null };
const argv = process.argv.slice(2);
for (let i = 0; i < argv.length; i += 2) {
  const name = argv[i].startsWith("--") ? argv[i].slice(2) : "";
  if (!Object.hasOwn(options, name)) fail(`unknown option ${argv[i]}`);
  if (i + 1 >= argv.length) fail(`${argv[i]} needs a value`);
  options[name] = argv[i + 1];
}
for (const name of ["cert", "key", "root"]) if (!options[name]) fail(`--${name} is required`);
const runAs = identity();

const port = Number(options.port);
if (!Number.isInteger(port) || port < 0 || port > 65535) fail(`--port takes a port, not ${JSON.stringify(options.port)}`);
const target = /^\[?([^\]\s]+?)\]?:(\d+)$/.exec(options.relay);
if (!target) fail(`--relay takes host:port, not ${JSON.stringify(options.relay)}`);
const relay = { host: target[1], port: Number(target[2]) };

const root = resolve(options.root);
let tls;
try {
  if (!statSync(root).isDirectory()) fail(`--root ${root} is not a directory`);
  tls = { cert: readFileSync(options.cert), key: readFileSync(options.key) };
} catch (e) {
  fail(e.message);
}

const TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json",
  ".wasm": "application/wasm", // a browser compiles a streamed module only under this type
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
};

// How long a socket this front ended is given to close before it is destroyed.
const END_WAIT_MS = 10_000;
// Sockets at once, and how long a client may take over its TLS handshake, its headers and
// its request, so clients that never finish cannot hold the front's sockets: the relay only
// sees them once their headers are in. Node looks for late requests only every
// CHECK_INTERVAL_MS, 30 seconds unless told, and gives a handshake two minutes.
const MAX_CONNS = 256;
// The relay's default maxPerIp, and what a browser opens for the page.
const MAX_PER_ADDRESS = 72 + 8;
const HANDSHAKE_TIMEOUT_MS = 10_000;
const HEADERS_TIMEOUT_MS = 10_000;
const REQUEST_TIMEOUT_MS = 60_000;
const CHECK_INTERVAL_MS = 1000;

/** End a socket so what is queued for it still goes out, and give up on its far end
 *  after END_WAIT_MS. */
function endSoon(sock) {
  if (sock.destroyed) return;
  sock.end();
  const t = setTimeout(() => sock.destroy(), END_WAIT_MS).unref();
  sock.once("close", () => clearTimeout(t));
}

/** The user and group to drop to once bound, or null to stay as started. Only root can
 *  switch, so anyone else may name only the user it already is, and no group. Checked
 *  before binding, so a mistake fails at once rather than after the port is taken. */
function identity() {
  // Serving the internet as root would give every request root's file access.
  if (process.getuid?.() !== 0) {
    const self = userInfo().username;
    if (options.user !== null && options.user !== self) fail(`only root can run as another user; this is ${self}`);
    if (options.group !== null) fail("only root can run as another group");
    return null;
  }
  if (!options.user) fail("refusing to run as root; pass --user USER");
  if (options.group !== null) return { user: options.user, group: options.group };
  // The user's primary group, as a login would give it: a group named after the user need
  // not exist (Debian's nobody is in nogroup).
  let gid = "";
  try { gid = execFileSync("id", ["-g", "--", options.user], { encoding: "utf8" }).trim(); } catch { /* no such user */ }
  if (!/^\d+$/.test(gid)) fail(`no such user ${options.user}`);
  return { user: options.user, group: Number(gid) };
}

/** Run as --user from here on, once the key is read and the port bound. */
function dropPrivileges() {
  if (!runAs) return;
  const { user, group } = runAs;
  try {
    process.initgroups(user, group);
    process.setgid(group);
    process.setuid(user);
  } catch (e) {
    fail(`could not run as ${user}:${group}: ${e.message}`);
  }
}

const timeouts = { handshakeTimeout: HANDSHAKE_TIMEOUT_MS, headersTimeout: HEADERS_TIMEOUT_MS,
  requestTimeout: REQUEST_TIMEOUT_MS, connectionsCheckingInterval: CHECK_INTERVAL_MS };
const server = createServer({ ...tls, ...timeouts }, async (req, res) => {
  const answer = (status) => { res.writeHead(status, { "Content-Length": 0 }); res.end(); };
  if (req.method !== "GET" && req.method !== "HEAD") { answer(405); return; }
  let path;
  try { path = decodeURIComponent(new URL(req.url, "http://front").pathname); } catch { answer(400); return; }
  if (path.includes("\0")) { answer(400); return; }
  // Resolved and then checked, so no spelling of `..` leaves the root.
  const file = resolve(root, "." + (path === "/" ? `/${options.index}` : path));
  if (!file.startsWith(root + sep)) { answer(404); return; }
  // Opened once and statted through the handle, without blocking the relay sockets this
  // front also carries.
  let handle = null, stat = null;
  try {
    handle = await open(file);
    stat = await handle.stat();
  } catch { /* no such file */ }
  const close = () => handle?.close().catch(() => {});
  if (!stat?.isFile()) { close(); answer(404); return; }
  // Revalidated on every load, so a page is never run against a stale vendor/, and a file
  // that has not changed is not sent again.
  const etag = `"${stat.size.toString(16)}-${Math.floor(stat.mtimeMs).toString(16)}"`;
  const cache = { "Cache-Control": "no-cache", "ETag": etag };
  if (req.headers["if-none-match"] === etag) { close(); res.writeHead(304, cache); res.end(); return; }
  res.writeHead(200, {
    "Content-Type": TYPES[extname(file).toLowerCase()] ?? "application/octet-stream",
    "Content-Length": stat.size,
    ...cache,
  });
  if (req.method === "HEAD") { close(); res.end(); return; }
  pipeline(handle.createReadStream(), res, () => {});
});

server.maxConnections = MAX_CONNS;

/** The client an address counts as: an IPv4 address itself, an IPv6 one its /64. */
function clientOf(address) {
  const v4 = /^(?:::ffff:)?(\d+\.\d+\.\d+\.\d+)$/i.exec(address);
  if (v4) return v4[1];
  const [head, tail] = address.split("%")[0].split("::").map((half) => half.split(":").filter(Boolean));
  const groups = tail ? [...head, ...new Array(8 - head.length - tail.length).fill("0"), ...tail] : head;
  return groups.slice(0, 4).join(":") + "::/64";
}

// Counted from the TCP connection, before the handshake, until the socket is gone.
const held = new Map(); // client to its sockets
let toldAt = -Infinity;
server.on("connection", (sock) => {
  const client = clientOf(sock.remoteAddress ?? ""), n = held.get(client) ?? 0;
  if (n >= MAX_PER_ADDRESS) {
    sock.destroy();
    // Any client can cause this, so it is said once a minute.
    if (performance.now() - toldAt < 60_000) return;
    toldAt = performance.now();
    console.log("! refused connection: per-ip cap");
    return;
  }
  held.set(client, n + 1);
  sock.once("close", () => {
    const left = held.get(client) - 1;
    if (left > 0) held.set(client, left); else held.delete(client);
  });
});

// The upgrade request goes to the relay as it came, but for X-Forwarded-For. The relay
// answers it, refusals too.
server.on("upgrade", (req, sock, head) => {
  if (!req.url.startsWith("/v1/")) { sock.destroy(); return; }
  const lines = [`${req.method} ${req.url} HTTP/1.1`];
  for (let i = 0; i < req.rawHeaders.length; i += 2) {
    // The relay trusts this header from this front, so a visitor's own never reaches it.
    if (req.rawHeaders[i].toLowerCase() === "x-forwarded-for") continue;
    lines.push(`${req.rawHeaders[i]}: ${req.rawHeaders[i + 1]}`);
  }
  lines.push(`X-Forwarded-For: ${sock.remoteAddress}`);
  const up = connect(relay.port, relay.host, () => {
    up.write(lines.join("\r\n") + "\r\n\r\n");
    if (head.length) up.write(head);
    up.pipe(sock);
    sock.pipe(up);
  });
  up.on("error", () => sock.destroy());
  sock.on("error", () => up.destroy());
  up.on("close", () => endSoon(sock));
  sock.on("close", () => endSoon(up));
});

let listening = false;
server.on("error", (e) => {
  // Failing to listen (a taken port, say) is fatal; an error once serving is not.
  console.error(`https-front: ${e.message}`);
  if (!listening) process.exit(1);
});
server.listen(port, options.host ?? undefined, () => {
  listening = true;
  dropPrivileges();
  const at = server.address();
  console.log(`https-front listening on https://${at.address.includes(":") ? `[${at.address}]` : at.address}:${at.port}/`);
  console.log(`  serving ${root}, with ${options.index} at /`);
  console.log(`  /v1/ upgrades go to the relay at ${relay.host}:${relay.port}`);
});

for (const signal of ["SIGTERM", "SIGINT"]) {
  process.once(signal, () => {
    server.close();
    server.closeAllConnections();
    // Spliced sockets are not the server's to close, and hold the process no longer than this.
    setTimeout(() => process.exit(0), 2000).unref();
  });
}
