// What more than one of the test files uses.

import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { setTimeout as sleep } from "node:timers/promises";

/** Resolves once `pred()` holds, or throws after `ms`: the relay answers a msg1 only once
 *  the ML-KEM module has, which is real time, not the harness clock. */
export async function waitFor(pred, ms = 5000) {
  const end = Date.now() + ms;
  while (!pred()) {
    if (Date.now() > end) throw new Error("waitFor: timed out");
    await sleep(2);
  }
}

/** A STUN Binding request with `txid`. */
export const binding = (txid = randomBytes(12)) => Buffer.concat([Buffer.from([0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42]), txid]);
/** The address and port a Binding response's XOR-MAPPED-ADDRESS names. */
export function mapped(res) {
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
