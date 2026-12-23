// The app side of a seedrelay's rooms (guest/relay.js): an app meets other keys in rooms,
// and hands the ones it meets to its seedkernel transport as `relay+` addresses. Rooms
// travel on the node's own relay link, inside its records, as tells: the transport's
// `tell` op hands a message to the home relay unread, and the relay's come back in the
// transport's status after a first byte of 1. Rooms are discovery only; the transport
// knows nothing of them. Who is in a room is the relay's word, and a key is a room-mate
// only once it proves the room's name (`roomProof`). Browser and Node alike: it needs
// WebCrypto's SHA-256 and HMAC.
const utf8 = (s) => new TextEncoder().encode(s);
const ROOM_TAG = utf8("seedrelay-room-v1\0");
const ROOM_SECRET_TAG = utf8("seedrelay-room-secret-v1\0");
const ROOM_PROOF_TAG = utf8("seedrelay-room-proof-v1\0");
const T_JOIN = 0x02, T_LEAVE = 0x03, T_MEMBERS = 0x02, T_JOINED = 0x03, T_LEFT = 0x04, T_REFUSED = 0x07;
const ID_LEN = 32, PK_LEN = 32;
/** What `send` carries: `[0]` for an ask or `[1]` for an answer, then
 *  `[room id 32][proof 32]` per room, at most a link's 16. */
const T_ASK = 0x00, T_ANSWER = 0x01, PROOF_LEN = ID_LEN + 32, MAX_ROOMS = 16;
/** A refused join is asked again this often, and this many times since the node registered or
 *  was last seated, for a room it had a seat in. */
const REJOIN_WAIT_MS = 5000, REJOIN_TRIES = 12;
const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const fromHex = (h) => Uint8Array.from(h.match(/../g), (x) => parseInt(x, 16));
const message = (type, id) => {
  const out = new Uint8Array(1 + ID_LEN);
  out[0] = type;
  out.set(fromHex(id), 1);
  return out;
};

const sha256 = async (tag, name) => new Uint8Array(await crypto.subtle.digest("SHA-256", new Uint8Array([...tag, ...utf8(name)])));

/** A room's id, hex: SHA-256 of its name under ROOM_TAG, so the relay and anything in
 *  front of it never learn names, though the id is all it takes to join. */
export async function roomId(name) {
  return hex(await sha256(ROOM_TAG, name));
}

/** A room's secret, 32 bytes: SHA-256 of its name under a tag of its own, so the relay,
 *  which sees only the id, cannot derive it. Everyone who knows the name holds it: a node
 *  hands it to its transport's `secrets`, so room-mates are answered, and dials them under
 *  it (`addr`). It gates the link and no more. A link is one per peer however it opened,
 *  so a peer linked another way, through another room or as a contact, was never asked
 *  for this one; `roomProof` asks. A guessable name is a public room, and its secret gates
 *  nothing. */
export async function roomSecret(name) {
  return sha256(ROOM_SECRET_TAG, name);
}

const proofKey = async (name) =>
  crypto.subtle.importKey("raw", await roomSecret(name), { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
const keyBytes = (key) => {
  if (!/^[0-9a-fA-F]{64}$/.test(key)) throw new TypeError("a key is 64 hex characters");
  return fromHex(key);
};
const proofMessage = (prover, verifier) => new Uint8Array([...ROOM_PROOF_TAG, ...keyBytes(prover), ...keyBytes(verifier)]);

/** That `prover` knows room `name`, for `verifier` alone, 32 bytes: HMAC-SHA-256 under the
 *  room's secret of both keys (hex), the prover's first. The relay, or anyone who has only
 *  the room's id, can seat a key in the room but cannot make this. A node sends it to
 *  each peer the relay says it shares the room with, over their link, which only that peer
 *  reads, and takes the peer as a room-mate only once the peer's own checks out
 *  (`checkRoomProof`). The order of the keys is what keeps a peer from handing a node its
 *  own proof back. */
export async function roomProof(name, prover, verifier) {
  return new Uint8Array(await crypto.subtle.sign("HMAC", await proofKey(name), proofMessage(prover, verifier)));
}

/** Whether `proof` is `roomProof(name, prover, verifier)`, compared in constant time. */
export async function checkRoomProof(name, prover, verifier, proof) {
  return crypto.subtle.verify("HMAC", await proofKey(name), proof, proofMessage(prover, verifier));
}

/** Rooms on the node's home relay. `tell(bytes)` hands one message to the transport's
 *  `tell` op and resolves to whether it went; feed `status` every status the transport
 *  says (`onStatus`): it reads what the relay told the node and who is linked, and asks for
 *  every room again each time the node registers on its relay again, since a relay forgets
 *  the seats of a link that went. `onMember(room, keyHex, present)` hears each key as the
 *  relay says it comes and goes: a key to dial, not yet a room-mate. And `onRefused(room)`
 *  hears a room the relay had no seat for, which is then left. A room this node had a seat in
 *  is first asked for again for a minute, since nodes that all redial a restarted relay from
 *  one address go past its join rate. Who is in a room stays as last heard while the relay is
 *  away: the keys have not gone anywhere, and one that has is heard leaving once the room is
 *  joined again.
 *
 *  Given `me`, this node's key in hex, and `send(keyHex, bytes)`, which carries bytes to a
 *  linked peer on a protocol of the app's own, it has linked keys prove rooms to each other
 *  (`roomProof`): it asks a peer for each room the relay says they share, with its own
 *  proof, once a link and again when the peer joins again, and answers every ask with its
 *  proof of each room the asker proved. So a peer that lost a proof where this node could
 *  not see, leaving and joining while this node was away from the relay, or restarting
 *  before its old seat went, gets it back by asking. Hand it what a peer sends that way
 *  (`fromPeer`). `onMate(room, keyHex, present)` hears the room-mates, the keys the relay
 *  lists that have proved the room's name. */
export function roomClient({ me, tell, send, onMember, onMate = () => {}, onRefused = () => {} }) {
  const wanted = new Map();  // room id to its name
  const heard = new Map();   // room id to the keys heard in it, for rooms asked for
  const proven = new Map();  // room id to the keys that proved its name to this node
  const mates = new Map();   // room id to the keys both heard and proven
  const linked = new Set();  // the keys the transport says are linked
  const sent = new Map();    // linked key to the room ids asked of it on this link
  const retries = new Map(); // room id, once seated, to a refused join's tries `left` and the next one's `timer`
  const ask = (id) => {
    if (!heard.has(id)) for (const m of [heard, proven, mates]) m.set(id, new Set());
    return tell(message(T_JOIN, id));
  };
  /** Ask for a room no caller waits on; one the relay is not told of is asked at the next
   *  `registered`. */
  const askAgain = async (id) => { try { await ask(id); } catch { /* the node is closing, say */ } };
  /** A room's tries start over, and none is due. */
  const freshTries = (id) => {
    clearTimeout(retries.get(id)?.timer);
    retries.set(id, { left: REJOIN_TRIES, timer: undefined });
  };
  let registered = false;
  const forget = (id) => {
    const keys = heard.get(id), were = mates.get(id);
    clearTimeout(retries.get(id)?.timer);
    for (const m of [heard, proven, mates, retries]) m.delete(id);
    for (const key of were ?? []) onMate(wanted.get(id), key, false);
    for (const key of keys ?? []) onMember(wanted.get(id), key, false);
  };
  /** Tell `onMate` if `key` became or stopped being a room-mate in room `id`. */
  const settle = (id, key) => {
    const is = heard.get(id).has(key) && proven.get(id).has(key);
    if (is === mates.get(id).has(key)) return;
    if (is) mates.get(id).add(key); else mates.get(id).delete(key);
    onMate(wanted.get(id), key, is);
  };
  /** Send `key` this node's proofs of rooms `ids`, as an ask or an answer (`type`), in
   *  messages of at most a link's 16 rooms. A room left while the proofs were made is
   *  left out rather than proved after the fact. */
  const sendProofs = (key, type, ids) => {
    if (!send || ids.length === 0) return;
    for (let at = 0; at < ids.length; at += MAX_ROOMS) {
      const batch = ids.slice(at, at + MAX_ROOMS);
      void Promise.all(batch.map(async (id) => {
        const name = wanted.get(id);
        if (name === undefined) return null;
        return [id, [...fromHex(id), ...(await roomProof(name, me, key))]];
      })).then((proofs) => {
        const kept = proofs.filter((proof) => proof && wanted.has(proof[0]));
        if (kept.length > 0) return send(key, Uint8Array.from([type, ...kept.flatMap(([, bytes]) => bytes)]));
      }).catch(() => {});
    }
  };
  /** Ask `key`, if linked, for each room it is heard in, not asked on this link. One that
   *  does not arrive is not asked again on this link. */
  const prove = (key) => {
    if (!send || !linked.has(key)) return;
    if (!sent.has(key)) sent.set(key, new Set());
    const done = sent.get(key);
    const due = [...heard.keys()].filter((id) => !done.has(id) && heard.get(id).has(key));
    for (const id of due) done.add(id);
    sendProofs(key, T_ASK, due);
  };

  return {
    /** Join the room named `name`. Resolves to whether the relay was told; one it was not
     *  is asked at the next `registered`. */
    async join(name) {
      const id = await roomId(name);
      if (wanted.has(id)) return true;
      wanted.set(id, name);
      return ask(id);
    },
    /** Leave it: its members are heard leaving. */
    async leave(name) {
      const id = await roomId(name);
      if (!wanted.has(id)) return;
      forget(id);
      wanted.delete(id);
      await tell(message(T_LEAVE, id));
    },
    /** One status of the transport's: `[0][relay u8]` and `[key 32][direct u8]` per linked
     *  peer, or `[1]` and what the relay told the node. */
    status(s) {
      if (s[0] === 0) {
        if (s[1] === 1 && !registered) {
          for (const id of retries.keys()) freshTries(id);
          for (const id of wanted.keys()) void askAgain(id);
        }
        registered = s[1] === 1;
        linked.clear();
        for (let off = 2; off + PK_LEN + 1 <= s.length; off += PK_LEN + 1) linked.add(hex(s.subarray(off, off + PK_LEN)));
        // A link that went takes what was asked on it: the next is asked afresh.
        for (const key of [...sent.keys()]) if (!linked.has(key)) sent.delete(key);
        for (const key of linked) prove(key);
        return;
      }
      if (s[0] !== 1) return;
      const type = s[1], body = s.subarray(2);
      if ((type === T_MEMBERS || type === T_JOINED || type === T_LEFT) &&
          body.length >= ID_LEN && (body.length - ID_LEN) % PK_LEN === 0) {
        const id = hex(body.subarray(0, ID_LEN)), keys = heard.get(id);
        if (!keys) return; // a room left since
        const named = [];
        for (let off = ID_LEN; off < body.length; off += PK_LEN) named.push(hex(body.subarray(off, off + PK_LEN)));
        const gone = (key) => { settle(id, key); onMember(wanted.get(id), key, false); };
        if (type === T_MEMBERS) {
          freshTries(id);
          // The room as it stands: a key heard before a redial that is not in it has left.
          const there = new Set(named);
          for (const key of [...keys]) if (!there.has(key) && keys.delete(key)) gone(key);
        }
        for (const key of named) {
          if (type === T_LEFT) { if (keys.delete(key)) gone(key); continue; }
          if (keys.has(key)) continue;
          keys.add(key);
          onMember(wanted.get(id), key, true);
          settle(id, key);
          // A joiner may have left and come back, and so lost what it was sent.
          sent.get(key)?.delete(id);
          prove(key);
        }
      } else if (type === T_REFUSED && body.length === ID_LEN) {
        const id = hex(body), name = wanted.get(id), tries = retries.get(id);
        if (!heard.has(id)) return;
        if (tries?.left > 0) {
          tries.left--;
          clearTimeout(tries.timer);
          tries.timer = setTimeout(() => void askAgain(id), REJOIN_WAIT_MS);
          return;
        }
        forget(id);
        wanted.delete(id);
        onRefused(name);
      }
    },
    /** Bytes `from` (hex) sent this node through `send`'s protocol. Answers whether they
     *  are this client's: an ask, which it checks and answers, or an answer, which it
     *  checks. An answer is never answered, so two clients cannot keep each other asking. */
    fromPeer(from, bytes) {
      const type = bytes[0];
      if ((type !== T_ASK && type !== T_ANSWER) || bytes.length < 1 + PROOF_LEN || (bytes.length - 1) % PROOF_LEN !== 0) return false;
      void (async () => {
        const proved = [];
        for (let off = 1; off < bytes.length && off <= MAX_ROOMS * PROOF_LEN; off += PROOF_LEN) {
          const id = hex(bytes.subarray(off, off + ID_LEN)), keys = proven.get(id);
          if (!keys) continue;
          if (!keys.has(from)) {
            if (!(await checkRoomProof(wanted.get(id), from, me, bytes.subarray(off + ID_LEN, off + PROOF_LEN)))) continue;
            if (proven.get(id) !== keys) continue; // left meanwhile
            keys.add(from);
            settle(id, from);
          }
          proved.push(id);
        }
        if (type === T_ASK) sendProofs(from, T_ANSWER, proved);
      })().catch(() => {});
      return true;
    },
    /** Every member is heard leaving, and nothing more is asked. */
    close() {
      for (const id of [...heard.keys()]) forget(id);
      wanted.clear();
    },
  };
}
