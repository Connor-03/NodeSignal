// social.test.js: signed posts, rooms and their store (social.js). Plain node.
//   node tests/social.test.js
'use strict';
const assert = require('assert');
const S = require('../social.js');

let failed = 0, passed = 0;
const t = (name, fn) => {
  try { fn(); passed++; console.log('  ok   ' + name); }
  catch (e) { failed++; console.log('  FAIL ' + name + '\n       ' + String(e && e.message || e).split('\n')[0]); }
};
const alice = S.loadSigningKey(S.newSigningKey()), bob = S.loadSigningKey(S.newSigningKey());
const FP_A = 'a'.repeat(32), FP_B = 'b'.repeat(32);
const NOW = Date.now();

t('a post signs and verifies; its id is stable and covers the whole body', () => {
  const p = S.makePost(alice, { fp: FP_A, nick: 'alice', text: 'gm\nfrom my node', ts: NOW });
  const v = S.verify(p, NOW);
  assert(v.ok, v.error);
  assert.strictEqual(v.id, S.idOf(JSON.parse(JSON.stringify(p))), 'id survives a round trip through JSON');
  for (const [k, val] of [['text', 'gn'], ['nick', 'mallory'], ['fp', FP_B], ['ts', NOW + 1]]) {
    const bad = Object.assign({}, p, { [k]: val });
    assert.strictEqual(S.verify(bad, NOW).ok, false, 'changing ' + k + ' breaks the signature');
  }
  assert.strictEqual(S.verify(Object.assign({}, p, { a: bob.pub }), NOW).ok, false, 'another author key');
});

t('posts are cleaned and capped; extra fields, old and future items are refused', () => {
  const p = S.makePost(alice, { fp: FP_A, nick: 'al\u0007ice', text: 'x'.repeat(5000) + '\u0000', ts: NOW });
  assert.strictEqual(p.text.length, S.POST_MAX);
  assert.strictEqual(p.nick, 'alice');
  assert.strictEqual(S.verify(Object.assign({}, p, { extra: 1 }), NOW).error, 'unexpected field extra');
  assert.strictEqual(S.verify(S.makePost(alice, { fp: FP_A, nick: 'a', text: 'old', ts: NOW - 40 * 864e5 }), NOW).ok, false);
  assert.strictEqual(S.verify(S.makePost(alice, { fp: FP_A, nick: 'a', text: 'future', ts: NOW + 3600e3 }), NOW).ok, false);
  assert.strictEqual(S.verify({ k: 'post', v: 2 }, NOW).ok, false);
  assert.strictEqual(S.verify(null, NOW).ok, false);
  assert.strictEqual(S.verify([], NOW).ok, false);
});

t('store: duplicates once, per-author and per-day caps, never drops our own', () => {
  const st = S.createStore({ maxPosts: 50, maxPerAuthor: 10, maxPerAuthorDay: 5 });
  const p = S.makePost(bob, { fp: FP_B, nick: 'bob', text: 'one', ts: NOW });
  assert.strictEqual(st.addPost(p, { via: FP_B, hops: 1, now: NOW }).status, 'new');
  assert.strictEqual(st.addPost(JSON.parse(JSON.stringify(p)), { via: FP_A, hops: 2, now: NOW }).status, 'dup');
  for (let i = 0; i < 4; i++) st.addPost(S.makePost(bob, { fp: FP_B, nick: 'bob', text: 'n' + i, ts: NOW - i }), { via: FP_B, now: NOW });
  const r = st.addPost(S.makePost(bob, { fp: FP_B, nick: 'bob', text: 'six', ts: NOW }), { via: FP_B, now: NOW });
  assert.strictEqual(r.status, 'rejected', 'sixth post in a day');
  // older days fill the per-author cap, oldest first out
  for (let d = 2; d < 12; d++) st.addPost(S.makePost(bob, { fp: FP_B, nick: 'bob', text: 'day ' + d, ts: NOW - d * 864e5 }), { via: FP_B, now: NOW });
  assert(st.feed({ filter: (x) => x.o.a === bob.pub, limit: 100 }).length <= 10);
  // our own posts survive the total cap
  const mine = S.makePost(alice, { fp: FP_A, nick: 'alice', text: 'mine', ts: NOW - 20 * 864e5 });
  st.addPost(mine, { via: null, now: NOW, mine: true });
  const st2 = S.createStore({ maxPosts: 3, maxPerAuthor: 100, maxPerAuthorDay: 100 });
  st2.addPost(mine, { via: null, now: NOW, mine: true });
  for (let i = 0; i < 6; i++) st2.addPost(S.makePost(bob, { fp: FP_B, nick: 'bob', text: 'b' + i, ts: NOW - 100 + i }), { via: FP_B, now: NOW });
  assert(st2.feed({ limit: 10 }).some((x) => x.via === null), 'own post kept');
  assert(st2.size <= 3);
});

t('store: feed order, postsSince, prune and a JSON round trip', () => {
  const st = S.createStore();
  const items = [1, 2, 3].map((i) => S.makePost(bob, { fp: FP_B, nick: 'bob', text: 'p' + i, ts: NOW - (10 - i) * 1000 }));
  // they arrive in the opposite order to the one they were written in
  items.forEach((p, i) => st.addPost(p, { via: FP_B, hops: 1, now: NOW - i * 1000 }));
  assert.deepStrictEqual(st.feed({ limit: 3 }).map((x) => x.o.text), ['p3', 'p2', 'p1']);
  assert.deepStrictEqual(st.postsSince(NOW - 1500, null, 10).map((x) => x.o.text), ['p1', 'p2'], 'since = when they reached us');
  const st2 = S.createStore(); st2.load(JSON.parse(JSON.stringify(st.toJSON())));
  assert.strictEqual(st2.size, 3);
  st2.load({ posts: [null, { o: { k: 'post' } }, { o: 'x' }], rooms: [1, { def: {} }] });
  assert.strictEqual(st2.size, 3, 'garbage ignored');
  st2.prune(NOW + 31 * 864e5);
  assert.strictEqual(st2.size, 0, 'old forwarded posts pruned');
});

t('rooms: ids bind creator, name and nonce; members and messages are signed', () => {
  const def = S.makeRoom(alice, { name: 'relay policy', ts: NOW });
  assert(S.verify(def, NOW).ok);
  assert.strictEqual(S.verify(Object.assign({}, def, { name: 'other' }), NOW).ok, false);
  const forged = S.sign(bob, { k: 'roomdef', v: 1, ts: NOW, name: def.name, nonce: def.nonce, room: def.room });
  assert.strictEqual(S.verify(forged, NOW).ok, false, 'bob cannot claim alice\'s room id');
  const st = S.createStore();
  assert.strictEqual(st.addRoom(def, { joined: true, now: NOW }).status, 'new');
  const msg = S.makeRoomMsg(bob, { room: def.room, fp: FP_B, nick: 'bob', text: 'hi room', ts: NOW });
  assert.strictEqual(st.addRoomMsg(msg, { now: NOW }).status, 'rejected', 'not a member yet');
  assert.strictEqual(st.addMember(S.makeMember(bob, { room: def.room, fp: FP_B, nick: 'bob', host: 'x'.repeat(56) + '.onion', port: 8788, ts: NOW }), { now: NOW }).status, 'new');
  assert.strictEqual(st.addRoomMsg(msg, { now: NOW }).status, 'new');
  assert.strictEqual(st.addRoomMsg(msg, { now: NOW }).status, 'dup');
  assert.strictEqual(st.addMember(S.makeMember(bob, { room: def.room, fp: FP_B, nick: 'bob', ts: NOW - 5 }), { now: NOW }).status, 'dup', 'older entry ignored');
  st.addMember(S.makeMember(bob, { room: def.room, fp: FP_B, nick: 'bob', left: true, ts: NOW + 1 }), { now: NOW + 2 });
  assert.strictEqual(st.addRoomMsg(S.makeRoomMsg(bob, { room: def.room, fp: FP_B, nick: 'bob', text: 'after leaving', ts: NOW + 3 }), { now: NOW + 4 }).status, 'rejected');
  const st2 = S.createStore(); st2.load(JSON.parse(JSON.stringify(st.toJSON())));
  assert.strictEqual(st2.roomMsgs(def.room).length, 1);
  assert.strictEqual(st2.room(def.room).joined, true);
});

t('rooms: capped count and message history', () => {
  const st = S.createStore({ maxRooms: 2, maxRoomMsgs: 3 });
  const d1 = S.makeRoom(alice, { name: 'a' }), d2 = S.makeRoom(alice, { name: 'b' }), d3 = S.makeRoom(alice, { name: 'c' });
  st.addRoom(d1, { joined: true }); st.addRoom(d2, { joined: true });
  assert.strictEqual(st.addRoom(d3, { joined: true }).status, 'rejected', 'joined rooms are never dropped for a new one');
  st.addMember(S.makeMember(alice, { room: d1.room, fp: FP_A, nick: 'a' }));
  for (let i = 0; i < 5; i++) st.addRoomMsg(S.makeRoomMsg(alice, { room: d1.room, fp: FP_A, nick: 'a', text: 'm' + i, ts: NOW + i }), { now: NOW + 10 });
  assert.deepStrictEqual(st.roomMsgs(d1.room).map((m) => m.o.text), ['m2', 'm3', 'm4']);
});

t('canonical JSON sorts keys at every level and skips undefined', () => {
  assert.strictEqual(S.canonical({ b: 1, a: { d: [2, { y: 1, x: 2 }], c: undefined } }), '{"a":{"d":[2,{"x":2,"y":1}]},"b":1}');
});

/* Ed25519 on BigInt, just enough to find the points of small order without
   trusting a list: L * (a random point) lands in the 8-torsion. */
const ED = (() => {
  const p = 2n ** 255n - 19n, L = 2n ** 252n + 27742317777372353535851937790883648493n;
  const mod = (a) => ((a % p) + p) % p;
  const pow = (b, e) => { let r = 1n; b = mod(b); while (e > 0n) { if (e & 1n) r = r * b % p; b = b * b % p; e >>= 1n; } return r; };
  const inv = (a) => pow(a, p - 2n), d = mod(-121665n * inv(121666n)), I = pow(2n, (p - 1n) / 4n);
  const decode = (buf) => {
    let y = 0n; for (let i = 31; i >= 0; i--) y = (y << 8n) | BigInt(buf[i] & (i === 31 ? 0x7f : 0xff));
    y = mod(y);
    const u = mod(y * y - 1n), v = mod(d * y * y + 1n);
    let x = mod(u * pow(v, 3n) * pow(u * pow(v, 7n), (p - 5n) / 8n));
    if (mod(v * x * x) !== u) { x = mod(x * I); if (mod(v * x * x) !== u) return null; }
    if (Number(x & 1n) !== buf[31] >> 7) x = mod(-x);
    return [x, y];
  };
  const encode = ([x, y]) => { const b = Buffer.alloc(32); let t = y; for (let i = 0; i < 32; i++) { b[i] = Number(t & 0xffn); t >>= 8n; } if (x & 1n) b[31] |= 0x80; return b; };
  const add = ([x1, y1], [x2, y2]) => { const t = mod(d * x1 * x2 * y1 * y2); return [mod((x1 * y2 + x2 * y1) * inv(1n + t)), mod((y1 * y2 + x1 * x2) * inv(1n - t))]; };
  const mul = (k, P) => { let R = [0n, 1n], Q = P; while (k > 0n) { if (k & 1n) R = add(R, Q); Q = add(Q, Q); k >>= 1n; } return R; };
  const isId = (P) => P[0] === 0n && P[1] === 1n;
  function torsion() {
    for (;;) {
      const P = decode(require('crypto').randomBytes(32));
      if (!P) continue;
      const T = mul(L, P);
      if (!isId(mul(4n, T))) return Array.from({ length: 8 }, (_, k) => encode(mul(BigInt(k), T)));
    }
  }
  return { torsion, p };
})();

t('small-order author keys are refused (a forged signature for any text would verify)', () => {
  const pts = ED.torsion();
  assert.strictEqual(new Set(pts.map((b) => b.toString('hex'))).size, 8, 'eight distinct points of order 1, 2, 4, 8');
  // each with the sign bit flipped too, and the non-canonical encodings y = p, p + 1 (y = 0 and 1 again)
  const extra = [ED.p, ED.p + 1n].map((y) => { const b = Buffer.alloc(32); let t = y; for (let i = 0; i < 32; i++) { b[i] = Number(t & 0xffn); t >>= 8n; } return b; });
  for (const raw of [...pts, ...extra]) for (const sign of [0, 0x80]) {
    const b = Buffer.from(raw); b[31] = (b[31] & 0x7f) | sign;
    assert.strictEqual(S.isPub(b.toString('base64')), false, 'accepted as a key: ' + b.toString('hex'));
  }
  // the forgery itself: identity key, R = identity, S = 0
  const ident = Buffer.alloc(32); ident[0] = 1;
  const body = { k: 'post', v: 1, a: ident.toString('base64'), ts: NOW, fp: FP_A, nick: 'anyone', text: 'forged by anyone' };
  const r = S.verify(Object.assign({}, body, { sig: Buffer.concat([ident, Buffer.alloc(32)]).toString('base64') }), NOW);
  assert.strictEqual(r.ok, false);
  assert.strictEqual(r.error, 'bad author key');
  assert(S.isPub(alice.pub) && S.isPub(bob.pub), 'real keys still pass');
});

t('a kind named after an Object.prototype property is refused, not thrown on', () => {
  for (const k of ['__proto__', 'constructor', 'toString', 'hasOwnProperty', 'valueOf']) {
    const o = JSON.parse(`{"k":"${k}","v":1}`);
    assert.deepStrictEqual(S.verify(o, NOW), { ok: false, error: 'unknown kind' }, k);
    const st = S.createStore();
    assert.strictEqual(st.addPost(o, { now: NOW }).status, 'rejected', k);
    st.addRoom(Object.assign({}, o)); st.addMember(Object.assign({}, o)); st.addRoomMsg(Object.assign({}, o));
  }
});

t('store under a flood: a held or evicted id costs no signature check, and followed authors go last', () => {
  const st = S.createStore({ maxPosts: 50, maxPerAuthor: 100, maxPerAuthorDay: 100 });
  // the followed author's posts are the oldest in the store
  const mine = Array.from({ length: 10 }, (_, i) => S.makePost(alice, { fp: FP_A, nick: 'alice', text: 'a' + i, ts: NOW - 20 * 864e5 + i }));
  for (const p of mine) assert.strictEqual(st.addPost(p, { via: FP_A, hops: 1, now: NOW }).status, 'new');
  const keep = new Set([alice.pub]);
  const flood = [];
  for (let i = 0; i < 200; i++) {
    const k = i % 2 ? bob : S.loadSigningKey(S.newSigningKey());
    flood.push(S.makePost(k, { fp: FP_B, nick: 'f', text: 'flood ' + i, ts: NOW - 10 * 864e5 + i }));
  }
  for (const p of flood) st.addPost(p, { via: FP_B, hops: 1, now: NOW, keepAuthors: keep });
  assert(st.size <= 50, 'over the cap: ' + st.size);
  assert.strictEqual(st.feed({ filter: (x) => x.o.a === alice.pub, limit: 100 }).length, 10, 'a flood evicted a followed author\'s posts');
  // without keepAuthors the oldest go first: the cap still holds
  const st2 = S.createStore({ maxPosts: 50, maxPerAuthor: 100, maxPerAuthorDay: 100 });
  for (const p of [...mine, ...flood]) st2.addPost(p, { via: FP_B, hops: 1, now: NOW });
  assert(st2.size <= 50);
  // evicted and held ids are duplicates, answered before any signature check:
  // a copy with its signature broken still reads as a duplicate, never as new
  const evictedOne = flood.find((p) => !st.feed({ limit: 1000 }).some((x) => x.id === S.idOf(p)));
  assert(evictedOne, 'something was evicted');
  assert.strictEqual(st.addPost(evictedOne, { via: FP_B, hops: 1, now: NOW, keepAuthors: keep }).status, 'dup', 'a replayed evicted post counted as new');
  const broken = Object.assign({}, mine[0], { sig: Buffer.alloc(64).toString('base64') });
  assert.strictEqual(st.addPost(broken, { via: FP_B, now: NOW }).status, 'dup');
  const size = st.size;
  for (let i = 0; i < 5; i++) st.addPost(evictedOne, { via: FP_B, now: NOW });
  assert.strictEqual(st.size, size);
});

t('a signing key is bound to one Noise fingerprint by its holder', () => {
  const sig = S.bindKey(alice, FP_A);
  assert.strictEqual(S.checkBinding(alice.pub, sig, FP_A), true);
  assert.strictEqual(S.checkBinding(alice.pub, sig, FP_B), false, 'the same proof for another fingerprint');
  assert.strictEqual(S.checkBinding(bob.pub, sig, FP_A), false, 'alice\'s proof for bob\'s key');
  assert.strictEqual(S.checkBinding(bob.pub, S.bindKey(alice, FP_B), FP_B), false, 'signed by someone else');
  assert.strictEqual(S.checkBinding(alice.pub, undefined, FP_A), false);
  assert.strictEqual(S.checkBinding(alice.pub, 'x'.repeat(88), FP_A), false);
  // the proof is no post: it never verifies as one
  const asPost = { k: 'post', v: 1, a: alice.pub, ts: NOW, fp: FP_A, nick: 'a', text: 'x', sig };
  assert.strictEqual(S.verify(asPost, NOW).ok, false);
});

t('a signature is exactly 88 base64 characters: junk around it is refused, on every kind and on load', () => {
  // Buffer.from skips what is not base64, and the signature is not part of the
  // id, so a relay could pad anyone's post with tens of kilobytes.
  const junk = '!'.repeat(30000), nl = (s) => s.slice(0, 40) + '\n' + s.slice(40);
  const def = S.makeRoom(alice, { name: 'r', ts: NOW });
  const items = {
    post: S.makePost(bob, { fp: FP_B, nick: 'bob', text: 'x', ts: NOW }),
    roomdef: def,
    member: S.makeMember(bob, { room: def.room, fp: FP_B, nick: 'bob', ts: NOW }),
    roommsg: S.makeRoomMsg(bob, { room: def.room, fp: FP_B, nick: 'bob', text: 'hi', ts: NOW }),
  };
  for (const [k, o] of Object.entries(items)) {
    assert(S.verify(o, NOW).ok, k);
    for (const sig of [junk + o.sig, o.sig + junk, nl(o.sig), o.sig + ' ', o.sig.replace(/=+$/, ''), o.sig.slice(0, -3) + (o.sig.at(-3) === 'A' ? 'B' : String.fromCharCode(o.sig.charCodeAt(o.sig.length - 3) + 1)) + '==']) {
      assert.strictEqual(S.verify(Object.assign({}, o, { sig }), NOW).ok, false, `${k}: accepted a signature of ${sig.length} characters`);
    }
  }
  const proof = S.bindKey(alice, FP_A);
  assert.strictEqual(S.checkBinding(alice.pub, proof + ' ', FP_A), false);
  // what 1.4.0 may have stored is dropped when it is read back
  const fat = (o) => Object.assign({}, o, { sig: junk + o.sig });
  const st = S.createStore();
  st.load({ posts: [{ o: fat(items.post), at: 1, via: FP_B, hops: 1 }, { o: items.post, at: 1, via: FP_B, hops: 1 }],
    rooms: [{ def, joined: true, members: [fat(items.member)], msgs: [{ o: fat(items.roommsg), at: 1 }] }] });
  assert(JSON.stringify(st.toJSON()).length < 5000, 'padded items were kept');
  assert.strictEqual(st.size, 1, 'the clean copy is kept');
});

t('fields must be strings: an array that prints like a fingerprint is refused, an odd object does not throw', () => {
  const def = S.makeRoom(alice, { name: 'r', ts: NOW });
  const base = {
    post: { k: 'post', v: 1, ts: NOW, fp: FP_B, nick: 'b', text: 'x' },
    member: { k: 'member', v: 1, ts: NOW, room: def.room, fp: FP_B, nick: 'b' },
    roommsg: { k: 'roommsg', v: 1, ts: NOW, room: def.room, fp: FP_B, nick: 'b', text: 'x' },
    roomdef: { k: 'roomdef', v: 1, ts: NOW, room: def.room, name: def.name, nonce: def.nonce },
  };
  for (const [k, b] of Object.entries(base)) {
    const key = k === 'roomdef' ? alice : bob;
    assert(S.verify(S.sign(key, b), NOW).ok, k);
    for (const f of ['fp', 'room', 'nonce']) {
      if (!(f in b)) continue;
      for (const bad of [[b[f]], [[b[f]]], { toString: 1, valueOf: 1 }, 7, null]) {
        const r = S.verify(S.sign(key, Object.assign({}, b, { [f]: bad })), NOW);
        assert.strictEqual(r.ok, false, `${k}.${f} = ${JSON.stringify(bad).slice(0, 30)}`);
      }
    }
    if ('nick' in b) assert.strictEqual(S.verify(S.sign(key, Object.assign({}, b, { nick: 'a\u001b[2Jb' })), NOW).ok, false, k + ': control characters in a nick');
  }
});

t('text, names and nicks cut at a blank still pass their own check', () => {
  const p = S.makePost(alice, { fp: FP_A, nick: 'n'.repeat(59) + ' m', text: 'x'.repeat(S.POST_MAX - 1) + ' tail', ts: NOW });
  assert.strictEqual(S.verify(p, NOW).error, undefined);
  assert.strictEqual(p.text.length, S.POST_MAX - 1);
  const def = S.makeRoom(alice, { name: 'y'.repeat(S.ROOM_NAME_MAX - 1) + ' z', ts: NOW });
  assert.strictEqual(S.verify(def, NOW).error, undefined);
  const m = S.makeRoomMsg(alice, { room: def.room, fp: FP_A, nick: 'a', text: 'x'.repeat(S.ROOM_MSG_MAX - 1) + '\n\ntail', ts: NOW });
  assert.strictEqual(S.verify(m, NOW).error, undefined);
});

t('a full author list drops the oldest post, also when that is the one that just came in', () => {
  const st = S.createStore({ maxPerAuthor: 5 });
  const day = (d) => S.makePost(bob, { fp: FP_B, nick: 'bob', text: 'day ' + d, ts: NOW - d * 864e5 });
  for (const d of [1, 2, 3, 4, 5]) assert.strictEqual(st.addPost(day(d), { via: FP_A, now: NOW }).status, 'new');
  const old = day(20);
  assert.strictEqual(st.addPost(old, { via: FP_A, now: NOW }).status, 'rejected');
  assert.deepStrictEqual(st.feed().map((x) => x.o.text), ['day 1', 'day 2', 'day 3', 'day 4', 'day 5'], 'an older post pushed out a newer one');
  assert.strictEqual(st.addPost(old, { via: FP_A, now: NOW }).status, 'dup', 'and it is not looked at again');
  assert.strictEqual(st.addPost(day(0), { via: FP_A, now: NOW }).status, 'new');
  assert.deepStrictEqual(st.feed().map((x) => x.o.text), ['day 0', 'day 1', 'day 2', 'day 3', 'day 4']);
});

t('one member flooding a room pushes out their own messages, not everybody else\'s', () => {
  const st = S.createStore({ maxRoomMsgs: 60 }), def = S.makeRoom(alice, { name: 'r', ts: NOW - 5e6 });
  st.addRoom(def, { joined: true, now: NOW });
  const carol = S.loadSigningKey(S.newSigningKey()), FP_C = 'c'.repeat(32);
  for (const [k, fp] of [[alice, FP_A], [bob, FP_B], [carol, FP_C]]) st.addMember(S.makeMember(k, { room: def.room, fp, nick: 'n', ts: NOW - 4e6 }), { now: NOW });
  const say = (k, fp, text, ts) => st.addRoomMsg(S.makeRoomMsg(k, { room: def.room, fp, nick: 'n', text, ts }), { now: NOW }).status;
  for (let i = 0; i < 15; i++) { say(alice, FP_A, 'alice ' + i, NOW - 3e6 + i); say(carol, FP_C, 'carol ' + i, NOW - 3e6 + i); }
  for (let i = 0; i < 200; i++) say(bob, FP_B, 'flood ' + i, NOW + i);
  const left = (k) => st.roomMsgs(def.room, { limit: 1000 }).filter((m) => m.o.a === k.pub).length;
  assert.deepStrictEqual([left(alice), left(carol), left(bob)], [15, 15, 30]);
  assert.strictEqual(say(alice, FP_A, 'still here', NOW), 'new');
  // with nobody over their share, the oldest goes: here the one that came in
  const one = S.createStore({ maxRoomMsgs: 3 });
  one.addRoom(def, { joined: true, now: NOW }); one.addMember(S.makeMember(bob, { room: def.room, fp: FP_B, nick: 'b', ts: NOW - 4e6 }), { now: NOW });
  const msg = (n) => S.makeRoomMsg(bob, { room: def.room, fp: FP_B, nick: 'b', text: 'm' + n, ts: NOW - 1000 + n });
  for (const n of [1, 2, 3]) assert.strictEqual(one.addRoomMsg(msg(n), { now: NOW }).status, 'new');
  assert.strictEqual(one.addRoomMsg(msg(0), { now: NOW }).status, 'rejected', 'a message that is not kept is not news, however often it is sent');
  assert.deepStrictEqual(one.roomMsgs(def.room).map((m) => m.o.text), ['m1', 'm2', 'm3']);
});

t('a room message we hold, or one from a non-member, costs no signature check', () => {
  const st = S.createStore(), def = S.makeRoom(alice, { name: 'r', ts: NOW });
  st.addRoom(def, { joined: true, now: NOW });
  const m = S.makeRoomMsg(bob, { room: def.room, fp: FP_B, nick: 'b', text: 'x', ts: NOW });
  const broken = Object.assign({}, m, { sig: Buffer.alloc(64).toString('base64') });
  assert.strictEqual(st.addRoomMsg(broken, { now: NOW }).error, 'not a member of this room');
  st.addMember(S.makeMember(bob, { room: def.room, fp: FP_B, nick: 'b', ts: NOW }), { now: NOW });
  assert.strictEqual(st.addRoomMsg(broken, { now: NOW }).status, 'rejected', 'a member\'s name on a bad signature');
  assert.strictEqual(st.addRoomMsg(m, { now: NOW }).status, 'new');
  assert.strictEqual(st.addRoomMsg(broken, { now: NOW }).status, 'dup');
  for (const x of [null, undefined, 7, 'x', [], {}]) assert.strictEqual(st.addRoomMsg(x, { now: NOW }).status, 'rejected');
});

t('a room older than the 30-day window can still be joined, and a room is never full of people who left', () => {
  // A member entry is signed once, on joining. The inviter's own entry is
  // therefore old in an old room; refusing it refused every message it sends.
  const later = NOW + 60 * 864e5, def = S.makeRoom(alice, { name: 'r', ts: NOW });
  const creator = S.makeMember(alice, { room: def.room, fp: FP_A, nick: 'a', ts: NOW });
  const st = S.createStore({ maxMembers: 3 });                     // the newcomer's store
  st.addRoom(def, { joined: true, now: later });
  assert.strictEqual(st.addMember(creator, { now: later }).status, 'new', 'the inviter is not a member for the newcomer');
  assert.strictEqual(st.addRoomMsg(S.makeRoomMsg(alice, { room: def.room, fp: FP_A, nick: 'a', text: 'welcome', ts: later }), { now: later }).status, 'new');
  assert.strictEqual(S.verify(S.makeRoomMsg(alice, { room: def.room, fp: FP_A, nick: 'a', text: 'old', ts: NOW }), later).ok, false, 'messages still age out');
  // two people came and went; their entries go before a newcomer is refused
  const key = () => S.loadSigningKey(S.newSigningKey());
  const goneKeys = [key(), key()];
  goneKeys.forEach((k, i) => st.addMember(S.makeMember(k, { room: def.room, fp: FP_B, nick: 'x', left: true, ts: NOW + i }), { now: later }));
  // an older copy cannot bring one back while its entry is there
  assert.strictEqual(st.addMember(S.makeMember(goneKeys[1], { room: def.room, fp: FP_B, nick: 'x', ts: NOW - 5 }), { now: later }).status, 'dup');
  const join = (left) => st.addMember(S.makeMember(key(), { room: def.room, fp: FP_B, nick: 'n', left, ts: later }), { now: later }).status;
  assert.strictEqual(join(true), 'rejected', 'someone unknown leaving a full room takes no place');
  assert.strictEqual(join(), 'new'); assert.strictEqual(join(), 'new');
  assert.strictEqual(join(), 'rejected', 'full of people who are there');
  assert(st.room(def.room).members.has(alice.pub), 'nobody who is there was dropped');
});

console.log(failed ? `\n${failed} failed, ${passed} passed` : `\nall passed (${passed})`);
process.exit(failed ? 1 : 0);
