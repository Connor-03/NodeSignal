// regress15.test.js: one test per problem the 1.5 review found in the daemon.
//   node tests/regress15.test.js
// Each says what used to happen. The peers are raw Noise clients that do what
// an honest daemon would not. Ports 23700-23799, plus 127.0.0.90:8333.
'use strict';
const fs = require('fs'), path = require('path'), assert = require('assert'), net = require('net'), http = require('http'), crypto = require('crypto');
const H = require('./harness.js');
const noise = require('../noise.js'), mailbox = require('../mailbox.js'), social = require('../social.js');
const { rpcServer } = require('./mock-node.js');
const { until, sleep, ui, contactOf, sent, status } = H;

const S = H.suite('ns-r15-');
const newId = () => noise.loadIdentity(noise.newIdentity());
const only = process.argv[2];                 // names from the list below, comma separated: run just those
let port = 23700;
const nextPorts = () => { const p = port; port += 4; return { peer: p, web: p + 1 }; };
const start = (name, host, extra = [], rest = {}) => H.up(S.daemon(name, Object.assign({ host, extra }, nextPorts(), rest)));
const disk = (c) => JSON.parse(fs.readFileSync(path.join(c.dataDir, 'state.json'), 'utf8'));
const seed = (name, state) => { const d = path.join(S.TMP, name); fs.mkdirSync(d, { recursive: true }); fs.writeFileSync(path.join(d, 'state.json'), JSON.stringify(state)); return d; };
const me = (over = {}) => Object.assign({ t: 'hello', proto: 3, nick: 'peer', peerPort: 9, caps: ['social1', 'rooms1', 'mbox1', 'mbox2', 'who1'] }, over);
async function peer(d, from, { id = newId(), hello = {} } = {}) {
  const got = [], c = await H.v3Client(d.host, d.peer, (m) => got.push(m), from, id);
  c.got = got; c.closed = false; c.socket.on('close', () => (c.closed = true));
  if (hello) { c.send(me(hello)); await until(() => got.some((m) => m.t === 'hello')); }
  return c;
}
// Mail for `to` from `from`, as a relay hands it over.
const seal = (from, to, payload) => mailbox.seal({ senderPrivRaw: from.privRaw, senderPubRaw: from.pubRaw, recipientPubRaw: to.pubRaw, plaintext: Buffer.from(JSON.stringify(payload)) }).toString('base64');
function post(web, p, body, headers = {}) {
  return new Promise((resolve, reject) => {
    const r = http.request({ host: '127.0.0.1', port: web, path: p, method: 'POST', headers: Object.assign({ Host: `127.0.0.1:${web}`, 'Content-Type': 'application/x-www-form-urlencoded', 'Content-Length': Buffer.byteLength(body) }, headers) },
      (res) => { res.resume(); res.on('end', () => resolve({ status: res.statusCode, headers: res.headers })); });
    r.on('error', reject); r.end(body);
  });
}
const getWith = (web, p, headers) => new Promise((resolve, reject) => http.get({ host: '127.0.0.1', port: web, path: p, headers: Object.assign({ Host: `127.0.0.1:${web}` }, headers) },
  (res) => { let b = ''; res.on('data', (d) => (b += d)); res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: b })); }).on('error', reject));

const tests = {
  /* Root cause: the page was served with Referrer-Policy: no-referrer, and a
     browser then sends "Origin: null" with the form, which the Origin check
     refuses: with a token set (the Linux default) nobody could sign in from
     Chromium. The cookie was good on every port of the machine. */
  async login() {
    const d = await start('login', '127.0.0.80', ['--web-token', 'a-token-for-tests']), W = d.web;
    const page = await getWith(W, '/login', {});
    assert.strictEqual(page.headers['referrer-policy'], 'same-origin');
    const origin = `http://127.0.0.1:${W}`;
    assert.strictEqual((await post(W, '/login', 'token=a-token-for-tests', { Origin: 'null' })).status, 403);
    assert.strictEqual((await post(W, '/login', 'token=wrong', { Origin: origin })).status, 401);
    const ok = await post(W, '/login', 'token=a-token-for-tests', { Origin: origin });
    assert.strictEqual(ok.status, 302);
    const dir = ok.headers.location, ck = ok.headers['set-cookie'][0];
    assert.match(dir, /^\/s\/[A-Za-z0-9_-]{22}\/$/);
    assert(ck.includes('HttpOnly') && ck.includes('SameSite=Strict') && ck.includes('Path=' + dir), ck);
    const Cookie = ck.split(';')[0], as = { Cookie, Accept: 'text/html' };
    assert.match((await getWith(W, dir, as)).body, /ns-action-token/);
    // what another program on this machine gets to see is the cookie, and it opens nothing
    for (const p of ['/', `/s/${'A'.repeat(22)}/`]) { const r = await getWith(W, p, as); assert.strictEqual(r.status, 302, p); assert(!r.body.includes('ns-action-token')); }
    for (const p of ['/ws', `/s/${'A'.repeat(22)}/ws`]) await assert.rejects(H.wsConnect(W, { path: p, headers: { Cookie } }), /401/, p);
    await assert.rejects(H.wsConnect(W, { path: dir + 'ws' }), /401/, 'the path alone');
    (await H.wsConnect(W, { path: dir + 'ws', headers: { Cookie } })).close();
    // signing out ends it
    assert.strictEqual((await post(W, dir, '', { Origin: origin, Cookie })).status, 302);
    assert.strictEqual((await getWith(W, dir, as)).headers.location, '/login#out');
    await H.stop(d);
  },

  /* Root cause: vault.set checked "is one set?" before awaiting scrypt, so two
     at once (Enter pressed twice) both went on; the second key replaced the
     one the history had just been sealed to. */
  async vault() {
    const d = await start('vault', '127.0.0.81'), u = await ui(d);
    await sent(u, '127.0.0.99', 9, 'keep me');
    u.send({ type: 'vault.set', passphrase: 'correct horse' }); u.send({ type: 'vault.set', passphrase: 'correct horse' });
    assert.match((await u.wait((m) => m.type === 'error' && m.op === 'vault.set', 15000)).error, /still working/);
    await u.wait((m) => m.type === 'vault' && m.op === 'set', 15000);
    u.send({ type: 'vault.lock' });
    // while locked, not even a message still waiting to go out is shown
    await until(async () => contactOf(await u.state(), '127.0.0.99').msgs.every((m) => m.text === null && m.locked));
    // guesses sent together: one is checked, the others are turned away
    for (let i = 0; i < 12; i++) u.send({ type: 'vault.unlock', passphrase: 'guess number ' + i });
    const errs = []; for (let i = 0; i < 12; i++) errs.push((await u.wait((m) => m.type === 'error' && m.op === 'vault.unlock', 15000)).error);
    assert.strictEqual(errs.filter((e) => /still working/.test(e)).length, 11, errs.join(' | '));
    await sleep(1100);
    u.send({ type: 'vault.unlock', passphrase: 'correct horse' });
    await u.wait((m) => m.type === 'vault' && m.op === 'unlock', 15000);
    assert.strictEqual(contactOf(await u.state(), '127.0.0.99').msgs[0].text, 'keep me');
    u.close(); await H.stop(d);
  },

  /* Root cause: every hello sent the console the contact with all its
     messages, a thousand times per link if the peer liked: 32 KB in made
     614 MB of memory. */
  async hellos() {
    const d = await start('hellos', '127.0.0.82'), u = await ui(d), c = await peer(d, '127.0.0.91');
    c.send({ t: 'msg', id: 'one', ts: Date.now(), text: 'long '.repeat(500) });
    await u.wait((m) => m.type === 'chat.recv');
    c.send(me({ nick: 'again' }));
    const ev = await u.wait((m) => m.type === 'contact' && m.contact.msgs === undefined);
    assert(JSON.stringify(ev).length < 3000, 'a contact update without its messages');
    for (let i = 0; i < 40 && !c.closed; i++) c.send(me({ nick: 'n' + i }));
    await until(() => c.closed);
    assert(c.got.length < 10);
    u.close(); await H.stop(d);
  },

  /* Root cause: each stranger could keep 50 messages of 4000 characters and
     there may be 256 of them: 154 MB of state.json, rewritten as a whole at
     every change on the disk the node uses. */
  async bytes() {
    const d = await start('bytes', '127.0.0.83');
    const small = await peer(d, '127.0.0.92'); small.send({ t: 'msg', id: 'real', ts: Date.now(), text: 'a real person' });
    await until(() => small.got.some((m) => m.t === 'ack')); small.close();
    const flood = async (i) => {
      const c = await peer(d, '127.0.7.' + (i + 1));
      for (let k = 0; k < 50; k++) c.send({ t: 'msg', id: 'f' + k, ts: Date.now(), text: String(k).padEnd(4000, 'x') });
      await until(() => c.got.filter((m) => m.t === 'ack').length === 50, 15000); c.close();
    };
    for (let i = 0; i < 24; i += 6) await Promise.all([0, 1, 2, 3, 4, 5].map((k) => flood(i + k)));
    await sleep(1500);
    const size = fs.statSync(path.join(d.dataDir, 'state.json')).size;
    assert(size < 3e6, 'state.json is ' + size + ' bytes');
    assert(disk(d).contacts['127.0.0.92'].msgs.some((m) => m.text === 'a real person'), 'the flood pushed out someone else\'s message');
    await H.stop(d);
  },

  /* Root cause: (1) the way back named in a letter was dialled at once, so
     one letter from anybody told a host of their choosing where we are;
     (2) an exception in one letter was not caught, the letter was never
     acknowledged, and the relay offered it first for ever. */
  async mail() {
    const relay = newId(), stranger = newId(), friend = newId(), calls = [];
    const items = [];
    const srv = await H.v3Server('127.0.0.93', 23790, (m, reply) => {
      if (m.t === 'hello') reply(me({ nick: 'relay', mbox: true, peerPort: 23790 }));
      if (m.t === 'mb-reg') reply({ t: 'mb-reg-ok' });
      if (m.t === 'mb-get') reply({ t: 'mb-items', items: items.slice() });
      if (m.t === 'mb-ack') for (const id of m.ids) { const i = items.findIndex((x) => x.id === id); if (i >= 0) items.splice(i, 1); }
    }, relay);
    const trap = net.createServer((s) => { calls.push(1); s.on('error', () => { }); s.destroy(); });
    await new Promise((r) => trap.listen(23791, '127.0.0.94', r));
    const id = noise.newIdentity(), my = noise.loadIdentity(id);
    seed('mail', { identity: id, contacts: { '127.0.0.93': { host: '127.0.0.93', port: 23790, nick: 'relay', msgs: [], peerFp: relay.fp, established: true, lastSeen: 1 } },
      myMailboxes: [{ host: '127.0.0.93', port: 23790, fp: relay.fp, ok: true }] });
    const now = Date.now();
    items.push({ id: 'poison', blob: seal(stranger, my, { k: 'msg', id: 'p', ts: now, text: 'x', mbx: [{ host: '127.0.0.94', port: 23791, fp: { toString: 1 } }] }) },
      { id: 'trap', blob: seal(stranger, my, { k: 'msg', id: 's', ts: now, text: 'write back please', reply: { host: '127.0.0.94', port: 23791 }, mbx: [{ host: '127.0.0.94', port: 23791, fp: newId().fp, v: 2 }] }) },
      { id: 'old', blob: seal(stranger, my, { k: 'msg', id: 'o', ts: now - 40 * 864e5, text: 'played back from last month' }) },
      { id: 'junk', blob: 'AAAA' },
      { id: 'good', blob: seal(friend, my, { k: 'msg', id: 'g', ts: now, text: 'a letter behind the bad one' }) });
    const d = await start('mail', '127.0.0.84'), u = await ui(d);
    await until(async () => contactOf(await u.state(), 'mbox:' + friend.fp), 12000);
    await until(() => items.length === 0);
    const st = await u.state(), from = contactOf(st, 'mbox:' + stranger.fp);
    assert(from.stranger && !from.msgs.some((m) => /played back/.test(m.text)), 'an old letter played back was filed as new');
    await sleep(1500);
    assert.strictEqual(calls.length, 0, 'a stranger\'s letter made us call the host it named');
    // the operator answers: now the way back is used
    u.send({ type: 'chat.send', host: 'mbox:' + stranger.fp, port: 8788, text: 'hello' });
    await until(() => calls.length > 0);
    u.close(); await H.stop(d); await srv.shut(); trap.close();
  },

  /* Root cause: accepting a new key left the old key's link open, and what was
     typed "for the new key" went out over it. */
  async oldkey() {
    const d = await start('oldkey', '127.0.0.85'), u = await ui(d), K1 = newId(), K2 = newId();
    u.send({ type: 'contact.add', host: '127.0.0.95', port: 9, fp: K1.fp });
    const old = await peer(d, '127.0.0.95', { id: K1 });
    await until(async () => contactOf(await u.state(), '127.0.0.95').caps.length);
    const nw = await peer(d, '127.0.0.95', { id: K2, hello: null }); nw.send(me());
    const ev = await u.wait((m) => m.type === 'security');
    assert.strictEqual(ev.got, K2.fp); assert(!old.closed);
    u.send({ type: 'contact.acceptKey', host: '127.0.0.95', fp: K2.fp });
    await sent(u, '127.0.0.95', 9, 'for the new key only');
    await until(() => old.closed);
    assert(!old.got.some((m) => m.t === 'msg'), 'the old key read it');
    const again = await peer(d, '127.0.0.95', { id: K2 });
    await until(() => again.got.some((m) => m.t === 'msg' && m.text === 'for the new key only'));
    again.close(); u.close(); await H.stop(d);
  },

  /* Root cause: (1) save() was a debounce, so changes less than 100 ms apart
     put it off for ever; (2) a write that failed was forgotten, even at a
     clean stop. */
  async saving() {
    const d = await start('saving', '127.0.0.86'), u = await ui(d);
    await sent(u, '127.0.0.99', 9, 'write me down');
    const busy = setInterval(() => u.send({ type: 'chat.read', host: '127.0.0.99' }), 40);
    await until(() => disk(d).contacts['127.0.0.99'].msgs.length === 1, 3000);
    clearInterval(busy); await sleep(400);
    // the folder cannot be written: said so, and tried again
    const tmp = path.join(d.dataDir, 'state.json.tmp'); fs.mkdirSync(tmp);
    await sent(u, '127.0.0.99', 9, 'and me');
    await until(async () => (await u.state()).daemon.saveError);
    fs.rmdirSync(tmp);
    await until(() => disk(d).contacts['127.0.0.99'].msgs.length === 2, 3000);
    await until(async () => (await u.state()).daemon.saveError === null);
    u.close(); await H.stop(d);
    // a damaged file is put aside, not overwritten
    fs.writeFileSync(path.join(d.dataDir, 'social.json'), '{"posts": [');
    const e = await start('saving', '127.0.0.86');
    assert(fs.readdirSync(e.dataDir).some((f) => /^social\.json\.damaged-/.test(f)));
    await H.stop(e);
  },

  /* Root cause: only silence was timed, so a byte now and then kept a slot
     without ever finishing the handshake; and one source could take them all. */
  async slots() {
    const d = await start('slots', '127.0.0.87', ['--max-conns', '32', '--handshake-ms', '1500']);
    const open = [];
    for (let i = 0; i < 8; i++) { const s = net.connect({ host: d.host, port: d.peer, localAddress: '127.0.0.96' }); s.on('error', () => { }); s.on('close', () => (s.gone = true)); open.push(s); }
    await sleep(300);
    assert.strictEqual(open.filter((s) => !s.gone).length, 4, 'one source holds an eighth of the slots');
    const drip = setInterval(() => { for (const s of open) if (!s.gone) s.write(Buffer.from([0])); }, 300);
    (await peer(d, '127.0.0.97')).close();
    await until(() => open.every((s) => s.gone), 4000);
    clearInterval(drip);
    await H.stop(d);
  },

  /* Root cause: the hello carried the node's whole summary: its own onion
     addresses, exact peer count and pruning height, plus the public-host. A
     caller who only knew the onion learned the address, and the reverse. */
  async hello() {
    const node = await rpcServer({ port: 23792, npeers: 3 });
    node.net = { localaddresses: [{ address: 'b'.repeat(56) + '.onion', port: 8333, score: 4 }] };
    const d = await start('hello', '127.0.0.88', ['--public-host', '203.0.113.5'], { rpc: 23792 }), u = await ui(d);
    await until(async () => (await u.state()).node.self);
    assert.deepStrictEqual((await u.state()).daemon.nodeOnions, ['b'.repeat(56) + '.onion'], 'the operator sees it');
    const c = await peer(d, '127.0.0.98'), h = c.got.find((m) => m.t === 'hello');
    assert.deepStrictEqual(Object.keys(h.node).sort(), ['declared', 'height', 'impl', 'network', 'pruned', 'ua', 'version']);
    assert(!JSON.stringify(h).includes('203.0.113.5') && !JSON.stringify(h).includes('b'.repeat(56)));
    c.close(); u.close(); await H.stop(d); node.close();
  },

  /* Root cause: the address was matched before the key, so a contact calling
     from an address some stranger had used first was refused as an impostor. */
  async address() {
    const d = await start('address', '127.0.0.89'), u = await ui(d), F = newId();
    u.send({ type: 'contact.add', host: '198.51.100.20', port: 8788, fp: F.fp, nick: 'friend' });
    const s = await peer(d, '127.0.0.99'); s.send({ t: 'msg', id: 'x', ts: Date.now(), text: 'first here' });
    await until(() => s.got.some((m) => m.t === 'ack')); s.close();
    const f = await peer(d, '127.0.0.99', { id: F }); f.send({ t: 'msg', id: 'y', ts: Date.now(), text: 'same exit, other person' });
    await until(() => f.got.some((m) => m.t === 'ack')); f.close();
    const g = await peer(d, '127.0.0.99'); g.send({ t: 'msg', id: 'z', ts: Date.now(), text: 'a third' });
    await until(() => g.got.some((m) => m.t === 'ack')); g.close();
    const st = await u.state();
    assert(contactOf(st, '198.51.100.20').msgs.some((m) => m.text === 'same exit, other person'));
    assert(contactOf(st, 'peer:' + g.id.fp).msgs.some((m) => m.text === 'a third'));
    assert(st.contacts.every((c) => !c.pendingFp), 'a false key-change alarm');
    u.close(); await H.stop(d);
  },

  /* Root cause: the port in the peer's hello (what it listens on behind its
     router) replaced the forwarded one the operator had given, so a contact
     worked once. */
  async forwarded() {
    const F = newId(), got = [];
    const srv = await H.v3Server('127.0.0.90', 23793, (m, reply) => { got.push(m); if (m.t === 'hello') reply(me({ peerPort: 23794 })); if (m.t === 'msg') reply({ t: 'ack', id: m.id }); }, F);
    const d = await start('forwarded', '127.0.0.89'), u = await ui(d);
    await status(u, await sent(u, '127.0.0.90', 23793, 'one'), 'delivered');
    assert.strictEqual(contactOf(await u.state(), '127.0.0.90').port, 23793);
    for (const s of srv.conns) s.destroy();
    await status(u, await sent(u, '127.0.0.90', 23793, 'two'), 'delivered');
    // and an onion with a port or a trailing dot stuck to it never becomes a DNS question
    const id = 'a'.repeat(56);
    u.send({ type: 'contact.add', host: id + '.onion:8788', port: 8788 });
    assert.match((await u.wait((m) => m.type === 'error')).error, /not a valid address/);
    u.send({ type: 'contact.add', host: id + '.onion.', port: 8788 });
    await until(async () => contactOf(await u.state(), id + '.onion'));
    u.close(); await H.stop(d); await srv.shut();
  },

  /* Root cause: the dialler hung up after 2.5 quiet seconds, also while the
     answer to its hello was still on the way (Tor), so rooms, posts and
     relays never worked over a slow link. */
  async slow() {
    const F = newId(), got = [];
    const srv = await H.v3Server('127.0.0.90', 23793, (m, reply) => { got.push(m.t); if (m.t === 'hello') setTimeout(() => reply(me()), 3500); if (m.t === 'msg') reply({ t: 'ack', id: m.id }); }, F);
    const d = await start('slow', '127.0.0.89'), u = await ui(d);
    await sent(u, '127.0.0.90', 23793, 'one');
    await until(() => got.includes('feed-req'), 6000);
    u.close(); await H.stop(d); await srv.shut();
  },

  /* Root cause: cancelling did not stop a deposit already on its way to the
     relay, and its confirmation turned "failed" back into "held". Then: a
     message stayed "held" after the relay had thrown it away. */
  async cancel() {
    const relay = newId(), to = newId(), puts = [];
    const srv = net.createServer((s) => {            // a relay that takes a second to answer the handshake
      let hs = null, ses = null; s.on('error', () => { });
      H.frames(s, (p) => {
        if (!hs) { hs = noise.v3.respond(relay, p); setTimeout(() => s.write(H.frame(hs.msg2)), 1000); return; }
        if (!ses) { ses = hs.finish(p).session; return; }
        const m = JSON.parse(ses.decrypt(p)); puts.push(m); s.write(H.frame(ses.encrypt(JSON.stringify({ t: 'mb-put-ok', id: m.id }))));
      });
    });
    await new Promise((r) => srv.listen(23795, '127.0.0.93', r));
    const mk = (extra) => Object.assign({ nick: 'to', port: 9, msgs: [], peerFp: to.fp, peerPub: to.pubRaw.toString('base64'), mailboxes: [{ host: '127.0.0.93', port: 23795, fp: relay.fp, v: 2 }] }, extra);
    seed('cancel', { contacts: { '127.0.0.98': mk({ host: '127.0.0.98', msgs: [{ id: 'gone', from: 'me', ts: Date.now() - 9 * 864e5, text: 'old', status: 'held', heldAt: 'relay', heldSince: Date.now() - 8 * 864e5 }] }) } });
    const d = await start('cancel', '127.0.0.89'), u = await ui(d);
    const now = async (id) => contactOf(await u.state(), '127.0.0.98').msgs.find((m) => m.id === id);
    const id = await sent(u, '127.0.0.98', 9, 'never mind');
    await sleep(400); u.send({ type: 'chat.cancel', host: '127.0.0.98', id });
    await sleep(1500);
    assert.strictEqual(puts.length, 0, 'a cancelled message was left at the relay');
    assert.strictEqual((await now(id)).status, 'failed');
    const id2 = await sent(u, '127.0.0.98', 9, 'this one'); await status(u, id2, 'held');
    assert.strictEqual(puts.length, 1); assert(!('from' in puts[0]) && puts[0].id !== id2, 'the relay can link the deposit to the message');
    await until(async () => (await now('gone')).status === 'failed', 12000);
    assert.match((await now('gone')).error, /never collected/);
    u.close(); await H.stop(d); srv.close();
  },

  /* Root cause: an identify still running when its contact was removed made
     the contact again, unpinned and as if the operator had chosen it. */
  async removed() {
    const srv = net.createServer((s) => { s.on('error', () => { }); s.once('data', () => setTimeout(() => {
      const ua = Buffer.from('/Satoshi:29.0.0/'), p = Buffer.concat([Buffer.alloc(80), Buffer.from([ua.length]), ua, Buffer.alloc(5)]);
      const cmd = Buffer.alloc(12); cmd.write('version'); const len = Buffer.alloc(4); len.writeUInt32LE(p.length);
      const sum = crypto.createHash('sha256').update(crypto.createHash('sha256').update(p).digest()).digest().subarray(0, 4);
      s.write(Buffer.concat([Buffer.from('f9beb4d9', 'hex'), cmd, len, sum, p]));
    }, 700)); });
    await new Promise((r) => srv.listen(8333, '127.0.0.90', r));
    const d = await start('removed', '127.0.0.89'), u = await ui(d);
    u.send({ type: 'contact.add', host: '127.0.0.90', port: 9 }); await sleep(200);
    u.send({ type: 'contact.remove', host: '127.0.0.90' });
    await sleep(3500);
    assert(!contactOf(await u.state(), '127.0.0.90'), 'it came back');
    u.close(); await H.stop(d); srv.close();
  },

  /* Root cause: what to pass on was chosen by when it was written, not by when
     it arrived, so anything that took over an hour to get here stayed here. */
  async late() {
    const st = social.createStore(), k = social.loadSigningKey(social.newSigningKey()), now = Date.now();
    const o = social.makePost(k, { fp: newId().fp, nick: 'n', text: 'took a while', ts: now - 6 * 3600e3 });
    assert(Math.abs(o.ts - (now - 6 * 3600e3)) < 1000, 'the post is dated six hours ago');
    assert.strictEqual(st.addPost(o, { via: newId().fp, hops: 1 }).status, 'new');
    assert.strictEqual(st.postsSince(now - 3600e3, null).length, 1, 'a late post is not passed on');
  },

  /* Root cause: a member's entry was signed once, at joining. After a new
     onion or public-host the room kept dialling the old address, and 1.4
     daemons refuse an entry older than 30 days. */
  async member() {
    const sk = social.newSigningKey(), k = social.loadSigningKey(sk), id = noise.newIdentity(), my = noise.loadIdentity(id);
    const st = social.createStore(), def = social.makeRoom(k, { name: 'relay policy' }), got = [];
    const F = newId(), fk = social.loadSigningKey(social.newSigningKey()), now = Date.now();
    st.addRoom(def, { joined: true });
    st.addMember(social.makeMember(k, { room: def.room, fp: my.fp, nick: 'member', host: '203.0.113.8', port: 8788, ts: now - 40 * 864e5 }));
    st.addMember(social.makeMember(fk, { room: def.room, fp: F.fp, nick: 'friend', host: '127.0.0.90', port: 23793, ts: now - 1000 }));
    const dir = seed('member', { identity: id, signKey: sk, contacts: {} });
    fs.writeFileSync(path.join(dir, 'social.json'), JSON.stringify(st.toJSON()));
    const srv = await H.v3Server('127.0.0.90', 23793, (m, reply) => { got.push(m); if (m.t === 'hello') reply(me({ nick: 'friend' })); }, F);
    const d = await start('member', '127.0.0.89', ['--public-host', '203.0.113.9']);
    const e = await until(() => { for (const m of got) if (m.t === 'room-items') for (const x of m.items) if (x.k === 'member' && x.a === k.pub) return x; return null; });
    assert.strictEqual(e.host, '203.0.113.9', 'the room still has the old address'); assert(now - e.ts < 60000);
    await H.stop(d); await srv.shut();
  },

  /* A relay takes only a little from somebody it does not know. */
  async deposits() {
    const d = await start('deposits', '127.0.0.89', ['--mailbox']), u = await ui(d), R = newId();
    u.send({ type: 'contact.add', host: '127.0.0.98', port: 9, fp: R.fp });
    const r = await peer(d, '127.0.0.98', { id: R });
    r.send({ t: 'msg', id: 'hi', ts: Date.now(), text: 'hi' }); r.send({ t: 'mb-reg' });
    await until(() => r.got.some((m) => m.t === 'mb-reg-ok')); r.close();
    const n = Object.keys(disk(d).contacts).length;
    const put = async (from, count) => {
      const c = await peer(d, from, { hello: null });
      for (let i = 0; i < count; i++) c.send({ t: 'mb-put', to: R.fp, id: crypto.randomBytes(8).toString('hex'), blob: seal(newId(), R, { k: 'msg', text: 'x' }) });
      await until(() => c.got.length >= count); c.close(); return c.got;
    };
    const one = await put('127.0.0.91', 7);
    assert.deepStrictEqual(one.map((m) => m.t), [...Array(5).fill('mb-put-ok'), 'mb-put-err', 'mb-put-err']);
    for (let i = 0; i < 4; i++) await put('127.0.0.91', 5);
    assert.match((await put('127.0.0.91', 1))[0].error, /too many from there/);
    assert.strictEqual((await put('127.0.0.92', 1))[0].t, 'mb-put-ok', 'somebody else still can');
    assert.strictEqual(Object.keys(disk(d).contacts).length, n, 'a deposit made a contact');
    u.close(); await H.stop(d);
  },
};
const TITLES = {
  login: 'a browser can sign in, and the session cookie alone opens nothing',
  vault: 'two passphrase requests at once: the second is refused, and the history stays readable',
  hellos: 'a hello flood costs neither memory nor bandwidth to the console',
  bytes: 'strangers together keep 2 MB of text, and a flood pushes out only itself',
  mail: 'mail: a bad letter does not block the rest, and a stranger\'s letter makes us call nobody',
  oldkey: 'after a new key is accepted, the old one gets nothing more',
  saving: 'saving cannot be put off, a failed write is tried again and shown, a damaged file is kept',
  slots: 'a handshake has a deadline, and one source cannot take every slot',
  hello: 'the hello names no address of the node',
  address: 'a contact is known by its key, whoever used the address before',
  forwarded: 'a forwarded port stays; an onion with a port or a dot stuck to it is no DNS name',
  slow: 'a peer whose hello takes 3.5 seconds still gets its sync',
  cancel: 'a cancelled message is not left at the relay, and "held" ends when the relay forgets',
  removed: 'a removed contact stays removed',
  late: 'a post that arrives late is still passed on',
  member: 'a new address, and a week gone by, reach the rooms we are in',
  deposits: 'a relay takes a few letters from a stranger and files nobody',
};
(async () => {
  const names = Object.keys(tests).filter((k) => !only || only.split(',').includes(k));
  for (const k of names) await S.t(TITLES[k], tests[k]);
  await S.finish();
})().catch(S.abort);
