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
    // another program on "localhost" can set a cookie of that name: it must not lock anyone out
    for (const c of [Cookie + '; ns_session=x', 'ns_session=x; ' + Cookie]) assert.strictEqual((await getWith(W, dir, { Cookie: c })).status, 200, c);
    // signing out ends it, also for a console that is still open
    const open = await H.wsConnect(W, { path: dir + 'ws', headers: { Cookie } });
    assert.strictEqual((await post(W, dir, '', { Origin: origin, Cookie })).status, 302);
    assert(await open.ended(), 'a console of that session stays connected after signing out');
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
    clearInterval(busy); await H.settled(path.join(d.dataDir, 'state.json'));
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
    assert.match((await now('gone')).error, /nothing came back to say it was read/);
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
    const n = (await H.health(d)).contacts;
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
    assert.strictEqual((await H.health(d)).contacts, n, 'a deposit made a contact');
    u.close(); await H.stop(d);
  },

  /* Root cause: a peer that called us was matched by its IP address, and its
     key then filed under the onion in its user agent, which anybody can write
     there. The first message to that onion went to the caller, and its real
     owner was refused as a changed key. */
  async onion() {
    const X = 'x'.repeat(55) + 'a.onion', node = await rpcServer({ port: 23780, npeers: 0 }), got = [];
    node.peers.push({ addr: '127.0.0.91:8333', subver: `/Satoshi:29.0.0(nodesignal@${X.slice(0, 56)})/`, pingtime: 0.01, inbound: true });
    // Tor, leading that onion to its real owner
    const owner = await H.v3Server('127.0.0.92', 23781, (m, reply) => { got.push(m); if (m.t === 'hello') reply(me({ nick: 'owner' })); if (m.t === 'msg') reply({ t: 'ack', id: m.id }); });
    const tor = net.createServer((c) => { c.on('error', () => { }); c.once('data', () => { c.write(Buffer.from([5, 0])); c.once('data', () => {
      const up = net.connect(23781, '127.0.0.92', () => { c.write(Buffer.from([5, 0, 0, 1, 0, 0, 0, 0, 0, 0])); c.pipe(up); up.pipe(c); });
      up.on('error', () => c.destroy()); c.on('close', () => up.destroy()); }); }); });
    await new Promise((r) => tor.listen(23782, '127.0.0.1', r));
    const d = await start('onion', '127.0.0.89', ['--tor-proxy', '127.0.0.1:23782'], { rpc: 23780 }), u = await ui(d);
    await until(async () => ((await u.state()).node.peers || []).length);
    const eve = await peer(d, '127.0.0.91', { hello: { nick: 'eve', peerPort: 8788, probe: true } });
    assert.strictEqual((await u.state()).node.peers[0].link || null, null, 'the caller was taken for the owner of the onion');
    u.send({ type: 'contact.add', host: X, port: 8788 });
    await status(u, await sent(u, X, 8788, 'for the owner'), 'delivered');
    const c = contactOf(await u.state(), X);
    assert.strictEqual(c.peerFp, owner.id.fp); assert(!c.pendingFp);
    assert.deepStrictEqual(got.filter((m) => m.t === 'msg').map((m) => m.text), ['for the owner']);
    assert(!eve.got.some((m) => m.t === 'msg'));
    u.close(); await H.stop(d); tor.close(); await owner.shut(); node.close();
  },

  /* Root cause: (1) the record a stranger's call had made was found before the
     contact the operator then added, so that contact could not use the relay
     and got no waiting message; (2) a contact filed without a key took
     whatever key called from its address, even one known to be somebody
     else's, and the message waiting for it went there. */
  async whose() {
    const d = await start('whose', '127.0.0.89', ['--mailbox']), u = await ui(d);
    const F = newId(), A = newId(), fo = 'f'.repeat(56) + '.onion', ao = 'a'.repeat(56) + '.onion';
    let f = await peer(d, '127.0.0.91', { id: F }); f.send({ t: 'msg', id: 'a', ts: Date.now(), text: 'may I use your relay?' });
    await until(() => f.got.some((m) => m.t === 'ack')); f.close(); await sleep(100);
    u.send({ type: 'contact.add', link: `nodesignal:${fo}?port=8788&fp=${F.fp}&nick=friend` });
    await sent(u, fo, 8788, 'yes, welcome');
    f = await peer(d, '127.0.0.91', { id: F }); f.send({ t: 'mb-reg' });
    await until(() => f.got.some((m) => m.t === 'msg' && m.text === 'yes, welcome') && f.got.some((m) => m.t === 'mb-reg-ok'));
    let st = await u.state();
    assert.deepStrictEqual(st.contacts.filter((c) => c.peerFp === F.fp).map((c) => [c.host, c.stranger, c.msgs.length]), [[fo, false, 2]], 'one person, one conversation');
    f.close();
    // Alice is known by her key. Bob is not yet, and his address is one she calls from.
    u.send({ type: 'contact.add', link: `nodesignal:${ao}?port=8788&fp=${A.fp}&nick=alice` });
    u.send({ type: 'contact.add', host: '127.0.0.92', port: 9, nick: 'bob' });
    await sent(u, '127.0.0.92', 9, 'for Bob only');
    const a = await peer(d, '127.0.0.92', { id: A }); await sleep(500);
    st = await u.state();
    assert(!a.got.some((m) => m.t === 'msg'), 'Alice got what was meant for Bob');
    assert.strictEqual(contactOf(st, '127.0.0.92').peerFp || null, null); assert(Date.now() - contactOf(st, ao).lastSeen < 5000, 'and her call was not taken as hers');
    a.close();
    // a link that leads only to a relay names no port
    const B = newId(), R = newId();
    u.send({ type: 'contact.add', host: '127.0.0.94', port: 9333, fp: B.fp, nick: 'carl' });
    u.send({ type: 'contact.add', link: `nodesignal:mbox:${B.fp}?fp=${B.fp}&nick=carl&pk=${B.pubRaw.toString('base64url')}&rh=127.0.0.95&rp=9&rf=${R.fp}&rv=2` });
    await until(async () => contactOf(await u.state(), '127.0.0.94').hasMailbox);
    assert.strictEqual(contactOf(await u.state(), '127.0.0.94').port, 9333);
    u.close(); await H.stop(d);
  },

  /* Root cause: "no proxy known" was treated as "no proxy". Before Tor or the
     node had answered after a start, and beside an I2P-only node, public
     addresses were called directly. */
  async direct() {
    const P = newId(), R = newId(), hook = path.join(S.TMP, 'direct-hook.js'), logs = {};
    fs.writeFileSync(hook, `const net = require('net'), fs = require('fs'), real = net.connect;
net.connect = function (o, ...a) { if (o && o.host && !/^127\\./.test(o.host)) { fs.appendFileSync(process.env.NS_DIRECT, o.host + ' '); o = { host: '127.0.0.1', port: 9 }; } return real.call(this, o, ...a); };`);
    const run = async (name, extra, rest = {}) => {
      process.env.NS_DIRECT = logs[name] = path.join(S.TMP, name + '-direct.log'); fs.writeFileSync(logs[name], '');
      try { return await start(name, '127.0.0.89', extra, Object.assign({ nodeArgs: ['--require', hook] }, rest)); } finally { delete process.env.NS_DIRECT; }
    };
    const called = (name) => fs.readFileSync(logs[name], 'utf8');
    const waiting = () => [{ id: 'm1', from: 'me', ts: Date.now(), text: 'hi', status: 'pending' }];
    // (1) we have an onion, Tor is not up yet, and a letter named an address and a relay
    seed('d1', { onionKey: 'ED25519-V3:' + 'A'.repeat(86) + '==', contacts: { ['mbox:' + P.fp]: { port: 8788, addr: '203.0.113.50', peerFp: P.fp, peerPub: P.pubRaw.toString('base64'),
      established: true, lastSeen: 1, unread: 0, mailboxes: [{ host: '203.0.113.51', port: 8788, fp: R.fp, v: 2 }], msgs: waiting() } } });
    const a = await run('d1', ['--onion', 'auto', '--tor-control', '127.0.0.1:9', '--tor-proxy', '127.0.0.1:9']);
    // (2) the node has never answered: we cannot know
    seed('d2', { contacts: { '203.0.113.60': { port: 8788, peerFp: P.fp, established: true, lastSeen: 1, unread: 0, msgs: waiting() } } });
    const b = await run('d2', [], { rpc: 23783 }), ub = await ui(b);
    // (3) a node on I2P only
    const node = await rpcServer({ port: 23784, npeers: 0 });
    node.net = { networks: [{ name: 'ipv4', reachable: false, proxy: '' }, { name: 'ipv6', reachable: false, proxy: '' }, { name: 'onion', reachable: false, proxy: '' }, { name: 'i2p', reachable: true, proxy: '127.0.0.1:7656' }] };
    const c = await run('d3', ['--tor-proxy', '127.0.0.1:9'], { rpc: 23784 }), uc = await ui(c);
    uc.send({ type: 'chat.send', host: '203.0.113.70', port: 8788, text: 'x' }); uc.send({ type: 'contact.add', host: 'abcdefgh.b32.i2p', port: 8788 });
    await sleep(3500);
    assert.deepStrictEqual([called('d1'), called('d2'), called('d3')], ['', '', ''], 'called directly');
    const m = contactOf(await ub.state(), '203.0.113.60').msgs[0];
    assert.strictEqual(m.status, 'pending'); assert.match(m.error, /waiting for your Bitcoin node to answer once/);
    // once it does, and says it has no proxy, the message goes out
    const late = await rpcServer({ port: 23783, npeers: 0 });
    ub.send({ type: 'peers.refresh' });
    await until(() => called('d2').includes('203.0.113.60'));
    ub.close(); uc.close(); for (const x of [a, b, c]) await H.stop(x); node.close(); late.close();
  },

  /* Root cause: a reply cut off halfway ends with neither "end" nor an error
     on the request, so that poll never finished, and none was started while
     one was running: the map stood still until a restart. */
  async cutoff() {
    let cut = false, calls = 0;
    const node = http.createServer((q, res) => { let b = ''; q.on('data', (c) => (b += c)); q.on('end', () => {
      calls++; const m = JSON.parse(b).method;
      if (cut && m === 'getpeerinfo') { res.writeHead(200, { 'Content-Length': 100000 }); res.write('{"result":['); setTimeout(() => res.socket.destroy(), 100); return; }
      res.end(JSON.stringify({ result: { getnetworkinfo: { subversion: '/Satoshi:29.0.0/', connections: 1 }, getblockchaininfo: { blocks: 1, chain: 'main' }, getpeerinfo: [] }[m] })); }); });
    await new Promise((r) => node.listen(23785, '127.0.0.1', r));
    const d = await start('cutoff', '127.0.0.89', [], { rpc: 23785 }), u = await ui(d);
    await until(async () => (await H.health(d)).rpcConnected);
    cut = true; u.send({ type: 'peers.refresh' });
    await until(async () => !(await H.health(d)).rpcConnected, 3000);
    cut = false; const n = calls; u.send({ type: 'peers.refresh' });
    await until(async () => calls > n && (await H.health(d)).rpcConnected, 3000);
    u.close(); await H.stop(d); node.close();
  },

  /* Root cause: everything waiting for a contact was written at once. Over
     1 MB on a line slower than that, we hung up on a peer that was reading,
     on every retry, and nothing was ever marked delivered. */
  async backlog() {
    const hook = path.join(S.TMP, 'slow-hook.js');        // this daemon's line to the peer carries 1 MB a second
    fs.writeFileSync(hook, `const P = require('net').Socket.prototype, w = P._write, v = P._writev, size = (x) => (x.chunk || x).length;
P._write = function (d, e, cb) { this.remotePort === 23786 ? setTimeout(() => w.call(this, d, e, cb), size(d) / 1000) : w.call(this, d, e, cb); };
P._writev = function (l, cb) { this.remotePort === 23786 ? setTimeout(() => v.call(this, l, cb), l.reduce((n, x) => n + size(x), 0) / 1000) : v.call(this, l, cb); };`);
    const Pe = newId(), now = Date.now(); let calls = 0;
    const srv = await H.v3Server('127.0.0.91', 23786, (m, reply) => { if (m.t === 'hello') { calls++; reply(me()); } if (m.t === 'msg') reply({ t: 'ack', id: m.id }); }, Pe);
    seed('backlog', { contacts: { '127.0.0.91': { port: 23786, peerFp: Pe.fp, established: true, lastSeen: 1, unread: 0,
      msgs: Array.from({ length: 180 }, (_, i) => ({ id: 'm' + i, from: 'me', ts: now - 1000 + i, text: i + ' ' + '\u4e2d'.repeat(3990), status: 'pending' })) } } });
    const d = await start('backlog', '127.0.0.89', [], { nodeArgs: ['--require', hook] });
    await until(() => disk(d).contacts['127.0.0.91'].msgs.every((m) => m.status === 'delivered'), 25000, 500);
    assert.strictEqual(calls, 1, 'over one connection');
    await H.stop(d); await srv.shut();
  },

  /* Root cause: String() on a "type" that is an object with its own toString
     threw again inside the handler that reports errors, and one frame from
     any program on this machine stopped the daemon. */
  async frame() {
    const d = await start('frame', '127.0.0.89'), w = await H.wsConnect(d.web);
    for (const x of ['{"type":{"toString":1}}', '{"type":["hello"]}', '{}', 'null', '[]']) w.sendText(x);
    w.sendText('{"type":"ping"}');
    await w.next((f) => f.opcode === 1 && /pong/.test(f.payload.toString()));
    assert.strictEqual(d.exitCode, null); w.close(); await H.stop(d);
  },

  /* Root cause: the hello of an auto-link call was taken for the contact filed
     at that address. A second daemon behind the same router raised a
     "changed key" alarm there just by saying hello. */
  async greeting() {
    const d = await start('greeting', '127.0.0.89'), u = await ui(d), K = newId();
    u.send({ type: 'contact.add', host: '127.0.0.91', port: 9, fp: K.fp });
    const other = await peer(d, '127.0.0.91', { hello: { nick: 'other', probe: true } }); await sleep(200);
    assert(!contactOf(await u.state(), '127.0.0.91').pendingFp, 'an alarm for a call that claims nothing');
    other.send({ t: 'msg', id: 'x', ts: Date.now(), text: 'it is me, on a new machine' });
    await until(() => other.closed);
    assert.strictEqual(contactOf(await u.state(), '127.0.0.91').pendingFp.got, other.id.fp, 'speaking as that contact is another matter');
    u.close(); await H.stop(d);
  },

  /* Root cause: a message sealed at a relay stayed "held" there after the
     operator accepted a new key, which cannot open it. */
  async newkey() {
    const old = newId(), N = newId(), got = [];
    const srv = await H.v3Server('127.0.0.91', 23787, (m, reply) => { got.push(m); if (m.t === 'hello') reply(me()); if (m.t === 'msg') reply({ t: 'ack', id: m.id }); }, N);
    seed('newkey', { contacts: { '127.0.0.91': { port: 23787, peerFp: old.fp, established: true, lastSeen: 1, unread: 0, pendingFp: { got: N.fp, at: Date.now() },
      msgs: [{ id: 'm1', from: 'me', ts: Date.now() - 1000, text: 'sealed to the old key', status: 'held', heldAt: 'relay', heldSince: Date.now(), directGaveUp: true }] } } });
    const d = await start('newkey', '127.0.0.89'), u = await ui(d);
    u.send({ type: 'contact.acceptKey', host: '127.0.0.91', fp: N.fp });
    await until(async () => contactOf(await u.state(), '127.0.0.91').msgs[0].status === 'delivered');
    assert(got.some((m) => m.t === 'msg' && m.text === 'sealed to the old key'));
    u.close(); await H.stop(d); await srv.shut();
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
  onion: 'an onion in a user agent proves nothing: only who answers there is pinned',
  whose: 'a key we know is that contact, whoever else is filed at the address it calls from',
  direct: 'until Tor or the node has answered, no public address is called directly',
  cutoff: 'an RPC reply cut off halfway does not stop the polling',
  backlog: 'two megabytes of waiting messages arrive over a slow line, in one connection',
  frame: 'a console frame with a strange "type" does not stop the daemon',
  greeting: 'an auto-link call from a contact\'s address raises no alarm',
  newkey: 'accepting a new key sends again what was sealed to the old one',
};
(async () => {
  const names = Object.keys(tests).filter((k) => !only || only.split(',').includes(k));
  for (const k of names) await S.t(TITLES[k], tests[k]);
  await S.finish();
})().catch(S.abort);
