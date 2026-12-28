// overlay.test.js: the whole idea, end to end. Plain node.
//   node tests/overlay.test.js
// Bitcoin finds the operators, NodeSignal carries the messages:
//   1. a peer in getpeerinfo says "nodesignal" in its user agent
//   2. the daemon calls it, checks that a daemon answers, and marks it on the
//      map; nobody gets a contact or a message out of that
//   3. the first message goes to the key that answered
//   4. with the recipient away, it waits sealed at a relay that never learns
//      who left it, and is confirmed once it was read
//   5. a contact link with a relay in it carries a first message to someone
//      who is offline and has no address at all
//   6. a node that hides behind a proxy keeps NodeSignal behind it too
// Real daemons, a mock node. They dial each other from 127.0.0.1, which reads
// as Tor. Ports 23000-23099.
'use strict';
const fs = require('fs'), path = require('path'), assert = require('assert'), net = require('net');
const H = require('./harness.js');
const noise = require('../noise.js');
const { rpcServer } = require('./mock-node.js');
const { until, sleep, ui, contactOf, sent, status } = H;

const S = H.suite('ns-overlay-');
const t = S.t;
const BOB = '127.0.0.71', RELAY = '127.0.0.73', ALICE = '127.0.0.70', DORA = '127.0.0.74';
const linkOf = (st, host) => (st.node.peers.find((p) => p.addr.startsWith(host + ':')) || {}).link || null;
const share = async (u) => { u.send({ type: 'share.get' }); return u.wait((m) => m.type === 'share'); };

// A SOCKS5 server that writes down what it is asked for and refuses it.
function socks(port) {
  const asked = [];
  const srv = net.createServer((c) => {
    c.on('error', () => { });
    let greeted = false;
    c.on('data', (d) => {
      if (!greeted) { greeted = true; c.write(Buffer.from([5, 0])); return; }
      const atyp = d[3], host = atyp === 1 ? [...d.subarray(4, 8)].join('.') : d.subarray(5, 5 + d[4]).toString();
      asked.push(host + ':' + d.readUInt16BE(d.length - 2));
      c.end(Buffer.from([5, 5, 0, 1, 0, 0, 0, 0, 0, 0]));
    });
  });
  srv.asked = asked;
  return new Promise((r) => srv.listen(port, '127.0.0.1', () => r(srv)));
}

(async () => {
  const node = await rpcServer({ port: 23001, npeers: 2 });
  node.net = { subversion: '/Satoshi:29.0.0(nodesignal)/' };
  node.peers.push({ addr: BOB + ':8333', subver: '/Satoshi:29.0.0(nodesignal@23011)/', pingtime: 0.03, inbound: false },
    { addr: '127.0.0.72:8333', subver: '/Satoshi:28.1.0/Knots:20250601(nodesignal@23019)/', pingtime: 0.05, inbound: false });
  const alice = (rpc = 23001) => H.up(S.daemon('alice', { host: ALICE, peer: 23003, web: 23004, rpc, extra: ['--public-host', ALICE] }));
  const bob = () => H.up(S.daemon('bob', { host: BOB, peer: 23011, web: 23012, extra: ['--public-host', BOB] }));
  let B = await bob(), ub = await ui(B);
  const R = await H.up(S.daemon('relay', { host: RELAY, peer: 23021, web: 23022, extra: ['--public-host', RELAY, '--mailbox'] })), ur = await ui(R);
  let A = await alice(), ua = await ui(A);
  const fp = { A: (await ua.state()).daemon.fingerprint, B: (await ub.state()).daemon.fingerprint, R: (await ur.state()).daemon.fingerprint };

  await t('Bitcoin finds them: a node peer that says it runs NodeSignal is called, and shown as answering', async () => {
    const st = await until(async () => { const s = await ua.state(); return (linkOf(s, BOB) || {}).state === 'up' && s; });
    const l = linkOf(st, BOB);
    assert.strictEqual(l.fp, fp.B); assert.strictEqual(l.nick, 'bob');
    await until(async () => (linkOf(await ua.state(), '127.0.0.72') || {}).state === 'failed');
    assert(st.node.peers.filter((p) => !p.nodesignal).every((p) => !p.link), 'a peer that does not say so was called');
    assert.deepStrictEqual((await H.health(A)).nodesignalPeers, { advertising: 2, answered: 1 });
  });

  await t('...without a contact or a message on either side', async () => {
    assert.strictEqual((await H.health(A)).contacts, 0);
    assert.strictEqual((await H.health(B)).contacts, 0);
  });

  await t('a caller whose address is one of our node\'s peers is marked too, and answered', async () => {
    node.peers.push({ addr: '127.0.0.75:8333', subver: '/Satoshi:29.0.0(nodesignal@23018)/', pingtime: 0.02, inbound: true });
    ua.send({ type: 'peers.refresh' });
    const got = [];
    const c = await H.v3Client(ALICE, 23003, (m) => got.push(m), '127.0.0.75');
    c.send({ t: 'hello', proto: 3, nick: 'eve', peerPort: 23018, probe: true });
    await until(() => got.some((m) => m.t === 'hello'));
    assert.strictEqual((linkOf(await ua.state(), '127.0.0.75') || {}).fp, c.id.fp);
    assert.strictEqual((await H.health(A)).contacts, 0);
    c.close(); node.peers.pop();
  });

  await t('writing to that peer pins the key that answered, and the message arrives', async () => {
    const id = await sent(ua, BOB, 23011, 'your node is a peer of mine');
    await status(ua, id, 'delivered');
    const c = contactOf(await ua.state(), BOB);
    assert.strictEqual(c.peerFp, fp.B); assert.strictEqual(c.pinnedBy, 'found');
    const r = await ub.wait((m) => m.type === 'chat.recv' && m.msg.from === 'them');
    assert.strictEqual(r.msg.text, 'your node is a peer of mine');
  });

  await t('"autolink" follows the node: off while it does not advertise, on by hand, and off forgets', async () => {
    const quiet = await rpcServer({ port: 23002, npeers: 0 });
    quiet.peers.push(node.peers.find((p) => p.addr.startsWith(BOB)));
    const C = await H.up(S.daemon('carol', { host: '127.0.0.76', peer: 23031, web: 23032, rpc: 23002 })), uc = await ui(C);
    try {
      await sleep(1200);
      let st = await uc.state();
      assert.deepStrictEqual(st.daemon.autolink, { on: false, byDefault: true });
      assert.strictEqual(linkOf(st, BOB), null, 'called although the operator\'s own node says nothing');
      uc.send({ type: 'settings.set', key: 'autolink', value: true });
      await until(async () => (linkOf(await uc.state(), BOB) || {}).state === 'up');
      uc.send({ type: 'settings.set', key: 'autolink', value: false });
      await until(async () => { st = await uc.state(); return !linkOf(st, BOB); });
      assert.deepStrictEqual(st.daemon.autolink, { on: false, byDefault: false });
    } finally { uc.close(); await H.stop(C); quiet.close(); }
  });

  await t('the relay path: Bob is off, the message waits sealed, and the relay never learns who sent it', async () => {
    // Bob uses the relay's mailbox, and knows Alice
    ur.send({ type: 'contact.add', host: BOB, port: 23011, nick: 'bob', fp: fp.B });
    ur.send({ type: 'chat.send', host: BOB, port: 23011, text: 'you can use my relay' });
    ub.send({ type: 'contact.add', link: (await share(ur)).link });
    ub.send({ type: 'chat.send', host: RELAY, port: 23021, text: 'thanks' });
    await until(async () => { const c = contactOf(await ub.state(), RELAY); return c && c.established && c.servesMailbox; });
    ub.send({ type: 'mailbox.use', fp: fp.R });
    await until(async () => (await ub.state()).daemon.myMailboxes.some((m) => m.ok));
    ub.send({ type: 'contact.add', link: (await share(ua)).link });
    // Alice hears of it from Bob's hello
    await status(ua, await sent(ua, BOB, 23011, 'still there?'), 'delivered');
    await until(async () => contactOf(await ua.state(), BOB).hasMailbox);
    await H.stop(B); ub.close();
    const id = await sent(ua, BOB, 23011, 'for when you are back');
    const held = await status(ua, id, 'held', 12000);
    assert(held.heldAt, 'says where it waits');
    // what the relay has: a contact for Bob and for nobody else, and one sealed blob of a round size
    assert.strictEqual((await H.health(R)).contacts, 1);
    assert(!R.log.includes('alice') && !R.log.includes(fp.A.slice(0, 12)), 'the relay learned the sender: ' + R.log);
    assert.strictEqual((await ur.state()).daemon.mailboxStats.items, 1);
    // Alice goes away too, so only the relay can hand it over
    ua.close(); await H.stop(A);
    B = await bob(); ub = await ui(B);
    await until(async () => contactOf(await ub.state(), ALICE).msgs.some((m) => m.text === 'for when you are back' && m.viaMailbox), 12000);
    A = await alice(); ua = await ui(A);
    await until(async () => contactOf(await ua.state(), BOB).msgs.find((m) => m.id === id).status === 'delivered', 12000);
    await until(async () => (await ur.state()).daemon.mailboxStats.items === 0);
  });

  await t('first contact through a relay: a link with no address carries a message to someone who is offline', async () => {
    const dora = () => H.up(S.daemon('dora', { host: DORA, peer: 23041, web: 23042 }));
    let D = await dora(), ud = await ui(D);
    const fpD = (await ud.state()).daemon.fingerprint;
    assert.strictEqual((await share(ud)).link, null, 'no address and no relay: nothing to share');
    ur.send({ type: 'contact.add', host: DORA, port: 23041, nick: 'dora', fp: fpD });
    ur.send({ type: 'chat.send', host: DORA, port: 23041, text: 'use mine' });
    ud.send({ type: 'contact.add', link: (await share(ur)).link });
    ud.send({ type: 'chat.send', host: RELAY, port: 23021, text: 'thanks' });
    await until(async () => { const c = contactOf(await ud.state(), RELAY); return c && c.established && c.servesMailbox; });
    ud.send({ type: 'mailbox.use', fp: fp.R });
    await until(async () => (await ud.state()).daemon.myMailboxes.some((m) => m.ok));
    const s = await share(ud);
    assert(s.relayed && s.link.startsWith('nodesignal:mbox:' + fpD), s.link);
    const relayKnew = (await H.health(R)).contacts;
    ud.close(); await H.stop(D);
    // another key under the same fingerprint is refused before anything is stored
    ua.send({ type: 'contact.add', link: s.link.replace(/pk=[^&]+/, 'pk=' + noise.loadIdentity(noise.newIdentity()).pubRaw.toString('base64url')) });
    assert.match((await ua.wait((m) => m.type === 'error' && m.op === 'contact.add')).error, /does not match/);
    ua.send({ type: 'contact.add', link: s.link });
    const id = await sent(ua, 'mbox:' + fpD, 8788, 'we have never spoken');
    await status(ua, id, 'held', 12000);
    assert.strictEqual((await H.health(R)).contacts, relayKnew, 'the relay filed the sender');
    D = await dora(); ud = await ui(D);
    const c = await until(async () => contactOf(await ud.state(), 'mbox:' + fp.A), 12000);
    assert(c.msgs.some((m) => m.text === 'we have never spoken')); assert.strictEqual(c.stranger, true);
    // a stranger is not told that it was read: that would be a call to wherever the letter says
    await sleep(1500);
    const seen = async () => contactOf(await ua.state(), 'mbox:' + fpD).msgs.find((m) => m.id === id).status;
    assert.strictEqual(await seen(), 'held');
    const back = await sent(ud, 'mbox:' + fp.A, 8788, 'now we have');
    await status(ud, back, 'delivered', 12000);
    await until(async () => (await seen()) === 'delivered', 12000);
    ud.close(); await H.stop(D);
  });

  await t('a node behind a proxy: public peers are only ever called through it, also after a restart without the node', async () => {
    const px = await socks(23050);
    node.net = { subversion: '/Satoshi:29.0.0(nodesignal)/', networks: [{ name: 'ipv4', reachable: true, proxy: '127.0.0.1:23050' }] };
    node.peers.push({ addr: '203.0.113.77:8333', subver: '/Satoshi:29.0.0(nodesignal)/', pingtime: 0.1, inbound: false });
    // any direct connection to a public address is written down
    const seen = path.join(S.TMP, 'direct.log'), hook = path.join(S.TMP, 'net-hook.js');
    fs.writeFileSync(seen, '');
    fs.writeFileSync(hook, `const net = require('net'), fs = require('fs'), real = net.connect;
net.connect = function (o, ...a) { if (o && o.host && !/^127\\./.test(o.host)) { fs.appendFileSync(${JSON.stringify(seen)}, o.host + '\\n'); o = { host: '127.0.0.1', port: 9 }; } return real.call(this, o, ...a); };`);
    const run = (rpc) => H.up(S.daemon('hidden', { host: '127.0.0.77', peer: 23051, web: 23052, rpc, nodeArgs: ['--require', hook] }));
    let P = await run(23001), up = await ui(P);
    await until(() => px.asked.includes('203.0.113.77:8788'), 8000);
    up.send({ type: 'contact.add', host: '203.0.113.78', port: 8788 });
    await until(() => px.asked.includes('203.0.113.78:8333'), 8000);
    assert.strictEqual((await up.state()).daemon.torAll, true);
    up.close(); await H.stop(P); px.asked.length = 0;
    P = await run(23059); up = await ui(P);          // nothing answers there: the node is down
    await sent(up, '203.0.113.79', 8788, 'hello');
    await until(() => px.asked.includes('203.0.113.79:8788'), 8000);
    assert.strictEqual(fs.readFileSync(seen, 'utf8'), '', 'dialled directly');
    up.close(); await H.stop(P); px.close();
  });

  for (const u of [ua, ub, ur]) u.close();
  await S.finish(() => node.close());
})().catch(S.abort);
