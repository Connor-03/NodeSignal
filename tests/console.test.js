// console.test.js: static checks on nodesignal.html. Plain node, no deps.
//   node tests/console.test.js
'use strict';
const fs = require('fs'), path = require('path'), vm = require('vm'), assert = require('assert');
const html = fs.readFileSync(path.join(__dirname, '..', 'nodesignal.html'), 'utf8');
const script = [...html.matchAll(/<script(?![^>]*src)[^>]*>([\s\S]*?)<\/script>/g)].map((m) => m[1]).join('\n');
let failed = 0;
const t = (name, fn) => { try { fn(); console.log('  ok   ' + name); } catch (e) { failed++; console.log('  FAIL ' + name + '\n       ' + e.message); } };

t('inline script compiles', () => { new vm.Script(script); });
t('no em dashes (CLAUDE.md section 7)', () => assert(!html.includes(String.fromCharCode(0x2014))));
t('implementation colours are the locked palette', () => {
  for (const [impl, hex] of [['Bitcoin Core', '#f7931a'], ['Bitcoin Knots', '#22a95a'], ['btcd', '#4dd2ff'], ['libbitcoin', '#b48cff'], ['Bcoin', '#ff7ab8']])
    assert(new RegExp(`['"]?${impl}['"]?\\s*:\\s*'${hex}'`).test(script), impl + ' should be ' + hex);
});
t('no mining pool or mined-block UI', () => assert(!/stratum|mined block|⛏/i.test(html)));
t('no PIN entry UI (the daemon uses Noise, not PINs)', () => {
  assert(!/id="f-pin"|set PIN|shared PIN|change PIN|PIN-encrypted'/.test(html));
});
t('no daemon settings fields (URL, token)', () => assert(!/id="f-(url|token|daemon)"|\?daemon=/.test(html)));
t('composer input and send button are never disabled', () => {
  assert(!/composer-in[^>]*disabled|class="send"[^>]*disabled/.test(html));
  // no script ever disables them (other buttons, e.g. a dialog's Save, may be)
  assert(!/(composer-in['"]\)|querySelector\(['"]\.send['"]\))\.disabled\s*=\s*true/.test(script));
  assert(/function queueOrSend/.test(script) && /status:\s*'queued'/.test(script), 'offline sends must queue');
});
t('page connects to same-origin ws with no configuration', () => assert(/location\.host\s*\+\s*BASE\s*\+\s*'ws'/.test(script) && /const BASE = [^;]*location\.pathname : '\/';/.test(script)));
t('peer-supplied strings go through esc() in templates', () => {
  // every ${p.nick...}/${p.host}/${m.text}/${m.error} interpolation must be wrapped
  // (sigOf builds the radar's layout cache key, never DOM, so it is skipped;
  // a bare ternary such as ${p.nick?'':'addr'} only emits a constant.)
  const src = script.split('\n').filter((l) => !/^const sigOf=/.test(l)).join('\n');
  const raw = [...src.matchAll(/\$\{(?:p|peer|m)\.(nick|host|text|error|ua|addr)\b[^}]*\}/g)].map((m) => m[0])
    .filter((x) => !/^\$\{\w+\.\w+\s*\?\s*(`|')/.test(x));
  assert.deepStrictEqual(raw, [], 'unescaped: ' + raw.join(', '));
});
t('no inline event handlers at all: the page\'s CSP refuses them, buttons use data-do', () => {
  // onclick="f('${esc(x)}')" cannot be made safe (the browser decodes &#39;
  // before the handler is parsed), and the daemon's nonce-only CSP would
  // block it anyway.
  const bad = [...html.matchAll(/[\s"'`]on(?:click|key\w*|input|change|submit|error|load|focus|blur|pointer\w*|mouse\w*|toggle)\s*=\s*["'`\\$]/gi)].map((m) => m[0]);
  assert.deepStrictEqual(bad, [], 'use data-do: ' + bad.join(' | '));
  assert(!/javascript:/i.test(html));
  assert(!/\beval\(|new Function\(/.test(script));
});
t('every button names an action that exists, and every action is reachable', () => {
  const used = new Set([...html.matchAll(/data-(?:do|enter)="([A-Za-z]+)"/g)].map((m) => m[1]));
  const at = script.indexOf('const ACT = {'), table = script.slice(at, script.indexOf('\n};', at));
  const has = new Set([...table.matchAll(/(?:^\s*|[{,]\s*)([A-Za-z]+)(?=\s*:\s*(?:\(|[a-zA-Z]+\s*(?:,|$))|\s*,|\s*$)/gm)].map((m) => m[1]));
  for (const u of used) assert(has.has(u), `data-do="${u}" has no entry in ACT`);
  assert(used.size > 30, 'found the buttons');
});
t('v1.3 features are wired: history passphrase, key review, retry, advertised peers', () => {
  for (const op of ['vault.set', 'vault.unlock', 'vault.lock', 'vault.change', 'contact.acceptKey', 'contact.dismissKey', 'chat.retry', 'chat.cancel'])
    assert(script.includes(`'${op}'`), op + ' not sent anywhere');
  assert(/pendingFp/.test(script) && /\.ns\b/.test(script) && /status === 'pending'/.test(script));
  // accepting a key must echo the exact fingerprint the operator was shown
  assert(/type:'contact\.acceptKey',host:p\.host,fp:p\.pendingFp\.got/.test(script));
});
t('every message to the daemon carries the per-launch action token', () => {
  assert(/meta\[name="\$\{n\}"\]/.test(script) && /metaOf\('ns-action-token'\)/.test(script));
  assert(/state\.ws\.send\(JSON\.stringify\(Object\.assign\(\{\s*token:\s*NS_TOKEN\s*\},\s*o\)\)\)/.test(script), 'send() must attach the token');
  // the only raw socket write is inside send()
  assert.strictEqual((script.match(/state\.ws\.send\(/g) || []).length, 1);
  // a page left open across a daemon restart reloads instead of flushing the outbox with a stale token
  const reload = script.search(/reloadForNewDaemon\(\);\s*break;/);
  assert(reload > 0 && reload < script.indexOf('flushOutbox();'));
});
t('mobile: single-pane thread and no legend overlay', () => {
  assert(/\.has-thread \.thread\s*\{[^}]*display:\s*flex/.test(html));
  assert(/\.legend\s*\{\s*display:\s*none\s*!important\s*\}/.test(html));
});

console.log(failed ? `\n${failed} failed` : '\nall passed');
process.exit(failed ? 1 : 0);
