# CLAUDE.md: NodeSignal project guide

Read this whole file before changing anything. It records the maintainer's
vision, the decisions already made, and the known gaps. Where this file and
the code disagree, this file states the intent; fix the code.

## 0. Locked decisions, quick list

Settled deliberately. Preserve them in every change. If a task seems to
require breaking one, stop and ask.

1. Implementation colours: Core `#f7931a` (orange), Knots `#22a95a` (deep
   green), btcd `#4dd2ff` (cyan), libbitcoin `#b48cff` (violet), Bcoin
   `#ff7ab8` (pink). Online state is shown by line style and the blinking
   dot, never by recolouring a node.
2. Demo nodes show one of each implementation; btcd, libbitcoin and Bcoin
   are capped at one each. (Demo build only, currently retired.)
3. Protocol chatter from live nodes never triggers unread badges, the title
   count, or notifications.
4. The composer is always enabled. With the daemon disconnected a message is
   held and labelled "queued", then sent on reconnect. Never call an
   in-flight message "queued".
5. No "mined block" indicator and no mining pool option.
6. The daemon settings panel is invisible: no URL, token or connection
   fields. The page auto-connects to same-origin `/ws` and keeps retrying.
7. Fake AI demo replies only from chatty demo peers, never from a node the
   operator added. (Demo build only.)
8. P2P identification on port 8333 fires automatically when a contact is
   added. The "identify" button is a manual re-run.
9. The constellation radar's behaviour (layout, rings, pan/zoom, click to
   chat) is frozen. Visual work around it must not change its code. One
   change was decided by the maintainer (Oct 2026): the map draws at most
   40 nodes (`RADAR_MAX`), the ones with the most messages exchanged, then
   contacts, then peers advertising NodeSignal, then the lowest latency; the
   open chat always stays drawn, and the HUD says "N of M peers on the map".
   The drawing (`renderRadar`, `radarDefs`, the radar CSS) was redesigned at
   the maintainer's request (Oct 2026): latency bands, label plates, fading
   tethers, contact and NodeSignal halos, a lit core with the chain height,
   hover focus. It paints inside the boxes `computeLayout` reserves and moves
   nothing; label text may grow only while it still fits those boxes (the
   page's labels use at most about 94% of the plate width at 40 peers).
   Two label changes were decided by the maintainer (Oct 2026): a ping under
   1 ms reads `<1ms`, and a peer that cannot be messaged says so in its
   sub-label instead of its implementation (`reachOf`: `via Tor` for an
   inbound onion peer, which shows as 127.0.0.1; `this machine` for another
   loopback address; `via I2P`; `local network` for a private address, which
   stays messageable). Its tooltip and conversation explain why, and it gets
   no "add as contact". Click still opens its conversation.
10. The web console is this machine's only (decided Oct 2026): it binds
   127.0.0.1 and nothing else (`--bind` applies to the peer port only),
   accepts Host `localhost:<web-port>` / `127.0.0.1:<web-port>` only
   (DNS rebinding; it does NOT stop a client that writes the Host header
   itself, so port 8789 must never be on an onion or behind a proxy, and no
   installer text may suggest it), refuses any other Origin, and every
   state-changing WebSocket op needs the per-launch `ACTION_TOKEN` that the daemon writes
   into the page it serves (`<meta name="ns-action-token">`). Only `hello`
   and `ping` are exempt. Never add a remote web bind; remote access is an
   SSH tunnel with the same port. `tests/websecurity.test.js` guards this.
11. NodeSignal never runs as root and never reads the node's cookie
   (decided Oct 2026). Linux: setup (`cli.js setup`, run by the .deb
   postinst and `install-node.sh`) creates the `nodesignal` system user;
   the unit says `User=nodesignal`, `StateDirectory=nodesignal`
   (`/var/lib/nodesignal`), `ProtectHome=yes`. RPC: setup generates a
   random password for user `nodesignal`, keeps it in NodeSignal's 0600
   config (`rpc-user`/`rpc-pass`, plus `rpc-url` because the daemon cannot
   read bitcoin.conf), and writes a marked block to bitcoin.conf:
   `rpcauth=nodesignal:<salt>$<hmac>`, `rpcwhitelist=nodesignal:` with
   exactly the methods the daemon calls (below), and `rpcwhitelistdefault=0`
   only when the conf has no whitelist settings of its own (otherwise the
   first whitelist line locks every other RPC user out). Setup tells the
   operator to restart bitcoind, as advertise does, and never restarts it.
   Purge removes the block; it never deletes identity or history. Windows
   has no dedicated account: the daemon runs as the signed-in user, the
   same rpcauth block is written, and both Windows installers refuse an
   administrator window. `nodesignal rpc-access show|add|remove` manages
   the block by hand.
   The RPC methods the daemon calls, from `grep "rpcCall('" nodesignald.js`
   (`tests/setup-core.test.js` fails if this drifts from `RPC_METHODS`):
   `getblockchaininfo`, `getnetworkinfo`, `getpeerinfo`. setup-core's own
   install-time check uses `getblockchaininfo` and `getnetworkinfo`.

There is no Bitcoin node in cloud sessions. Never run against live RPC;
mock `getnetworkinfo`, `getblockchaininfo`, `getpeerinfo` and the 8333
`version` reply instead. Use documentation address ranges (192.0.2.0/24,
198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32) in any fixture or screenshot.

---

## 1. The vision

NodeSignal is encrypted chat between Bitcoin node operators, built as a
companion daemon that runs beside Bitcoin Core or Bitcoin Knots.

The founding insight, and the thing every design choice protects:

**The Bitcoin P2P protocol cannot carry chat.** It has no message type for
arbitrary data, and nodes disconnect peers that send unknown messages.
Stuffing chat into Bitcoin messages would harm the network. So NodeSignal
splits the job honestly:

| Layer | Where it comes from |
|---|---|
| Discovery | `getpeerinfo` over RPC. The map IS the node's real peer list. |
| Identity | A real `version`/`verack` handshake on the peer's port 8333. Read-only. |
| Transport | A separate encrypted daemon-to-daemon channel on TCP 8788. |

The goal is software that "just works" beside a node, the way mempool or
Electrum do: install it, open a browser, see your node's peers, click one,
message its operator. It should be genuinely useful, not a toy, while being
openly honest about its limits.

The maintainer is presenting it to a Bitcoin audience. That audience
respects a project that names its own weaknesses far more than one that
claims security it has not earned. Keep that tone everywhere: in the UI, the
docs, and commit messages.

---

## 2. Non-negotiable principles

1. **Never touch the Bitcoin P2P protocol for messaging.** The only P2P
   traffic is the read-only identify handshake on 8333.
   NodeSignal is a second layer: Bitcoin's peer list and user agents say who
   is there, NodeSignal's own connections carry the messages.
2. **RPC is read-only and minimal.** Exactly three methods:
   `getpeerinfo`, `getnetworkinfo`, `getblockchaininfo`. Never add wallet
   calls. Pruned nodes must keep working, so never add a call that needs
   block history.
3. **Zero dependencies.** Node.js standard library only. `nodeps.js`
   replaced express and ws specifically to remove 66 npm packages from a
   machine running a Bitcoin node. Do not add a dependency without a strong,
   stated reason.
4. **Identity data is derived, never invented.** Implementation, version,
   height, services, and declared BIPs come from what a node actually
   reported. The one exception, `--impersonate`, must stay flagged
   `simulated: true` in the protocol.
5. **Fail honestly.** Undeliverable messages say why. Unknown data shows as
   unknown or N/A. Nothing silently disappears.
6. **Never put secrets on a command line.** Credentials live in
   NodeSignal's own config (`/etc/nodesignal/config.json` 0600 owned by
   `nodesignal`, `%LOCALAPPDATA%\NodeSignal\config.json` or
   `nodesignal-config.json` locked to the user). The node's cookie file is
   never read; bitcoin.conf only ever gets the rpcauth hash.
7. **No personal data in the repo.** No real IPs, hostnames, or usernames
   in code, placeholders, or docs. This repo is public.

---

## 3. Architecture

```
Bitcoin node --RPC (3 read methods)--> nodesignald.js
                                         |-- :8789  web UI + WebSocket /ws + GET /health
                                         |-- :8788  Noise-encrypted daemon <-> daemon messaging
                                         `-- :8333  outbound only, identify peers
```

The daemon serves its own web interface on 127.0.0.1 only. The browser
connects back to `/ws` on the same origin it loaded from (`location.host`),
which must be `localhost:<port>` or `127.0.0.1:<port>`: other hostnames,
IPs, .onion names and reverse proxies are refused on purpose (decision 10).
From another computer: `ssh -L 8789:127.0.0.1:8789 <node>`.

### Files

| File | Role |
|---|---|
| `nodesignald.js` | The daemon. RPC discovery, identify, messaging, web server. |
| `noise.js` | Noise_XX_25519_ChaChaPoly_SHA256 (v3, standard, test-vector checked). The v1.2 handshake was removed in 1.5. |
| `store.js` | History at rest: scrypt passphrase vault + X25519 sealed boxes per message. |
| `portmap.js` | Opt-in UPnP IGD / NAT-PMP port mapping. |
| `torcontrol.js` | (1.4) Tor control client: SAFECOOKIE/COOKIE/password auth and ADD_ONION, so the daemon makes its own onion service. |
| `social.js` | (1.4) Ed25519 signing key, signed posts, rooms, room members and messages, canonical JSON, the bounded store kept in `social.json`. |
| `mailbox.js` | (1.4) Sealed store-and-forward: X25519 + ChaCha20-Poly1305 blobs with the sender authenticated by static DH, and the bounded mailbox store (`mailbox.json`). |
| `backup.js` | (1.4) Passphrase-sealed identity backups (scrypt + ChaCha20-Poly1305), and building and merging their payload (shared by daemon and CLI). |
| `qr.js` | (1.4) QR encoder (checked against python-qrcode and ZXing) and SVG output, for contact links. |
| `updater.js` + `release-keys.json` | (1.4) Update check against GitHub Releases, signed release manifests (Ed25519), verified downloads. `release-keys.json` lists the keys a copy trusts; `tools/release-key.js` and `tools/release-manifest.js` make and sign them. |
| `nodeps.js` | Static file server + RFC 6455 WebSocket server, stdlib only. |
| `nodesignal.html` | **Operator console.** Real data only. Goes on a node. Redesigned in 1.5 (section 4). One inline `<script>` that the daemon lets in with a nonce per response, so no inline handlers: a control says `data-do="name"` and the function is `ACT.name` (`tests/console.test.js` checks that every name exists). Self-contained: its fonts are embedded (licences in `LICENSE-fonts.txt`, shipped via `files.json`), and the daemon serves it with a Content-Security-Policy that allows no other server, so never add a CDN, web font or external script. |
| `nodesignal-demo.html` | **Retired.** Removed from the tree in `2d479c6`; the maintainer considers it obsolete. Do not restore it. The demo-only rules below apply only if it ever returns. |
| `packaging/` | One-download installers. `files.json` is THE list of program files (update it when adding a module). `build-sea.js` + `windows/sea-main.js` build `NodeSignal-Setup-windows-x64.exe` (Node SEA; `windows/win-resources.js` and `windows/make-icon.js` give it its version resource and icon at build time); `deb/` builds `nodesignal-linux-{amd64,arm64}.deb` with the official Node binary. Both require a Bitcoin node. |
| `setup-core.js` + `cli.js` | Shared node detection / RPC check / config / uacomment and rpcauth editing, and the `nodesignal` command (status, advertise, port-mapping, rpc-access, setup). |
| `.github/workflows/` | `ci.yml` (all tests, deb install under systemd, Windows exe selftest) and `release.yml` (tag `v*` -> release assets with stable names + SHA256SUMS.txt). |
| `install.js` + `install-windows.bat`, `install-node.sh` | From-source installers; also require a node. |
| `start-node.bat` | Manual Windows launcher for a from-source copy. |
| `AGENTS.md`, `docs/AGENT-SETUP.md` | (1.4) For an AI agent the operator asks to check and install NodeSignal: how to verify it, and a list of what NodeSignal does on purpose (so it is not reported as hidden behaviour). Keep that list in step with the code; `nodesignal agent-brief` and the Windows installer point at it, and both warn first that the agent can read NodeSignal's secrets. |
| `CHANGELOG.md`, `RELEASING.md` | Release notes per version (the release workflow publishes the `## <version>` section) and the maintainer's release checklist. `release.yml` run by hand is a dry run by default. |
| `tools/screenshots/` | Publishable screenshots of the console from a fake daemon (`fixture-ws.js`). Optional Playwright. |
| `tests/` | `run-all.js` runs every `*.test.js` with plain node, each in its own process group with a time limit (`NS_SUITE_TIMEOUT_MS`, default 5 minutes; harness suites print the test they were stuck in); `console.e2e.js` and `console-hostile.e2e.js` (optional Playwright; the second renders every view with hostile strings in every peer-chosen field, from `tools/screenshots/fixture-ws.js?mode=hostile`, so add new peer-supplied fields to that fixture); `mock-node.js` (mock RPC that applies rpcauth/rpcwhitelist from a bitcoin.conf like bitcoind, and a :8333 identify listener); `harness.js` (shared helpers: spawned daemons, a raw WebSocket client, raw Noise peers). |

### Two interfaces, deliberately separate

- `nodesignal.html` performs **no browser cryptography**. This is load-bearing:
  the Web Crypto API (`crypto.subtle`) only exists in a secure context.
  `http://<ip>:8789` is not one, and an earlier build died on load there
  because of it. Keep all crypto in the daemon.
- `nodesignal-demo.html` uses `crypto.subtle` for its fake peers, so it only
  works from `file://` or `localhost`. It must never be installed on a node.
  `install-node.sh` refuses it and deletes stale copies.

### Daemon options worth knowing

`--config <file>` (flags override the file), `--nick`, `--web-port`,
`--peer-port`, `--web-token`, `--bind` (peer port only), `--no-rpc`,
`--rpc-url`, `--rpc-user`, `--rpc-pass` (normally in the config, never on a
command line), `--rpc-conf`, `--tor-proxy`, `--tor-all`,
`--impersonate`, `--impersonate-height`, `--max-conns`, `--rl-burst`,
`--rl-refill-ms`, `--port-mapping` (opt-in), `--checkin-ms` (default 180000,
0 disables), `--retry-scale` (tests only). 1.4: `--onion auto|off|external`
(default auto), `--onion-address` (with external), `--tor-control`
(host:port or a socket path), `--tor-control-pass` (config only),
`--public-host`, `--no-update-check` (config `"update-check": false`),
`--update-repo`, `--mailbox` and `--discoverable` (defaults; the console's
settings in state.json win). Tests pass `--onion off --no-update-check`.
`--handshake-ms` is for tests.

Peer protocol (v3): length-prefixed frames, Noise XX handshake (msg1 32
bytes), then JSON frames `hello`, `msg` {id, ts, text}, `ack` {id},
`ping`/`pong`. 1.4 adds to `hello`:
`caps` (`social1`, `rooms1`, `mbox1`, `who1`), `sk` (Ed25519 signing key),
`onion`, `mbox` (offers a mailbox), `mbx` (its own mailboxes), `disc`
(introductions on). 1.5 dropped `pub` and cut `node` to ua, impl, version,
declared, height, network and pruned: never put an address of the node, its
peer count or its pruning height in a hello. New frames, sent only to peers whose
caps list them (older daemons ignore unknown frames): `feed-req`/`posts`,
`room-req`/`room-state`/`room-items`/`room-err`, `who-req`/`who`,
`mb-reg`/`mb-reg-ok`/`mb-reg-err`, `mb-put`/`mb-put-ok`/`mb-put-err`,
`mb-get`/`mb-items`/`mb-ack`. Once both hellos are exchanged, `afterHello`
syncs whatever both sides support; the console's refresh (`sync.now`) runs
it again on demand. Rules from the pre-release review (keep them):
- `sk` counts only with `skp`, an Ed25519 signature by `sk` over the bytes
  `NodeSignal signing key of <sender's own 32-hex Noise fp> v1`, checked
  against the link's key; who entries and a sealed mail's return address
  carry `skp` too.
- A peer never chooses its contact key. A link from 127.0.0.1 (Tor) is
  filed as `tor:<fp>`; mail from a new key as `mbox:<fp>`; a record made
  from someone else's word (a room member, a mailbox, an introduction) as
  `peer:<fp>`, with the named address kept as `c.addr`, a dial target where
  the pinned key must answer. All use the full 32-hex fingerprint. `onion`
  is kept as `c.onion` and dialled through Tor. Only
  the operator's own actions (contact.add, a room link, an accepted
  introduction) file a contact under an address. Never pin a key onto an
  existing record, never identify (:8333) a host a peer merely claimed.
- Peer-keyed maps (`state.contacts`, introductions) are null-prototype,
  and `__proto__`, `constructor` and `prototype` are refused as hosts.
- 1.4 extras (who answers, auto-follow, passing on others' posts,
  check-ins, mb-reg) need a contact the operator added or wrote to, with a
  two-way exchange; one unsolicited msg from a stranger earns none of it.
  `who` is accepted only as the answer to our who-req on that link.
- Per link: at most 200 posts looked at, one feed-req, room-req (per room),
  mb-get and who-req answered at a time, and the link is dropped with over
  1 MB waiting to be sent. Batches are cut at 60 KB (Noise frames hold
  65519 bytes); `who` and `mb-items` carry `more: true` on all but the last
  frame, and `room-state` may hold only some members, the rest following
  as `room-items`.

1.5, the path from Bitcoin to a delivered message (`tests/overlay.test.js`
runs all of it):
- **Auto-link** (`found`, `foundTick`, `callFound`): a peer in getpeerinfo
  whose user agent carries `nodesignal`, `nodesignal@<port>`,
  `nodesignal@<onion id>` or `nodesignal@<onion id>-<port>` is called with a
  hello marked `probe: true`. No message, no contact on either side; the
  answer (key, nick, offers a relay) is kept in memory and shown. A key counts
  as found at an address only when it answered OUR call there (`f.own`): a
  user agent can name anybody's onion. Setting
  `autolink`, default: on while our own node advertises. The first message to
  such a peer pins the key that answered (`pinnedBy: 'found'`).
- **uacomment**: never write a `:` there. bitcoind refuses to START on
  anything but letters, digits, spaces and `.,;-_?@`.
- **Relays** (called mailbox in code and config, relay in the console): cap
  `mbox2` means "takes deposits without a sender". `depositAt` connects with a
  key used once and sends `mb-put` as its first frame, no hello. The sealed
  JSON is padded to 1, 2, 4... KB. Relays of 1.4 (no `v: 2` in their `mbx`
  entry) still get the named way; never fall back from private to named.
- **Contact links** may carry `pk` (the raw public key, which must match `fp`)
  and the relay as `rh`, `rp`, `rf`, `rv`. Without an address the host is
  `mbox:<fp>`.
- **Strangers** (`c.inbound`, shown as `stranger`): `chosen(c)` = the operator
  added or wrote to it; `trusted(c)` = that plus a two-way exchange. A
  stranger is never called, gets no receipt for a letter, and all of them
  together keep `STRANGER_BYTES` of text.
- **The node's proxy**: `noteNodeProxy` keeps it in `state.nodeProxy`, and
  `useProxy(host, claimed)` decides for every dial. New outbound connections
  must go through it. `state.nodeProxy` is a string, `false` (the node said it
  has none) or absent (it never answered): while absent, `dial` refuses
  public addresses (`proxyUnknown`).
- **Whose key** (`contactFor`, `contactByKey`): a known key is that contact,
  the operator's own record first, whatever is filed at the address.
- **Long answers** go through `link.queue`, never a loop of `link.send`: past
  `LINK_MAX_BUFFER` the link is dropped.
- **Console sessions**: with a web token set, `/s/<22 characters>/` plus the
  cookie limited to that path. `/` and `/ws` work with no token set, or with
  `Authorization: Bearer`.
- **Saving**: `save()` is a throttle, `saveSoon` writes and fsyncs without
  blocking, `saveNow` is for stopping. Never go back to a debounce.
- Rules for new code: check a fingerprint with `isFp()`, not `FP_RE.test()`
  (an array passes the regex); send the console a contact without `msgs`
  unless it asked for full state; end work in progress in `dropContact`.
Either side of a link may
send `msg`; the dialling side hangs up when idle. Outgoing message status:
`sending` -> `delivered`, or `pending` (retrying, with `error` and
`nextTry`) -> `failed` (gave up or cancelled). The console adds its own
`queued` for messages typed while the daemon is unreachable.

State (contacts, history, private identity key) lives in
`~/.nodesignal/state.json`. Upgrades must never touch it.

---

## 4. UI decisions to preserve

These were each decided explicitly. Do not regress them.

**Map ("peer constellation")**
- Peers placed by latency on rings at **even radial spacing**, ring steps
  `[10, 25, 50, 100, 200, 350, 550, 800, 1200]` ms, log-interpolated within
  each band. An earlier near-log curve crushed high-latency peers together
  at the edge; do not reintroduce it.
- Colour = implementation. Final palette: Core orange, Knots deep green
  `#22a95a`, btcd cyan, libbitcoin violet, Bcoin pink.
- Collision-relaxation layout. Verified at 40 peers with zero label
  overlaps and nothing out of frame. Beyond 40, only the top 40 by messages
  exchanged are drawn (decision 9); everyone stays in the counts and legend.
- Drag to pan, wheel and pinch to zoom anchored on the cursor, double-click
  to zoom, refit button. Once the user moves the view, stop auto-refitting.
- **Click any node to open its chat.** Pointer capture is taken only after a
  4px drag threshold. Capturing on `pointerdown` retargets the click and
  breaks this; that bug happened once already.
- Each node carries an invisible hit disc of radius `nodeR + 12`, so the
  click area scales with the circle at every zoom and peer count.

**Console design (1.5)**
- Two layers, one colour each, on every page: Bitcoin is orange, NodeSignal is
  green, neutral greys for the rest. Do not use either colour for anything
  else, except the implementation colours on the map. IBM Plex Sans and Mono,
  embedded. Sentence case, plain words, no slogans, no emoji or glyph icons
  (one inline SVG set).
- A rail with Network, Messages, Feed, Rooms, Status and Share (a tab bar on
  phones). The peer list beside the map holds what the map cannot say. Status
  has three columns: Bitcoin, NodeSignal, This machine.
- Contrast AA, visible focus, dialogs trap focus, `prefers-reduced-motion`
  respected. Nothing scrolls sideways at 390 px.
- Repaint only what changed (`paint`), so typing, focus and scroll survive.

**Connection state**
- **Dashed line:** a node peer, or a contact who has never replied.
- **Solid green line:** `established`, meaning a confirmed two-way NodeSignal
  exchange (their daemon acked our message, or sent us one). An inbound
  `hello` alone does NOT count. Established persists after they go offline.
- **Blinking green dot:** `online`, meaning established AND seen within the
  last 5 minutes. Only on peers you could message right now.
- Messages and peer info stay in the Messages tab after a peer drops off
  `getpeerinfo`. History is never tied to the live peer list.

**Notifications**
- Slide-in cards per incoming message, colour-striped, click to open, dismiss,
  auto-fade at 9s, capped at 4. HTML-escaped. Locked messages never leak text.
- Unread badge with count and a pop animation; page title shows `(N) NodeSignal`.
- No notification while the user is already reading that conversation.
- Protocol chatter from live nodes must never raise unread badges.

**Demo build only**
- Starts with a colourful demo constellation, one of each implementation
  (rare ones capped at one each).
- Canned AI replies come only from the built-in demo peers and dev-tool
  spawns, never from a node the user added by hand.

**Removed on purpose, do not bring back**
- The "mined block" indicator (logically impossible).
- The mining pool connection option.
- The visible daemon settings panel. The console auto-connects with no setup.
- The `?daemon=` URL parameter workflow.
- A separate probe tool. `/health` replaces it.

---

## 5. Security model

The repo contains `SECURITY-CRITIQUE.md`, an adversarial self-audit with a
status table. Keep it current whenever security changes.

**Done**
- Noise-XX handshake replaced the shared PIN: mutual authentication, forward
  secrecy, persistent X25519 identity per daemon. Since v1.3 it is the
  standard Noise_XX_25519_ChaChaPoly_SHA256, checked against the cacophony and
  snow vectors (`tests/noise.test.js`). v1.2 peers are no longer answered.
- TOFU key pinning. A changed key is REJECTED with a red banner and held as
  `pendingFp` until the operator accepts it (echoing the exact fingerprint)
  or keeps the old one.
- History at rest (v1.3): optional passphrase; text sealed on arrival, the
  daemon receives while locked. The PIN code is gone.
- Every peer-supplied field is validated and capped; claimed node info never
  overwrites what we measured over :8333.
- No persisted state before a completed handshake (closes the disk-exhaustion
  DoS that could take bitcoind down with it). Since the v1.3 self-review,
  authenticated strangers are capped too: 256 inbound-only contacts, 50
  messages each, 200 messages per connection.
- A `state.json` that exists but cannot be read or parsed stops the daemon;
  it is never replaced by a fresh identity. Only a missing file means a new
  install.
- Rate limiting per source block (/32 IPv4, /64 IPv6), which defeats IPv6
  address spraying. Connection cap.
- Auto-binds the peer port to the Tailscale interface when present (plus
  127.0.0.1, where a Tor hidden service forwards); otherwise it listens on
  every interface (`"bind": "127.0.0.1"` keeps it to Tor). The web UI is
  always 127.0.0.1.
- Tor: SOCKS5 for outbound `.onion` (DNS cannot resolve them), hidden service
  for inbound. Both halves are required.
- Zero dependencies.
- Web login token: Linux setup creates one (`nodesignal web-token`;
  `off` stores an empty token that upgrades keep), optional on Windows.
  Session path plus HttpOnly SameSite=Strict cookie (v1.5), for the page and
  the `/ws` upgrade. Never put the token in a query string.
- Least RPC privilege (v1.3): own rpcauth user with an `rpcwhitelist` of the
  three methods, no cookie, dedicated `nodesignal` system user on Linux.
- Reachability (v1.4): NodeSignal's own onion service through Tor's control
  port (setup adds `nodesignal` to debian-tor only when Tor is installed);
  peers from 127.0.0.1 are matched by key, never by address.
- Updates (v1.4): installs only a release manifest signed by a key in
  `release-keys.json`; on Linux the root unit `nodesignal-update.path` runs
  `nodesignal update-apply`, which re-checks signature, version (strictly
  newer), size, SHA-256 and package name on root-only copies. The daemon
  never gets root. `SECURITY-CRITIQUE.md` section 9 lists every 1.4 surface.
- Web front door (v1.3): loopback-only bind, Host and Origin checks,
  per-launch action token on every state-changing op, `no-store` and
  frame-blocking headers on the console page. A console socket error can
  no longer crash the daemon. The web server hands out the console page,
  `/health` and the login routes only: no static files from the program
  folder, where a from-source install keeps `nodesignal-config.json`.

- Pre-release review (v1.4): four reviewers (AI agents told to attack one
  area each: peer protocol, console, root-run install and update paths,
  crypto and parsers) found a stored XSS, root escalations through links in
  folders other accounts own, peers choosing their own contact key or
  pinning keys for others, prototype pollution, a Tor control impostor and
  floods; all fixed with tests. A fifth agent then followed
  `docs/AGENT-SETUP.md` as an operator's agent would and found eight smaller
  problems, also fixed. `SECURITY-CRITIQUE.md` section 10 lists all 33 and
  what is still open. This is not the outside review below: the reviewers
  were agents run by the project.
- Second review (v1.5): three AI reviewers over the whole code and a fourth
  over the new code, 54 findings, all fixed (`tests/regress15.test.js` holds a
  test for nearly every daemon finding). `SECURITY-CRITIQUE.md` section 11 lists them and what is open.
- Never create keys with `crypto.generateKeyPairSync` (decided Oct 2026):
  on Node 18, exporting a key it made can deadlock the process (found when
  CI hung). Import random bytes as PKCS8 instead (`freshX25519` in
  `noise.js`); `tests/noise.test.js` checks every runtime module.

**Still open, in honest terms**
- Without a passphrase, messages are stored in the clear in `state.json`;
  with one, metadata and the identity key are still readable by the daemon's
  user.
- No outside review of the daemon yet (vectors only prove `noise.js`).
- Opt-in features that cost privacy: `uacomment=nodesignal` advertising and
  router port mapping. Keep both off by default.
- Running NodeSignal links a social identity to a node IP. Inherent to the
  design; Tor is the mitigation.
- Metadata (who, when, how often) is not hidden.
- Every peer claim about its node is self-declared.

---

## 6. Open work, in priority order

### Fix first: places where the code contradicts the vision

1. **[DONE in the console, Oct 2026]** **Remove the PIN UI.** The daemon ignores PINs between current daemons,
   but the console still shows a "shared PIN" field in the add-contact
   dialog, a "set PIN" button, a "PIN-encrypted" pill, and locked messages
   reading "set the shared PIN to read it". This misdescribes the encryption.
   Replace with the real state: end-to-end Noise encryption, the peer's
   pinned fingerprint, and the mismatch banner. Same in `nodesignal-demo.html`
   for real (non-demo) contacts. Fake demo peers may keep their demo PIN.
2. **[DONE, Oct 2026]** **Composer must queue, not drop.** Decided: the composer is always
   enabled, and when the daemon is disconnected the message is held and
   labeled honestly as "queued", then sent on reconnect. Currently
   `sendMsg()` toasts "daemon not connected" and discards it.
3. **[DONE, Oct 2026]** **Add a real test suite.** v1.3 adds `noise.test.js` (vectors),
   `store.test.js`, `daemon.test.js` (real daemons: delivery, reply over the
   peer's link, retry, dedupe, v1.2 interop, key change, vault, hostile
   input) and `portmap.test.js`. Earlier: `tests/console.test.js` (static
   checks, plain node), `tests/console.e2e.js` (two daemons + mock node,
   optional Playwright, skips without it) and `tests/mock-node.js` (mock
   RPC and :8333). Still to add, in the same `tests/` folder runnable with plain `node` (no test framework, keep zero
   deps) covering at least (all now done; `tests/harness.js` holds the
   helpers the newer suites share, and each suite has its own port range):
   - [DONE, `noise.test.js`] Noise handshake: mutual auth, matching keys, tamper rejection
   - [DONE, `daemon.test.js`] two-daemon delivery and reply
   - [DONE, `daemon.test.js`] TOFU: a reinstalled peer with a new key is rejected
   - [DONE, `dos.test.js`] DoS: a flood of handshake-less connections persists zero contacts
     (state.json untouched, `/health` answering), plus `--max-conns` and the
     per-source rate limit
   - [DONE, `established.test.js`] `established` only after a real reply; history survives peer loss
     (an inbound hello alone, or a hello exchange, establishes nobody; history
     survives leaving getpeerinfo and a restart)
   - [DONE, `tor.test.js`] Tor: delivery to a `.onion` through a mock SOCKS5 proxy
     (domain-name CONNECT, reply over the same circuit, no DNS lookup of the
     onion; found and fixed a split-reply bug)
   - [DONE, `websocket.test.js`] WebSocket server against framing sizes 5 KB and 200 KB, UTF-8, ping
     (found and fixed: unmasked frames accepted, fragmented messages unbounded,
     no close frame sent)
   - [DONE, `static.test.js`] static server rejects path traversal and dotfiles
     (POSIX and Windows path rules; found and fixed: the daemon served any file
     in its program folder, including `nodesignal-config.json`)
   - [DONE, `layout.test.js`] layout: 40 peers, zero overlaps, nothing out of frame
     (runs the page's own layout code in a vm, seeded; holds for realistic
     latency spreads. Known limit, not fixed because the radar is frozen: 40
     peers crowded into one narrow band, such as all within 5 ms or all
     unmeasured, can still overlap)

### Then

4. **[DONE v1.3, passphrase-to-read]** Encrypt state at rest.
5. **[DONE v1.3]** Retire the legacy v1 PIN code path.
6. **[DONE v1.3]** Reinstall flow for TOFU ("accept new key" with both
   fingerprints shown).
6b. **[DONE v1.5]** `noise.legacy` and the v2 dial/answer branches are gone.
6c. **Outside review** of `nodesignald.js` + `noise.js` before calling it
   reviewed anywhere.
7. **[DONE v1.3, stronger than planned]** The installers now write
   `rpcwhitelist=nodesignal:getblockchaininfo,getnetworkinfo,getpeerinfo`
   themselves, for NodeSignal's own rpcauth user.

### Direction decided with the maintainer (Oct 2026)

- **Installers:** bundled Node. Windows gets a single `.exe` (Node single
  executable application, no separate Node install) that registers a
  background service; Ubuntu gets a `.deb` with a systemd unit. Both find
  `bitcoin.conf`, add NodeSignal's own rpcauth login to it, and start with no
  questions in the common case (one bitcoind restart needed, which they ask
  the operator to do). Built by GitHub Actions and attached to GitHub Releases; the site's
  download buttons point at `releases/latest/download/<asset>`.
- **Encryption, all wanted:** encrypt history and the identity key at rest;
  retire the v1 PIN path; a deliberate "accept new key" flow showing both
  fingerprints; check `noise.js` against Noise spec test vectors and get an
  outside review before presenting it as reviewed.
- **Making it actually work** (v1.3 builds all four: reply over the peer's
  own connection so only one side needs to be reachable, daemon retry queue
  with check-ins, `uacomment=nodesignal` advertising, opt-in UPnP/NAT-PMP).
  The original blockers: reaching operators
  behind NAT (8788 unreachable without Tailscale or Tor); finding which peers
  run NodeSignal at all; offline delivery (hold and retry instead of failing);
  setup friction (RPC credentials, ports, launch steps).

### 1.4 (decided with the maintainer, Oct 2026: "do all")

Toward a node-run social network, all built: NodeSignal's own onion (no
port forwarding), the onion in the user agent (since 1.5 as
`uacomment=nodesignal@<onion>`; 1.4.0's `:` keeps bitcoind from starting), mailboxes,
contact links with QR codes, signed posts (two hops), topic rooms,
same-onion proof, introductions, identity backup, signed in-app updates.
Still open:
- **The release signing key.** `release-keys.json` ships empty, so copies
  only announce updates until the maintainer runs `tools/release-key.js new`
  (RELEASING.md step 0). It must be in the release that should be updatable
  from.
- Several Tor peers still share one map dot (127.0.0.1); they are separate
  contacts (`tor:<fp>`).
- From the pre-release review, still open: a room member's claimed address
  is dialled outside Tor unless it is an onion, `--tor-all` is on, the node is
  behind a proxy or NodeSignal has its own onion (up to 256 such records); a trusted introducer can pair any address with any
  key, and "add" pins it; one key can have a `tor:` conversation and one
  under an address until the operator adds it by link; records written by
  earlier 1.4 builds are not migrated (1.4 was unreleased).

### 1.5 (Dec 2026: "go through all of it and make it better")

The maintainer asked for a full pass: security, formatting, layout and theme,
and proof that NodeSignal works as a second layer above Bitcoin. Built: the
new console, auto-link, private relay deposits, relay links, the second
security review. What is open is in `SECURITY-CRITIQUE.md` section 11.

### Open questions for the maintainer (from the v1.3 installer work)

- **Decided:** `.deb` Maintainer is `Connor-03 <143026739+Connor-03@users.noreply.github.com>`
  (GitHub's noreply form; filled in at the maintainer's request) and Homepage
  is https://github.com/Connor-03/NodeSignal.
- **Decided (Oct 2026): never run as root.** Dedicated `nodesignal` user,
  rpcauth + rpcwhitelist instead of the cookie; see locked decision 11.
- **Decided (Oct 2026): Windows supervisor.** `nodesignal.exe run` (what the
  sign-in launcher starts) is a parent that spawns the daemon as a child
  (`__daemon`) and respawns it on exit, backoff 1s doubling to 60s (reset after
  10 minutes up), giving up after 5 crashes within 10 minutes and logging the
  reason. The selftest covers restart and give-up.
- **Done (Oct 2026): .exe icon and version resource.** `build-sea.js` stamps
  the copied node.exe before postject injects the blob (that order is
  required): ProductName NodeSignal, the package.json version, CompanyName and
  LegalCopyright from LICENSE, and the icon drawn by
  `packaging/windows/make-icon.js` (stdlib only; `nodesignal.ico` is its
  committed output, `tests/winexe.test.js` checks they match). The editor is
  resedit, fetched by npm at build time and pinned exactly, like postject; it
  is never shipped. CI checks `VersionInfo` and the icon on windows-latest.
  Still open: the .exe is not code-signed.
- Not yet run on real Windows or real arm64 hardware; CI covers the
  Windows selftest.

### Website handoff (do this when NodeSignal is finished, not before)

Done for 1.5.0 (Dec 2026): `docs/website/HANDOFF.md` starts with what
changed since the 1.4 handoff, and `docs/website/screenshots/` holds the
11-image set from `shoot.js` (under 300 KB). The fixture shows a made-up
newer release only in `?mode=update`, so no other image suggests a release
that does not exist. Update both for every release the site should show.

The maintainer's site **nodesignal.connoraherne.com** is built by a separate
Claude instance on his home server (Caddy, static files from
`/var/www/nodesignal`). Do **not** build the page in this repo. When the
product is finished, hand that instance:

1. **Screenshots.** Run `node tools/screenshots/shoot.js <outDir>` (needs
   Playwright; renders `nodesignal.html` against `fixture-ws.js`, so every
   address is a documentation range and every fingerprint is fake). Add
   scenes to the fixture if new features need showing. Export WebP, keep the
   set under about 300 KB, and never use a real node's data.
2. **A handoff document** with: a one-line pitch, the "why" story, how it
   works in 3 to 5 steps naming the real mechanisms (`getpeerinfo`
   discovery, read-only `version`/`verack` on :8333, Noise-XX with X25519,
   HKDF-SHA256 and ChaCha20-Poly1305 on :8788, TOFU key pinning), a features
   list where every line is checked against the code, the honest limits, the
   install steps and download links (GitHub Releases assets once the
   installers exist), and a list of anything unverified.

Rules the site instance enforces, so the handoff must already follow them:
no em dashes; plain direct copy, no hype; never invent facts (no user counts,
dates, partners); no tokens, private hostnames, IPs or peer addresses; the
daemon's own web app is private and must not be linked; BIP-110 is a failed
proposal, mention only as history.

Maintainer's approved copy, to be kept word for word where used. Corrected in
Oct 2026 at the maintainer's request: the original said "carried by the
Bitcoin P2P network" (messages never travel over Bitcoin P2P), "verified node
operators" (the node is verified, not the person) and "what they are signaling
for" (user-agent declarations, not signalling). `docs/website/HANDOFF.md`
records the change.

> Inspired by my research into the Core vs Knots debate, I wanted an
> effective communication system, found through the Bitcoin P2P network, that
> lets operators of verified nodes talk to each other, display what their
> nodes declare support for, and hold a proper discussion on relay and
> consensus. It uses node peers for contact discovery, maps the connections,
> and opens its own authenticated channel between daemons so two operators
> can chat with no third party in between.

Short version: "Encrypted messaging between node operators, found through the
P2P network they already run. No third party in the middle."

Related story link: https://bpi.connoraherne.com.

---

## 7. Conventions for this repo

- **Never use em dashes** in anything you write: code comments, UI text,
  docs, commit messages. Use commas, colons, or parentheses. Existing files
  still contain many; when you touch a file, convert the em dashes in the
  lines you change, and do a full cleanup pass as a separate commit.
- When editing an existing doc, keep the wording of lines that are still
  correct. Only rephrase lines that are stale, and add new points.
- Every shell command in docs must say where it runs (for example "Linux,
  on the node" or "Windows PowerShell").
- `.bat` files must keep CRLF line endings.
- Run `node tests/console.test.js` (and `tests/console.e2e.js` where
  Playwright exists) after touching `nodesignal.html`.
- Fixed ports in tests stay below 32768, outside every OS ephemeral range
  (Linux 32768-60999, Windows and macOS 49152-65535), and each suite has its
  own block. A port inside that range can be handed to any process that asks
  for a free one, and the daemon then fails with EADDRINUSE; that broke CI
  once. `tests/ports.test.js` enforces it.
- Check syntax before committing:
  `node --check` on every `.js`, `bash -n install-node.sh`, and extract the
  `<script>` block from each HTML file and `node --check` it.
- When you fix a bug, say what the root cause was in the commit message, and
  add a test that would have caught it.
- Update `SECURITY-CRITIQUE.md` whenever a risk changes state.
- Do not commit `nodesignal-config.json`, `state.json`, `run-nodesignal.*`,
  or `node_modules/`. `.gitignore` covers them.
- Security invariants: escape every peer-supplied string before it reaches
  `innerHTML` (prefer `textContent`); RPC credentials never reach the browser
  or `/health`; inbound 8788 data is length-capped and a bad frame closes that
  socket, never the daemon.
