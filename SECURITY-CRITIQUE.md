# NodeSignal: adversarial review

> **Update (v1.2):** several of the risks below are now addressed in code. Each
> is tagged **[FIXED]**, **[MITIGATED]**, or **[OPEN]**. The handshake, DDoS,
> default-bind, and dependency-removal work is done; at-rest encryption
> remains. The honest framing for a presentation is: "here is a
> proof of concept, here is the threat model, here is what I have already
> hardened, and here is what I would still not trust it with."

> **Update (v1.3):** the handshake is now standard Noise_XX_25519_ChaChaPoly_SHA256,
> checked against published test vectors; message text can be sealed at rest
> under a passphrase; the shared-PIN code is gone; a changed key is reviewed and
> accepted deliberately instead of remove-and-re-add; every peer-supplied field
> is validated. Two new opt-in features (user-agent advertising and router port
> mapping) trade privacy for reach, and are listed below as new risks.

> **Update (v1.3 self-review, Oct 2026):** a line-by-line adversarial read of
> `nodesignald.js` by the same tool that wrote most of it. It is not an outside
> review and must not be presented as one. Findings and fixes are in section 8;
> each fix has a test in `tests/hardening.test.js` that fails on the code before
> it.

> **Update (v1.5, Dec 2026):** a second review of the whole code, again by AI
> agents run by the project, found 54 problems, several of them serious. All
> are fixed and listed in section 11 with what is still open. If you ran
> 1.4.0, two of them need something from you: see `CHANGELOG.md`, 1.5.0.

## Status summary

| Risk | State |
|---|---|
| Weak PIN / no key exchange | **[FIXED]**: replaced with a Noise-XX X25519 handshake |
| Custom "Noise-like" handshake, unverifiable | **[FIXED in v1.3]**: standard Noise_XX_25519_ChaChaPoly_SHA256, passes the cacophony and snow test vectors. The old handshake was still answered up to 1.4 and is gone since 1.5 |
| Legacy PIN code path still shipped | **[FIXED in v1.3]**: PBKDF2/AES-GCM line protocol, `contact.pin` and stored PINs removed |
| Reinstalled peer = remove and re-add | **[FIXED in v1.3]**: the new key is held for review; accepting must echo the exact presented fingerprint |
| Web console reachable from the network; DNS rebinding; cross-site actions | **[FIXED in v1.3]**: the console listens on 127.0.0.1 only, checks Host (localhost/127.0.0.1 on its port) and Origin, and every state-changing action needs a random per-launch token served only inside the page (`tests/websecurity.test.js`). It must never be put on an onion or behind a proxy: a remote client can claim to be localhost (section 11, 32) |
| Daemon holds full RPC power (cookie or rpcuser/rpcpassword); ran as the node's user or root | **[FIXED in v1.3]**: its own `rpcauth` user, limited by `rpcwhitelist` to the three methods it calls (`tests/setup-core.test.js` checks the list against every `rpcCall`); the cookie is never read; on Linux it runs as a dedicated `nodesignal` system user with no access to /home; the installers refuse root and Windows administrator. Needs one bitcoind restart after install |
| Web server handed out any file in the program folder, including a from-source install's `nodesignal-config.json` (RPC password, web token) and `state.json` if `--data` pointed there | **[FIXED in v1.3]**: the console page, `/health` and the login routes are all it serves; there is no static file fallback (`tests/static.test.js`). Readable only from this machine, but it bypassed the config file's 0600 permissions for any local user |
| Console WebSocket accepted unmasked frames and unbounded fragmented messages | **[FIXED in v1.3]**: unmasked client frames close the socket (RFC 6455 5.1); the 8 MiB cap covers a whole message, not one frame (`tests/websocket.test.js`) |
| A browser tab dropping mid-write could crash the daemon | **[FIXED in v1.3]**: an EPIPE on a console socket was re-emitted as an unhandled `'error'` event |
| Corrupt `state.json` silently replaced by a fresh identity | **[FIXED in v1.3, self-review]**: only a missing file means a fresh install; anything else stops the daemon and leaves the file untouched (section 8) |
| Authenticated strangers grow state without limit | **[FIXED in v1.3, self-review]**: at most 256 contacts you never added or wrote to, 50 messages kept each, 200 messages and 1000 frames per connection (section 8) |
| Hostile field values from authenticated peers | **[FIXED in v1.3]**: every field type-checked, length-capped, control characters stripped; claims never overwrite measured node data |
| No forward secrecy | **[FIXED]**: ephemeral keys per session |
| No peer authentication / MITM | **[FIXED]**: mutual static-key auth + TOFU pinning |
| Unauthenticated disk-exhaustion DoS | **[FIXED]**: no persisted state before a completed handshake (`tests/dos.test.js`: a flood of handshake-less connections leaves state.json untouched) |
| IPv6 spray defeats per-IP limits | **[FIXED]**: rate limit per /64 source block. Until the 1.4 final review the /64 was taken from Node's compressed address text, so a /64 with a zero group was not grouped at all; fixed and tested (`tests/peerabuse.test.js`) |
| No connection cap | **[FIXED]**: `--max-conns`, default 128 |
| Clearnet-exposed by default | **[PARTLY MITIGATED]**: the console is loopback-only. The peer port binds the Tailscale address when there is one; otherwise every interface, so on a public IP it is reachable, behind a home router only if forwarded. `"bind": "127.0.0.1"` keeps it to Tor. (Corrected in the 1.4 final review: this row used to say Tailscale or localhost by default.) |
| Plaintext at rest | **[MITIGATED in v1.3]**: with a passphrase, message text is sealed (scrypt + X25519 sealed boxes) and the daemon still receives while locked. Without one it is still plaintext. Metadata, and the identity key (needed unattended), stay readable by the daemon's user |
| 66-package supply chain | **[FIXED]**: express and ws removed; zero dependencies |
| Identity ↔ node-IP linkage | **[OPEN by design]**: inherent to the concept |
| Metadata (timing/presence) leakage | **[OPEN]**: inherent to any direct-connection design. v1.3 check-ins (every ~3 min to established contacts) make presence more visible to those contacts |
| User-agent advertising (`uacomment=nodesignal`) | **[NEW, opt-in]**: tells every peer of your node that you run NodeSignal. Makes enumeration trivial for anyone connected to you; off by default |
| Router port mapping (UPnP / NAT-PMP) | **[NEW, opt-in]**: opens the peer port to the internet and publishes your IP to every contact; off by default, never needed on Tailscale or Tor |
| No independent review | **[OPEN]**: the vector tests prove `noise.js` computes the Noise spec correctly; they say nothing about the daemon around it. Nobody outside the project has audited it yet |
| Inbound Tor peers indistinguishable (all from 127.0.0.1) | **[FIXED in v1.4]**: each is its own contact, filed by key (`tor:<fp>`); the onion its hello names is only where we dial it back, through Tor. The second Tor peer is no longer refused as a "key change" of the first (`tests/network.test.js`) |
| Reaching operators behind NAT needed port forwarding | **[FIXED in v1.4]**: NodeSignal's own onion service through Tor's control port; costs control of the local Tor (section 9) |
| Tor control access (debian-tor group) | **[NEW in v1.4]**: needed to create the onion; it lets the daemon's user reconfigure the local Tor. `onion off` takes the account out of the group again; on Linux only Tor's control socket is used unless a TCP port is named (section 9) |
| Public posts and rooms | **[NEW in v1.4]**: signed and bounded, but public to everyone they reach and as Sybil-prone as any key-based identity (section 9) |
| Mailbox (relay) metadata | **[REDUCED in v1.5]**: a relay cannot read mail and, since 1.5, is not told who wrote it. It sees who gets mail, when, a rounded size, and the sender's IP address unless Tor is used (section 11) |
| Calls to peers that advertise NodeSignal | **[NEW in v1.5]**: tells the called peer our NodeSignal name and key. On by default only while our own node advertises; a switch on the Status page (section 11) |
| Session cookie readable by other local web servers | **[FIXED in v1.5]**: a random path per sign-in, and the cookie alone opens nothing (section 11) |
| Second review of the whole code (AI agents run by the project) | **[FIXED in v1.5]**: 54 findings, section 11. Not an outside review |
| Update supply chain | **[NEW in v1.4]**: in-app installs need a release manifest signed with a key shipped in the app; root re-checks everything, working as the daemon's account in its folder; no downgrades. Only a published release is signed. A key kept as a GitHub Actions secret means a compromised GitHub account can sign (section 9) |
| Pre-release review of 1.4 (four reviewers and a final check, AI agents run by the project) | **[FIXED in v1.4]**: a stored XSS in the console, root escalations through links in folders other accounts own, peers choosing their contact key or pinning keys for others, prototype pollution, a Tor control impostor, floods and memory growth. Each is in section 10 with its test and what is still open. Not an outside review |

---

Notes for presenting the threat model honestly. Every number below was measured
against the code as shipped, not estimated.

The strongest position on stage is not "here is my secure project." It is
**"here is a working proof of concept, here is precisely why you should not run
it on a node holding real value yet, and here is what it would take to fix."**
A Bitcoin audience rewards that. Claiming security you have not earned is the
one move that loses the room.

---

## 1. The headline risk: this is a new attack surface on a hardened machine

Bitcoin Core/Knots has had roughly fifteen years of adversarial review, fuzzing,
DoS hardening, and reproducible builds. NodeSignal is a weekend project with a
hand-rolled line protocol.

Installing it opens **two new listening ports on the machine running your node**:

| Port | Purpose | Auth by default |
|---|---|---|
| 8788 | daemon-to-daemon messaging | **none** |
| 8789 | web UI + WebSocket API | Since v1.3: loopback only, Host/Origin checked, per-launch action token, and on Linux a login token set at install (`nodesignal web-token`; optional on Windows) |

The failure mode is not "someone reads my chats." It is **lateral movement**: a
bug in the daemon puts an attacker on the same host as the node, likely as the
same user that holds the RPC credentials.

**Say this out loud.** A judge who has run a node will be thinking it, and
saying it first is worth more than any feature demo.

---

## 2. Measured weaknesses in the code as it stands

(Measured against v1.0. Sections 2.1 and 2.2 describe the PIN design that
v1.2 replaced and v1.3 removed; they are kept as the record.)

### 2.1 The PIN is not key exchange

`PBKDF2-SHA256(120k) -> AES-256-GCM`, keyed by a shared PIN.

Measured on one CPU core: **56 ms per candidate derivation.**

- 4-digit PIN = 10,000 candidates = **9.4 minutes on a single core**
- 8-digit PIN = 10^8 candidates ≈ 1,559 CPU-hours: hours on a GPU, less on rented hardware

Worse, the salt is a **compile-time constant** (`NodeSignal/1`), because both
sides must derive the same key from the PIN alone. That means one precomputed
table works against **every NodeSignal user who ever exists**. This is the
textbook argument for per-conversation salts, and this design cannot have them
without a real handshake.

Also missing: forward secrecy (one PIN compromise decrypts all past and future
traffic), replay protection, and any authentication of the peer.

### 2.2 Encrypted in transit, plaintext at rest

Verified: send a message, then read the daemon's `state.json`: the cleartext is
sitting there. Once decrypted, the plaintext is persisted next to the
ciphertext.

So the "PIN-encrypted" badge is honest about the wire and misleading about the
disk. Anyone with filesystem access (a backup, a snapshot, a stolen drive, a
different process running as the same user) reads everything.

### 2.3 Unauthenticated, unbounded state growth

Any inbound `hello` creates a **persisted contact record**. There is no auth, no
rate limit, and no cap on the number of contacts.

Measured: 400 connections from one host in **520 ms**, growing `state.json` to
**1.6 MB**.

Per-IP de-duplication limits a single attacker, but **IPv6 defeats it
entirely**. One `/64` allocation is 1.8×10^19 source addresses. At ~200 bytes
per record, filling 10 GB needs about 50 million distinct sources, well within
reach at the observed rate.

**Disk exhaustion on a node is not a chat outage. It is a node outage**, and
potentially chainstate corruption.

Related gaps in the same file: no `maxConnections` anywhere, and each socket may
buffer up to 1 MB before being dropped, so N connections hold N MB.

**[FIXED, in two steps]**: v1.2 stopped persisting anything before a completed
handshake and added the connection cap and per-/64 rate limit. That still left
the authenticated case: a key costs nothing, so every address that completes a
handshake could create a contact. The v1.3 self-review capped that too (section
8).

### 2.4 The daemon holds far more RPC power than it uses

It calls exactly three read-only methods: `getnetworkinfo`,
`getblockchaininfo`, `getpeerinfo`.

But `rpcuser`/`rpcpassword` grants **full RPC access, including wallet
commands**. A compromised daemon inherits all of it.

Concrete mitigation, worth showing on a slide because it is one line:

```
rpcwhitelist=nodesignal:getpeerinfo,getnetworkinfo,getblockchaininfo
```

Better still: run the daemon as an unprivileged user, on a machine that is not
the node, talking to the node over the LAN.

**[FIXED in v1.3]**: the installers now do this themselves. Setup adds a block
to bitcoin.conf:

```
# NodeSignal RPC access: begin. ...
rpcauth=nodesignal:<salt>$<hmac-sha256>
rpcwhitelist=nodesignal:getblockchaininfo,getnetworkinfo,getpeerinfo
rpcwhitelistdefault=0
# NodeSignal RPC access: end
```

The password is random (256 bits), lives only in NodeSignal's own 0600 config,
and never appears in bitcoin.conf or on a command line. The cookie file, which
grants everything, is never read. `rpcwhitelistdefault=0` is there because the
first `rpcwhitelist` line otherwise gives every other RPC user an empty
whitelist; it is written only when bitcoin.conf had no whitelist settings of its
own, so an operator's existing choice stands. On Linux the daemon runs as a
dedicated `nodesignal` system user (`ProtectHome=yes`), so it cannot read the
node's data directory at all. Purging the package removes the block; it never
removes the identity or history.

What is left: a compromised daemon can still read the peer list, network info
and chain tip, and the daemon's user can read its own RPC password. Running it
on a separate machine remains the stronger setup.

### 2.5 Supply chain

**[FIXED in v1.2]**: this previously pulled **66 packages** onto the machine
running your node. The daemon now uses only Node's standard library: `nodeps.js`
provides static file serving and an RFC 6455 WebSocket server in ~250 lines,
verified against the reference `ws` client for framing, 16/64-bit payload
lengths, UTF-8, ping/pong and fragmentation, plus path-traversal and dotfile
rejection. There is nothing to `npm install`.

The original finding, kept for the record:

Node operators verify GPG signatures and reproducible builds for Core. Then this
project asks them to trust a dependency tree they will never read. That is an
inconsistency a serious judge will notice. The honest fix is zero dependencies:
Node's built-in `http` module can serve the app and a minimal WebSocket
implementation is a few hundred lines.

---

## 3. The Bitcoin-specific critiques: these matter most

### 3.1 It links a social identity to a node IP

This is the deepest problem, and it is a design property, not a bug.

Bitcoin privacy practice works hard to *unlink* things. NodeSignal
deliberately links:

**persistent nickname → IP address → running a Bitcoin node → a real operator
who is awake and responsive right now.**

An internet-wide scan for port 8788 enumerates every NodeSignal user. That set is
strictly more identifiable than the node set, because each entry carries an
operator-chosen name and a social graph.

For you specifically this compounds: your node shares an RPC with **ckpool**. A
scanner correlating pool operator ↔ node IP ↔ nickname ↔ message timing assembles
a targeting package that none of those facts provide alone.

### 3.2 Metadata leaks even though content is encrypted

The content is encrypted. **Who talks to whom, when, and how often is not.**

Message timing reveals timezone, sleep schedule, and presence or absence.
For an audience that takes wrench attacks seriously, "this IP belongs to a
named human who is at their desk right now" is operationally significant.

### 3.3 Every identity claim is self-declared and spoofable

Two separate claims, with very different strength:

- **The 8333 handshake is real**: you connect and read the peer's `version`
  message. But the user agent is a free-form string the operator sets. It proves
  "something at this IP speaks Bitcoin P2P and *claims* to be Knots signaling
  BIP-110." Nothing more.
- **The daemon's `hello` is pure assertion.** Nickname and node identity are
  whatever the sender types.

Your own demo proves this: `--impersonate` makes a Windows laptop with **no
Bitcoin node at all** appear on the map as Knots signaling BIP-110 + UASF.
Do not hide that flag: **demo it deliberately**. It is the most honest thing in
the project, and it preempts the question rather than being caught by it.

### 3.4 Sybil-farmable "signaling" is worse than no signaling

Nothing prevents one entity running 10,000 daemons all claiming Knots +
BIP-110. If NodeSignal ever aggregated signaling across operators, that number
would look like measurement while being pure self-report: cheaper to fake than
hashrate, cheaper than running real nodes.

**Fake consensus data is more dangerous than absent consensus data**, because
people act on it.

### 3.5 A social layer is a consensus attack surface

This is the critique I would lead with if I were judging.

Bitcoin's security model deliberately minimizes social trust. Nodes follow
consensus rules, not other operators. NodeSignal builds a trusted-feeling
channel *between node operators, keyed to node identity*: exactly the substrate
for coordinated social pressure during a contentious fork.

Picture a chain split with messages circulating: "connect to this peer," "the
other chain is dead," "upgrade to this binary." SegWit2x and the NYA showed that
social coordination among a visible minority can be mistaken for consensus. A
purpose-built operator chat makes that easier, not harder.

The counter-argument is real and worth making: operators already coordinate on
IRC, Twitter, Telegram, and mailing lists. NodeSignal does not create the
capability; it decentralizes a thing currently centralized on corporate
platforms. That is a genuinely good answer, but only if you raise the risk
first rather than being cornered by it.

---

## 4. Smaller items a sharp judge may still catch

- **Web UI has no auth by default** and no TLS. The session cookie cannot carry
  the `Secure` flag over plain http, so it is sniffable on a shared segment.
  Defensible on a tailnet; indefensible the moment someone port-forwards it.
- **`/health` is unauthenticated** and returns nickname, peer count, and contact
  count: a free fingerprint.
- **Contacts are keyed by IP address, and IP is not identity.** Dynamic IPs, NAT
  changes, or BGP hijacks silently repoint a conversation at someone else.
- **Tor-hostile by construction.** Operators who run Tor-only do so precisely to
  avoid IP exposure; adopting NodeSignal as designed would undo that. An onion
  service version is the correct design, not an afterthought.
- **An inbound `hello` causes an outbound 8333 connection** back to the sender
  (auto-identify). Minor, but it is an unauthenticated action-at-a-distance
  primitive and a liveness oracle.

---

## 5. What honest mitigation looks like

Ordered by value per unit of work:

(Progress as of v1.3: 1, 2, 4 and 6 are done; 3 is done when a passphrase is
set; 5 is documentation; 7 has outbound SOCKS5 and hidden-service setup.)

1. **Noise_XX or similar handshake with static keys.** Kills §2.1 entirely.
   Identity becomes a keypair, not an IP and a shared PIN. This is the single
   change that upgrades the project from toy to plausible.
2. **Bind to localhost or the tailnet by default.** Clearnet exposure should be
   opt-in with a warning, not the default.
3. **Encrypt at rest, or do not persist plaintext.** Fixes §2.2.
4. **Cap contacts, connections, and per-source rate; require a handshake before
   allocating any state.** Fixes §2.3.
5. **`rpcwhitelist`, and run the daemon off the node box.** Fixes §2.4.
6. **Drop the npm dependencies.** Fixes §2.5.
7. **Onion service support**, so privacy-conscious operators are not excluded.

---

## 6. What the design already gets right: defend this confidently

- **It does not touch the Bitcoin P2P protocol.** No custom messages to peers,
  no risk of bans, no consensus-adjacent behavior. Chat rides an entirely
  separate channel. This was the correct architectural call and it is worth
  stating plainly, because the naive version of this project (stuffing chat
  into Bitcoin messages) would be actively harmful to the network.
- **Node access is read-only**, three methods, no wallet interaction.
- **Identity data is derived, not invented.** Implementation, version, height,
  service bits, and declared BIPs are parsed from what the node actually
  reported. The one simulated element is flagged as simulated in the protocol.
- **It fails honestly.** Undeliverable messages say so; messages without a PIN
  display as locked rather than silently dropping.

---

## 7. A closing line worth using

> This works, and on a small scale it is genuinely fun. But the reason I would
> not run it on a node holding real value is that it links a social identity to
> a node IP, and Bitcoin spent fifteen years trying to keep those apart. The
> interesting question is not whether operators *can* chat. It is whether a
> social layer keyed to node identity is something the network should want at
> all.

That question is more memorable than any feature, and it is one you can defend
from either side.

---

## 8. v1.3 self-review of `nodesignald.js`

What was read: everything a remote peer can reach on :8788 (frames, handshake,
hello, msg, ack), what answers on :8333 when we identify, the web front door and
every WebSocket op, the retry queue and the vault. Each fix below has a test that fails on the code before the fix: items 1 to 5
in `tests/hardening.test.js`, items 7 to 9 in the suites named. Items 7 to 9
came from writing the missing test suites the same night.

| # | Finding | Severity | Fix |
|---|---|---|---|
| 1 | Any error reading `state.json` (bad JSON after a disk fault, a permission problem) was treated as a fresh install, and the new identity was saved over the old file: identity key, pins and history gone | High (data loss) | Only a missing file is a fresh install. Otherwise the daemon refuses to start, says why, and leaves the file as it is |
| 2 | Authenticated strangers could create unlimited contacts, one per source address (an IPv6 /64 is plenty), and one connection could carry unlimited messages | Medium (disk exhaustion on the node's machine) | Contacts created by an inbound peer are marked `inbound`: at most 256 of them, 50 messages kept each. Per connection: 200 messages, 1000 frames. Adding or writing to a contact lifts its budget |
| 3 | A malformed `Cookie` header made `decodeURIComponent` throw on the WebSocket upgrade path, which nothing caught: the daemon exited | Medium (local crash, with a web token set) | Bad cookie values are ignored |
| 4 | `vault.change` checked the old passphrase outside the unlock backoff, so it could test guesses at full speed | Medium (needs the action token, so local only) | Unlock and change share one backoff |
| 5 | The user agent in a :8333 `version` reply was stored, logged and shown unbounded (up to the 4 MB frame cap) and with control characters, so it could inject fake log lines | Low | Cleaned and capped at 256, as Bitcoin Core does |
| 6 | `probe.js` and `probeTester.bat` were still in the tree, with a real public IP in their examples. CLAUDE.md lists the probe tool as removed on purpose | Low (personal data in a public repo) | Deleted. The address remains in git history |
| 7 | The web server's static fallback served any file in the web root, which is the program folder: a from-source install's `nodesignal-config.json` (RPC password, web token), the launcher, and `state.json` when `--data` pointed there. Found by `tests/static.test.js` | High (local secret disclosure past 0600 permissions) | No static fallback: the daemon serves the console page, `/health` and the login routes only |
| 8 | SOCKS5 replies were assumed to arrive in one read; a split reply corrupted the Noise stream and the message to the .onion contact never arrived. Found by `tests/tor.test.js` | Low (reliability) | Both replies are buffered until complete |
| 9 | The console WebSocket accepted unmasked client frames, capped single frames but not fragmented messages (unbounded memory), and dropped its own close frame. Found by `tests/websocket.test.js` | Low (needs the loopback console) | Unmasked frames close the socket, the 8 MiB cap covers the whole message, the close frame is sent once |

The first install on a real node (Oct 2026, upgrading a 1.2 from-source
install, with Tailscale, a USB data disk and several other RPC users) found
three more. Tests: item 10 in `tests/setup-core.test.js`, items 11 and 12 in
`tests/hardening.test.js`.

| # | Finding | Severity | Fix |
|---|---|---|---|
| 10 | With no login token, every account on the machine could use the console: the action token is written into the page, and any local process can fetch the page from 127.0.0.1. The real node also ran a game server under its own account | Medium (local: read history, send as the operator) | Linux setup creates a login token at install and on upgrade (`nodesignal web-token` shows, replaces or turns it off; off is kept across upgrades). Windows, a single-user desktop, stays open |
| 11 | On a machine with Tailscale, the peer port listened only on the tailnet address, so a Tor hidden service (which forwards to 127.0.0.1) reached nothing | Low (reliability) | The peer port also listens on 127.0.0.1 in that case |
| 12 | A 5 s RPC timeout, and a new poll every 30 s whether or not the last finished. A node on a USB disk stalls RPC while it connects a block | Low (reliability) | 30 s timeout, one poll at a time |
| 13 | Nothing compared a dialled peer's key with our own. A Tor inbound peer shows in getpeerinfo as 127.0.0.1, and messaging it reached this daemon, which acked its own message: "delivered", and the contact counted as established. Found from a real node's map after 1.3.0 | Low (a false "delivered" and "established") | A handshake with our own key is refused on both sides, the message fails with the reason, and a contact established this way is reset at start (`tests/hardening.test.js`) |

Also from that install: setup did not carry a 1.2 install's history over
(its settings lived on the unit's command line), which the release notes
promised. Fixed, with a test.

Read and left as they are, on purpose:

- **`/login` has no attempt limit.** The console listens on loopback only, so
  only local processes can try. A long random `web-token` is the defence.
- **A peer chooses the port we call it back on** (`peerPort` in hello). The host
  stays the peer's own address, so this only points us at another port on the
  peer's own machine.
- **An inbound hello still triggers an outbound :8333 identify** (section 4).
  The stranger cap now bounds how many distinct addresses can trigger it.
- **`contact.remove` while that peer's link is open** lets messages on that link
  land on the removed record until it closes. They are not saved. Cosmetic.

This review cannot replace an outside one: it shares the author's blind spots.

## 9. v1.4: new surfaces, and what bounds them

1.4 adds a feed, rooms, mailboxes, introductions, NodeSignal's own onion
service, identity backups and in-app updates. Each is listed with what it
exposes and what keeps it in check. Tests named in brackets.

| # | Surface | What an attacker gets | What bounds it |
|---|---|---|---|
| 1 | Tor control port | The daemon's user can reconfigure the local Tor (on Debian, any member of debian-tor can) | Setup adds the group only when Tor is installed and the onion is not off, and says so; `nodesignal onion off` removes it again. On Linux only Tor's control socket is used unless the operator names a TCP port, so no other account can pose as Tor and be handed the onion key. The onion key is kept in state.json (0600) beside the identity key [torcontrol, setup-core] |
| 2 | Inbound over Tor | Every onion peer arrives from 127.0.0.1 | Filed by key only (`tor:<fp>`), never under an address or onion the peer names; the onion is kept only as where to dial it, through Tor, where the pinned key must answer. Such a contact is never identified over :8333. The 127.0.0.1 rate-limit bucket is eight times larger, MAX_CONNS still caps it [network, peerabuse] |
| 3 | Posts | Anyone you or your contacts talk to can send signed posts | Ed25519 signature over a canonical body, unknown fields refused, small-order keys refused, 1000 characters, 30 posts per author per day, 200 per author, 2000 in total (own and followed authors' posts kept first), 30-day window, at most two hops, 200 posts looked at per link with duplicates answered before any signature check; only a contact you added or wrote to may pass on others' posts. Public by design [social, network, peerabuse] |
| 4 | Rooms | Anyone with a room link can join and read from then on | Room ids bind creator, name and nonce; membership entries and messages are signed; non-members' messages refused; 20 rooms, 100 members, 1000 messages each [social, network] |
| 5 | Names | A post or room message names a nick and fingerprint it chose | Shown as "your contact" only when the signing key matches the one that contact announced over its own authenticated link, with a signature by that key binding it to the link's Noise key (`skp`), so nobody can claim another member's signing key; otherwise "name not verified" with the key id [peerabuse] |
| 6 | Mailboxes | The mailbox sees recipient fingerprints, rounded sizes and times (up to 1.4 also the sender's; see section 11) | Opt-in on both sides; sealed with X25519 + ChaCha20-Poly1305, the sender authenticated to the recipient by static-static DH; 16 KiB per item, 200 per recipient, 256 recipients, 32 MiB, 7 days; register, fetch and ack answer only the fingerprint proven in the handshake, and only a contact you added or wrote to may register; deposit ids are random; answers are cut into frames under the Noise limit, one fetch at a time per link; mail is never left for a key that does not match the pinned one. No forward secrecy for held mail [mailbox, network, peerabuse] |
| 7 | Introductions | Your opted-in contacts' addresses and keys reach your other opted-in contacts | Both sides must opt in; answered only to, and accepted only from, a contact you added or wrote to, and only as the answer to our own request on that link; another introducer's entry is never rewritten; 100 per answer, 300 kept [network, peerabuse] |
| 8 | Contact and room links | Whoever has the link learns the address in it | The key in a contact link is pinned before the first connection, so a wrong key is held for review instead of trusted [network] |
| 9 | Identity backup | The file plus the passphrase is your identity | scrypt (N=2^17) + ChaCha20-Poly1305; import refuses KDF parameters that would exhaust memory; no message history in it [backup] |
| 10 | Update check | GitHub (or a Tor exit) learns that a NodeSignal copy checks daily | Through Tor when available, jittered; `nodesignal updates off` |
| 11 | Update install | A malicious package would run as root on the node | Only a manifest signed by a key in release-keys.json; the daemon (no root) downloads and checks, then root reads its files as the daemon's own account (never through a link, regular files only, size-capped), writes its own copies into a root-only directory and checks signature, version (strictly newer), size, SHA-256 and the package name itself before calling apt. Release keys can be rotated. Open: the signing key is a GitHub Actions secret, so a compromised GitHub account can sign; an Actions environment with required reviewers, or signing offline, narrows that [updater, update-apply] |
| 12 | Same onion | The badge could be faked if the proof were weak | Only set after we dialled the onion ourselves and it answered with the pinned key, and the same onion is a Bitcoin node (a peer of our node, or it answered the :8333 handshake). A peer that merely names an onion gets nothing (the identify path no longer sets it) [network] |


---

## 10. v1.4 pre-release review: what was found and fixed

Before 1.4.0 was released, four reviewers each attacked one area: the peer
protocol, the console and its WebSocket API, the root-run install and update
paths, and the cryptography and parsers. They were AI agents run by the
project, told to prove what they claimed with working code where they could,
and most findings below were reproduced before they were fixed. This is not
the outside review the status table still lists as open.

Severity is the reviewer's. Tests named in brackets fail on the code before
the fix (except where noted) and pass after it.

| # | Severity | Finding | Fix |
|---|---|---|---|
| 1 | High | **Stored XSS in the console.** A message waiting at a mailbox showed "held at <nick>" with the mailbox operator's chosen nick in innerHTML unescaped; script in the console can read the action token and do anything the operator can | The status text is escaped; `esc()` escapes single quotes too. A Content-Security-Policy now lets the page reach only its own daemon. [console-hostile.e2e renders every view with hostile text in every peer-chosen field, websecurity] |
| 2 | Medium | The console fetched its fonts from Google on every open, and had no policy limiting what injected code could reach | Fonts embedded (SIL OFL, `LICENSE-fonts.txt`); `default-src 'none'`, `connect-src` to its own /ws only [websecurity] |
| 3 | Critical | **Root escalation through `update-apply`.** Root wrote and chowned `result.json` in the nodesignal-owned updates folder, following a link the daemon planted, with text the daemon partly chose; the daemon can trigger the unit itself | Every read, write and unlink there runs as the folder's owner; a linked folder is refused; reads are regular files only, size-capped, non-blocking; `apt-get --no-remove` [update-apply] |
| 4 | High | **Root escalation through `restore`.** Same pattern with `state.json.tmp` in the state folder | State-folder work runs as its owner; new files `O_EXCL` then renamed; a restore without a terminal needs `--yes` [backup-cli] |
| 5 | High | **Root escalation through bitcoin.conf.** The one-time backup and the in-place rewrite followed links in the node user's folder (and purge did the same in shell); node detection trusted any process named bitcoind, so any local account could steer setup to its own config | Edits run as the real file's owner through one descriptor; a root-owned file in a folder another account can change is refused; purge uses `setpriv` as the owner; detection prefers a root-owned program and ignores configs owned by neither root nor the process's user [setup-core] |
| 6 | Low | Config writes used a predictable temp name, followed by root under a from-source config folder | Random `O_EXCL` temp name, owner and mode set on the descriptor [setup-core] |
| 7 | Low-Medium | `chownTree` walked the nodesignal-owned state folder as root, racy against a swap | `chown -R -P --from=0` (no link following) [setup-core; the old walk did not follow links either, so this test also passes on the old code] |
| 8 | Medium | Dry runs of the release workflow signed manifests, and every job had a write token | Signing only when publishing; `contents: read` except the publishing job |
| 9 | Medium | The Windows build fetched postject through npx, whose dependency is a version range, with install scripts on | postject 1.0.0-alpha.6 and commander 9.5.0 at exact versions, `--ignore-scripts` [winexe] |
| 10 | Medium-Low | Setup added nodesignal to debian-tor even with the onion off, and `onion off` never removed it | Both follow the setting [setup-core] |
| 11 | Low | Backup and restore passphrases were echoed back when piped | Read without echo [backup-cli] |
| 12 | Medium | **Tor control impostor.** With the control socket missing, the daemon tried TCP 9051/9151, where any local account could listen and receive the onion key (SAFECOOKIE proved nothing: the impostor names its own cookie file) | On Linux only Tor's control socket, unless the operator names a TCP port |
| 13 | High | **A Tor peer chose its contact key.** A peer from 127.0.0.1 was filed under the onion or public host its hello named, so it could take over a contact the operator had written to and receive the queued messages, squat addresses, get its claimed host dialled directly (revealing an onion-only operator's IP) and collect the "same onion" proof | Filed as `tor:<fp>`; the onion is only a dial target through Tor; `pub` files nothing; claimed hosts are never identified; the identify path no longer sets the same-onion proof [network, peerabuse] |
| 14 | High | **Others could pin keys onto your contacts.** Room member entries, a contact's advertised mailboxes and mail from a new key pinned a key onto an existing unpinned contact, or onto an address with no contact yet, so a later message to that address went to the attacker | Records from someone else's word are `peer:<fp>` or `mbox:<fp>`, never under an address, capped at 256; sealing checks the key against the pinned fingerprint; no mail is left at a mailbox after a key mismatch [peerabuse; its `--tor-all` routing check also passes on the old code, which already used SOCKS there] |
| 15 | High | **Prototype pollution.** A room link with host `__proto__` wrote the attacker's key onto `Object.prototype`, so every unpinned contact inherited it and its queued messages went to the attacker | Room-link hosts follow the contact-link charset; `__proto__`, `constructor`, `prototype` refused; contacts and introductions are null-prototype, also after loading [peerabuse] |
| 16 | Medium-High | A posts flood cost about 0.74 ms of CPU per post (verify, scan, full sort) and evicted followed authors' posts | 200 posts looked at per link, duplicates answered before verifying, batched trimming, followed authors kept [social, peerabuse] |
| 17 | Medium-High | Replies ignored backpressure: a peer that never read grew the daemon from 58 MB to 455 MB on one link | One request of each kind answered at a time per link; over 1 MB waiting drops the link (now about 3.5 MB for the same attack) [peerabuse] |
| 18 | Medium | Batches over the 65519-byte Noise limit killed the link, so four 16 KiB deposits jammed a mailbox for good | Batches cut at 60 KB; oversized frames refused, not thrown [peerabuse] |
| 19 | Medium | One unsolicited message made a stranger "established", which earned it introductions (anyone could crawl operator addresses), auto-follow and check-ins | Those need a contact the operator added or wrote to, with a two-way exchange [peerabuse] |
| 20 | Medium-Low | Unasked `who` answers were accepted from anyone and could rewrite another introducer's entry | Accepted only as the answer to our own request, from such a contact; entries never rewritten [peerabuse] |
| 21 | Low-Medium | A hello's signing key had no proof of possession | `skp`: a signature by the signing key binding it to the link's Noise key [peerabuse] |
| 22 | Low-Medium | Anyone could register mailbox slots; mailbox.json was rewritten about once a second under churn; every hello saved state | Registration only for such contacts; mailbox.json at most every 30 s, social.json every 5 s; a hello saves only on change [peerabuse] |
| 23 | Low | The rate limiter sorted 4096 buckets on each new source | Least-recently-used eviction by insertion order [peerabuse] |
| 24 | Low | `social.verify` accepted small-order author keys (a signature that verifies any message) and threw on kinds named like `toString` | Small-order points refused in every encoding; own-property lookups [social] |
| 25 | Medium (Node 18 only) | **The daemon could freeze on Node 18.** CI hung twice on Node 18; the per-suite time limit named the test, and gdb showed a self-deadlock in Node 18's crypto: exporting a key made by `generateKeyPairSync` while the garbage collector finalizes that call's job, whose destructor waits for the lock the export holds. Every handshake made and exported such a key. The .deb and the Windows .exe bundle Node 22 and were not affected; a from-source install on Debian 12's Node 18 was | Fresh keys are made from random bytes and imported, on every runtime path; a static check and a stress run that deadlocked 9 times in 12 on the old code [noise]. Every harness wait now ends within 5 s and each suite has a time limit |

**A final check.** After those fixes, a fresh agent that knew nothing of
the work followed `docs/AGENT-SETUP.md` as an operator's agent would. It
found no critical or high problem, confirmed the fixes above held, and found
these, all fixed with tests that fail on the old code:

| # | Severity | Finding | Fix |
|---|---|---|---|
| 26 | Medium (Low under the shipped unit) | Setup copied an older state folder, named in the nodesignal-writable config, as root with `fs.cpSync`, following a link in the destination | Read as the source folder's owner, written as the state folder's owner, links and special files skipped, size-capped [setup-core] |
| 27 | Low-Medium | `rpcwhitelistdefault=0` was decided from the top of bitcoin.conf only, ignoring `includeconf`, `[section]` scope and bitcoind's command line, so it could open every method to other RPC users or lock them out of one chain | In those cases setup does not edit and prints the lines to add by hand [setup-core] |
| 28 | Low | With the node stopped, another account's `~/.bitcoin` could outrank the system data folder, and its `rpcconnect` became NodeSignal's RPC address, sending the RPC login off the machine | System data folders rank first; `rpc-url` only ever names this machine [setup-core] |
| 29 | Low | A bitcoin.conf link planted in the node user's folder made root edit a root-owned file elsewhere, as root | Refused unless every folder on the path as given is root's [setup-core] |
| 30 | Low | Root CLI commands trusted whatever listened on the console port: `advertise on` published its onion, `status` printed its text raw | The onion is used only when the listener belongs to NodeSignal's account (read from /proc/net/tcp); printed text has control characters removed [setup-core] |
| 31 | Hardening | `update-apply` copied the package (up to 300 MB) before checking the signature | The manifest is verified first [update-apply] |
| 32 | Low | The IPv6 /64 rate-limit block was taken from Node's compressed address text, so it did not group a /64 at all | Addresses are expanded first [peerabuse] |
| 33 | Low | An inline onclick put an escaped host inside a JS string, where entity escaping does not protect | A data attribute; a static check refuses the pattern [console] |

It also found documentation that promised more than the code (the peer
port's bind, Tor for update checks, Tor installed by the package), now
corrected, and the behaviours listed next.

**Still open after the review, in honest terms**

- (Closed in 1.5.) The console allowed inline script. It now runs one script
  let in by a nonce, and has no inline handlers. Escaping plus the
  hostile-render test are still what keep peer text from being markup.
- `/health` answers without the login token. It shows the nick,
  fingerprint and onion (what every contact sees), never a credential.
- A room member's claimed address is dialled outside Tor unless it is an
  onion, `--tor-all` is on, or (since 1.5) your node is behind a proxy or
  NodeSignal has its own onion, so someone in a shared room can make your
  daemon connect to a host of their choosing (up to 256 records).
- A trusted introducer can pair any address with any key, and adding it
  pins that key.
- Windows has no Tor control socket; the Tor Expert Bundle's TCP control
  port can still be impersonated by another account on the same machine.
- The Linux config is owned by the `nodesignal` account (locked decision
  11); root reads `data`, `web-port` and `rpc-url` from it. The service's
  sandbox keeps the daemon from writing it.
- An installed copy trusts a signed release forever: there is no freshness
  check or key revocation, so it can be offered a signed but older-than-
  latest release that is still newer than itself.
- The .deb build checks the Node.js tarball against SHA256SUMS.txt from the
  same host, not its GPG signature.
- `asOwner` relies on glibc applying `seteuid` to every thread; none of
  its call sites have asynchronous work in flight.
- A message to someone whose key is not pinned yet (a map peer, or a
  contact added without a fingerprint) is trust on first use: the first
  NodeSignal that proves a key at that address gets it, by answering on
  its port 8788 or by connecting in from that IP. Behind a shared IP
  (carrier-grade or campus NAT) that can be someone else. Contact links pin
  the key first.
- The :8333 identify handshake sends `/NodeSignal:1.5/` from the node's IP,
  so nodes it identifies learn this IP runs NodeSignal even with
  `advertise` off. Whether to send a neutral user agent is the
  maintainer's call.
- (Closed in 1.5.) 1.4.0 still answers the 1.2 custom handshake (not Noise).
- Setup sees whitelists on bitcoind's command line only while bitcoind
  runs; a block written by an older version into a layout now refused is
  left as it is; a link one non-root account plants to another non-root
  account's bitcoin.conf is followed (the edit runs as that file's owner,
  not root).
- The hostile-render test needs Playwright and is not run by CI.

## 11. v1.5 review: what was found and fixed

Three reviewers each read one area of 1.4.0 again: the daemon as a peer, a
relay or another local account sees it; the cryptography, stores and parsers;
and the installers, setup and release workflow. They were AI agents run by the
project, asked to prove what they claimed. This is still not the outside
review. Severity is the reviewers'. Each daemon finding has a test in
`tests/regress15.test.js` unless another suite is named, and each of those
tests was run against 1.4.0 and fails there. A fourth reviewer then read the
code written for 1.5 (last table).

**The daemon**

| # | Severity | Finding | Fix |
|---|---|---|---|
| 1 | High | The console cookie was valid on every port of the machine (cookies ignore ports), so any local web server the operator opened could collect it and take over the console | Each sign-in gets a random path, `/s/<22 characters>/`, and the cookie is limited to it. Path and cookie are both needed, for the page and its WebSocket |
| 2 | High (function) | With a login token set, Chromium could not sign in: `Referrer-Policy: no-referrer` makes it send `Origin: null`, which the Origin check refuses | `same-origin` |
| 3 | High | Two passphrase requests at once (Enter pressed twice) sealed the history to one key and stored the other. The history was lost. Parallel guesses also escaped the back-off | One passphrase operation at a time |
| 4 | High | A link still open under the old key received messages after the operator had accepted the new one | Accepting closes such links, and nothing is sent on a link whose key is not the pinned one |
| 5 | High | Mail from a stranger names a return address, and the daemon called it at once: one letter told a host of the sender's choosing where the recipient is | No call and no receipt before the operator answers |
| 6 | Medium-High | One malformed letter threw while it was read, was never acknowledged, and stayed first in line at the relay: no mail got past it | Each letter is read on its own and acknowledged either way |
| 7 | Medium-High | 256 strangers with 50 messages of 4000 characters: 154 MB in `state.json`, rewritten as a whole at every change, on the node's disk | 2 MB of text for all strangers together, the largest sender loses first |
| 8 | Medium-High | Each hello sent the contact with its whole history to the console, up to 1000 times per link: 32 KB from a peer made 614 MB of memory | Contact updates carry no messages; 20 hellos per link; a console that does not read is dropped |
| 9 | Medium | The hello held the node's whole summary: its own onion addresses, exact peer count, pruning height, plus the public-host. A caller who knew only the onion learned the IP address, or the reverse | Only user agent, implementation, version, declared BIPs, height, network and pruned |
| 10 | Medium | 256 throwaway keys filled every place for strangers, and nobody new could ever write | A quiet stranger makes room; at most 8 from one address block |
| 11 | Medium | Handshakes were timed by silence only, so one byte now and then held a slot; 128 of them locked everybody out | 20 seconds for the whole handshake, and one source holds an eighth of the slots |
| 12 | Medium | `save()` waited for 100 ms of quiet. A peer sending faster than that put it off without limit, and a crash lost all of it. A failed write was not retried | Throttled, retried, and shown in the console |
| 13 | Medium | The address was matched before the key, so a contact calling from an address a stranger had used (a shared exit, CGNAT) was refused with a false key alarm | The key is matched first |
| 14 | Medium | A contact list entry removed during an identify came back, unpinned and marked as the operator's own | Work in progress ends with the contact |
| 15 | Low-Medium | A 1.4 node behind a proxy still had NodeSignal dial public addresses directly, which shows the IP the operator was hiding | The node's proxy is used for every public address, also when the node is down [overlay] |
| 16 | Low-Medium | An `.onion` with a port or a trailing dot stuck to it was treated as an ordinary name and looked up in DNS | One strict host rule; an onion with a trailing dot is an onion |
| 17 | Low | Cancelling did not stop a deposit already on its way, and "held" lasted for ever | Checked again right before sending; ends with the relay's 7 days |
| 18 | Low | A letter could be played back to a recipient who had deleted it, months later | Mail older than 30 days is dropped |
| 19 | Low | The locked history still showed the text of messages waiting to be sent | Hidden like the rest |
| 20 | Low | A damaged `social.json` or `mailbox.json` was replaced by an empty one | Kept aside as `<name>.damaged-<time>` |

**Cryptography, stores and parsers**

| # | Severity | Finding | Fix |
|---|---|---|---|
| 21 | High | The 1.2 handshake let a peer be taken for someone whose public key it knew (it was never Noise) | Removed. The Noise handshake has a test for exactly this [noise] |
| 22 | High (port mapping on) | Patterns that run to the end of the text: a 256 KB reply from the router, or anything posing as one, froze the daemon for about nine seconds, again and again | Linear-time parsing, and only a few gateways are tried [portmap] |
| 23 | Medium (port mapping on) | A LAN device could answer with a LOCATION on 127.0.0.1 and have the daemon send a request to a local service | Loopback only when the reply came from this machine [portmap] |
| 24 | Medium | A signature was measured after decoding, and base64 decoding skips junk: a relay could pad anyone's post with tens of kilobytes, stored and passed on | Exactly 88 characters of canonical base64 [social] |
| 25 | Medium | `RegExp.test` turns its argument into text, so a list holding a fingerprint passed for a fingerprint, and some objects threw | Fields must be strings, in the daemon and the stores [social, mail test] |
| 26 | Medium | One room member could push out everybody else's messages | They push out their own first [social] |
| 27 | Medium | Plain COOKIE authentication would send Tor's cookie to whatever answers on the port and names the file | Not spoken any more; SAFECOOKIE only [torcontrol] |
| 28 | Medium | One stranger could fill a recipient's relay space | Strangers fill at most half, with limits per link and per source [mailbox] |
| 29 | Low | Restore skipped contacts known only by key, and lost the pin of a contact that had called before the restore | Merged, never replacing a key: a different one is held for review [backup] |
| 30 | Low | A tampered vault could ask scrypt for 2 GiB; a lease of years made port mapping renew in a tight loop; router text reached the log with terminal escapes | Capped, capped, cleaned [store, portmap] |

**Installers, setup and release**

| # | Severity | Finding | Fix |
|---|---|---|---|
| 31 | High (function) | `advertise on` wrote `uacomment=nodesignal:<onion>`. bitcoind refuses to start on a `:` there, so the node failed at its next restart | `nodesignal@<onion>`; the old line is found, reported by `status` and replaced [setup-core] |
| 32 | High | `install.js` printed torrc lines that put the web console on the onion. The Host check does not help: a remote client writes that header itself | Only the peer port, and a test over every installer text [setup-core] |
| 33 | High | A full disk left bitcoin.conf empty or cut short | The growing part is written first and taken back if it fails; the file keeps its inode [setup-core] |
| 34 | Medium | An account running the root-installed bitcoind on files of its own could steer setup to its bitcoin.conf and RPC address | Root's node, then the system-wide one. Between ordinary accounts setup does not guess: it changes nothing and prints the lines [setup-core] |
| 35 | Medium | Root waited for ever on a `-conf=` that is a FIFO | Regular files only, with a size limit [setup-core] |
| 36 | Medium | A failed .deb upgrade left the service stopped | It is started again [setup-core] |
| 37 | Medium | The Windows upgrade could leave half a program, or end itself together with the daemon | A complete copy first, then a rename; processes are ended one by one [winexe] |
| 38 | Low | bitcoin.conf was read unlike bitcoind reads it (sections, prefixes, first of several, test chains, relative paths, snap) | It follows bitcoind's rules [setup-core] |
| 39 | Low | A pre-release .deb sorted after its release, a version typed into the release workflow was checked line by line, and a tag could be reused for another commit | `~rc`, a check of the whole text, and a comparison of commits [updater] |

**Found while reading the code written for 1.5**

By the fourth reviewer, before the release, most of it with a script that
showed it. 40, 49, 50 and 52 were new in that code, and 43 and 44 are gaps in
the fix for 15. The others were in 1.4.0 as well, and the first three
reviewers had missed them. The tests named fail on the code before the fix;
52 to 54 were found by reading and have no test of their own.

| # | Severity | Finding | Fix |
|---|---|---|---|
| 40 | High | A node peer could write somebody else's onion into its user agent and call us. Its key was filed as the one found at that onion, and the first message to the onion's owner went to the caller | A caller is noted only at the address its call came from. For an onion, only our own call to it counts, and only a key that answered our call is pinned [onion] |
| 41 | Medium | The record left by a stranger's call was found before the contact the operator then added: no relay, and waiting messages stayed waiting | The contact the operator chose comes first, and the conversation moves with it [whose] |
| 42 | Medium | A contact filed without a key took the key of whoever called from its address, even a key known to be another contact's, and the waiting message went there | A known key is that contact, wherever it calls from [whose] |
| 43 | Medium | Until Tor or the node had answered after a start, addresses that belong behind a proxy were called directly | An onion we had before counts as Tor being here; until the node has answered once, no public address is called [direct] |
| 44 | Low | Beside a node on I2P only, public addresses were called directly, and an I2P name was looked up in DNS | Neither IPv4 nor IPv6 means hidden; I2P names are refused [direct] |
| 45 | Medium | An RPC reply cut off halfway left that poll unfinished for ever, and no other started: the map stood still | The cut is an error like any other [cutoff] |
| 46 | Medium | All waiting messages were written at once. Over 1 MB on a slow line we hung up on a peer that was reading, on every try | Sent in step with the connection, like room history and mail [backlog] |
| 47 | Low | One console frame with an odd `type` stopped the daemon, from any program on the machine when no login token is set | Ignored [frame] |
| 48 | Low | Signing out left consoles of that session connected; a second cookie of the same name, set by any local web server, locked the operator out | They are disconnected; every cookie of that name is tried [login] |
| 49 | Low | A link that leads only to a relay reset the port of a contact already filed | It says nothing about the port [whose] |
| 50 | Low | A second daemon behind one router raised a false key alarm for a contact at that address by calling us as a node peer | The alarm comes when it speaks as that contact [greeting] |
| 51 | Medium | After a new key was accepted, messages sealed to the old one stayed "held" at the relay, where nobody can open them any more | They are sent again [newkey] |
| 52 | Low | One relay that never confirms could hold all four places for deposits | Eight places, two per relay |
| 53 | Low | `social.json` or `mailbox.json` that exists but cannot be read was treated as absent, and the next save replaced it. A failed save was not tried again | Never written over, and tried again after a minute |
| 54 | Low | Peers could name IPv4-mapped loopback and link-local addresses for us to call | Refused |

**What the new parts add**

| Surface | What it exposes | What bounds it |
|---|---|---|
| Calls to peers that advertise | The called peer learns our NodeSignal name and key, and that it runs at the address the call came from. A peer can lie in its user agent and make us call its own address, or an onion it names, on a port of its choice | On by default only while our own node advertises; never below port 1024, never loopback or I2P; three at a time, with a growing pause after a failure; no message, no contact on either side [overlay] |
| Letters without a sender | A relay cannot tell its operator who fills it | Five per link and a budget per source; half the space at most; the letter names its sender to the recipient only [overlay, regress15] |
| Contact links with a relay in them | Whoever has the link learns the relay's address | The key in the link must match its fingerprint, and the relay must prove the key the link names [overlay] |

**Still open, in honest terms**

- A letter without a sender can be crowded out: a relay cannot tell a friend's
  from anyone else's, so all of them share half of the recipient's space
  there. About 100 junk letters fill it until the recipient collects. The
  sender's daemon keeps the message and goes on trying.
- When the node has never answered over RPC, messages to public addresses
  wait and say why. That is on purpose: calling them could show an address
  the node hides.
- One key links whatever addresses it is used at. An operator who is
  reachable by IP address and by onion can be recognised as one.
- NodeSignal still trusts a claimed room address enough to dial it (through
  Tor when it has an onion, directly otherwise).
- The .deb upgrade enables a service the operator had disabled, and purge
  leaves `nodesignal` listed in the debian-tor group.
- Setup does not read `rpcport` or `uacomment` from an `includeconf` file,
  and does not find a node that offers RPC on a non-loopback address only.
- The systemd unit has no `SystemCallFilter`; the release workflow names its
  Actions by tag, not by commit.
- Nothing here was tried on real Windows, a real bitcoind, a real Tor or
  Firefox. The tests use a mock node, a mock proxy and Chromium.

### What the reviewers found sound

The Noise handshake against its published vectors, the sealed boxes, the
signature checks after the fixes above, the update signature path, the action
token, and the escaping of peer text in the console.
