# Known issues

The honest list. warden runs in **detect-only** by default, where none of the
enforcement caveats below apply. Read this before you flip `enforce: true`.

## Enforcement is less proven than detection

- **The Cloudflare enforcement path is well-tested locally but still not
  confirmed on a live account.** warden proposes bans continuously and those
  proposals are correct; `cf_ban()` appends to the zone's `warden: blocklist`
  **WAF custom rule** — Cloudflare's current equivalent of the retired firewall
  APIs, the same rule `edgeban.py` maintains — instead of the legacy account IP
  Access Rules API. That request shape is unit-tested against a fake API, a test
  asserts it is byte-for-byte the same requests `edgeban.py sync` produces, and
  further tests prove the read-back guard: a write the fake API silently drops is
  detected and reported, as is a write that lands the blocklist rule but loses an
  existing WAF rule — so `cf_ban()` never claims a ban it did not verify.
  What a local test still cannot prove is that *your* account's endpoint accepts
  writes, so before you trust `enforce: true`, run `edgeban.py sync` once and
  confirm the rule lands in Cloudflare. Detect-only does not call `cf_ban()`.
- **An allowlist that is stale is worse than no allowlist.** `net_overlaps_allow()`
  is what stops a `/24` roll-up from containing your own WAN address and banning
  you at the edge, and the log-side roll-up now reads `self-ips.txt` too — the
  same "addresses that are us" set edgeban already honours — so a `/24` holding
  an address you listed there is refused, not just one in `warden.yml allow`. It
  is tested (own `/24`, own `/16`, RFC1918 and Cloudflare's ranges are all
  refused; a genuinely hostile `/24` is still bannable). warden now keeps the
  list current itself: each run discovers the live WAN address from Cloudflare's
  trace endpoint and rewrites the auto line in `self-ips.txt` when the lease has
  moved, so a dynamic lease no longer needs a manual edit. Discovery is
  best-effort — an offline box falls back to whatever the file already holds,
  and the file remains the manual override for addresses warden cannot discover.
- **Enforced bans expire and are unblocked on lapse.** `cf_unban()` removes a
  lapsed address from the `warden: blocklist` rule once `expires` passes, so
  edge rules no longer pile up until cleared by hand. It shares `_cf_adjust()`
  with `cf_ban()` — the same requests `edgeban.py sync` produces — and is
  unit-tested end-to-end: a lapsed ban is removed, an unexpired one is left
  alone, and a failed unban keeps the row `active` so the next sweep retries.
  Only the live-account write is unproven; confirm with `edgeban.py sync` once,
  as for banning.

## Detection edges

- **cloudflared logs the edge IP, not the client**, so attacks seen only in the <!-- steward: skip (advice, design or upstream; not for the coding agent) -->
  tunnel log are recorded but unattributed — they score the target, not a
  bannable address. Attribution has to come from the access log.

## Coupling

The collectors are configurable (`sources:` in warden.yml: SSH target, container,
log path) but the **parsers** assume six formats: NGINX/NPMplus access logs,
Authelia, cloudflared, Caddy (JSON), Traefik (CLF) and Authentik. Other proxies
or SSO portals need a parser; the scoring, timestamp handling, dedup, /24
roll-up and edge-ban logic are general.

## v2: API, MCP and approvals

- **Serve it over TLS.** `/api/v1` and `/mcp` use bearer tokens. Over plain HTTP <!-- steward: skip (advice, design or upstream; not for the coding agent) -->
  on an untrusted network a token can be sniffed — put warden behind a TLS proxy
  before agents on other machines connect to it.
- **Your proxy must not put a login page in front of `/mcp` or `/api/v1`.** An MCP <!-- steward: skip (advice, design or upstream; not for the coding agent) -->
  client cannot follow a redirect; it receives HTML, reports a parse error, and the
  real cause is invisible from the agent's side.
- **A dashboard approval is the owner's approval.** Anyone who can reach the console <!-- steward: skip (advice, design or upstream; not for the coding agent) -->
  can approve a patch plan. That is why the console binds to localhost and expects
  auth in front of it — don't expose it without some.
- **Large estates make big MCP answers.** Tool results are capped at 200 KB and
  say so when truncated; ask narrower questions (a target, an IP, fewer hours).
- **Vulnerability matching needs OSV.dev to see new advisories.** When it is unreachable the scan no longer
  errors per target: it matches against the advisories already fetched into the local cache and marks the
  target `stale` (Alpine also falls back to its cached secdb). What a `stale` result cannot show is an
  advisory never fetched — a new CVE, or a package first seen that day — so it can under-report until OSV
  is reachable again.
- **Package types not read inside images:** Java jars, Ruby gems, .NET, and Go binaries older than
  Go 1.18 (counted in the target's note). Rust binaries are read only when built with `cargo auditable`.
  PHP composer packages are read from each image's `vendor/composer/installed.json` (2026-10-11).
- **Renamed forks are matched by their import name.** A PyPI fork republished under a new name (e.g.
  `unclecode-litellm`, a litellm 1.81 fork) keeps the original import name in its `top_level.txt`, which the
  collector now reads and queries too, so it matches the original project's advisories. A fork that also renames
  the import module leaves no name to match and is still invisible.

## netscan

- **It is layer 2, so it only sees networks you have an interface on.** Adding a <!-- steward: skip (advice, design or upstream; not for the coding agent) -->
  network to `netscan.yml` without an interface on it returns zero hosts
  **silently** — which reads identically to "that network is clean". Do not list
  a VLAN you cannot ARP.
- **`learn_hours` is not optional.** An ARP sweep only sees devices that are <!-- steward: skip (advice, design or upstream; not for the coding agent) -->
  awake. Two sweeps twelve minutes apart here returned 48 then 46 devices, and
  six of the "new" ones were bulbs and a TV that had been asleep. Setting it to
  0 turns those into permanent false alarms.
- **OUI tables go stale.** nmap's shipped vendor table did not know a prefix
  that accounted for 17 hosts. `OUI_EXTRA` patches verifiable gaps only, and
  `tests/test_netscan.py` now refuses a guessed entry: a vendor name is worse
  than a blank one, because it makes an unknown device look identified.
  Unknown prefixes still read `unknown (OUI … not in table)`.

## edge-sentry

- **Not deployed by this repo.** `deploy.py` needs a Cloudflare token with <!-- steward: skip (advice, design or upstream; not for the coding agent) -->
  Workers Scripts:Edit *and* Zone Workers Routes:Edit, and `DEPLOY.md` spells
  out how to prove you have Edit rather than Read.
- **It reports, it never blocks.** That is deliberate and should stay that way; <!-- steward: skip (advice, design or upstream; not for the coding agent) -->
  put blocking in WAF rules where a dashboard can revert it.
- **Cloudflare rejects path traversal at the protocol layer**, with a 400, <!-- steward: skip (advice, design or upstream; not for the coding agent) -->
  before custom rules run. A `../` clause in a WAF rule is dead code. Harmless,
  but do not count it as coverage.

## Threat-list blocking (planned) — rules decided before it is built

A reader pointed out (2026-10-10) that feeds which mark whole cloud ASNs as "proxy" cause collateral damage when turned
into bans: CI and monitoring egress share those ranges. warden does not ban from threat lists today (feeds only alert
about your own devices; edge bans come from behaviour against your own site, approved by you). When list-based blocking
is added it will follow these rules:

- **Never on one source.** A datacenter / proxy / hosting mark needs at least two independent, specialised sources.
  A single-source datacenter mark is treated as noise.
- **Challenge, not block,** for datacenter ranges, so legitimate automated traffic can still pass.
- **A service-egress allowlist** (published ranges such as GitHub's meta API for Actions and webhooks, your uptime
  checkers, ACME validation) is never banned. This also applies to today's edge-ban proposals.
- **No range wider than a /24,** never a whole ASN or cloud provider.

## Incidents (shadow)

- **Shadow only.** The model's actions are recorded, never carried out, and there is no setting to change that yet.
  Agreement with the owner was 2 of 5 on the first run: it asks for box checks on integrity changes the owner had
  already accepted. <!-- steward: skip (design: the point of shadow mode is to measure this before trusting it) -->
- **Suricata decoder anomalies are left out.** Low-severity "Generic Protocol Command Decode" and `anomaly` alerts
  (one-way replies, odd timestamps) were 2,000+ a week and made a search engine's /24 look like an attacker. A real
  attack that only shows up as a decoder anomaly would be missed by incidents (it's still in the IDS table).
- **Direction is guessed from which side is outside.** A reply from an outside server counts as that server being the
  source. Low-severity noise is filtered, but a high-severity alert on reply traffic would still open an incident for
  the outside /24.
- **Incidents join by entity only** (an outside /24, a box, a device). A single address hitting the edge and then a box
  links through shared facts (a sign-in from it), not by time alone.

## Heartbeat and sign-ins (v3)

- **Containers inside Docker are not heartbeat-checked one by one.** A stopped container on a box that is up still
  looks fine. On the author's estate a host OS update left three `unless-stopped` containers (the reverse proxy among
  them) stopped after the reboot, because the update had run `docker stop` on them, and nothing in warden flagged it.
  Watching declared containers is the next step.
- **Sign-ins that write no log line are only seen while they are open.** `pct exec`, `lxc-attach` and the Proxmox
  web console don't write a sign-in line, so warden now also reads each box's process table and records a shell still
  attached directly under the container's init on a real tty as an `attach` sign-in. A session that opened and closed
  between two 15-minute sweeps still leaves no trace.
- **A shared key hides its users.** "Self" is any key that lives on the warden box. If another job on that box signs <!-- steward: skip (advice, design or upstream; not for the coding agent) -->
  in with the same key, it is left out too. Give jobs their own keys and name them in `logins.known_keys`.
- **Container sign-ins still need Proxmox** (`pct exec`). Docker containers are now heartbeat-checked — a `docker`
  host's running and stopped containers are seen, and a restart reads as a reboot — but sign-ins *inside* containers
  are only read from LXC over `pct exec`; a container on another hypervisor shows up/down yet its sign-ins are not.

## WireGuard peer watch

- **Short sessions blur together.** warden polls every 5 minutes and the kernel keeps only the *latest* handshake and
  endpoint. A session shorter than about 5 minutes is still caught (an idle-listed device's new handshake alerts even
  if it is already over), but two sessions inside one window look like one, and an endpoint used only by the earlier
  one is never seen.
- **Mobile endpoint churn.** A phone on mobile data changes public address constantly, so a new address is not an
  alert by default — only a new country is (`notify_new_ip: true` turns addresses on). Country is DB-IP's guess; a
  carrier's CGNAT exit can sit in a neighbouring country.
- **An idle device's "woke" alert re-arms after 15 minutes of quiet.** A device used twice within 15 minutes is one
  message, not two.
- **`wg` needs root** (CAP_NET_ADMIN). On the router that is the SSH user; on `wireguard.hosts` warden uses the host's
  root path (sudo or `root_via: docker`). A box with no `wg` binary is reported as blind, never as "no peers".
  Docker-appliance OSes may ship no `wg`, and the NetBird client container has none either — NetBird's `wt0` peers
  are not readable this way (NetBird's own management server is the place to watch them).
- **GL.iNet firmware paths are partly verified.** On GL.iNet 4.x firmware a peer set up as a plain OpenWrt
  `proto wireguard` interface shows in `wg show all` and is read correctly. Interfaces made by GL.iNet's own VPN
  server/client UI were not tested live (none was up), but they use the same kernel `wg` interface.
- **Only peers on interfaces that are up are seen.** A configured-but-down interface has no kernel peer table.

## Hermes agent tracking

- **`ss` is a snapshot.** `agents.py` polls every 10 minutes; a connection that opens and closes between polls is
  not seen. It catches steady talkers (beacons, long transfers), not a single sub-second request.
- **Attribution needs root on the agent host.** Without it, `ss` only annotates warden's own user's sockets; the
  rest are counted but shown as unattributed, never guessed.
- **Destinations are IPs first.** The threat check is reliable on the destination IP (C2/botnet feeds); mapping an
  IP back to the domain the agent intended is best-effort, so domain-feed and red-list matches depend on a resolver
  log being available.
- **Interactive tools are out of scope by design.** Claude Code, ssh and system daemons are in `agents.ignore`;
  this watches the autonomous Hermes agents, not a person at a keyboard.
