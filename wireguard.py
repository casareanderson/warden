#!/usr/bin/env python3
"""wireguard.py — who is on the WireGuard tunnels, and from where (owner 2026-12-10: "WireGuard peer watch on the router (never runs wg show dump)")

  wireguard.py            read every WireGuard peer on the router (+ wireguard.hosts) (timer: every 5 min)
  wireguard.py --list     print the current peers

Why. A WireGuard peer is a standing key to the LAN: whoever holds its private key can come in from anywhere, and the
router logs nothing when they do. The only trace is in the kernel's own peer table — the latest handshake, the
endpoint it came from and the bytes moved — so warden reads that table every 5 minutes and remembers what it saw.

What it reads. Only `wg show all public-key | endpoints | latest-handshakes | transfer | allowed-ips |
persistent-keepalive`. Never `wg show … dump` or `wg showconf`: those print the interface's PRIVATE key and every
peer's preshared key, and a test fails if the script ever contains them. Public keys are public by design.

What it says. Each source's first run is a silent baseline. After that:
  • a peer that wasn't there before → 🛡️ New WireGuard peer (a removed peer is only logged);
  • a peer's endpoint in a country it has never come from → 🔐 message (a new IP in a known country only with
    `wireguard.notify_new_ip: true`, because a phone on mobile data changes address all day), red-list countries
    marked from redlist.yml;
  • a peer listed in `wireguard.idle` (a device that is normally off) making a new handshake → 🔐 once per session,
    even if the session ended before the poll. The alert re-arms only after the peer has been quiet for REARM_S, so a
    session's own rekeys never page twice.
"Active" = a handshake within `wireguard.active_s` seconds (default 180, WireGuard's own session-key lifetime).

Sources. The router (`router.ssh`, `router.key`, the same SSH the router jobs use) and, optionally,
`wireguard.hosts: [{target: host:<ip>, container: ""}]` — a declared host read as root, or `docker exec <container>`
when `wg` lives in a container. `wg` needs root (CAP_NET_ADMIN) on every source.

Detect-only. Read-only on every box; nothing is installed.
"""
import os
import re
import sqlite3
import sys
import time
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from wlib import config, hosts, notify  # noqa: E402

DB = config.DB
KEEP_DAYS = 90             # events and endpoint history
REARM_S = 900              # an idle peer's "woke" alert re-arms only after this long with no handshake

# one script per source; LC_ALL=C, @@section markers, ends with `true`. Never dump/showconf (private + preshared keys).
SCRIPT = """export LC_ALL=C
command -v wg >/dev/null 2>&1 || { echo @@nowg; exit 0; }
echo @@pk; wg show all public-key
echo @@ep; wg show all endpoints
echo @@hs; wg show all latest-handshakes
echo @@tx; wg show all transfer
echo @@ips; wg show all allowed-ips
echo @@ka; wg show all persistent-keepalive
true
"""
CONTAINER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def utc(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def db():
    con = sqlite3.connect(DB, timeout=60)
    con.row_factory = sqlite3.Row
    con.executescript("""
      create table if not exists wg_peers(src text, iface text, pubkey text, label text, endpoint text, ip text,
        cc text, allowed_ips text, hs_epoch integer, rx integer, tx integer, first_seen text, last_seen text,
        last_active text, active integer default 0, primary key(src, iface, pubkey));
      create table if not exists wg_endpoints(src text, pubkey text, ip text, cc text, first_seen text, last_seen text,
        n integer, primary key(src, pubkey, ip));
      create table if not exists wg_events(id integer primary key, ts text, src text, pubkey text, event text,
        detail text);
      create index if not exists wg_events_ts on wg_events(ts);
      create table if not exists wg_runs(src text primary key, ts text, status text, note text);
      create table if not exists runs(id integer primary key, ts text, source text, lines integer, parsed integer,
        note text);
    """)
    return con


# ── config ───────────────────────────────────────────────────────────────────
def settings():
    c = config.get("wireguard") or {}
    return {"peers": {str(k): str(v) for k, v in (c.get("peers") or {}).items()},
            "idle": {str(k) for k in (c.get("idle") or [])},
            "notify_new_ip": bool(c.get("notify_new_ip", False)),
            "notify_new_country": bool(c.get("notify_new_country", True)),
            "active_s": int(c.get("active_s") or 180),
            "hosts": [h for h in (c.get("hosts") or []) if isinstance(h, dict) and h.get("target")]}


def short(pubkey):
    return (pubkey or "")[:8] + "…"


def label_for(pubkey, peers, allowed=""):
    """The owner's name for a peer (wireguard.peers), else its tunnel address, else a short key."""
    if peers.get(pubkey):
        return peers[pubkey]
    first = (allowed or "").split(" ")[0].split(",")[0]
    return first or short(pubkey)


# ── parsing ──────────────────────────────────────────────────────────────────
def split_endpoint(ep):
    """'203.0.113.5:51820' / '[2001:db8::1]:51820' → host; '(none)' or '' → ''."""
    ep = (ep or "").strip()
    if not ep or ep == "(none)":
        return ""
    host, sep, _port = ep.rpartition(":")
    return (host if sep else ep).strip("[]")


def parse(text):
    """`SCRIPT` output → ({iface: own pubkey}, {(iface, pubkey): peer dict}). None, None when `wg` is missing.
    Unparseable lines are skipped, never guessed."""
    ifaces, peers, section = {}, {}, None
    for line in (text or "").splitlines():
        line = line.rstrip("\r\n")
        if line == "@@nowg":
            return None, None
        if line.startswith("@@"):
            section = line[2:]
            continue
        f = line.split("\t")
        if section == "pk":
            if len(f) == 2 and f[0]:
                ifaces[f[0]] = f[1]
            continue
        if len(f) < 3 or not f[0] or not f[1]:
            continue
        p = peers.setdefault((f[0], f[1]), {"iface": f[0], "pubkey": f[1], "endpoint": "", "ip": "", "hs": 0,
                                            "rx": 0, "tx": 0, "allowed_ips": "", "keepalive": 0})
        if section == "ep":
            p["endpoint"] = "" if f[2] == "(none)" else f[2]
            p["ip"] = split_endpoint(f[2])
        elif section == "hs":
            p["hs"] = int(f[2]) if f[2].isdigit() else 0
        elif section == "tx":
            p["rx"] = int(f[2]) if f[2].isdigit() else 0
            p["tx"] = int(f[3]) if len(f) > 3 and f[3].isdigit() else 0
        elif section == "ips":
            p["allowed_ips"] = "" if f[2] == "(none)" else " ".join(f[2].split())
        elif section == "ka":
            p["keepalive"] = int(f[2]) if f[2].isdigit() else 0
    return ifaces, peers


# ── reading the sources ──────────────────────────────────────────────────────
def sources(s=None):
    """[(src, fetch())] — the router first, then each wireguard.hosts entry."""
    s = s or settings()
    out = []
    if config.get("router.ssh"):
        out.append(("router", lambda: hosts.router_run(SCRIPT, timeout=20)))
    for h in s["hosts"]:
        tid, ctr = str(h["target"]), str(h.get("container") or "")
        out.append((tid, lambda tid=tid, ctr=ctr: _host_fetch(tid, ctr)))
    return out


def _host_fetch(tid, ctr):
    t = hosts.find(tid)
    if not t:
        raise RuntimeError(f"{tid} is not a declared host")
    if ctr:
        if not CONTAINER.match(ctr):
            raise RuntimeError(f"{tid}: bad container name")
        return hosts.remote(t, f"docker exec {ctr} sh -c {hosts.sh_quote(SCRIPT)}", timeout=30)
    return hosts.remote(t, SCRIPT, timeout=30, root=True)


# ── storing + deciding ───────────────────────────────────────────────────────
def store(con, src, peers, s, geo, watch, ts=None, now_epoch=None):
    """Write one source's peers; return the message lines (new peers, other lines) for after the commit."""
    ts = ts or now()
    t_now = int(now_epoch if now_epoch is not None else time.time())
    baseline = not con.execute("select 1 from wg_runs where src=? and status='ok'", (src,)).fetchone()
    new_peers, lines = [], []
    seen = set()
    for (iface, pub), p in sorted(peers.items()):
        seen.add((iface, pub))
        label = label_for(pub, s["peers"], p["allowed_ips"])
        cc = geo.cc(p["ip"]) if p["ip"] else ""
        active = 1 if p["hs"] and t_now - p["hs"] <= s["active_s"] else 0
        last_active = utc(p["hs"]) if p["hs"] else None
        prev = con.execute("select * from wg_peers where src=? and iface=? and pubkey=?", (src, iface, pub)).fetchone()
        con.execute("""insert into wg_peers(src,iface,pubkey,label,endpoint,ip,cc,allowed_ips,hs_epoch,rx,tx,first_seen,
                       last_seen,last_active,active) values(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                       on conflict(src,iface,pubkey) do update set label=excluded.label, endpoint=excluded.endpoint,
                       ip=excluded.ip, cc=excluded.cc, allowed_ips=excluded.allowed_ips, hs_epoch=excluded.hs_epoch,
                       rx=excluded.rx, tx=excluded.tx, last_seen=excluded.last_seen,
                       last_active=coalesce(excluded.last_active, wg_peers.last_active), active=excluded.active""",
                    (src, iface, pub, label, p["endpoint"], p["ip"], cc, p["allowed_ips"], p["hs"], p["rx"], p["tx"],
                     ts, ts, last_active, active))
        if prev is None:
            con.execute("insert into wg_events(ts,src,pubkey,event,detail) values(?,?,?,?,?)",
                        (ts, src, pub, "baseline" if baseline else "new-peer",
                         f"{iface}: {label} allowed {p['allowed_ips'] or '(none)'}"))
            if not baseline:
                new_peers.append((label, p["allowed_ips"] or "(none)"))
        # endpoint history: a country never seen for this peer → message (a new IP only if asked)
        if p["ip"]:
            cur = con.execute("insert or ignore into wg_endpoints(src,pubkey,ip,cc,first_seen,last_seen,n) "
                              "values(?,?,?,?,?,?,1)", (src, pub, p["ip"], cc, ts, ts))
            if cur.rowcount != 1:
                con.execute("update wg_endpoints set last_seen=?, n=n+1, cc=? where src=? and pubkey=? and ip=?",
                            (ts, cc, src, pub, p["ip"]))
            elif not baseline and prev is not None:
                new_cc = bool(cc) and not con.execute(
                    "select 1 from wg_endpoints where src=? and pubkey=? and cc=? and ip!=?",
                    (src, pub, cc, p["ip"])).fetchone()
                red = f" — red list ({watch[cc]})" if cc and cc in watch else ""
                where = f"{p['ip']} ({cc or 'unknown country'})"
                con.execute("insert into wg_events(ts,src,pubkey,event,detail) values(?,?,?,?,?)",
                            (ts, src, pub, "new-country" if new_cc else "new-ip", where + red))
                if (new_cc and s["notify_new_country"]) or s["notify_new_ip"] or red:
                    lines.append(f"• **{label}** (`{src}`): came in from a "
                                 f"{'new country' if new_cc else 'new address'}, {where}{red}")
        # an idle-listed peer handshaking = that device is in use. Keyed on a NEW handshake since the last poll, not
        # on "active now", so a session that opened and closed between two polls is still caught.
        fresh = bool(p["hs"]) and prev is not None and p["hs"] > (prev["hs_epoch"] or 0)
        if pub in s["idle"] and fresh and not baseline and not prev["active"]:
            quiet = (p["hs"] - int(datetime.strptime(prev["last_active"], "%Y-%m-%d %H:%M:%S")
                                   .replace(tzinfo=timezone.utc).timestamp())) if prev["last_active"] else None
            if quiet is None or quiet >= REARM_S:
                where = f" from {p['ip']} ({cc or '?'})" if p["ip"] else ""
                con.execute("insert into wg_events(ts,src,pubkey,event,detail) values(?,?,?,?,?)",
                            (ts, src, pub, "woke", f"handshake {last_active} UTC{where}"))
                lines.append(f"• **{label}** (`{src}`): normally off, handshook at {last_active[11:16]} UTC{where}")
        if prev is not None and prev["active"] and not active:
            con.execute("insert into wg_events(ts,src,pubkey,event,detail) values(?,?,?,?,?)",
                        (ts, src, pub, "idle", f"last handshake {last_active or 'never'} UTC"))
    for r in con.execute("select iface, pubkey, label from wg_peers where src=?", (src,)).fetchall():
        if (r["iface"], r["pubkey"]) not in seen:      # removed on the router: logged, never a message
            con.execute("delete from wg_peers where src=? and iface=? and pubkey=?", (src, r["iface"], r["pubkey"]))
            con.execute("insert into wg_events(ts,src,pubkey,event,detail) values(?,?,?,?,?)",
                        (ts, src, r["pubkey"], "removed", f"{r['iface']}: {r['label']}"))
    return new_peers, lines


def messages(src, new_peers, lines):
    """Message text for one source (heartbeat's shape: emoji + bold title, bullets, 10-line cap, one action line)."""
    out = []
    end = "If that wasn't you, remove the peer on the router."
    if new_peers:
        if len(new_peers) == 1:
            label, ips = new_peers[0]
            out.append(f"🛡️ **New WireGuard peer** on {src}: {label} allowed {ips}\n{end}")
        else:
            body = "\n".join(f"• **{label}** (`{src}`): allowed {ips}" for label, ips in new_peers[:10])
            more = f"\n… +{len(new_peers) - 10} more → warden · Network" if len(new_peers) > 10 else ""
            out.append(f"🛡️ **New WireGuard peers** on {src}:\n{body}{more}\n{end}")
    if lines:
        more = f"\n… +{len(lines) - 10} more → warden · Network" if len(lines) > 10 else ""
        out.append("🔐 **WireGuard** — a tunnel peer did something new:\n" + "\n".join(lines[:10]) + more + f"\n{end}")
    return out


def send(text):
    try:
        notify.send(text)
    except Exception as e:  # noqa: BLE001
        print(f"notify: {e}")
    print(text)


def collect(con=None, geo=None, watch=None):
    con = con or db()
    s = settings()
    if geo is None:
        from geo import Geo
        geo = Geo()
    if watch is None:
        try:
            from wlib import views
            watch = views.redlist()["watch"]
        except Exception:  # noqa: BLE001 — a missing red list must not cost us the peer watch
            watch = {}
    srcs = sources(s)
    ts = now()
    if not srcs:
        con.execute("insert into runs(ts,source,lines,parsed,note) values(?,?,0,0,?)",
                    (ts, "wireguard", "skipped: no router configured (router.ssh) and no wireguard.hosts"))
        con.commit()
        print("wireguard: no router and no wireguard.hosts — nothing to do")
        return 0
    outbox, n_peers, n_ok, notes = [], 0, 0, []
    for src, fetch in srcs:
        try:
            rc, out, err = fetch()
        except Exception as e:  # noqa: BLE001
            rc, out, err = -1, "", str(e)
        ifaces, peers = parse(out) if rc == 0 else (None, None)
        if rc != 0 or ifaces is None:
            why = "wg not found (needs wireguard-tools, run as root)" if rc == 0 else \
                  ((err or "").strip()[:160] or f"exit {rc}")
            con.execute("insert into wg_runs values(?,?,?,?) on conflict(src) do update set ts=excluded.ts, "
                        "status=excluded.status, note=excluded.note", (src, ts, "error", why))
            notes.append(f"{src}: {why}")
            continue
        new_peers, lines = store(con, src, peers, s, geo, watch, ts)
        con.execute("insert into wg_runs values(?,?,?,?) on conflict(src) do update set ts=excluded.ts, "
                    "status='ok', note=excluded.note",
                    (src, ts, "ok", f"{len(ifaces)} interface(s), {len(peers)} peer(s)"))
        n_peers += len(peers)
        n_ok += 1
        notes.append(f"{src}: {len(peers)} peer(s)")
        outbox += messages(src, new_peers, lines)
    con.execute("delete from wg_events where ts < datetime('now', ?)", (f"-{KEEP_DAYS} days",))
    con.execute("delete from wg_endpoints where last_seen < datetime('now', ?)", (f"-{KEEP_DAYS} days",))
    con.execute("insert into runs(ts,source,lines,parsed,note) values(?,?,?,?,?)",
                (ts, "wireguard", n_peers, n_ok, ("ok" if n_ok == len(srcs) else "BLIND: ") + "; ".join(notes)[:180]))
    con.commit()                       # commit BEFORE any notify call
    for text in outbox:
        send(text)
    return 0


def main():
    con = db()
    if "--list" in sys.argv[1:]:
        for r in con.execute("select * from wg_peers order by src, iface, label"):
            print(f"{r['src']:<16} {r['iface']:<10} {r['label']:<20} {'ACTIVE' if r['active'] else 'idle':<7} "
                  f"last {r['last_active'] or 'never':<20} from {r['ip'] or '—'} {r['cc'] or ''}  "
                  f"rx {r['rx']} tx {r['tx']}  allowed {r['allowed_ips'] or '—'}")
        for r in con.execute("select * from wg_runs order by src"):
            print(f"run {r['src']}: {r['status']} at {r['ts']} — {r['note']}")
        return 0
    return collect(con)


if __name__ == "__main__":
    sys.exit(main())
