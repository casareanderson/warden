"""wireguard.py: parsing every `wg show` output, the silent baseline, new peer / new country / idle-peer-waking
messages, labels, and the promise that the script never asks for a private or preshared key. The router is faked."""
import importlib
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

# documentation-only keys and addresses (RFC 5737 / 3849)
IFKEY = "IFACEaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa="
CARD = "CARDbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb="
PHONE = "PHONEcccccccccccccccccccccccccccccccccccccc="
NEWP = "NEWPdddddddddddddddddddddddddddddddddddddddd="
GEO = {"192.0.2.10": "GB", "192.0.2.11": "GB", "198.51.100.7": "FR", "203.0.113.9": "RU", "2001:db8::5": "DE"}


class FakeGeo:
    def cc(self, ip):
        return GEO.get(ip, "")


def wg_out(peers, ifaces=(("wg0", IFKEY),)):
    """The SCRIPT's output as `wg show all …` prints it. peers: [(iface, key, endpoint, hs, rx, tx, ips, ka)]"""
    o = ["@@pk"] + [f"{i}\t{k}" for i, k in ifaces]
    o += ["@@ep"] + [f"{p[0]}\t{p[1]}\t{p[2]}" for p in peers]
    o += ["@@hs"] + [f"{p[0]}\t{p[1]}\t{p[3]}" for p in peers]
    o += ["@@tx"] + [f"{p[0]}\t{p[1]}\t{p[4]}\t{p[5]}" for p in peers]
    o += ["@@ips"] + [f"{p[0]}\t{p[1]}\t{p[6]}" for p in peers]
    o += ["@@ka"] + [f"{p[0]}\t{p[1]}\t{p[7]}" for p in peers]
    return "\n".join(o) + "\n"


@pytest.fixture()
def wg(tmp_path, monkeypatch):
    monkeypatch.setenv("WARDEN_DATA", str(tmp_path))
    monkeypatch.setenv("WARDEN_CONF", str(tmp_path / "warden.yml"))
    (tmp_path / "warden.yml").write_text(
        "estate: {name: test}\nnotify: {backend: none}\nrouter: {ssh: root@192.0.2.1, key: /nonexistent}\n"
        f"wireguard:\n  peers: {{'{CARD}': pocket}}\n  idle: ['{CARD}']\n")
    import wlib.config as c
    importlib.reload(c)
    import wlib.hosts, wlib.notify, wlib.views  # noqa: E401
    for m in (wlib.hosts, wlib.notify, wlib.views):
        importlib.reload(m)
    import wireguard
    importlib.reload(wireguard)
    sent, state = [], {"out": wg_out([]), "rc": 0}
    monkeypatch.setattr(wireguard, "send", lambda t: sent.append(t))
    monkeypatch.setattr(wireguard.hosts, "router_run", lambda cmd, timeout=20: (state["rc"], state["out"], ""))
    wireguard.sent, wireguard.state = sent, state

    def run(peers, **kw):
        state["out"] = wg_out(peers, **kw)
        return wireguard.collect(geo=FakeGeo(), watch={"RU": "Russia"})
    wireguard.run = run
    return wireguard


def peer(key, ep="(none)", hs=0, ips="192.0.2.209/32", rx=0, tx=0, ka="off", iface="wg0"):
    return (iface, key, ep, hs, rx, tx, ips, ka)


# ── parsing ──────────────────────────────────────────────────────────────────
def test_parse_every_wg_show_output(wg):
    text = wg_out([peer(CARD, "192.0.2.10:43012", 1796906775, "192.0.2.202/32", 6472, 3864),
                   peer(PHONE, "[2001:db8::5]:51820", 0, "192.0.2.203/32 2001:db8:1::3/128", ka="25"),
                   peer(NEWP, "(none)", 0, "(none)", iface="wg1")],
                  ifaces=(("wg0", IFKEY), ("wg1", IFKEY)))
    ifaces, peers = wg.parse(text)
    assert ifaces == {"wg0": IFKEY, "wg1": IFKEY}                 # the interface's own key is not a peer
    assert len(peers) == 3
    c = peers[("wg0", CARD)]
    assert (c["ip"], c["endpoint"], c["hs"], c["rx"], c["tx"], c["allowed_ips"], c["keepalive"]) == \
        ("192.0.2.10", "192.0.2.10:43012", 1796906775, 6472, 3864, "192.0.2.202/32", 0)
    p = peers[("wg0", PHONE)]
    assert p["ip"] == "2001:db8::5" and p["keepalive"] == 25 and p["allowed_ips"] == "192.0.2.203/32 2001:db8:1::3/128"
    n = peers[("wg1", NEWP)]
    assert n["ip"] == "" and n["endpoint"] == "" and n["allowed_ips"] == "" and n["hs"] == 0
    assert wg.parse("@@nowg\n") == (None, None)
    assert wg.parse("garbage\n@@ep\nonly-one-field\n") == ({}, {})
    assert wg.split_endpoint("(none)") == "" and wg.split_endpoint("[2001:db8::1]:1") == "2001:db8::1"


def test_script_never_prints_secrets(wg):
    s = wg.SCRIPT.lower()
    for bad in ("dump", "private", "preshared", "showconf", "wg-quick", "uci"):
        assert bad not in s, bad
    assert s.startswith("export lc_all=c") and s.rstrip().endswith("true")
    import re
    calls = [c.strip() for c in re.findall(r"(?<!-v )\bwg ([^;\n]+)", s)]
    assert sorted(calls) == sorted("show all " + x for x in ("public-key", "endpoints", "latest-handshakes",
                                                             "transfer", "allowed-ips", "persistent-keepalive"))


def test_router_run_uses_router_key_and_no_secret_in_argv(wg, monkeypatch):
    importlib.reload(wg.hosts)
    seen = {}
    monkeypatch.setattr(wg.hosts, "run", lambda argv, timeout=0, **k: seen.setdefault("argv", argv) and (0, "", ""))
    wg.hosts.router_run(wg.SCRIPT)
    a = seen["argv"]
    assert a[:3] == ["ssh", "-i", "/nonexistent"] and "StrictHostKeyChecking=accept-new" in a
    assert a[-2] == "root@192.0.2.1" and a[-1] == wg.SCRIPT


# ── behaviour ────────────────────────────────────────────────────────────────
def test_baseline_is_silent(wg):
    t = int(time.time())
    wg.run([peer(CARD, "192.0.2.10:1", t - 10, "192.0.2.202/32"), peer(PHONE, "198.51.100.7:1", t - 5)])
    assert wg.sent == []
    con = wg.db()
    assert con.execute("select count(*) from wg_peers").fetchone()[0] == 2
    assert con.execute("select status from wg_runs where src='router'").fetchone()[0] == "ok"
    assert con.execute("select note from runs where source='wireguard'").fetchone()[0].startswith("ok")


def test_new_peer_sends_one_message_and_removed_is_logged_only(wg):
    wg.run([peer(CARD, ips="192.0.2.202/32")])
    wg.run([peer(CARD, ips="192.0.2.202/32"), peer(NEWP, ips="192.0.2.207/32")])
    assert len(wg.sent) == 1
    assert wg.sent[0].startswith("🛡️ **New WireGuard peer** on router: 192.0.2.207/32 allowed 192.0.2.207/32")
    assert wg.sent[0].endswith("If that wasn't you, remove the peer on the router.")
    wg.run([peer(CARD, ips="192.0.2.202/32"), peer(NEWP, ips="192.0.2.207/32")])
    assert len(wg.sent) == 1                                          # seen again: quiet
    wg.run([peer(CARD, ips="192.0.2.202/32")])
    assert len(wg.sent) == 1                                          # removed: no message …
    ev = [r[0] for r in wg.db().execute("select event from wg_events order by id")]
    assert "removed" in ev and "new-peer" in ev                       # … but logged


def test_new_country_alerts_new_ip_does_not_by_default(wg):
    wg.run([peer(PHONE, "192.0.2.10:1")])                             # baseline: GB
    wg.run([peer(PHONE, "192.0.2.11:1")])                             # new IP, same country
    assert wg.sent == []
    wg.run([peer(PHONE, "198.51.100.7:1")])                           # new country
    assert len(wg.sent) == 1 and wg.sent[0].startswith("🔐 **WireGuard** — ")
    assert "new country, 198.51.100.7 (FR)" in wg.sent[0] and "red list" not in wg.sent[0]
    wg.run([peer(PHONE, "203.0.113.9:1")])                            # a red-list country is marked
    assert "red list (Russia)" in wg.sent[-1]
    ev = [r[0] for r in wg.db().execute("select event from wg_events where event like 'new-%' order by id")]
    assert ev == ["new-ip", "new-country", "new-country"]


def test_notify_new_ip_opt_in(wg, tmp_path):
    p = tmp_path / "warden.yml"
    p.write_text(p.read_text() + "  notify_new_ip: true\n")
    wg.config.cfg(reload=True)
    wg.run([peer(PHONE, "192.0.2.10:1")])
    wg.run([peer(PHONE, "192.0.2.11:1")])
    assert len(wg.sent) == 1 and "new address, 192.0.2.11 (GB)" in wg.sent[0]


def test_idle_peer_waking_alerts_once(wg):
    t = int(time.time())
    woke = lambda: [m for m in wg.sent if "normally off" in m]  # noqa: E731
    wg.run([peer(CARD, "(none)", 0, "192.0.2.202/32")])                  # baseline: never handshaken
    wg.run([peer(CARD, "192.0.2.10:1", t - 1300, "192.0.2.202/32")])     # it wakes
    assert len(woke()) == 1 and "**pocket** (`router`)" in woke()[0] and "(GB)" in woke()[0]
    wg.run([peer(CARD, "192.0.2.10:1", t - 1300, "192.0.2.202/32")])     # nothing new
    wg.run([peer(CARD, "192.0.2.10:1", t - 1000, "192.0.2.202/32")])     # a rekey 5 min later: same session
    assert len(woke()) == 1
    wg.run([peer(CARD, "192.0.2.10:1", t - 5, "192.0.2.202/32")])        # a fresh session after 16 min quiet: re-armed
    assert len(woke()) == 2
    wg.run([peer(CARD, "192.0.2.10:1", t - 1, "192.0.2.202/32")])        # still active: no repeat
    assert len(woke()) == 2
    assert wg.db().execute("select active from wg_peers").fetchone()[0] == 1


def test_idle_peer_short_session_between_polls_is_caught(wg):
    t = int(time.time())
    wg.run([peer(CARD, "(none)", 0, "192.0.2.202/32")])
    wg.run([peer(CARD, "192.0.2.10:1", t - 250, "192.0.2.202/32")])      # handshook and went quiet inside one window
    assert len([m for m in wg.sent if "normally off" in m]) == 1


def test_non_idle_peer_waking_is_quiet(wg):
    t = int(time.time())
    wg.run([peer(PHONE, "192.0.2.10:1", 0)])
    wg.run([peer(PHONE, "192.0.2.10:1", t)])
    assert wg.sent == []


def test_labels(wg):
    assert wg.label_for(CARD, {CARD: "pocket"}, "192.0.2.202/32") == "pocket"
    assert wg.label_for(PHONE, {}, "192.0.2.203/32 2001:db8:1::3/128") == "192.0.2.203/32"
    assert wg.label_for(PHONE, {}, "") == PHONE[:8] + "…"
    wg.run([peer(CARD, ips="192.0.2.202/32"), peer(PHONE, ips="192.0.2.203/32")])
    labels = {r[0]: r[1] for r in wg.db().execute("select pubkey, label from wg_peers")}
    assert labels == {CARD: "pocket", PHONE: "192.0.2.203/32"}


def test_missing_wg_is_blind_not_silent(wg):
    wg.state["out"] = "@@nowg\n"
    wg.collect(geo=FakeGeo(), watch={})
    con = wg.db()
    r = con.execute("select status, note from wg_runs where src='router'").fetchone()
    assert r[0] == "error" and "wg not found" in r[1]
    assert con.execute("select note from runs where source='wireguard'").fetchone()[0].startswith("BLIND")
    wg.state.update(rc=255, out="")
    wg.collect(geo=FakeGeo(), watch={})
    assert wg.sent == []


def test_host_source_via_container(wg, tmp_path, monkeypatch):
    p = tmp_path / "warden.yml"
    p.write_text(p.read_text() + "  hosts: [{target: 'host:192.0.2.5', container: netbird}]\n"
                 "hosts:\n  - {name: nas, kind: linux, ssh: admin@192.0.2.5}\n")
    wg.config.cfg(reload=True)
    calls = []
    monkeypatch.setattr(wg.hosts, "remote",
                        lambda t, cmd, **k: calls.append((t["target"], cmd, k)) or (0, wg_out([]), ""))
    wg.collect(geo=FakeGeo(), watch={})
    assert calls and calls[0][0] == "host:192.0.2.5" and calls[0][1].startswith("docker exec netbird sh -c ")
    assert [r[0] for r in wg.db().execute("select src from wg_runs order by src")] == ["host:192.0.2.5", "router"]
    p.write_text(p.read_text().replace("container: netbird", "container: 'x; rm -rf /'"))
    wg.config.cfg(reload=True)
    calls.clear()
    wg.collect(geo=FakeGeo(), watch={})
    assert calls == []                                                # a bad container name never reaches a shell


def test_views_search_mcp_and_unit(wg):
    t = int(time.time())
    wg.run([peer(CARD, "(none)", 0, "192.0.2.202/32")])
    wg.run([peer(CARD, "203.0.113.9:1", t, "192.0.2.202/32")])
    import wlib.views as views
    w = views.wireguard()
    assert w["enabled"] and w["peers"][0]["label"] == "pocket" and w["peers"][0]["idle_listed"]
    assert w["peers"][0]["active"] == 1 and {e["event"] for e in w["events"]} >= {"woke", "new-country"}
    assert "baseline" not in {e["event"] for e in w["events"]}
    rows = views.search("type:wg")["rows"]
    assert rows and all(r["type"] == "wg" for r in rows)
    import wlib.mcp as mcp
    importlib.reload(mcp)
    assert "warden_wireguard" in mcp.BY_NAME
    from wlib import units
    assert units.UNITS["warden-wireguard"][0] == "router" and units.UNITS["warden-wireguard"][2] == ["wireguard.py"]
