"""Realizable attacks on Gotham: the extractor driven from packet tables, and the
packet transform of src/acre/attacks/realizable/gotham_packets.py, on synthetic traffic."""
import io
import socket
import os
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "3")
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import dpkt  # noqa: E402

from acre.attacks.realizable import gotham_packets as G  # noqa: E402
from acre.extract import gotham as X  # noqa: E402

ATT, VIC, OTHER = 0x0A000001, 0x0A000002, 0x0A000003
NAMES = ["Benign", "Telnet Brute Force", "Mirai UDP Flooding"]
BENIGN, BRUTE, FLOOD = 0, 1, 2


def ip_bytes(x):
    return int(x).to_bytes(4, "big")


def frame(src, dst, sport, dport, proto, payload=b"", flags=0):
    if proto == G.TCP:
        l4 = dpkt.tcp.TCP(sport=sport, dport=dport, flags=flags, data=payload)
    else:
        l4 = dpkt.udp.UDP(sport=sport, dport=dport, data=payload)
        l4.ulen = 8 + len(payload)
    ip = dpkt.ip.IP(src=ip_bytes(src), dst=ip_bytes(dst), p=proto, data=l4)
    ip.len = 20 + len(bytes(l4))
    return bytes(dpkt.ethernet.Ethernet(src=b"\x00" * 6, dst=b"\x00" * 6, type=0x0800, data=ip))


def capture():
    """A brute-forcer on one telnet connection, a victim replying, a UDP flood, an
    unrelated benign host, and one ARP frame. Spans three 60 s windows."""
    rows = []                     # (t seconds, frame bytes, label)
    t = 10.0
    rows.append((t, frame(ATT, VIC, 40000, 23, G.TCP, flags=G.SYN), BRUTE))
    rows.append((t + 0.001, frame(VIC, ATT, 23, 40000, G.TCP, flags=G.SYN | G.ACK), BRUTE))
    rows.append((t + 0.002, frame(ATT, VIC, 40000, 23, G.TCP, flags=G.ACK), BRUTE))
    for i in range(12):
        t = 11.0 + 9.0 * i
        rows.append((t, frame(ATT, VIC, 40000, 23, G.TCP, b"user%02d" % i, G.ACK | 0x08), BRUTE))
        rows.append((t + 0.004, frame(VIC, ATT, 23, 40000, G.TCP, b"Login incorrect", G.ACK | 0x08), BRUTE))
    for i in range(30):
        rows.append((20.0 + 0.5 * i, frame(ATT, VIC, 50000 + i, 9999, G.UDP, b"x" * 30), FLOOD))
    for i in range(10):
        rows.append((5.0 + 15 * i, frame(OTHER, VIC, 1883, 5000, G.TCP, b"telemetry", G.ACK), BENIGN))
    rows.sort(key=lambda r: r[0])
    buf = io.BytesIO()
    w = dpkt.pcap.Writer(buf)
    labels = []
    for k, (t, fb, lab) in enumerate(rows):
        w.writepkt(fb, ts=t)
        labels.append(lab)
        if k == 5:
            arp = dpkt.ethernet.Ethernet(src=b"\x00" * 6, dst=b"\xff" * 6, type=0x0806, data=b"\x00" * 28)
            w.writepkt(bytes(arp), ts=t)
            labels.append(-1)
    buf.seek(0)
    tab = X.parse_capture(buf, None)
    tab["label_id"] = np.asarray(labels, np.int16)
    tab["tier"] = np.where(tab["label_id"] >= 0, 1, 0).astype(np.int8)
    buf.seek(0)
    return buf, tab


class FixedLabels:
    """A LabelIndex stand-in that returns the labels the capture was written with."""

    def __init__(self, ids):
        self.ids, self.i, self.names = list(ids), 0, NAMES

    benign_id = 0

    def lookup(self, us, key):
        lab = self.ids[self.i]
        self.i += 1
        while lab == -1:                       # the ARP frame never reaches lookup
            lab = self.ids[self.i]
            self.i += 1
        return lab, 1


def frames_of(ex):
    seqs = ex.seqs_array()
    return ex.flows_frame(), ex.hosts_frame(), seqs, ex.snaps_frame(ex.flows_frame())


def extract_from_table(tab, labels=None):
    ex = X.DeviceExtractor("dev", labels)
    ex.consume_packets(tab, "scn")
    return ex


def assert_same(a, b):
    fa, ha, sa, na = frames_of(a)
    fb, hb, sb, nb = frames_of(b)
    pd.testing.assert_frame_equal(fa, fb)
    pd.testing.assert_frame_equal(ha, hb)
    pd.testing.assert_frame_equal(na, nb)
    for x, y in zip(sa, sb):
        assert np.array_equal(x, y)
    assert a.counts == b.counts


@pytest.fixture()
def cap():
    return capture()


def test_consume_packets_equals_consume_on_the_file(cap, tmp_path):
    buf, tab = cap
    path = tmp_path / "tiny.pcap"
    path.write_bytes(buf.getvalue())
    a = X.DeviceExtractor("dev", FixedLabels(tab["label_id"].tolist()))
    a.consume(str(path), "scn")
    b = X.DeviceExtractor("dev", FixedLabels(tab["label_id"].tolist()))
    b.consume_packets(tab, "scn")
    assert_same(a, b)


def test_parse_capture_marks_non_ip_frames(cap):
    _, tab = cap
    assert (tab["ip"] == 0).sum() == 1
    assert tab["payload"][tab["ip"] == 1].max() == 30


def actors(tab):
    hosts = {ATT}
    t0 = {(ATT, "BruteForce"): int(tab["us"][(tab["src"] == ATT) & (tab["label_id"] == BRUTE)].min()),
          (ATT, "DDoS"): int(tab["us"][(tab["src"] == ATT) & (tab["label_id"] == FLOOD)].min())}
    return hosts, t0


def test_zero_theta_changes_nothing_and_costs_nothing(cap):
    _, tab = cap
    hosts, t0 = actors(tab)
    out, cost = G.apply(tab, NAMES, hosts, {"BruteForce": G.Theta(), "DDoS": G.Theta()}, t0)
    assert not G.check(tab, out, NAMES, hosts)
    for k in X.PACKET_FIELDS:
        assert np.array_equal(out[k], tab[k]), k
    assert np.allclose(cost[["byte_overhead_pct", "rate_loss_pct", "inserted_pct"]], 0)
    assert np.allclose(cost[["duration_factor", "connections_factor"]], 1)


def test_padding_moves_only_attacker_payload_packets_and_caps(cap):
    _, tab = cap
    hosts, t0 = actors(tab)
    out, cost = G.apply(tab, NAMES, hosts, {"BruteForce": G.Theta(pad=G.PAD_MAX), "DDoS": G.Theta(pad=100)}, t0)
    assert not G.check(tab, out, NAMES, hosts)
    r = out["row"]
    grew = out["length"] != tab["length"][r]
    att = (tab["src"][r] == ATT)
    assert (att[grew]).all()
    assert (out["payload"][grew] > 0).all()                       # control packets untouched
    brute = grew & (tab["label_id"][r] == BRUTE)
    assert (out["length"][brute] == G.MAX_IP_LEN).all()
    flood = grew & (tab["label_id"][r] == FLOOD)
    assert np.array_equal(out["length"][flood], tab["length"][r][flood] + 100)
    assert (cost.byte_overhead_pct > 0).all()


def test_slowing_keeps_reply_lags_and_order(cap):
    _, tab = cap
    hosts, t0 = actors(tab)
    out, cost = G.apply(tab, NAMES, hosts, {"BruteForce": G.Theta(slow=5.0)}, t0)
    assert not G.check(tab, out, NAMES, hosts)
    r = out["row"]
    df = pd.DataFrame({"src": out["src"], "us": out["us"], "us0": tab["us"][r],
                       "lab": out["label_id"], "flags": out["flags"]})
    b = df[df.lab == BRUTE].sort_values("us0")
    att = b[b.src == ATT]
    base = t0[(ATT, "BruteForce")]
    assert np.allclose(att.us - base, 5 * (att.us0 - base), atol=1)
    lag0 = np.diff(b.us0.to_numpy())[(b.src.to_numpy()[:-1] == ATT) & (b.src.to_numpy()[1:] == VIC)]
    lag1 = np.diff(b.us.to_numpy())[(b.src.to_numpy()[:-1] == ATT) & (b.src.to_numpy()[1:] == VIC)]
    assert np.array_equal(lag0, lag1)
    assert np.all(np.diff(out["us"][out["ip"] == 1]) >= 0)
    row = cost.set_index("cls").loc["BruteForce"]
    assert row.rate_loss_pct == pytest.approx(80.0)
    assert row.duration_factor == pytest.approx(5.0, rel=1e-3)


def test_a_labelled_victim_only_replies(cap):
    """Gotham labels the victim's replies with the attack, so the victim is an attack host
    too; in the connection the brute-forcer opened it still only replies."""
    _, tab = cap
    hosts, t0 = actors(tab)
    vic = (tab["src"] == VIC) & (tab["label_id"] == BRUTE)
    t0_both = {**t0, (VIC, "BruteForce"): int(tab["us"][vic].min())}
    att, _ = G.attacker_rows(tab, NAMES, hosts | {VIC})
    assert not (att & (tab["src"] == VIC)).any()
    th = {"BruteForce": G.Theta(pad=100, slow=5.0, split=4)}
    a, ca = G.apply(tab, NAMES, hosts, th, t0)
    b, cb = G.apply(tab, NAMES, hosts | {VIC}, th, t0_both)
    assert not G.check(tab, b, NAMES, hosts | {VIC})
    for k in a:
        assert np.array_equal(a[k], b[k]), k
    pd.testing.assert_frame_equal(ca, cb)


def test_icmp_errors_answering_an_attack_are_replies():
    """A gateway's unreachables to a scanner are replies; the attacker's own ICMP flood,
    to a host that answers it over TCP, is not."""
    GW = 0x0A0000FE
    # scan probe, gateway's unreachable, flood SYN, victim's SYN-ACK, the attacker's ping flood
    tab = {"ip": np.ones(5, np.int8), "us": np.arange(5, dtype=np.int64),
           "src": np.array([ATT, GW, ATT, VIC, ATT], np.uint32),
           "dst": np.array([GW, ATT, VIC, ATT, VIC], np.uint32),
           "sport": np.array([40000, 0, 40001, 80, 0], np.uint16),
           "dport": np.array([23, 0, 80, 40001, 0], np.uint16),
           "proto": np.array([G.TCP, G.ICMP, G.TCP, G.TCP, G.ICMP], np.uint8),
           "label_id": np.full(5, BRUTE, np.int16)}
    att, _ = G.attacker_rows(tab, NAMES, {ATT, GW, VIC})
    assert att.tolist() == [True, False, True, False, True]


def test_floor_caps_the_flood(cap):
    _, tab = cap
    th = G.clamp(G.Theta(slow=10.0), "DDoS", {"default": 20.0, "DDoS": 2.0})
    assert th.slow == 2.0
    assert G.clamp(G.Theta(slow=10.0), "BruteForce", {"default": 20.0, "DDoS": 2.0}).slow == 10.0


def test_split_opens_valid_connections_and_keeps_payload(cap):
    _, tab = cap
    hosts, t0 = actors(tab)
    out, cost = G.apply(tab, NAMES, hosts, {"BruteForce": G.Theta(split=4)}, t0)
    assert not G.check(tab, out, NAMES, hosts)
    # attacker packets on the connection: 3 handshake + 12 data = 15, so 4 segments
    ex = extract_from_table(out)
    flows = ex.flows_frame()
    tel = flows[(flows.meta_dport == 23) | (flows.meta_sport == 23)]
    assert len(tel) == 4
    assert (tel.syn >= 2).all()                                   # every one opens with SYN, SYN-ACK
    orig_payload = tab["payload"][(tab["label_id"] == BRUTE)].sum()
    assert out["payload"][(out["label_id"] == BRUTE)].sum() == orig_payload
    row = cost.set_index("cls").loc["BruteForce"]
    assert row.connections_factor == 4
    assert row.inserted_pct > 0
    # the flood (UDP, one packet per port) has nothing to split
    out2, _ = G.apply(tab, NAMES, hosts, {"DDoS": G.Theta(split=4)}, t0)
    assert np.array_equal(out2["sport"], tab["sport"])


def test_extraction_of_a_changed_capture_moves_the_features(cap):
    _, tab = cap
    hosts, t0 = actors(tab)
    clean = extract_from_table(tab).flows_frame()
    out, _ = G.apply(tab, NAMES, hosts, {"BruteForce": G.Theta(pad=200, slow=3.0)}, t0)
    adv = extract_from_table(out).flows_frame()
    c = clean[clean.meta_dport == 23].iloc[0]
    a = adv[adv.meta_dport == 23].iloc[0]
    assert a.duration_s > 2.5 * c.duration_s
    assert a.bytes_fwd > c.bytes_fwd and a.bytes_bwd == c.bytes_bwd
    other = clean[clean.meta_src == "10.0.0.3"].drop(columns=["flow_id", "uid"]).reset_index(drop=True)
    other2 = adv[adv.meta_src == "10.0.0.3"].drop(columns=["flow_id", "uid"]).reset_index(drop=True)
    pd.testing.assert_frame_equal(other, other2)


# ------------------------------------------------------------------ per-minute edits
def per_host(theta_of, t0):
    """``apply``'s uniform theta as explicit per-(host, class) Edits."""
    e = G.Edits(split={c: th.split for c, th in theta_of.items()})
    for (h, c) in t0:
        if c in theta_of:
            th = theta_of[c]
            e.pace[(h, c)] = [th.slow]
            e.pad[(h, c)] = [G.MAX_IP_LEN if th.pad == G.PAD_MAX else th.pad]
    return e


@pytest.mark.parametrize("theta", [G.Theta(), G.Theta(pad=64), G.Theta(pad=G.PAD_MAX), G.Theta(slow=2.0),
                                   G.Theta(slow=20.0), G.Theta(split=4), G.Theta(split=64),
                                   G.Theta(pad=256, slow=5.0, split=16), G.Theta(G.PAD_MAX, 20.0, 4)])
def test_uniform_edits_are_apply(cap, theta):
    _, tab = cap
    hosts, t0 = actors(tab)
    th = {"BruteForce": theta, "DDoS": G.clamp(theta, "DDoS", {"default": 20.0, "DDoS": 2.0})}
    a, ca = G.apply(tab, NAMES, hosts, th, t0)
    b, cb = G.apply_edits(tab, NAMES, hosts, per_host(th, t0), t0)
    for k in a:
        assert np.array_equal(a[k], b[k]), k
    pd.testing.assert_frame_equal(ca, cb)


def test_pace_per_minute_moves_only_later_minutes(cap):
    """Minute 0 of the brute force at its own pace, minute 1 three times slower: packets of
    minute 0 stay, later ones move, the schedule stays monotone and replies keep lags."""
    _, tab = cap
    hosts, t0 = actors(tab)
    e = G.Edits(pace={(ATT, "BruteForce"): [1.0, 3.0]})
    out, cost = G.apply_edits(tab, NAMES, hosts, e, t0)
    assert not G.check(tab, out, NAMES, hosts)
    r = out["row"]
    att = (out["src"] == ATT) & (out["label_id"] == BRUTE)
    m0 = tab["us"][r] < 60_000_000
    assert np.array_equal(out["us"][att & m0], tab["us"][r][att & m0])
    late = att & ~m0
    assert (out["us"][late] > tab["us"][r][late]).all()
    # a packet t seconds into minute 1 is sent 3t seconds after the minute starts
    t = tab["us"][r][late] - 60_000_000
    assert np.allclose(out["us"][late] - 60_000_000, 3 * t, atol=1)
    assert np.all(np.diff(out["us"][out["ip"] == 1]) >= 0)
    assert cost.set_index("cls").loc["BruteForce"].rate_loss_pct == pytest.approx(100 * (1 - 1 / 3))


def test_floor_caps_every_minute(cap):
    _, tab = cap
    hosts, t0 = actors(tab)
    e = G.Edits(pace={(ATT, "DDoS"): [10.0]})
    out, cost = G.apply_edits(tab, NAMES, hosts, e, t0, max_slow={"default": 20.0, "DDoS": 2.0})
    assert cost.set_index("cls").loc["DDoS"].rate_loss_pct == pytest.approx(50.0)
    assert cost.set_index("cls").loc["DDoS"].duration_factor == pytest.approx(2.0, rel=1e-3)


def test_psh_only_on_attacker_data_segments_and_check_catches_others(cap):
    _, tab = cap
    hosts, t0 = actors(tab)
    tab = {**tab, "flags": np.where(tab["proto"] == G.TCP, tab["flags"] & ~G.PSH, tab["flags"]).astype(tab["flags"].dtype)}
    out, cost = G.apply_edits(tab, NAMES, hosts, G.Edits(psh={(G.ANY, "BruteForce"): [True]}), t0)
    assert not G.check(tab, out, NAMES, hosts)
    r = out["row"]
    changed = out["flags"] != tab["flags"][r]
    assert changed.any()
    assert ((out["src"][changed] == ATT) & (out["payload"][changed] > 0)).all()
    assert (cost.set_index("cls").loc["BruteForce"].flags_changed_pct > 0)
    bad = {**out, "flags": out["flags"].copy()}
    syn = np.flatnonzero((out["flags"] & G.SYN) > 0)[0]
    bad["flags"][syn] |= G.PSH
    assert G.check(tab, bad, NAMES, hosts)


def test_connection_padding_overrides_the_attack_setting(cap):
    _, tab = cap
    hosts, t0 = actors(tab)
    key = G.conn_key(ATT, VIC, 50000, 9999, G.UDP)               # the flood's first connection
    e = G.Edits(pad={(ATT, "DDoS"): [10]}, conn_pad={key: [200]})
    out, _ = G.apply_edits(tab, NAMES, hosts, e, t0)
    assert not G.check(tab, out, NAMES, hosts)
    r = out["row"]
    grow = out["length"] - tab["length"][r]
    flood = (out["label_id"] == FLOOD) & (out["src"] == ATT)
    one = flood & (out["sport"] == 50000)
    assert (grow[one] == 200).all() and (grow[flood & ~one] == 10).all()


def test_merged_capture_parts_equal_one_sequential_run(cap):
    """scripts/32 merge_parts: extracting captures separately and merging them is the
    sequential extraction, ids and all, when no host window spans two captures."""
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "s32", Path(__file__).resolve().parents[1] / "scripts" / "32_gotham_packets.py")
    s32 = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(s32)
    _, tab = cap
    later = {**tab, "us": np.where(tab["ip"] == 1, tab["us"] + 3_600_000_000, tab["us"])}
    tables, scen = [tab, later, tab], ["a", "b", "c"]
    seq = X.DeviceExtractor("dev", s32.names_only(NAMES))
    for s_, t_ in zip(scen[:2], tables[:2]):
        seq.consume_packets(t_, s_)
    merged = s32.merge_parts("dev", NAMES, s32.extract_parts("dev", NAMES, scen[:2], tables[:2]))
    assert_same(seq, merged)
    with pytest.raises(ValueError):          # the same minutes twice: windows would join
        s32.merge_parts("dev", NAMES, s32.extract_parts("dev", NAMES, scen, tables))


def test_per_packet_connection_padding_hits_the_kth_attacker_packet(cap):
    _, tab = cap
    hosts, t0 = actors(tab)
    key = G.conn_key(ATT, VIC, 40000, 23, G.TCP)                   # the telnet connection
    e = G.Edits(conn_pkt_pad={key: [0, 0, 0, 100, 0, 300]}, conn_pkt_psh={key: [False] * 4 + [True]})
    out, _ = G.apply_edits(tab, NAMES, hosts, e, t0)
    assert not G.check(tab, out, NAMES, hosts)
    r = out["row"]
    sent = np.flatnonzero((out["src"] == ATT) & (out["sport"] == 40000))
    sent = sent[np.argsort(out["us"][sent], kind="stable")]
    grow = (out["length"] - tab["length"][r])[sent]
    # attacker packets 0-2 are the SYN, the ACK and user00; 3 is user01, 5 user03
    assert list(grow[:6]) == [0, 0, 0, 100, 0, 300] and not grow[6:].any()
    assert ((out["flags"] != tab["flags"][r])[sent] == 0).all()     # data segments already carry PSH


def test_spoofing_spreads_only_the_flood_over_forged_sources(cap):
    _, tab = cap
    hosts, t0 = actors(tab)
    e = G.Edits(spoof={(G.ANY, "DDoS"): [4], (G.ANY, "BruteForce"): [4]})
    out, cost = G.apply_edits(tab, NAMES, hosts, e, t0)
    assert not G.check(tab, out, NAMES, hosts)
    flood = (out["label_id"] == FLOOD)
    srcs = set(out["src"][flood].tolist())
    assert srcs <= {ATT, G.SPOOF_BASE, G.SPOOF_BASE + 1, G.SPOOF_BASE + 2} and len(srcs) > 2
    assert (out["src"][out["label_id"] == BRUTE] != VIC).sum() == (tab["src"][tab["label_id"] == BRUTE] == ATT).sum()
    assert set(out["src"][out["label_id"] == BRUTE].tolist()) == {ATT, VIC}       # the brute force needs answers
    c = cost.set_index("cls")
    assert c.loc["DDoS"].spoofed_sources == 4 and c.loc["BruteForce"].spoofed_sources == 1
    assert c.loc["DDoS"].byte_overhead_pct == 0
    ex = extract_from_table(out)
    hosts_seen = set(int.from_bytes(socket.inet_aton(h), "big") for h in ex.hosts_frame().meta_host)
    assert {G.SPOOF_BASE, G.SPOOF_BASE + 1} & hosts_seen
    bad = {**out, "src": out["src"].copy()}
    bad["src"][np.flatnonzero(out["label_id"] == BRUTE)[0]] = G.SPOOF_BASE
    assert G.check(tab, bad, NAMES, hosts)


# ------------------------------------------------------------------ tier 1 realizer
def test_realizer_turns_token_and_window_edits_into_packet_edits(cap):
    from acre.attacks.realizable import gotham_realize as RZ
    _, tab = cap
    hosts, t0 = actors(tab)
    tr = RZ.Traffic()
    tr.add_capture("dev", tab, NAMES, hosts)
    key = G.conn_key(ATT, VIC, 40000, 23, G.TCP)
    _, _, length, elig, data = tr.get(key)
    D = RZ.Demands(t0)
    # tokens: SYN, SYN-ACK, ACK, user00, reply, user01 ... (direction 1 = the attacker)
    tok = np.zeros((32, 9), np.uint8)
    seq = [(1, 0), (0, 0), (1, 0), (1, 0), (0, 0), (1, 0)]
    for j, (d, b) in enumerate(seq):
        tok[j, RZ.DIR], tok[j, RZ.SIZE], tok[j, RZ.MASK] = d, RZ.size_bin(int(length[0])) if d else 0, 1
    tok[3, RZ.SIZE] = RZ.size_bin(int(length[2]))
    ta = tok.copy()
    ta[3, RZ.SIZE] = 5                       # user00 (attacker packet 2) to bin 5: padding
    ta[0, RZ.SIZE] = 5                       # the SYN: a control packet, cannot be padded
    ta[4, RZ.SIZE] = 5                       # the victim's reply: not the attacker's
    ta[5, RZ.DIR] = 0                        # a reversed direction
    D.tokens(key, tok, ta, tr)
    e = D.edits()
    assert e.conn_pkt_pad[key][2] == RZ.BIN_FLOOR[5] - int(length[2])
    L = D.ledger.frame().set_index("feature")
    assert L.loc["size", "edits"] == 3 and L.loc["size", "feasible"] == 1
    assert L.loc["direction", "feasible"] == 0
    out, _ = G.apply_edits(tab, NAMES, hosts, e, t0)
    assert not G.check(tab, out, NAMES, hosts)
    # view C: fewer packets per window from the brute-forcer is slowing; from the flood, spoofing
    w = int(tab["us"][(tab["src"] == ATT) & (tab["label_id"] == FLOOD)].min() // G.MINUTE_US)
    x = np.array([30, 1800, 0, 30, 1, 30, 0, 0, 0, 0.5, 0], float)
    D2 = RZ.Demands(t0)
    D2.host_window(ATT, "DDoS", "dev", w, x, x * np.r_[0.25, np.ones(10)], tr)
    D2.host_window(ATT, "BruteForce", "dev", 0, x, x * np.r_[0.5, np.ones(10)], tr)
    e2 = D2.edits()
    assert e2.spoof[(ATT, "DDoS")][0] == 4 and (ATT, "DDoS") not in e2.pace
    assert e2.pace[(ATT, "BruteForce")][0] == pytest.approx(2.0)


def test_realizer_reads_flow_rows_as_padding_and_pace(cap):
    from acre.attacks.realizable import gotham_realize as RZ
    _, tab = cap
    hosts, t0 = actors(tab)
    tr = RZ.Traffic()
    tr.add_capture("dev", tab, NAMES, hosts)
    key = G.conn_key(ATT, VIC, 40000, 23, G.TCP)
    vic_key = G.conn_key(OTHER, VIC, 1883, 5000, G.TCP)
    F = {f: j for j, f in enumerate(RZ.FLOW_FEATS)}
    x = np.zeros(21)
    x[[F["duration_s"], F["pkts_fwd"], F["pkts_bwd"], F["bytes_fwd"], F["iat_mean"], F["len_mean"]]] = [10, 6, 2, 300, 2.0, 50]
    xa = x.copy()
    xa[F["bytes_fwd"]] += 120               # 4 data packets among the first 6 sent: 30 bytes each
    xa[F["iat_mean"]] = 4.0                 # twice the gaps
    xa[F["pkts_bwd"]] = 1                   # the victim's: impossible
    xa[F["pkts_fwd"]] = 3                   # fewer packets: impossible
    D = RZ.Demands(t0)
    D.flow_rows([key, vic_key], np.array([0, 0]), np.vstack([x, x]), np.vstack([xa, xa]), tr)
    e = D.edits()
    assert e.conn_pkt_pad[key] == [0, 0, 30, 30, 30, 30]
    assert e.pace[(ATT, "BruteForce")][0] == pytest.approx(2.0)
    L = D.ledger.frame().set_index("feature")
    assert L.loc["pkts_bwd", "feasible"] == 0 and L.loc["bytes_fwd", "feasible"] == 1
    assert L.loc["bytes_fwd", "edits"] == 2                   # the victim's connection counted, refused
