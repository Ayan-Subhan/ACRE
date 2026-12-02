"""Single-pass extractor for the Gotham Dataset 2025.

For one device it reads every capture that device appears in, and writes three aligned views:

    flows/<device>.parquet   one row per bidirectional flow            (view A)
    seqs/<device>.npz        first N packets of each flow as tokens    (view B)
    hosts/<device>.parquet   one row per (host, time window)           (view C)
    snaps/<device>.parquet   a flow's statistics at the end of each window it was active
                             in, except its last, for a causal view A (see below)

CAUSAL VIEWS. A flow row describes the flow's whole life, so scoring a window with it
uses packets that arrived after the window closed. For a detector that decides each
window as it ends, view A has to read the flow as it stood then, and view B only the
tokens seen by then. So a flow is also recorded at the end of every window it carried
a packet in: intermediate windows go to snaps/, and the flow row itself is the record
for its last window (last_window, with last_fwd and last_bwd the packets each side
sent in it). Every snapshot carries the packets each side sent in that window, so a
window can be credited to exactly the hosts that were active in it, and the label as
it stood then. Tokens carry token_window, their window offset from the flow's first,
so a sequence can be cut at any window. Only flows crossing a window boundary produce
snapshots: 62,112 of 14,008,716.

All three views are labelled, and views A and C share a join key so the design can stack
them: a flow carries `window`, the host-window it opened in from the initiator's side, and
`(meta_src, window)` on a flow matches `(meta_host, window)` on a host row. Aggregating the
flow-level scores of a window and handing them to a meta-learner beside that window's own
counters is what the stacked fusion needs, and nothing downstream has to re-derive the
window length to do it.

A host window carries its whole label distribution, not just a verdict: `label` is the
attack class holding the most packets in the window and falls back to Benign, while
`attack_pkts`, `labelled_pkts` and `attack_share` travel beside it so a stricter rule can
be applied without extracting again. Only a small minority of windows mix attack and benign
traffic at all, so the default verdict decides little, but it decides it visibly.

Labels come from processed/<device>.csv, because the metadata files the dataset README
documents are not in the release. The join uses a two-tier key: the five-field key first
(timestamp, addresses, ports), then the timestamp alone. See the plan, section 3.4.

Design notes that matter:
  * The CSV writes ports as floats, and timestamps must be compared as integer microseconds.
  * PCAP basenames repeat across scenario folders, so files are keyed on (scenario, device).
  * Flows are expired after an idle timeout, because a UDP flood with randomised source ports
    creates millions of single-packet flows that would otherwise all sit in memory at once.
  * Addresses, ports, TTL and absolute timestamps are kept only as `meta_` columns. They
    identify the attacker, the operating system and the capture day, so they must not reach
    a model as features.
"""
from __future__ import annotations

import glob
import math
import os
import socket
import time
from dataclasses import dataclass, field

import dpkt
import numpy as np
import pandas as pd

SEQ_LEN = 32
WINDOW_SECONDS = 60.0
IDLE_TIMEOUT_US = 120_000_000      # expire a flow after 120 s with no packets
EXPIRY_EVERY = 500_000             # scan for expired flows this often, in packets
MAX_FLOW_STARTS = 4000             # per host-window, bounds memory on the periodicity list

# The 18 labels the processed CSVs actually use, counted over all 78 CSVs
# (35,134,281 rows) on 2026-11-09, mapped onto the shared label set that CICIoT2023
# and IoT-23 will also map onto (plan section 3.4).
LABEL_MAP = {
    "Benign": "Benign",
    # reconnaissance
    "TCP Scan": "Recon",
    "UDP Scan": "Recon",
    # credential access
    "Telnet Brute Force": "BruteForce",
    # staging
    "Ingress Tool Transfer": "ToolTransfer",
    "File Download": "ToolTransfer",
    # command and control
    "C&C Communication": "C2",
    "Mirai C&C Communication": "C2",
    "Merlin C&C Communication": "C2",
    "Reporting": "C2",
    # volumetric
    "Mirai UDP Flooding": "DDoS",
    "Mirai TCP Flooding": "DDoS",
    "Mirai GRE Flooding": "DDoS",
    "Merlin UDP Flooding": "DDoS",
    "Merlin TCP Flooding": "DDoS",
    "Merlin ICMP Flooding": "DDoS",
    # reflection
    "CoAP Amplification": "Amplification",
    # the dataset's own uncertainty label, kept rather than folded into Benign
    "Unknown": "Unknown",
}
UNKNOWN_LABEL = "Unmapped"     # a raw label LABEL_MAP does not know: extend the map
UNLABELLED = "Unlabelled"      # no CSV row matched the flow's packets at all

# Classes excluded from TRAINING and from reporting, decided by the project owner on
# 2026-11-11. The extractor still emits them, because they are facts about the release
# and hiding them would make the gap invisible; the exclusion belongs to whatever builds
# the training split.
#
#   "Unknown"     129 windows. Not a mapping gap: the raw label in the release is
#                 literally "Unknown", and 128 of the 129 come from the network-scanning
#                 scenario. A model predicting it would be predicting the dataset's own
#                 refusal to name the traffic, and a per-class score on it means nothing.
#   "Unlabelled"  890 windows over 38 of 78 devices, no CSV row matching any packet.
#                 Treating these as benign risks teaching the model that attack traffic
#                 is benign; they are a hole in the release, not a class.
#
# Cost of the exclusion: Unknown and Unlabelled together are 1,019 windows and 7,172
# flows. With Amplification, which the note below explains, the constant excludes 1,021
# of 43,526 windows (2.35%) and 7,173 of 14,008,716 flows (0.05%), leaving 42,505
# windows in the 6 classes listed below.
#
# A THIRD exclusion is forced by arithmetic rather than chosen, and should be stated
# rather than discovered: "Amplification" has 2 windows on 1 device, from a scenario
# whose 2,316 flows the release labels as 2,183 Recon and 1 Amplification. It cannot
# support a result at any unit and no capping or weighting fixes it. That leaves six
# trainable classes, each with at least 50 windows on at least 2 devices:
#   Benign 38,028   Recon 3,288   C2 690   BruteForce 304   DDoS 144   ToolTransfer 51
TRAIN_EXCLUDED = (UNKNOWN_LABEL, UNLABELLED, "Unknown", "Amplification")


def canonical_label(raw: str) -> str:
    return LABEL_MAP.get(raw, UNKNOWN_LABEL)


# --------------------------------------------------------------------------- keys


def ipv4_to_int(packed: bytes) -> int:
    return int.from_bytes(packed, "big") if len(packed) == 4 else 0


def transport_ports(ip) -> tuple[int, int, int]:
    """Return (sport, dport, tcp_flags) the way Tshark reports them.

    Mirai's GRE flood tunnels an inner IP packet inside each outer one. Tshark dissects
    the whole stack (`frame.protocols` reads `eth:ethertype:ip:gre:ip:udp:data`) and
    writes the OUTER addresses into ip.src and ip.dst but the INNER ports into
    udp.srcport and udp.dstport. Reading only the outer layer leaves the ports at 0 and
    breaks the label join for every tunnelled packet: measured at 375,303 packets, 26%
    of one flood capture. So follow one level of encapsulation, as Tshark does.
    """
    layer = ip.data
    if isinstance(layer, dpkt.gre.GRE):
        inner = layer.data
        # Mirai sends two GRE floods. GREIP carries an IP packet
        # (frame.protocols reads ip:gre:ip:udp); GREETH carries a whole Ethernet
        # frame, transparent Ethernet bridging, type 0x6558
        # (ip:gre:eth:ethertype:ip:udp). Both appear in roughly equal numbers.
        if isinstance(inner, (bytes, bytearray)):
            try:
                inner = dpkt.ethernet.Ethernet(inner)
            except Exception:
                inner = None
        if isinstance(inner, dpkt.ethernet.Ethernet):
            inner = inner.data
        layer = inner.data if isinstance(inner, dpkt.ip.IP) else None
    elif isinstance(layer, dpkt.ip.IP):          # IP-in-IP (protocol 4)
        layer = layer.data

    if isinstance(layer, dpkt.tcp.TCP):
        return layer.sport, layer.dport, layer.flags
    if isinstance(layer, dpkt.udp.UDP):
        return layer.sport, layer.dport, 0
    return 0, 0, 0


def mix_key(src: int, dst: int, sport: int, dport: int) -> int:
    """A 64-bit hash of the directional four-tuple, used only to disambiguate
    CSV rows that share a timestamp."""
    h = (src * 1_000_003) ^ (dst * 0x9E3779B1) ^ (sport << 17) ^ (dport * 31)
    return h & 0xFFFF_FFFF_FFFF_FFFF


# --------------------------------------------------------------------------- labels


@dataclass
class LabelIndex:
    """Packet labels for one device, held as sorted numpy arrays.

    A dictionary would need gigabytes for the larger devices; three arrays need tens of
    megabytes and allow a binary search per packet.
    """

    ts_us: np.ndarray          # int64, sorted
    key_hash: np.ndarray       # uint64
    label_id: np.ndarray       # int16, index into `names`
    names: list[str]

    @property
    def rows(self) -> int:
        return int(self.ts_us.size)

    @property
    def benign_id(self) -> int:
        """Index of the Benign class, or -1. Used so that a flow carrying any attack
        packet is labelled by that attack rather than by whatever came first."""
        return self.names.index("Benign") if "Benign" in self.names else -1

    def lookup(self, us: int, key: int) -> tuple[int, int]:
        """Return (label_id, tier). tier 1 = exact key, 2 = timestamp only, 0 = no match."""
        lo = int(np.searchsorted(self.ts_us, us, "left"))
        if lo >= self.ts_us.size or self.ts_us[lo] != us:
            return -1, 0
        hi = int(np.searchsorted(self.ts_us, us, "right"))
        if hi - lo == 1:
            return (int(self.label_id[lo]), 1 if self.key_hash[lo] == key else 2)
        for i in range(lo, hi):
            if self.key_hash[i] == key:
                return int(self.label_id[i]), 1
        return int(self.label_id[lo]), 2


def _parse_times(series: pd.Series) -> np.ndarray:
    """'Jan 14, 2025 18:39:55.330053000 GMT' -> int64 microseconds since the epoch."""
    text = series.str.strip().str.strip('"').str.replace(" GMT", "", regex=False)
    parts = text.str.rsplit(".", n=1, expand=True)
    whole = pd.to_datetime(parts[0], format="%b %d, %Y %H:%M:%S", utc=True)
    nanos = whole.to_numpy(dtype="datetime64[ns]").astype("int64")
    micros = parts[1].str.slice(0, 6).astype("int64").to_numpy()
    return nanos // 1000 + micros


def _ip_column(series: pd.Series) -> np.ndarray:
    """Dotted-quad to uint64. IPv6 and blank rows collapse to 0, as they do in mix_key."""
    parts = series.fillna("0.0.0.0").str.split(".", expand=True)
    if parts.shape[1] != 4:          # IPv6 or blank rows produce a different shape
        parts = parts.reindex(columns=range(4))
    nums = parts.apply(pd.to_numeric, errors="coerce").fillna(0).astype("int64").to_numpy()
    packed = (nums[:, 0] << 24) | (nums[:, 1] << 16) | (nums[:, 2] << 8) | nums[:, 3]
    return packed.astype("uint64")


def _port_column(tcp: pd.Series, udp: pd.Series) -> np.ndarray:
    """The CSV writes ports as floats ('55114.0'); blanks mean the layer is absent."""
    merged = pd.to_numeric(tcp, errors="coerce")
    merged = merged.fillna(pd.to_numeric(udp, errors="coerce"))
    return merged.fillna(0).astype("int64").to_numpy().astype("uint64")


def load_label_index(csv_path: str, chunksize: int = 2_000_000) -> LabelIndex:
    cols = ["frame.time", "ip.src", "ip.dst",
            "tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport", "label"]
    times, keys, labels = [], [], []
    names: list[str] = []
    index_of: dict[str, int] = {}

    for chunk in pd.read_csv(csv_path, usecols=cols, chunksize=chunksize,
                             dtype=str, low_memory=False):
        times.append(_parse_times(chunk["frame.time"]))
        src = _ip_column(chunk["ip.src"])
        dst = _ip_column(chunk["ip.dst"])
        sport = _port_column(chunk["tcp.srcport"], chunk["udp.srcport"])
        dport = _port_column(chunk["tcp.dstport"], chunk["udp.dstport"])
        # uint64 arithmetic wraps modulo 2**64, which is exactly what mix_key's
        # mask does on the Python side, so the two agree bit for bit.
        mixed = ((src * np.uint64(1_000_003))
                 ^ (dst * np.uint64(0x9E3779B1))
                 ^ (sport << np.uint64(17))
                 ^ (dport * np.uint64(31)))
        keys.append(mixed.astype("uint64"))

        ids = np.empty(len(chunk), dtype="int16")
        for position, raw in enumerate(chunk["label"].fillna("")):
            idx = index_of.get(raw)
            if idx is None:
                idx = index_of[raw] = len(names)
                names.append(raw)
            ids[position] = idx
        labels.append(ids)

    ts = np.concatenate(times) if times else np.empty(0, dtype="int64")
    kh = np.concatenate(keys) if keys else np.empty(0, dtype="uint64")
    lb = np.concatenate(labels) if labels else np.empty(0, dtype="int16")
    order = np.argsort(ts, kind="stable")
    return LabelIndex(ts[order], kh[order], lb[order], names)


# --------------------------------------------------------------------------- packets

# One row per frame of a capture, in file order. ``ip`` is 0 for a frame that is not
# IPv4 (it still counts, and moves the expiry clock). ``length`` is ip.len, the size
# every view reads; ``payload`` is the transport payload in bytes (TCP or UDP data,
# following one level of tunnelling as transport_ports does; for other protocols the
# IP payload), which a padding attack needs and no view reads.
PACKET_FIELDS = ("ip", "us", "src", "dst", "sport", "dport", "proto", "length", "flags",
                 "payload", "label_id", "tier")
PACKET_DTYPES = {"ip": "int8", "us": "int64", "src": "int64", "dst": "int64",
                 "sport": "int32", "dport": "int32", "proto": "int16", "length": "int32",
                 "flags": "int16", "payload": "int32", "label_id": "int16", "tier": "int8"}


def _payload_length(ip) -> int:
    layer = ip.data
    if isinstance(layer, dpkt.gre.GRE):
        inner = layer.data
        if isinstance(inner, (bytes, bytearray)):
            try:
                inner = dpkt.ethernet.Ethernet(inner)
            except Exception:
                inner = None
        if isinstance(inner, dpkt.ethernet.Ethernet):
            inner = inner.data
        layer = inner.data if isinstance(inner, dpkt.ip.IP) else None
    elif isinstance(layer, dpkt.ip.IP):
        layer = layer.data
    if isinstance(layer, (dpkt.tcp.TCP, dpkt.udp.UDP)):
        return len(layer.data)
    return max(int(ip.len) - 4 * int(ip.hl), 0)


def iter_packets(handle):
    """Yield, per frame of a pcap or pcapng file object, None for a frame that is not
    IPv4, else (us, src, dst, sport, dport, proto, ip.len, tcp flags, payload)."""
    try:
        reader = dpkt.pcap.Reader(handle)
    except ValueError:
        handle.seek(0)
        reader = dpkt.pcapng.Reader(handle)
    for timestamp, buf in reader:
        try:
            eth = dpkt.ethernet.Ethernet(buf)
        except Exception:
            yield None
            continue
        ip = eth.data
        if not isinstance(ip, dpkt.ip.IP):
            yield None
            continue
        sport, dport, flags = transport_ports(ip)
        yield (int(round(timestamp * 1_000_000)), ipv4_to_int(ip.src), ipv4_to_int(ip.dst),
               sport, dport, ip.p, ip.len, flags, _payload_length(ip))


def parse_capture(handle, labels: "LabelIndex | None", chunk: int = 1_000_000) -> dict:
    """A capture as a packet table (``PACKET_FIELDS``, numpy arrays), labelled exactly
    as ``DeviceExtractor.consume`` labels it. ``consume_packets`` on the result
    reproduces ``consume`` on the file."""
    parts = {k: [] for k in PACKET_FIELDS}
    rows: list[tuple] = []

    def flush():
        if rows:
            cols = list(zip(*rows))
            for k, c in zip(PACKET_FIELDS, cols):
                parts[k].append(np.asarray(c, dtype=PACKET_DTYPES[k]))
            rows.clear()

    for pkt in iter_packets(handle):
        if pkt is None:
            rows.append((0, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, 0))
        else:
            us, src, dst, sport, dport, proto, length, flags, payload = pkt
            label_id, tier = (-1, 0)
            if labels is not None:
                label_id, tier = labels.lookup(us, mix_key(src, dst, sport, dport))
            rows.append((1, us, src, dst, sport, dport, proto, length, flags, payload,
                         label_id, tier))
        if len(rows) >= chunk:
            flush()
    flush()
    return {k: (np.concatenate(v) if v else np.empty(0, dtype=PACKET_DTYPES[k]))
            for k, v in parts.items()}


# --------------------------------------------------------------------------- the zip

class DatasetZip:
    """The released dataset read in place from GothamDataset2025.zip, so it never has to
    be unzipped: ``list_devices`` and ``label_csv`` mirror the on-disk layout (raw/ and
    processed/ under one root folder) and ``open`` is an opener for ``consume``."""

    def __init__(self, path: str):
        import zipfile
        self.path = path
        self.zf = zipfile.ZipFile(path)
        names = self.zf.namelist()
        raw = [n for n in names if "/raw/" in "/" + n and n.endswith(".pcap")]
        if not raw:
            raise ValueError(f"no raw/**.pcap member in {path}")
        self.prefix = ("/" + raw[0]).split("/raw/")[0].lstrip("/")
        self.members = set(names)

    def _join(self, *parts: str) -> str:
        return "/".join(p for p in (self.prefix, *parts) if p)

    def list_devices(self) -> dict[str, list[tuple[str, str]]]:
        found: dict[str, list[tuple[str, str]]] = {}
        for name in self.members:
            if not name.endswith(".pcap") or not ("/" + name).count("/raw/"):
                continue
            parts = name.split("/")
            scenario = parts[-2]
            device = parts[-1].split("_")[0]
            found.setdefault(device, []).append((scenario, name))
        for device in found:
            found[device].sort()
        return found

    def label_csv(self, device: str) -> str | None:
        name = self._join("processed", f"{device}.csv")
        return name if name in self.members else None

    def open(self, member: str):
        return self.zf.open(member)

    def load_labels(self, device: str) -> "LabelIndex | None":
        name = self.label_csv(device)
        if name is None:
            return None
        with self.open(name) as handle:
            return load_label_index(handle)


# --------------------------------------------------------------------------- views


def size_bin(length: int) -> int:
    """16 log-spaced bins; view B tokens stay small and comparable across devices."""
    if length <= 64:
        return 0
    if length >= 1514:
        return 15
    return min(15, 1 + int(math.log(length / 64.0) / math.log(1.5)))


@dataclass
class HostWindow:
    scenario: str = ""
    pkts_out: int = 0
    bytes_out: int = 0
    syn_out: int = 0
    flows_started: int = 0
    dsts: set = field(default_factory=set)
    dports: set = field(default_factory=set)
    starts: list = field(default_factory=list)
    labels: dict = field(default_factory=dict)   # label_id -> packets seen in this window
    tier: int = 0                                # best tier seen: 1 exact, 2 timestamp, 0 none
    # Inter-PACKET arrival statistics, carried as running sums so they cost O(1) per
    # packet and no memory. `starts` below measures the gaps between FLOW starts, which
    # is blind to a beacon: a C2 channel sends many packets inside one long-lived flow,
    # so it opens almost no flows and its regularity never reaches these features.
    # Beacon periodicity is in the packet arrivals, so it is measured here instead.
    last_us: int = 0
    ipt_n: int = 0
    ipt_sum: float = 0.0
    ipt_sq: float = 0.0


class DeviceExtractor:
    """Accumulates the three views for one device across all of its captures."""

    def __init__(self, device: str, labels: LabelIndex | None):
        self.device = device
        self.labels = labels
        self.flow_rows: list[tuple] = []
        self.seq_ids: list[int] = []
        self.seq_data: list[np.ndarray] = []
        self.seq_win: list[np.ndarray] = []
        self.snap_rows: list[tuple] = []
        self._uid = 0
        self.hosts: dict[tuple, HostWindow] = {}
        self.open_flows: dict[tuple, list] = {}
        self.scenario = ""
        self.counts = {"packets": 0, "non_ip": 0, "tier1": 0, "tier2": 0, "unlabelled": 0}

    # -- flow bookkeeping ---------------------------------------------------

    @staticmethod
    def _stats(state) -> tuple:
        """The 21 flow statistics, in flows_frame column order, as the state stands."""
        (t0, t1, pf, pb, bf, bb, lmin, lmax, lsum, lsq,
         syn, ack, fin, rst, psh, urg, iat_n, iat_sum, iat_sq, iat_min, iat_max) = state[:21]
        n = pf + pb
        dur = (t1 - t0) / 1e6
        mean = lsum / n
        var = max(lsq / n - mean * mean, 0.0)
        iat_mean = (iat_sum / iat_n) if iat_n else 0.0
        iat_var = max(iat_sq / iat_n - iat_mean * iat_mean, 0.0) if iat_n else 0.0
        return (dur, pf, pb, bf, bb,
                lmin, lmax, mean, math.sqrt(var),
                iat_mean, math.sqrt(iat_var), iat_min if iat_n else 0.0, iat_max,
                syn, ack, fin, rst, psh, urg,
                (bf + bb) / dur if dur > 0 else 0.0,
                n / dur if dur > 0 else 0.0)

    def _snapshot(self, state) -> None:
        """The flow as it stood at the end of window state[28], before the next packet."""
        self.snap_rows.append((state[32], state[28], state[29], state[30],
                               state[22], state[23], *self._stats(state)))

    def _emit(self, key, state) -> None:
        (_a, _b, _c, _d, proto) = key
        seq, label_id, tier, src, sport, dst, dport = state[21:28]
        cw, last_fwd, last_bwd, twin, uid = state[28:33]
        t0 = state[0]

        flow_id = len(self.flow_rows)
        self.flow_rows.append((
            flow_id, self.scenario, proto,
            *self._stats(state),
            label_id, tier,
            # metadata, never features
            t0, socket.inet_ntoa(src.to_bytes(4, "big")),
            socket.inet_ntoa(dst.to_bytes(4, "big")), sport, dport,
            uid, cw, last_fwd, last_bwd,
        ))
        if len(seq) >= 2:
            self.seq_ids.append(flow_id)
            padded = np.zeros((SEQ_LEN, 3), dtype=np.int16)
            padded[: len(seq)] = seq
            self.seq_data.append(padded)
            offs = np.full(SEQ_LEN, -1, dtype=np.int16)
            offs[: len(twin)] = np.asarray(twin, dtype=np.int64) - twin[0]
            self.seq_win.append(offs)

    def _expire(self, now_us: int, force: bool = False) -> None:
        if force:
            for key, state in self.open_flows.items():
                self._emit(key, state)
            self.open_flows.clear()
            return
        cutoff = now_us - IDLE_TIMEOUT_US
        stale = [k for k, s in self.open_flows.items() if s[1] < cutoff]
        for key in stale:
            self._emit(key, self.open_flows.pop(key))

    # -- the packet loop ----------------------------------------------------
    #
    # Reading a capture (``consume``) and updating the views from one packet (``_step``)
    # are kept apart, so the same update can also be driven from a packet table
    # (``consume_packets``). That is how a realizable attack re-extracts a capture after
    # changing the attacker's own packets (src/acre/attacks/realizable/gotham_packets.py):
    # the views are then computed by exactly the code that computed them from the PCAP.

    def _begin(self, scenario: str) -> None:
        self.scenario = scenario
        self._since_expiry = 0

    def _non_ip(self) -> None:
        """A frame that is not IPv4: counted, and it moves the expiry clock, nothing else."""
        self.counts["packets"] += 1
        self.counts["non_ip"] += 1
        self._since_expiry += 1

    def consume(self, path: str, scenario: str, opener=None) -> None:
        """Read one capture. ``opener(path)`` returns a binary file object (for a capture
        inside the dataset zip); by default the path is opened from disk."""
        self._begin(scenario)
        labels = self.labels
        step = self._step
        with (opener(path) if opener else open(path, "rb")) as handle:
            for pkt in iter_packets(handle):
                if pkt is None:
                    self._non_ip()
                    continue
                us, src, dst, sport, dport, proto, length, flags, _payload = pkt
                label_id, tier = (-1, 0)
                if labels is not None:
                    label_id, tier = labels.lookup(us, mix_key(src, dst, sport, dport))
                step(us, src, dst, sport, dport, proto, length, flags, label_id, tier)
        self._expire(0, force=True)

    def consume_packets(self, table: dict, scenario: str) -> None:
        """Drive the update from a packet table holding ``PACKET_FIELDS`` (see
        ``parse_capture``), in table order. Rows with ``ip == 0`` stand for non-IP frames.
        Labels are taken from the table, so a changed packet keeps the label of the
        packet it was made from."""
        self._begin(scenario)
        names = ("ip", "us", "src", "dst", "sport", "dport", "proto", "length", "flags",
                 "label_id", "tier")
        step, non_ip = self._step, self._non_ip
        n = len(table["us"])
        for a in range(0, n, 1_000_000):           # Python ints a million rows at a time
            cols = [np.asarray(table[k][a:a + 1_000_000]).tolist() for k in names]
            for ip, us, src, dst, sport, dport, proto, length, flags, label_id, tier in zip(*cols):
                if not ip:
                    non_ip()
                    continue
                step(us, src, dst, sport, dport, proto, length, flags, label_id, tier)
        self._expire(0, force=True)

    def _step(self, us: int, src: int, dst: int, sport: int, dport: int, proto: int,
              length: int, flags: int, label_id: int, tier: int) -> None:
        """Update every view with one IPv4 packet."""
        counts = self.counts
        counts["packets"] += 1
        self._since_expiry += 1
        if tier == 1:
            counts["tier1"] += 1
        elif tier == 2:
            counts["tier2"] += 1
        else:
            counts["unlabelled"] += 1
        benign_id = self.labels.benign_id if self.labels else -1
        flows = self.open_flows

        # view C: per (host, window). Created first, so a flow opening on the
        # window's very first packet is still counted.
        window = int(us // 1_000_000 // WINDOW_SECONDS)
        hkey = (src, window)
        host = self.hosts.get(hkey)
        if host is None:
            host = self.hosts[hkey] = HostWindow(scenario=self.scenario)

        # view A and B. The key is order independent so both directions land on
        # one flow, but "forward" means the direction of the FIRST packet, so
        # pkts_fwd and bytes_fwd describe the initiator rather than whichever
        # address happens to sort lower.
        key = (((src, dst, sport, dport, proto)) if (src, sport) <= (dst, dport)
               else ((dst, src, dport, sport, proto)))
        state = flows.get(key)
        if state is None:
            state = flows[key] = [us, us, 0, 0, 0, 0, 1 << 30, 0, 0.0, 0.0,
                                  0, 0, 0, 0, 0, 0, 0, 0.0, 0.0, 0.0, 0.0,
                                  [], label_id, tier, src, sport, dst, dport,
                                  window, 0, 0, [], self._uid]
            self._uid += 1
            forward = True
            host.flows_started += 1
            if len(host.starts) < MAX_FLOW_STARTS:
                host.starts.append(us)
        else:
            # the flow is entering a later window: record it as it stood at the
            # end of the last one, before this packet changes anything
            if window > state[28]:
                self._snapshot(state)
                state[28], state[29], state[30] = window, 0, 0
            forward = (src == state[24] and sport == state[25])
            gap = (us - state[1]) / 1e6
            state[16] += 1
            state[17] += gap
            state[18] += gap * gap
            if state[16] == 1 or gap < state[19]:
                state[19] = gap
            if gap > state[20]:
                state[20] = gap
            # A flow takes an attack label over a benign one. Keeping only the
            # first packet's label would mark a flow benign whenever the attack
            # starts a moment after the connection opens.
            if tier and (state[23] == 0
                         or (state[22] == benign_id and label_id != benign_id)):
                state[22], state[23] = label_id, tier

        state[1] = us
        if forward:
            state[2] += 1
            state[4] += length
            state[29] += 1
        else:
            state[3] += 1
            state[5] += length
            state[30] += 1
        if length < state[6]:
            state[6] = length
        if length > state[7]:
            state[7] = length
        state[8] += length
        state[9] += length * length
        if flags & dpkt.tcp.TH_SYN:
            state[10] += 1
        if flags & dpkt.tcp.TH_ACK:
            state[11] += 1
        if flags & dpkt.tcp.TH_FIN:
            state[12] += 1
        if flags & dpkt.tcp.TH_RST:
            state[13] += 1
        if flags & dpkt.tcp.TH_PUSH:
            state[14] += 1
        if flags & dpkt.tcp.TH_URG:
            state[15] += 1
        if len(state[21]) < SEQ_LEN:
            state[21].append((1 if forward else 0, size_bin(length), flags))
            state[31].append(state[28])

        host.pkts_out += 1
        host.bytes_out += length
        if flags & dpkt.tcp.TH_SYN and not flags & dpkt.tcp.TH_ACK:
            host.syn_out += 1
        host.dsts.add(dst)
        host.dports.add(dport)
        if host.last_us:
            ipt = (us - host.last_us) / 1e6
            host.ipt_n += 1
            host.ipt_sum += ipt
            host.ipt_sq += ipt * ipt
        host.last_us = us
        # View C's label. The whole distribution is kept rather than one winner,
        # because 60 seconds of a busy host can hold a few attack packets among
        # thousands of benign ones, and only the training script can say where
        # that line falls. hosts_frame emits the counts and a default verdict.
        if tier:
            host.labels[label_id] = host.labels.get(label_id, 0) + 1
            if host.tier == 0 or tier < host.tier:
                host.tier = tier

        if self._since_expiry >= EXPIRY_EVERY:
            self._expire(us)
            self._since_expiry = 0

    # -- output -------------------------------------------------------------

    def flows_frame(self) -> pd.DataFrame:
        names = self.labels.names if self.labels else []
        columns = [
            "flow_id", "scenario", "proto", "duration_s",
            "pkts_fwd", "pkts_bwd", "bytes_fwd", "bytes_bwd",
            "len_min", "len_max", "len_mean", "len_std",
            "iat_mean", "iat_std", "iat_min", "iat_max",
            "syn", "ack", "fin", "rst", "psh", "urg",
            "bytes_per_s", "pkts_per_s", "label_id", "label_tier",
            "meta_t_start_us", "meta_src", "meta_dst", "meta_sport", "meta_dport",
            "uid", "last_window", "last_fwd", "last_bwd",
        ]
        frame = pd.DataFrame(self.flow_rows, columns=columns)
        if not frame.empty:
            # label_id -1 means no CSV row matched this flow's packets at all, which is
            # a different thing from a raw label our map does not know. Keeping them
            # apart is what makes "Unmapped" actionable.
            frame["label_raw"] = [names[i] if 0 <= i < len(names) else ""
                                  for i in frame["label_id"]]
            frame["label"] = [UNLABELLED if raw == "" else canonical_label(raw)
                              for raw in frame["label_raw"]]
            frame["device"] = self.device
            # Explicit join key to view C: the host-window this flow STARTED in, seen
            # from the initiator's side, so (meta_src, window) matches view C's
            # (meta_host, window). Derived here with the same constant the packet loop
            # uses, so no downstream script can re-derive it against a different window
            # length. A flow outliving its window still belongs to the window it opened
            # in, which is what a stacked meta-learner needs: one verdict per window
            # over the flows that began inside it.
            frame["window"] = (frame["meta_t_start_us"] // 1_000_000
                               // int(WINDOW_SECONDS)).astype("int64")
        return frame

    def hosts_frame(self) -> pd.DataFrame:
        names = self.labels.names if self.labels else []
        benign_id = self.labels.benign_id if self.labels else -1
        rows = []
        for (host, window), h in self.hosts.items():
            # Read the ipt_cv block below first if you are here for the beacon signal.
            # Despite the name, gap_cv is not a working periodicity feature: it is
            # measurable in only 15.68% of windows, its clean medians are 1.407 benign
            # against 1.406 for C2, and alone it scores 0.194 pooled and 0.375 worst-fold
            # against C2, which is below chance. It contributes nothing to that class and
            # is kept only because the flow-OPENING rate is a real signal for scanning and
            # flooding, where it is measurable for 75.66% of BruteForce and 51.39% of DDoS
            # windows. ipt_cv is the feature that detects beacons; gap_cv shares its
            # naming and not its behaviour.
            #
            # Undefined is NaN, never 0.0. Writing a sentinel zero here puts "not
            # measurable" into the same numeric space as "measured, and very regular",
            # and a tree then splits on gap_cv <= 0 to read the MISSINGNESS instead of
            # the spacing. That is not a small effect: the sentinel covers 84.32% of
            # windows, those windows have median pkts_out 4 against 16 for the rest, and
            # it manufactures a correlation with pkts_out of +0.330 where the defined
            # windows actually show -0.089. The sentinel reverses the sign of the
            # relationship it is supposed to describe.
            # NaN does not make missingness volume-free, because needing 3 flow starts
            # IS a volume condition. It removes the conflation, which is the bug. A model
            # that handles missing values natively, which is what view C will use, then
            # branches on absence deliberately rather than by accident.
            starts = np.asarray(h.starts, dtype="int64")
            gap_mean = gap_cv = float("nan")
            if starts.size >= 3:
                gaps = np.diff(np.sort(starts)) / 1e6
                gap_mean = float(gaps.mean())
                # A zero mean gap means every flow opened in the same microsecond, so the
                # coefficient of variation is 0/0 and undefined rather than zero.
                if gap_mean > 0:
                    gap_cv = float(gaps.std() / gap_mean)

            # The beacon signal. Pooled across devices, C2 windows show a higher
            # coefficient of variation than benign, median 2.273 against 1.416, which fits
            # a beacon bursting a few packets and then idling while steady telemetry
            # spaces packets evenly. But that DIRECTION does not hold per device, and the
            # distinction matters for what may be claimed. Scoring windows by raw ipt_cv
            # under leave-one-device-out gives a mean fold AUC of 0.464 with folds from
            # 0.173 to 0.763: on some devices C2 has the higher variation and on others
            # the lower, so the pooled median gap is largely a between-device effect.
            # What survives is weaker and still useful: ipt_cv is INFORMATIVE about C2
            # given a model that can carve its range rather than rank it, which is what
            # the table below measures. "C2 beacons irregularly" is not established here;
            # "a model reading ipt_cv detects C2 on a device it has not seen" is.
            # Every number here is from the NaN encoding below. An earlier version of this
            # comment quoted 2.27 against 0.60 and an AUC of 0.860, both measured while
            # undefined windows still carried a sentinel 0.0, which dragged the benign
            # median down and lent the feature discriminative power that was really the
            # missingness. On the clean encoding the honest figures are weaker:
            #   set                             pooled   worst fold
            #   ipt_cv alone                     0.844        0.736
            #   pkts_out + bytes_out             0.850        0.616
            #   all four volume features         0.775        0.624
            #   pkts_out alone                   0.789        0.610
            #   no direct volume features        0.937        0.799
            # And the result is NOT the missingness smuggling volume back in, which was
            # the obvious objection since ipt_cv is absent exactly when pkts_out < 3. The
            # absence indicator ALONE scores 0.459 pooled and 0.473 worst, near chance,
            # adding it explicitly beside ipt_cv changes nothing at all, and restricting
            # to defined windows still gives 0.793 pooled and 0.713 worst. The value
            # carries the result, not the gap where the value is missing.
            # The two aggregations disagree in DIRECTION here, so neither can be quoted
            # alone. ipt_cv loses to pkts_out + bytes_out on pooled AUC by 0.006 and beats
            # every volume variant on the worst fold by 0.112 or more. The per-fold shape
            # is why: volume scores 0.62 then 0.92 0.98 0.98 0.99 1.00, near-perfect except
            # for one device it collapses on, while ipt_cv runs 0.74 to 0.96 and never
            # collapses. So volume is better on average and regularity generalises more
            # reliably, and the claim worth making is the second one, because the detector
            # has to work on a device it has not seen. Stated in full: one regularity
            # feature generalises to an unseen device better than any volume set here.
            # C2 is not merely a volume artefact, though the margin is narrower than the
            # sentinel-era figures suggested.
            # ipt_cv is not itself volume-free either, correlating 0.337 with pkts_out
            # among defined windows, only far less than ipt_n, which equals pkts_out - 1
            # identically and carries no timing information at all.
            # WHICH CLASSES THIS FEATURE ACTUALLY SERVES. Raw ipt_cv, no model, per-device
            # AUC under leave-one-device-out, every device holding the class:
            #   BruteForce   8 devices   mean 0.974   worst 0.880   all above 0.5
            #   DDoS         6 devices   mean 0.809   worst 0.584   all above 0.5
            #   Recon        8 devices   mean 0.654   worst 0.239   direction flips
            #   C2           6 devices   mean 0.464   worst 0.173   direction flips
            # So the feature introduced for beacons works best on the two classes that
            # OPEN connections, and the beacon is the one case where the direction is not
            # stable. The cost argument moves with the evidence rather than staying with
            # the motivation: a brute-forcer showing median ipt_cv 4.002 against 1.416
            # benign on every one of 8 devices would have to slow and regularise its
            # attempts to hide, and that is paid directly in attempts per minute, which is
            # measurable in attack throughput. That is a better cost claim than the beacon
            # one it replaces, because the quantity surrendered is the attack's own rate.
            #
            # Why the two aggregations disagree, which is worth knowing before quoting
            # either: mean-of-folds weights every device equally and pooled weights by row
            # count, so they diverge exactly when per-device AUC correlates with per-device
            # n, and they can then disagree in SIGN. Recon: the three devices with 42 to 48
            # windows score 0.956 to 1.000 while the four with 310 to 405 score 0.239 to
            # 0.722, giving mean 0.654 against pooled 0.407. C2 runs the opposite way, its
            # large-n devices above 0.5 and its small-n below, giving pooled 0.612 against
            # mean 0.464. Neither statistic is neutral. Where the two AGREE, as they do for
            # BruteForce and DDoS, the result is per-device real; where they disagree the
            # per-device table is the only honest report.
            # Unlike gap_cv above this is defined for any window holding 3 packets, not
            # only for the 15.7% of windows that open 3 flows.
            # Same rule, same reason. Here the sentinel was a PERFECT indicator of
            # absence: no window with 2 or more gaps ever scored exactly 0, so ipt_cv == 0
            # identified the near-empty windows with no false positives, median pkts_out 1
            # against 9. It inflated the rank correlation with pkts_out from a true 0.337
            # to 0.837 on the comparison population.
            ipt_mean = ipt_cv = float("nan")
            if h.ipt_n >= 2:
                ipt_mean = h.ipt_sum / h.ipt_n
                ipt_var = max(h.ipt_sq / h.ipt_n - ipt_mean * ipt_mean, 0.0)
                if ipt_mean > 0:
                    ipt_cv = math.sqrt(ipt_var) / ipt_mean

            # Default verdict: the attack class holding the most packets in the window,
            # falling back to Benign when the window carries no attack packet at all.
            # attack_pkts and labelled_pkts travel beside it so a stricter rule, a share
            # threshold for instance, can be applied without extracting again.
            labelled_pkts = sum(h.labels.values())
            attack = {lid: n for lid, n in h.labels.items() if lid != benign_id}
            attack_pkts = sum(attack.values())
            if attack:
                top = max(attack.items(), key=lambda kv: kv[1])[0]
            elif h.labels:
                top = benign_id
            else:
                top = -1

            rows.append((
                self.device, h.scenario, window,
                h.pkts_out, h.bytes_out, h.syn_out, h.flows_started,
                len(h.dsts), len(h.dports),
                h.syn_out / h.pkts_out if h.pkts_out else 0.0,
                gap_mean, gap_cv,
                ipt_mean, ipt_cv, h.ipt_n,
                top, h.tier, attack_pkts, labelled_pkts,
                socket.inet_ntoa(host.to_bytes(4, "big")),
            ))
        frame = pd.DataFrame(rows, columns=[
            "device", "scenario", "window", "pkts_out", "bytes_out", "syn_out",
            "flows_started", "n_dsts", "n_dports", "syn_share",
            "gap_mean_s", "gap_cv", "ipt_mean_s", "ipt_cv", "ipt_n",
            "label_id", "label_tier", "attack_pkts", "labelled_pkts", "meta_host",
        ])
        if not frame.empty:
            # Same two-way distinction as the flow table: an empty label_raw means no
            # CSV row matched any packet in the window, which is not the same as a raw
            # label the map does not know.
            frame["label_raw"] = [names[i] if 0 <= i < len(names) else ""
                                  for i in frame["label_id"]]
            frame["label"] = [UNLABELLED if raw == "" else canonical_label(raw)
                              for raw in frame["label_raw"]]
            frame["attack_share"] = (frame["attack_pkts"]
                                     / frame["labelled_pkts"].where(
                                         frame["labelled_pkts"] > 0, 1))
        return frame

    def seqs_array(self) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
        if not self.seq_data:
            return (np.empty(0, dtype="int64"), np.empty((0, SEQ_LEN, 3), dtype="int16"),
                    np.empty((0, SEQ_LEN), dtype="int16"))
        return (np.asarray(self.seq_ids, dtype="int64"), np.stack(self.seq_data),
                np.stack(self.seq_win))

    def snaps_frame(self, flows: pd.DataFrame) -> pd.DataFrame:
        """Intermediate-window records, joined to their flow for id, scenario and endpoints."""
        stats = ["duration_s", "pkts_fwd", "pkts_bwd", "bytes_fwd", "bytes_bwd",
                 "len_min", "len_max", "len_mean", "len_std",
                 "iat_mean", "iat_std", "iat_min", "iat_max",
                 "syn", "ack", "fin", "rst", "psh", "urg", "bytes_per_s", "pkts_per_s"]
        snaps = pd.DataFrame(self.snap_rows, columns=["uid", "window", "fwd_in_window",
                                                      "bwd_in_window", "label_id",
                                                      "label_tier"] + stats)
        if snaps.empty or flows.empty:
            # same columns as a populated file, so readers need no special case
            for col, kind in (("flow_id", "int64"), ("scenario", "object"), ("proto", "int64"),
                              ("meta_src", "object"), ("meta_dst", "object"),
                              ("label", "object"), ("device", "object")):
                snaps[col] = pd.Series(dtype=kind)
            return snaps
        keep = flows[["uid", "flow_id", "scenario", "proto", "meta_src", "meta_dst"]]
        snaps = snaps.merge(keep, on="uid", how="inner")
        names = self.labels.names if self.labels else []
        raw = [names[i] if 0 <= i < len(names) else "" for i in snaps["label_id"]]
        snaps["label"] = [UNLABELLED if r == "" else canonical_label(r) for r in raw]
        snaps["device"] = self.device
        return snaps


# --------------------------------------------------------------------------- driver


def list_devices(root: str) -> dict[str, list[tuple[str, str]]]:
    """device -> [(scenario, pcap path), ...]. Keyed on (scenario, device): basenames repeat."""
    found: dict[str, list[tuple[str, str]]] = {}
    for path in glob.glob(os.path.join(root, "raw", "**", "*.pcap"), recursive=True):
        parts = path.replace("\\", "/").split("/")
        scenario = parts[-2] if parts[-3] != "raw" else parts[-2]
        device = os.path.basename(path).split("_")[0]
        found.setdefault(device, []).append((scenario, path))
    for device in found:
        found[device].sort()
    return found


def extract_device(root: str, device: str, captures: list[tuple[str, str]],
                   out_dir: str) -> dict:
    """Extract one device. ``root`` is the unzipped dataset folder, or the path of
    GothamDataset2025.zip itself, read in place (``captures`` then names zip members,
    as ``DatasetZip.list_devices`` gives them)."""
    started = time.perf_counter()
    opener = None
    if root.lower().endswith(".zip"):
        ds = DatasetZip(root)
        labels, opener = ds.load_labels(device), ds.open
    else:
        csv_path = os.path.join(root, "processed", f"{device}.csv")
        labels = load_label_index(csv_path) if os.path.exists(csv_path) else None

    extractor = DeviceExtractor(device, labels)
    for scenario, path in captures:
        extractor.consume(path, scenario, opener=opener)
    stats = write_views(extractor, device, out_dir)
    # the column order of extract_summary.csv
    return {"device": device, "captures": len(captures),
            "csv_rows": labels.rows if labels else 0,
            **{k: v for k, v in stats.items() if k != "device"},
            "seconds": time.perf_counter() - started}


def write_views(extractor: DeviceExtractor, device: str, out_dir: str) -> dict:
    """Write one device's four view files under out_dir and return its counts."""
    for sub in ("flows", "hosts", "seqs", "snaps"):
        os.makedirs(os.path.join(out_dir, sub), exist_ok=True)

    flows = extractor.flows_frame()
    flows.to_parquet(os.path.join(out_dir, "flows", f"{device}.parquet"), index=False)
    extractor.hosts_frame().to_parquet(
        os.path.join(out_dir, "hosts", f"{device}.parquet"), index=False)
    ids, tokens, token_window = extractor.seqs_array()
    np.savez_compressed(os.path.join(out_dir, "seqs", f"{device}.npz"),
                        flow_id=ids, tokens=tokens, token_window=token_window)
    snaps = extractor.snaps_frame(flows)
    snaps.to_parquet(os.path.join(out_dir, "snaps", f"{device}.parquet"), index=False)

    counts = extractor.counts
    considered = counts["tier1"] + counts["tier2"] + counts["unlabelled"]
    return {
        "device": device,
        "packets": counts["packets"],
        "non_ip": counts["non_ip"],
        "flows": len(flows),
        "seqs": int(ids.size),
        "snapshots": len(snaps),
        "host_windows": len(extractor.hosts),
        "tier1_pct": 100.0 * counts["tier1"] / considered if considered else 0.0,
        "tier2_pct": 100.0 * counts["tier2"] / considered if considered else 0.0,
        "unlabelled_pct": 100.0 * counts["unlabelled"] / considered if considered else 0.0,
    }
