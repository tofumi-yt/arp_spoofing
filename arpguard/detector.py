"""Detection rules for ARP spoofing.

The detector is pure logic: it receives ArpEvent objects and returns Alert
objects. It never touches the network, so it can be unit-tested and replayed
from PCAP files in a repeatable way.

Rules
-----
TRUSTED_BINDING_VIOLATED  CRITICAL  an IP from the trusted list (e.g. the gateway) is claimed by another MAC
IP_MAC_CHANGED            HIGH      an IP that we saw with one MAC is now claimed by a different MAC
ETH_ARP_MISMATCH          HIGH      Ethernet source MAC differs from the MAC inside the ARP packet
MAC_MANY_IPS              MEDIUM    one MAC claims more IP addresses than the allowed limit
ARP_REPLY_BURST           MEDIUM    too many ARP replies from one MAC in a short time window
UNSOLICITED_REPLY         LOW       ARP reply without a matching earlier request (not gratuitous)
"""
from __future__ import annotations

import ipaddress
from collections import Counter, defaultdict, deque
from dataclasses import asdict, dataclass

SEVERITY_ORDER = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
BROADCAST_MAC = "ff:ff:ff:ff:ff:ff"


@dataclass(frozen=True)
class ArpEvent:
    ts: float          # packet time (seconds since epoch)
    op: int            # 1 = request, 2 = reply
    eth_src: str       # source MAC from the Ethernet header
    psrc: str          # sender IP inside ARP
    hwsrc: str         # sender MAC inside ARP
    pdst: str          # target IP
    hwdst: str = ""    # target MAC


@dataclass
class Alert:
    ts: float
    rule: str
    severity: str
    ip: str
    old_mac: str | None
    new_mac: str
    message: str

    def to_dict(self) -> dict:
        return asdict(self)


def _valid_ip(value: str) -> bool:
    try:
        ipaddress.IPv4Address(value)
        return True
    except ValueError:
        return False


class Detector:
    def __init__(self, trusted=None, proxy_macs=(), baseline=None,
                 many_ips_threshold: int = 3, burst_limit: int = 20,
                 burst_window: float = 5.0, reply_window: float = 3.0,
                 cooldown: float = 30.0):
        self.trusted = {ip: mac.lower() for ip, mac in (trusted or {}).items()}
        self.proxy_macs = {m.lower() for m in proxy_macs}
        self.bindings: dict[str, str] = {ip: mac.lower() for ip, mac in (baseline or {}).items()}
        self.mac_ips: dict[str, set] = defaultdict(set)
        for ip, mac in self.bindings.items():
            self.mac_ips[mac].add(ip)
        self.many_ips_threshold = many_ips_threshold
        self.burst_limit = burst_limit
        self.burst_window = burst_window
        self.reply_window = reply_window
        self.cooldown = cooldown
        self._pending: dict[tuple, float] = {}           # (requester_ip, target_ip) -> time
        self._reply_times: dict[str, deque] = defaultdict(deque)
        self._last_alert: dict[tuple, float] = {}
        self.suppressed = 0
        self.rule_counts: Counter = Counter()
        self.packets = 0

    # ------------------------------------------------------------------
    def process(self, ev: ArpEvent) -> list[Alert]:
        """Check one ARP packet and return the alerts it caused (may be empty)."""
        self.packets += 1
        alerts: list[Alert] = []
        mac = ev.hwsrc.lower()
        eth = ev.eth_src.lower()
        ip = ev.psrc

        # remember requests so we can match replies later
        if ev.op == 1 and _valid_ip(ip) and ip != "0.0.0.0":
            self._pending[(ip, ev.pdst)] = ev.ts
            if len(self._pending) > 20000:
                self._prune_pending(ev.ts)

        # ARP probe (sender IP 0.0.0.0) or garbage: nothing to learn
        if not _valid_ip(ip) or ip == "0.0.0.0" or mac == BROADCAST_MAC:
            return alerts

        # Rule: Ethernet source differs from ARP sender MAC
        if eth != mac:
            self._emit(alerts, ev.ts, "ETH_ARP_MISMATCH", "HIGH", ip, eth, mac,
                       f"Ethernet source {eth} differs from ARP sender MAC {mac} for IP {ip}")

        # Rule: trusted binding / learned binding
        if ip in self.trusted:
            if self.trusted[ip] != mac:
                self._emit(alerts, ev.ts, "TRUSTED_BINDING_VIOLATED", "CRITICAL", ip,
                           self.trusted[ip], mac,
                           f"Trusted host {ip} should be {self.trusted[ip]} but {mac} claims it")
        elif ip in self.bindings:
            if self.bindings[ip] != mac:
                self._emit(alerts, ev.ts, "IP_MAC_CHANGED", "HIGH", ip,
                           self.bindings[ip], mac,
                           f"IP {ip} changed from {self.bindings[ip]} to {mac}")
        else:
            self.bindings[ip] = mac            # first time we see this IP: learn it

        # Rule: one MAC claims many IPs
        self.mac_ips[mac].add(ip)
        if len(self.mac_ips[mac]) > self.many_ips_threshold and mac not in self.proxy_macs:
            self._emit(alerts, ev.ts, "MAC_MANY_IPS", "MEDIUM", ip, None, mac,
                       f"MAC {mac} claims {len(self.mac_ips[mac])} IP addresses "
                       f"(limit {self.many_ips_threshold})")

        if ev.op == 2:
            # Rule: unsolicited reply (gratuitous ARP, where sender IP == target IP, is allowed)
            if ip != ev.pdst:
                sent = self._pending.get((ev.pdst, ip))
                if sent is None or ev.ts - sent > self.reply_window:
                    self._emit(alerts, ev.ts, "UNSOLICITED_REPLY", "LOW", ip, None, mac,
                               f"Reply from {mac} claiming {ip} without a recent request")
            # Rule: reply burst
            dq = self._reply_times[mac]
            dq.append(ev.ts)
            while dq and ev.ts - dq[0] > self.burst_window:
                dq.popleft()
            if len(dq) > self.burst_limit:
                self._emit(alerts, ev.ts, "ARP_REPLY_BURST", "MEDIUM", ip, None, mac,
                           f"{len(dq)} ARP replies from {mac} in {self.burst_window:.0f}s")
        return alerts

    # ------------------------------------------------------------------
    def _emit(self, out, ts, rule, severity, ip, old, new, message):
        key = (rule, ip, new)
        last = self._last_alert.get(key)
        if last is not None and ts - last < self.cooldown:
            self.suppressed += 1
            return
        self._last_alert[key] = ts
        self.rule_counts[rule] += 1
        out.append(Alert(ts, rule, severity, ip, old, new, message))

    def _prune_pending(self, now):
        self._pending = {k: t for k, t in self._pending.items() if now - t <= self.reply_window}
