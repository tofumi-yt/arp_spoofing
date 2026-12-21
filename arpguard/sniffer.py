"""Packet sources: live capture or PCAP file (both use Scapy)."""
from __future__ import annotations

from .detector import ArpEvent


def packet_to_event(pkt):
    from scapy.all import ARP, Ether
    if ARP not in pkt:
        return None
    a = pkt[ARP]
    eth_src = pkt[Ether].src if Ether in pkt else a.hwsrc
    return ArpEvent(ts=float(pkt.time), op=int(a.op), eth_src=str(eth_src),
                    psrc=str(a.psrc), hwsrc=str(a.hwsrc), pdst=str(a.pdst), hwdst=str(a.hwdst))


def iter_pcap(path: str):
    """Yield ArpEvent objects from a PCAP file, one packet at a time (low memory)."""
    from scapy.all import PcapReader
    with PcapReader(path) as reader:
        for pkt in reader:
            ev = packet_to_event(pkt)
            if ev is not None:
                yield ev


def live_capture(iface: str, callback, duration: float | None = None):
    """Capture ARP packets on `iface` and call callback(ArpEvent). Needs root."""
    from scapy.all import sniff

    def handle(pkt):
        ev = packet_to_event(pkt)
        if ev is not None:
            callback(ev)

    sniff(iface=iface, filter="arp", prn=handle, store=False, timeout=duration)
