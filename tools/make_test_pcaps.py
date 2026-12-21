"""Create synthetic ARP scenario PCAP files + manifest.json for repeatable tests.

All traffic is invented (documentation-style lab addresses). Nothing is captured
from a real network.   Usage: python tools/make_test_pcaps.py [outdir]
"""
import json
import os
import random
import sys

from scapy.all import ARP, Ether, wrpcap

GW, GW_MAC = "10.10.10.1", "08:00:27:aa:00:01"
VIC, VIC_MAC = "10.10.10.20", "08:00:27:bb:00:20"
HB, HB_MAC = "10.10.10.21", "08:00:27:bb:00:21"
HC, HC_MAC = "10.10.10.22", "08:00:27:bb:00:22"
ATT, ATT_MAC = "10.10.10.30", "08:00:27:cc:00:30"
BCAST, ZERO = "ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"
T0 = 1_800_000_000.0


def req(t, sip, smac, dip, eth_src=None):
    p = Ether(src=eth_src or smac, dst=BCAST) / ARP(op=1, hwsrc=smac, psrc=sip, hwdst=ZERO, pdst=dip)
    p.time = t
    return p


def rep(t, sip, smac, dip, dmac, eth_src=None):
    p = Ether(src=eth_src or smac, dst=dmac) / ARP(op=2, hwsrc=smac, psrc=sip, hwdst=dmac, pdst=dip)
    p.time = t
    return p


def exchange(t, a, amac, b, bmac):
    return [req(t, a, amac, b), rep(t + 0.001, b, bmac, a, amac)]


def baseline(t=T0, seconds=60):
    pk, hosts = [], [(VIC, VIC_MAC), (HB, HB_MAC), (HC, HC_MAC)]
    for i in range(seconds // 5):
        for ip, mac in hosts:
            pk += exchange(t + i * 5 + random.random(), ip, mac, GW, GW_MAC)
        pk += exchange(t + i * 5 + 2, VIC, VIC_MAC, HB, HB_MAC)
    return pk


def build():
    random.seed(1)
    S = []   # (name, packets, is_attack, attack_start, description)
    A = T0 + 100   # attack start time used by all attack scenarios

    # ---- normal / benign
    pk = []
    hosts = [(f"10.10.10.{100 + i}", f"08:00:27:dd:00:{i:02x}") for i in range(12)]
    pk += baseline()
    for i in range(600):
        a, b = random.sample(hosts + [(GW, GW_MAC)], 2)
        pk += exchange(T0 + 60 + i * 0.4, a[0], a[1], b[0], b[1])
    S.append(("N1_normal_traffic", pk, False, None, "12 hosts + gateway, 1200+ normal ARP packets"))

    pk = baseline()
    p = Ether(src=HB_MAC, dst=BCAST) / ARP(op=2, hwsrc=HB_MAC, psrc=HB, hwdst=BCAST, pdst=HB); p.time = A
    pk += [req(A + 5, "0.0.0.0", HB_MAC, "10.10.10.50", eth_src=HB_MAC), p]
    S.append(("N2_gratuitous_and_probe", pk, False, None, "ARP probe + gratuitous ARP from a normal host (same MAC)"))

    pk = baseline() + exchange(A, HB, HB_MAC, GW, GW_MAC) + exchange(A + 3, HC, HC_MAC, HB, HB_MAC)
    S.append(("N3_host_reboot_same_mac", pk, False, None, "host asks again after reboot, same MAC"))

    pk = baseline() + exchange(A, "10.10.10.23", HC_MAC, GW, GW_MAC) + exchange(A + 4, GW, GW_MAC, "10.10.10.23", HC_MAC)
    S.append(("N4_dhcp_new_ip_same_mac", pk, False, None, "host gets a second IP from DHCP, same MAC"))

    pk = baseline() + exchange(A, HB, "08:00:27:bb:99:21", GW, GW_MAC)
    S.append(("B1_legit_nic_replacement", pk, False, None,
              "KNOWN FALSE POSITIVE: network card replaced, IP now has a new MAC"))

    # ---- attacks
    pk = baseline()
    for i in range(10):
        pk.append(rep(A + 2 * i, GW, ATT_MAC, VIC, VIC_MAC))
    S.append(("A1_poison_victim", pk, True, A, "attacker tells victim: gateway is at attacker MAC (every 2 s)"))

    pk = baseline()
    for i in range(10):
        pk.append(rep(A + 2 * i, VIC, ATT_MAC, GW, GW_MAC))
    S.append(("A2_poison_gateway", pk, True, A, "attacker tells gateway: victim is at attacker MAC"))

    pk = baseline()
    for i in range(10):
        pk.append(rep(A + 2 * i, GW, ATT_MAC, VIC, VIC_MAC))
        pk.append(rep(A + 2 * i + 0.1, VIC, ATT_MAC, GW, GW_MAC))
    S.append(("A3_two_way_mitm", pk, True, A, "full MITM: both victim and gateway are poisoned"))

    pk = baseline()
    for i in range(10):
        pk.append(req(A + 2 * i, GW, ATT_MAC, VIC))
    S.append(("A4_spoofed_requests", pk, True, A, "attacker poisons with forged ARP requests (ettercap style)"))

    pk = baseline()
    for i in range(8):
        pk.append(rep(A + i * 0.5, f"10.10.10.{150 + i}", ATT_MAC, VIC, VIC_MAC))
    S.append(("A5_one_mac_many_ips", pk, True, A, "one MAC claims 8 new IP addresses"))

    pk = baseline()
    for i in range(120):
        pk.append(rep(A + i * 0.02, GW, ATT_MAC, VIC, VIC_MAC))
    S.append(("A6_reply_flood", pk, True, A, "120 forged replies in 2.4 seconds"))

    pk = baseline()
    pk.append(rep(A, GW, ATT_MAC, VIC, VIC_MAC, eth_src="08:00:27:ee:00:99"))
    S.append(("A7_ethernet_mismatch", pk, True, A, "Ethernet source MAC differs from ARP sender MAC"))

    pk = [rep(A + 2 * i, GW, ATT_MAC, VIC, VIC_MAC) for i in range(10)]
    S.append(("A8_poison_before_start", pk, True, A, "detector starts AFTER the attack began (no baseline)"))

    pk = baseline()
    for i in range(5):
        t = A + i * 10
        pk += [req(t, VIC, VIC_MAC, GW), rep(t + 0.0005, GW, ATT_MAC, VIC, VIC_MAC), rep(t + 0.002, GW, GW_MAC, VIC, VIC_MAC)]
    S.append(("A9_race_reply", pk, True, A, "attacker answers a real request faster than the gateway"))
    return S


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "results/pcaps"
    os.makedirs(out, exist_ok=True)
    manifest = []
    for name, pk, is_attack, start, desc in build():
        pk.sort(key=lambda p: float(p.time))
        path = os.path.join(out, name + ".pcap")
        wrpcap(path, pk)
        manifest.append({"name": name, "file": path, "is_attack": is_attack, "attack_start": start,
                         "description": desc, "packets": len(pk)})
    with open(os.path.join(out, "manifest.json"), "w") as f:
        json.dump(manifest, f, indent=2)
    with open(os.path.join(out, "trusted_gateway.json"), "w") as f:
        json.dump({"bindings": {GW: GW_MAC}, "proxy_macs": []}, f, indent=2)
    print(f"Created {len(manifest)} scenario PCAP files in {out}")


if __name__ == "__main__":
    main()
