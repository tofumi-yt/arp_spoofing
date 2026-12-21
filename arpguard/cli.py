"""Command-line interface for ARPGuard."""
from __future__ import annotations

import argparse
import os
import sys
import time

from . import __version__
from .alerts import AlertSink, write_html_report
from .detector import Detector
from .store import (IntegrityError, StoreError, get_key, load_baseline, load_trusted,
                    save_baseline)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="arp_detector.py",
        description="Defensive ARP spoofing detector. Use only on networks you own or are allowed to test.")
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--live", action="store_true", help="capture live ARP traffic (needs root)")
    mode.add_argument("--pcap", metavar="FILE", help="analyse a PCAP file")
    p.add_argument("-i", "--iface", help="network interface for --live (for example eth0)")
    p.add_argument("--duration", type=float, help="stop live capture after N seconds")
    p.add_argument("--trusted", metavar="FILE", help="JSON file with trusted IP/MAC pairs (gateway)")
    p.add_argument("--baseline", metavar="FILE",
                   help="signed baseline file; loaded at start (if it exists) and saved at the end. "
                        "Needs the ARPGUARD_KEY environment variable")
    p.add_argument("--log", default="alerts.jsonl", metavar="FILE", help="JSON-lines alert log (default alerts.jsonl)")
    p.add_argument("--report", metavar="FILE", help="write an HTML report at the end")
    p.add_argument("--many-ips", type=int, default=3, help="max IPs per MAC before alert (default 3)")
    p.add_argument("--burst-limit", type=int, default=20, help="max ARP replies per 5 s from one MAC (default 20)")
    p.add_argument("--cooldown", type=float, default=30.0, help="seconds before the same alert repeats (default 30)")
    p.add_argument("--quiet", action="store_true", help="do not print alerts to the console")
    p.add_argument("--version", action="version", version=f"ARPGuard {__version__}")
    return p


def run(argv=None) -> int:
    args = build_parser().parse_args(argv)

    # ---- validate inputs
    if args.live:
        if not args.iface:
            print("error: --live needs --iface", file=sys.stderr)
            return 1
        if hasattr(os, "geteuid") and os.geteuid() != 0:
            print("error: live capture needs root (use sudo)", file=sys.stderr)
            return 1
        try:
            from scapy.all import get_if_list
            if args.iface not in get_if_list():
                print(f"error: interface {args.iface!r} not found. Available: {', '.join(get_if_list())}",
                      file=sys.stderr)
                return 1
        except ImportError:
            print("error: scapy is not installed (pip install -r requirements.txt)", file=sys.stderr)
            return 1
    else:
        if not os.path.isfile(args.pcap):
            print(f"error: PCAP file not found: {args.pcap}", file=sys.stderr)
            return 1
    if args.many_ips < 1 or args.burst_limit < 1 or args.cooldown < 0:
        print("error: --many-ips, --burst-limit must be >= 1 and --cooldown >= 0", file=sys.stderr)
        return 1

    # ---- load trusted list and baseline
    trusted, proxies, baseline = {}, [], {}
    try:
        if args.trusted:
            trusted, proxies = load_trusted(args.trusted)
        key = None
        if args.baseline:
            key = get_key()
            if os.path.exists(args.baseline):
                baseline = load_baseline(args.baseline, key)
    except IntegrityError as exc:
        print(f"SECURITY WARNING: {exc}", file=sys.stderr)
        return 2
    except (StoreError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    detector = Detector(trusted=trusted, proxy_macs=proxies, baseline=baseline,
                        many_ips_threshold=args.many_ips, burst_limit=args.burst_limit,
                        cooldown=args.cooldown)
    sink = AlertSink(args.log, quiet=args.quiet)

    def on_event(ev):
        for alert in detector.process(ev):
            sink.send(alert)

    # ---- run
    start = time.time()
    try:
        if args.live:
            from .sniffer import live_capture
            print(f"ARPGuard {__version__} listening on {args.iface} (Ctrl+C to stop)")
            live_capture(args.iface, on_event, args.duration)
        else:
            from .sniffer import iter_pcap
            for ev in iter_pcap(args.pcap):
                on_event(ev)
    except KeyboardInterrupt:
        print("\nStopped by user")
    except PermissionError:
        print("error: permission denied - run with sudo", file=sys.stderr)
        return 1
    except Exception as exc:                      # bad PCAP, capture error, ...
        print(f"error while reading packets: {exc}", file=sys.stderr)
        return 1
    finally:
        sink.close()

    elapsed = max(time.time() - start, 1e-9)
    stats = {
        "mode": "live" if args.live else f"pcap ({args.pcap})",
        "ARP packets processed": detector.packets,
        "alerts": len(sink.alerts),
        "alerts suppressed by cooldown": detector.suppressed,
        "known bindings": len(detector.bindings),
        "run time (s)": round(elapsed, 2),
    }
    for rule, n in sorted(detector.rule_counts.items()):
        stats[f"rule {rule}"] = n

    # ---- save outputs
    try:
        if args.baseline and key:
            save_baseline(args.baseline, detector.bindings, key)
        if args.report:
            write_html_report(args.report, sink.alerts, stats)
    except OSError as exc:
        print(f"error: could not write output file: {exc}", file=sys.stderr)
        return 1
    print(f"Done: {detector.packets} ARP packets, {len(sink.alerts)} alerts")
    return 0


def main():
    sys.exit(run())
