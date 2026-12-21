"""Replay the scenario PCAPs through the detector and compute the metrics.

Usage:  python tools/make_test_pcaps.py && python tools/evaluate.py
Writes results/results.csv, results/summary.json and results/charts.png
"""
import csv
import json
import os
import platform
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from arpguard.detector import SEVERITY_ORDER, Detector  # noqa: E402
from arpguard.sniffer import iter_pcap  # noqa: E402
from arpguard.store import load_trusted  # noqa: E402

PCAPS = "results/pcaps"


def run_scenario(item, trusted):
    det = Detector(trusted=trusted)
    alerts, first_idx, idx = [], None, 0
    start = item["attack_start"]
    for ev in iter_pcap(item["file"]):
        if start is not None and ev.ts >= start - 1e-6:
            idx += 1
        for a in det.process(ev):
            alerts.append(a)
            if start is not None and a.ts >= start - 1e-6 and first_idx is None:
                first_idx = idx
    return det, alerts, first_idx


def main():
    with open(os.path.join(PCAPS, "manifest.json")) as f:
        manifest = json.load(f)
    trusted, _ = load_trusted(os.path.join(PCAPS, "trusted_gateway.json"))
    rows = []
    for item in manifest:
        row = {"id": item["name"], "description": item["description"],
               "attack": item["is_attack"], "packets": item["packets"]}
        for label, tr in (("tofu", {}), ("trusted", trusted)):
            det, alerts, first_idx = run_scenario(item, tr)
            if item["is_attack"]:
                hits = [a for a in alerts if a.ts >= item["attack_start"] - 1e-6]
                row[f"{label}_detected"] = bool(hits)
                row[f"{label}_packets_to_detect"] = first_idx if hits else ""
                row[f"{label}_latency_s"] = round(min(a.ts for a in hits) - item["attack_start"], 3) if hits else ""
                row[f"{label}_max_severity"] = max((a.severity for a in hits), key=SEVERITY_ORDER.get) if hits else ""
                row[f"{label}_rules"] = "+".join(sorted({a.rule for a in hits}))
            else:
                row[f"{label}_detected"] = bool(alerts)        # for benign traffic: an alert = false positive
                row[f"{label}_packets_to_detect"] = ""
                row[f"{label}_latency_s"] = ""
                row[f"{label}_max_severity"] = max((a.severity for a in alerts), key=SEVERITY_ORDER.get) if alerts else ""
                row[f"{label}_rules"] = "+".join(sorted({a.rule for a in alerts}))
            row[f"{label}_alerts"] = len(alerts)
        rows.append(row)

    attacks = [r for r in rows if r["attack"]]
    benign = [r for r in rows if not r["attack"]]
    summary = {"machine": f"{platform.system()} {platform.release()}, Python {platform.python_version()}"}
    for label in ("tofu", "trusted"):
        tp = sum(r[f"{label}_detected"] for r in attacks)
        fp = sum(r[f"{label}_detected"] for r in benign)
        summary[label] = {"attack_scenarios": len(attacks), "detected": tp,
                          "detection_rate": round(tp / len(attacks), 3),
                          "benign_scenarios": len(benign), "false_positive_scenarios": fp,
                          "false_positive_rate": round(fp / len(benign), 3),
                          "precision": round(tp / (tp + fp), 3) if tp + fp else None}

    # ---- throughput: read PCAP + parse + detect
    bench = os.path.join(PCAPS, "N1_normal_traffic.pcap")
    n, t0 = 0, time.perf_counter()
    for _ in range(5):
        det = Detector()
        for ev in iter_pcap(bench):
            det.process(ev)
            n += 1
    dt = time.perf_counter() - t0
    summary["throughput_packets_per_s_full_pipeline"] = round(n / dt)
    events = list(iter_pcap(bench))
    n2, t0 = 0, time.perf_counter()
    for _ in range(50):
        det = Detector()
        for ev in events:
            det.process(ev)
            n2 += 1
    summary["throughput_packets_per_s_detector_only"] = round(n2 / (time.perf_counter() - t0))
    summary["detector_time_per_packet_us"] = round(1e6 / summary["throughput_packets_per_s_detector_only"], 2)

    os.makedirs("results", exist_ok=True)
    with open("results/results.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    with open("results/summary.json", "w") as f:
        json.dump(summary, f, indent=2)

    print(f"{'ID':28}{'TOFU':>8}{'TRUSTED':>9}  rules (trusted)")
    for r in rows:
        print(f"{r['id']:28}{str(r['tofu_detected']):>8}{str(r['trusted_detected']):>9}  {r['trusted_rules']}")
    print(json.dumps(summary, indent=2))

    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        fig, ax = plt.subplots(1, 2, figsize=(9, 3.4))
        labels = ["TOFU only", "With trusted\ngateway file"]
        ax[0].bar(labels, [summary["tofu"]["detection_rate"] * 100, summary["trusted"]["detection_rate"] * 100],
                  color=["#6c8ebf", "#2e7d32"])
        ax[0].set_ylim(0, 105); ax[0].set_ylabel("Detection rate (%)"); ax[0].set_title("Attack scenarios detected")
        for i, v in enumerate([summary["tofu"]["detection_rate"], summary["trusted"]["detection_rate"]]):
            ax[0].text(i, v * 100 + 2, f"{v * 100:.0f}%", ha="center")
        ax[1].bar(["Detector only", "Read + parse\n+ detect"],
                  [summary["throughput_packets_per_s_detector_only"], summary["throughput_packets_per_s_full_pipeline"]],
                  color=["#8e6bbf", "#bf8e6b"])
        ax[1].set_ylabel("Packets per second"); ax[1].set_title("Speed on PCAP replay")
        plt.tight_layout()
        plt.savefig("results/charts.png", dpi=160)
    except ImportError:
        pass


if __name__ == "__main__":
    main()
