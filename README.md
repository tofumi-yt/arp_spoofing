# ARPGuard - ARP Spoofing Detector

Course: Foundations of Cybersecurity - Mini Project, Topic 15.
A small **defensive** tool. It only listens to ARP traffic; it never sends packets and never changes anything.
Use it only on your own lab network (VirtualBox internal network).

## What it detects
| Rule | Severity | Meaning |
|---|---|---|
| TRUSTED_BINDING_VIOLATED | CRITICAL | a trusted IP (gateway) is claimed by another MAC |
| IP_MAC_CHANGED | HIGH | a known IP is now claimed by another MAC |
| ETH_ARP_MISMATCH | HIGH | Ethernet source MAC != MAC inside ARP |
| MAC_MANY_IPS | MEDIUM | one MAC claims too many IPs |
| ARP_REPLY_BURST | MEDIUM | too many ARP replies from one MAC in 5 s |
| UNSOLICITED_REPLY | LOW | ARP reply without a recent request |

## Install (Kali / Debian)
```bash
sudo apt update && sudo apt install -y python3-scapy tcpdump
# or in a venv:  python3 -m venv .venv && . .venv/bin/activate && pip install -r requirements.txt
```

## Run
```bash
# live capture (needs root)
sudo python3 arp_detector.py --live -i eth0 --trusted examples/trusted.example.json --report report.html

# analyse a PCAP file
python3 arp_detector.py --pcap capture.pcap --trusted trusted.json --report report.html

# keep a signed baseline between runs (secret comes from the environment, never from the code)
export ARPGUARD_KEY='choose-a-long-secret'
sudo -E python3 arp_detector.py --live -i eth0 --baseline baseline.json
```
Edit `examples/trusted.example.json` and put the real gateway IP and MAC (`ip neigh show` or `arp -n`, taken **before** any attack).
Alerts go to the console, to `alerts.jsonl` and (optional) to an HTML report. Exit code 2 = baseline file was tampered with.

## Tests
```bash
python3 -m unittest discover -s tests -v        # 22 unit tests
python3 tools/make_test_pcaps.py                 # create 14 synthetic scenario PCAPs
python3 tools/evaluate.py                        # metrics -> results/results.csv, summary.json, charts.png
```

## Files
`arpguard/` source code - `tools/` test and evaluation scripts - `tests/` unit tests - `examples/` sample trusted file - `results/` outputs.

## Credits
Scapy (GPLv2) for packet handling. ARP: RFC 826. AI assistant help: see Appendix C of the report.
