#!/usr/bin/env python3
"""Launcher:  sudo python3 arp_detector.py --live -i eth0 --trusted trusted.json"""
from arpguard.cli import main

if __name__ == "__main__":
    main()
