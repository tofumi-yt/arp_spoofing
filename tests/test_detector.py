import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from arpguard.detector import ArpEvent, Detector  # noqa: E402

GW, GWM = "10.0.0.1", "aa:aa:aa:aa:aa:01"
A, AM = "10.0.0.20", "bb:bb:bb:bb:bb:20"
EVIL = "cc:cc:cc:cc:cc:99"


def ev(ts, op, psrc, hwsrc, pdst, eth=None):
    return ArpEvent(ts=ts, op=op, eth_src=eth or hwsrc, psrc=psrc, hwsrc=hwsrc, pdst=pdst)


def rules(alerts):
    return {a.rule for a in alerts}


class DetectorTests(unittest.TestCase):
    def test_normal_exchange_no_alert(self):
        d = Detector()
        self.assertEqual(d.process(ev(1, 1, A, AM, GW)), [])
        self.assertEqual(d.process(ev(1.001, 2, GW, GWM, A)), [])

    def test_ip_mac_change(self):
        d = Detector()
        d.process(ev(1, 1, A, AM, GW)); d.process(ev(1.01, 2, GW, GWM, A))
        out = d.process(ev(5, 1, GW, EVIL, A))
        self.assertIn("IP_MAC_CHANGED", rules(out))
        self.assertEqual(out[0].old_mac, GWM)

    def test_trusted_binding_critical(self):
        d = Detector(trusted={GW: GWM})
        out = d.process(ev(1, 2, GW, EVIL, A))
        self.assertIn("TRUSTED_BINDING_VIOLATED", rules(out))
        self.assertEqual([a for a in out if a.rule == "TRUSTED_BINDING_VIOLATED"][0].severity, "CRITICAL")

    def test_trusted_correct_mac_ok(self):
        d = Detector(trusted={GW: GWM})
        d.process(ev(1, 1, A, AM, GW))
        self.assertEqual(d.process(ev(1.01, 2, GW, GWM, A)), [])

    def test_probe_is_ignored(self):
        d = Detector()
        self.assertEqual(d.process(ev(1, 1, "0.0.0.0", AM, "10.0.0.50")), [])

    def test_gratuitous_reply_not_unsolicited(self):
        d = Detector()
        self.assertNotIn("UNSOLICITED_REPLY", rules(d.process(ev(1, 2, A, AM, A))))

    def test_unsolicited_reply(self):
        d = Detector()
        self.assertIn("UNSOLICITED_REPLY", rules(d.process(ev(1, 2, GW, GWM, A))))

    def test_reply_after_old_request_is_unsolicited(self):
        d = Detector(reply_window=3)
        d.process(ev(1, 1, A, AM, GW))
        self.assertIn("UNSOLICITED_REPLY", rules(d.process(ev(10, 2, GW, GWM, A))))

    def test_many_ips(self):
        d = Detector(many_ips_threshold=3)
        out = []
        for i in range(5):
            out += d.process(ev(i, 1, f"10.0.0.{100 + i}", EVIL, GW))
        self.assertIn("MAC_MANY_IPS", rules(out))

    def test_proxy_mac_allowed(self):
        d = Detector(many_ips_threshold=3, proxy_macs=[EVIL])
        out = []
        for i in range(6):
            out += d.process(ev(i, 1, f"10.0.0.{100 + i}", EVIL, GW))
        self.assertNotIn("MAC_MANY_IPS", rules(out))

    def test_burst(self):
        d = Detector(burst_limit=10, burst_window=5, cooldown=0)
        out = []
        for i in range(30):
            out += d.process(ev(i * 0.05, 2, GW, EVIL, A))
        self.assertIn("ARP_REPLY_BURST", rules(out))

    def test_ethernet_mismatch(self):
        d = Detector()
        self.assertIn("ETH_ARP_MISMATCH", rules(d.process(ev(1, 2, GW, GWM, A, eth=EVIL))))

    def test_cooldown_suppresses_repeats(self):
        d = Detector(trusted={GW: GWM}, cooldown=30)
        n = sum(len(d.process(ev(i * 2, 2, GW, EVIL, A))) for i in range(10))
        self.assertGreater(d.suppressed, 0)
        self.assertLess(d.rule_counts["TRUSTED_BINDING_VIOLATED"], 3)
        self.assertGreater(n, 0)

    def test_original_binding_is_kept(self):
        d = Detector()
        d.process(ev(1, 1, GW, GWM, A))
        d.process(ev(2, 1, GW, EVIL, A))
        self.assertEqual(d.bindings[GW], GWM)

    def test_garbage_input_does_not_crash(self):
        d = Detector()
        self.assertEqual(d.process(ev(1, 2, "not-an-ip", AM, A)), [])
        self.assertEqual(d.process(ev(1, 9, A, "ff:ff:ff:ff:ff:ff", A)), [])


if __name__ == "__main__":
    unittest.main()
