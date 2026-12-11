import unittest
from detector import ARPDetector, ARPEvent, InterfaceState

ME = "02:00:00:00:00:10"
GOOD = "02:00:00:00:00:20"
BAD = "02:00:00:00:00:30"


def event(src_ip, src_mac, dst_ip="10.10.10.10", opcode=2, iface="eth0"):
    return ARPEvent(iface, src_ip, src_mac, dst_ip, "ff:ff:ff:ff:ff:ff", opcode)


class DetectorTest(unittest.TestCase):
    def setUp(self):
        self.detector = ARPDetector({"eth0": InterfaceState("10.10.10.10", ME),
                                     "eth1": InterfaceState("10.10.20.10", ME)})

    def kinds(self, pkt, t=1):
        return {a.kind for a in self.detector.process(pkt, now=t)}

    def test_expected_reply(self):
        self.kinds(event("10.10.10.10", ME, "10.10.10.1", 1), 1)
        self.assertEqual(set(), self.kinds(event("10.10.10.1", GOOD), 2))

    def test_conflicting_mapping(self):
        self.kinds(event("10.10.10.1", GOOD), 1)
        self.assertIn("mapping_conflict", self.kinds(event("10.10.10.1", BAD), 2))

    def test_competing_replies(self):
        self.kinds(event("10.10.10.10", ME, "10.10.10.1", 1), 1)
        self.kinds(event("10.10.10.1", GOOD), 2)
        self.assertIn("competing_replies", self.kinds(event("10.10.10.1", BAD), 3))

    def test_request_expiration(self):
        self.kinds(event("10.10.10.10", ME, "10.10.10.1", 1), 1)
        self.assertIn("unsolicited_reply", self.kinds(event("10.10.10.1", GOOD), 7))

    def test_local_ip_impersonation(self):
        self.assertIn("local_ip_claim", self.kinds(event("10.10.10.10", BAD), 1))

    def test_interface_isolation(self):
        self.kinds(event("10.10.10.1", GOOD), 1)
        self.assertNotIn("mapping_conflict", self.kinds(event("10.10.10.1", BAD, iface="eth1"), 2))

    def test_gratuitous_is_informational(self):
        alerts = self.detector.process(event("10.10.10.1", GOOD, "10.10.10.1", 2), now=1)
        self.assertTrue(any(a.kind == "gratuitous_arp" and a.severity == "info" for a in alerts))

    def test_probe_not_baselined(self):
        self.kinds(event("0.0.0.0", GOOD, "10.10.10.1", 1), 1)
        self.assertNotIn("0.0.0.0", self.detector.interfaces["eth0"].observed)


if __name__ == "__main__":
    unittest.main()
