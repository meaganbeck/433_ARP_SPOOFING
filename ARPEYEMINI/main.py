#!/usr/bin/env python3
"""Live ARP monitoring. Passive-only: no kernel or firewall changes."""
import argparse
import logging
import signal

from detector import ARPDetector, ARPEvent, InterfaceState

LOG = logging.getLogger("arpeyemini")


def extract_event(packet):
    """Adapt PyShark's ARP fields to the pure detector model."""
    try:
        a = packet["ARP"]
        opcode_raw = str(a.opcode)
        opcode = int(opcode_raw, 0) if opcode_raw.lower().startswith("0x") else int(opcode_raw)
        return ARPEvent(
            iface=str(packet.sniffed_on),
            src_ip=str(a.src_proto_ipv4), src_mac=str(a.src_hw_mac),
            dst_ip=str(a.dst_proto_ipv4), dst_mac=str(a.dst_hw_mac),
            opcode=opcode,
        )
    except (AttributeError, KeyError, ValueError, TypeError) as exc:
        LOG.debug("Ignoring unparsable packet: %s", exc)
        return None


def run():
    parser = argparse.ArgumentParser(description="Passive ARP anomaly detector")
    parser.add_argument("--interface", action="append", dest="interfaces", metavar="IFACE",
                        help="Monitor interface (repeatable). Defaults to active IPv4 interfaces.")
    parser.add_argument("--debug", action="store_true")
    args = parser.parse_args()
    logging.basicConfig(level=logging.DEBUG if args.debug else logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s")

    try:
        import netifaces
        import pyshark
    except ImportError as exc:
        parser.error(f"Missing dependency: {exc}. Install pyshark and netifaces.")

    selected = args.interfaces or netifaces.interfaces()
    interfaces = {}
    for iface in selected:
        if iface.startswith("lo"):
            continue
        try:
            addr = netifaces.ifaddresses(iface)
            ip = addr[netifaces.AF_INET][0]["addr"]
            mac = addr[netifaces.AF_LINK][0]["addr"]
        except (ValueError, KeyError, IndexError):
            LOG.warning("Skipping interface without IPv4/MAC: %s", iface)
            continue
        interfaces[iface] = InterfaceState(ip=ip, mac=mac)
        LOG.info("Monitoring %s (%s, %s)", iface, ip, mac)
    if not interfaces:
        parser.error("No usable interfaces. Try --interface enp0s3")

    detector = ARPDetector(interfaces)
    # `sniff_continuously` is driven by a tshark subprocess. On Ctrl-C, close it
    # in finally rather than changing system-wide sysctls.
    capture = pyshark.LiveCapture(interface=list(interfaces), bpf_filter="arp")
    try:
        for packet in capture.sniff_continuously():
            event = extract_event(packet)
            if event is None:
                continue
            for alert in detector.process(event):
                LOG.warning("[%s] %s %s: %s", alert.iface,
                            alert.severity.upper(), alert.kind, alert.message)
    except KeyboardInterrupt:
        LOG.info("Stopping capture")
    finally:
        capture.close()
        LOG.info("Capture closed; no kernel settings were changed")


if __name__ == "__main__":
    run()
