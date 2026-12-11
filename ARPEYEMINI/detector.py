"""Pure ARP anomaly detection. Does not modify network state."""
from dataclasses import dataclass, field
from typing import Dict, List, Optional
import time


@dataclass(frozen=True)
class ARPEvent:
    iface: str
    src_ip: str
    src_mac: str
    dst_ip: str
    dst_mac: str
    opcode: int
    eth_src: str = ""
    eth_dst: str = ""


@dataclass(frozen=True)
class Alert:
    kind: str
    iface: str
    ip: str
    message: str
    severity: str = "warning"


@dataclass
class Request:
    expires_at: float
    first_reply_mac: Optional[str] = None


@dataclass
class InterfaceState:
    ip: str
    mac: str
    # Observed baseline, not an authenticated address map.
    observed: Dict[str, str] = field(default_factory=dict)
    outstanding: Dict[str, Request] = field(default_factory=dict)


class ARPDetector:
    def __init__(self, interfaces: Dict[str, InterfaceState], request_ttl: float = 5.0):
        self.interfaces = interfaces
        self.request_ttl = request_ttl

    def process(self, pkt: ARPEvent, now: Optional[float] = None) -> List[Alert]:
        now = time.monotonic() if now is None else now
        if pkt.iface not in self.interfaces or pkt.opcode not in (1, 2):
            return []
        state = self.interfaces[pkt.iface]
        state.outstanding = {
            ip: req for ip, req in state.outstanding.items() if req.expires_at > now
        }
        alerts: List[Alert] = []
        src_mac = pkt.src_mac.lower()
        # Ignore unspecified sender IP for IP-to-MAC attribution (ARP probes).
        if pkt.src_ip != "0.0.0.0":
            if pkt.src_ip == state.ip and src_mac != state.mac.lower():
                alerts.append(Alert("local_ip_claim", pkt.iface, pkt.src_ip,
                                    f"Other MAC {src_mac} claims our address {state.ip}", "high"))
            old = state.observed.get(pkt.src_ip)
            if old is not None and old != src_mac:
                alerts.append(Alert("mapping_conflict", pkt.iface, pkt.src_ip,
                                    f"Observed {pkt.src_ip}: {old} -> {src_mac}", "high"))
                # Keep the original baseline so oscillating poison packets are flagged.
            else:
                state.observed.setdefault(pkt.src_ip, src_mac)

        # Track requests our host sends; an ARP broadcast can be visible on the interface.
        if pkt.opcode == 1 and pkt.src_ip == state.ip and src_mac == state.mac.lower():
            state.outstanding[pkt.dst_ip] = Request(expires_at=now + self.request_ttl)

        if pkt.opcode == 2 and pkt.src_ip != "0.0.0.0":
            req = state.outstanding.get(pkt.src_ip)
            if req is None:
                # ARP announcements and replies may legitimately be unsolicited.
                if pkt.dst_ip == state.ip:
                    alerts.append(Alert("unsolicited_reply", pkt.iface, pkt.src_ip,
                                        f"Reply from {pkt.src_ip} without a recent captured request", "info"))
            elif req.first_reply_mac is None:
                req.first_reply_mac = src_mac
            elif req.first_reply_mac != src_mac:
                alerts.append(Alert("competing_replies", pkt.iface, pkt.src_ip,
                                    f"Different MACs replied: {req.first_reply_mac}, {src_mac}", "high"))

        # Gratuitous ARP is a useful observation, but not proof of an attack.
        if pkt.src_ip != "0.0.0.0" and pkt.src_ip == pkt.dst_ip:
            alerts.append(Alert("gratuitous_arp", pkt.iface, pkt.src_ip,
                                f"Announcement from {src_mac}", "info"))
        return alerts
