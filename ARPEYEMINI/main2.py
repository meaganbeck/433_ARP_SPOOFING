import os
import signal
import subprocess
import netifaces
import pyshark
import time

from sniffer_logic import handle_packet

"""Macros"""
INTERFACE_STATE = {}
INTERFACES = []
RUNNING = True

def setup_interfaces():
    """
    Parameters: User's personal network configuration

    """
    global INTERFACES

    for iface in netifaces.interfaces():
        
        if iface.startswith("lo"):
            continue

        addrs = netifaces.ifaddresses(iface) # IPv4
        
        if netifaces.AF_INET not in addrs:
            continue

        ip = addrs[netifaces.AF_INET][0]["addr"]
        mac = addrs[netifaces.AF_LINK][0]["addr"]

        print(f"[+] Using interfaces {iface}")

        subprocess.run(
            ["sysctl", f"net.ipv4.conf.{iface}.arp_accept=0"], stdout=subprocess.DEVNULL        
        )

        INTERFACE_STATE[iface] = {
                "ip": ip,
                "mac": mac,
                "arp_cache": {},
                "alarm": time.time()
        }

        INTERFACES.append(iface)

def restore_kernel():
    print("\n[+] Restore kernel parameters")

    for iface in INTERFACES:
        subprocess.run(
            ["sysctl", f"net.ipv4.conf.{iface}.arp_accet=1"], stdout=subprocess.DEVNULL
        )

def signal_handler(sig, frame):
    global RUNNING
    RUNNING = False

def main():
    """
    Parameters: User Network Configuration
    Res: A live packet capture on all interfaces that sniffs continously. handle_packet only acts when it is an ARP packet which has been received.
    """
    if os.geteuid() != 0:
        print("Run with sudo.")
        return
    setup_interfaces()
    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)

    print("\n[+] Starting multi-face capture")

    capture = pyshark.LiveCapture(
            interface=INTERFACES,
            bpf_filter="arp",
            )

    for packet in capture.sniff_continuously():
        
        if not RUNNING: # capture has ended
            break

        iface = packet.sniffed_on

        if iface not in INTERFACE_STATE:
            continue

        state = INTERFACE_STATE[iface]
        print(type(state))
        print(state)
        handle_packet(packet, state)

    restore_kernel()

if __name__ == "__main__":
    main()
