# ArpEyeMini — passive ARP anomaly detector (lab MVP)

Single Python process; one PyShark/TShark capture across selected interfaces;
per-interface state; a pure, testable detection engine. **No automatic blocking**:
alerts are evidence for investigation, not verified attack attribution.

## Tests (no root or network needed)

```bash
python3 -m unittest discover -s tests -v
```

## Linux lab setup

Use an **isolated, host-only / internal virtual switch** with no physical uplink,
bridging, NAT, or forwarding to your production/home LAN. Give three VMs fixed IPs
on a dedicated lab subnet, e.g. `10.10.10.10/24` (monitor), `.20` (peer), `.30`
(test sender). Keep the attack traffic entirely inside the lab. On the monitor:

```bash
sudo apt update
sudo apt install -y tshark python3-venv python3-dev build-essential
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
ip -br addr
sudo .venv/bin/python main.py --interface <LAB_INTERFACE>
```

Use `tshark -i <LAB_INTERFACE> -f arp` independently to check whether the
interface sees ARP traffic. The monitor must be able to observe the sender's
broadcasts or frames addressed to it; a virtual switch doesn't mirror other
VMs' unicast frames automatically.

## Isolated Ettercap validation

1. Start the detector on the lab monitor. Start Wireshark/TShark separately if
   you want packet-by-packet evidence.
2. Produce ordinary ARP requests/replies with `ping` and clear only a **lab**
   VM's neighbor entry, as necessary.
3. In the lab sender VM, use Ettercap only against these isolated test machines
   to exercise ARP MITM/poisoning; do not bridge the lab to an external network.
4. Confirm the monitor receives the modified ARP claims. Look for
   `mapping_conflict`, `local_ip_claim`, and/or `competing_replies`.
5. Inspect `ip neigh show` on affected VMs to confirm whether the kernel neighbor
   table actually changed. An alert is **not** packet blocking or prevention.

## Limitations

- The first observed IP/MAC mapping is an **untrusted baseline** (TOFU): if the
  initial packet is forged, the detector cannot identify the authentic owner.
- MAC changes can be legitimate: DHCP moves, failover, NIC replacement, etc.
- Replies might be unseen, and virtual switches may not expose unicast traffic.
- Some gratuitous ARP packets are expected; informational alerts aren't proof.
- A passive sniffer cannot prevent the kernel from accepting poisoned ARP.
- No sysctl changes, kernel neighbor deletion, or firewall rules occur.
- Designed for IPv4 ARP only, not IPv6 NDP.

## Follow-on design

Add verified trusted mappings (static neighbor list) and explicit opt-in
mitigation after validating detection. Use narrow, interface-specific actions,
audit every action, and restore original system settings in a `finally` block.
