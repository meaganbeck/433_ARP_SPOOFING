import time
import arp_cache
import manage_requests

class PacketInfo:
    def __init__(self, arp_layer):
        self.src_mac = arp_layer.src_hw_mac # -> "aa:bb:cc:dd:ee:ff"
        self.dest_mac = arp_layer.dest_hw_mac # -> "gg:hh:ii:jj:kk:ll"
        self.src_ip =  arp_layer.src_proto_ipv4 # -> "192.198.1.0"
        self.dest_ip = arp_layer.dest_proto_ipv4 # -> "192.198.1.16"
        self.opcode = int(arp_layer.opcode, 16) # -> "0x0001, converted to hex string"

def handle_packet(packet, state):
    """Uses tshark to perform packet captures"""

    try:
        arp_layer = packet["ARP"]
    except:
        return

    pkt = PacketInfo(arp_layer)

    my_ip = state["IP"]
    arp_cache = state["arp_cache"]
    request_queue = state["request_queue"]

    """time.time() conditions in order to clear up the queue so it does not go on forever"""
    # if time.time() = state["alarm"] >= 4:
      #  purge_requests(request_queue)
      #  state["alarm"] = time.time()

    if pkt.src_ip == my_ip and pkt.opcode == 1:
        print(f"[OUTGOING] request -> {pkt.dest_ip}")

        pkt.expiry = time.time() + 2
        cache_request(request_queue, pkt)

    elif pkt.dest_ip == my_ip: # this packet is addressed to me

        if pkt.opcode == 1:

            print(f"[INCOMING] request <= {pkt.src_ip}")

            if pkt.src_ip in arp_cache:
                """a repeated arp reply """
                if not check_cache(arp_cache):
                    if not check_cache(arp_cache, pkt):
                        print("Warning: Spoof detected")
                        remove_cache(arp_cache, pkt)

        elif pkt.opcode == 2:
            print(f"[INCOMING] reply <- {pkt.src_ip}")
            if pkt.src_ip in request_queue:
                entry = request_queue[pkt.src_ip]

                if entry.complete:
                    print("Warning: Double reply spoof")
                    remove_cache(arp_cache, pkt)
                elif entry.expire >= time.time():
                    store_cache(arp_cache, pkt)

            else:
                print("WARNING: Unsolicited reply")
