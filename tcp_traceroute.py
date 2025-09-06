#!/usr/bin/env python3
"""
A TCP-based traceroute implementation in Python.
This script utilizes scapy to send TCP SYN packets with increasing TTLs
to trace the route to a destination host.
"""

import argparse
import socket
import time
from scapy.all import *

def main():
    parser = argparse.ArgumentParser(description="TCP Traceroute in Python")
    parser.add_argument("destination", help="The destination host or IP address.")
    parser.add_argument("-p", "--port", type=int, default=80, help="The destination port (default: 80).")
    parser.add_argument("-m", "--max-hops", type=int, default=30, help="The maximum number of hops (default: 30).")
    parser.add_argument("-t", "--timeout", type=int, default=2, help="Timeout for each probe in seconds (default: 2).")

    args = parser.parse_args()

    print(f"TCP Traceroute to {args.destination}:{args.port}")
    print("This requires root privileges to run.")

    traceroute(args.destination, args.port, args.max_hops, args.timeout)

def traceroute(destination, port, max_hops, timeout):
    """
    Performs the TCP traceroute.
    """
    dest_ip = socket.gethostbyname(destination)

    for ttl in range(1, max_hops + 1):
        # Craft the TCP SYN packet
        packet = IP(dst=dest_ip, ttl=ttl) / TCP(dport=port, flags='S')

        start_time = time.time()
        reply = sr1(packet, timeout=timeout, verbose=0)
        end_time = time.time()

        if reply is None:
            # No reply received (timeout)
            print(f"{ttl}\t*")
        elif reply.haslayer(ICMP):
            # ICMP reply, likely "Time Exceeded"
            if reply.getlayer(ICMP).type == 11 and reply.getlayer(ICMP).code == 0:
                rtt = (end_time - start_time) * 1000
                print(f"{ttl}\t{reply.src}\t{rtt:.2f} ms")
        elif reply.haslayer(TCP):
            # TCP reply from the destination
            tcp_layer = reply.getlayer(TCP)
            rtt = (end_time - start_time) * 1000
            if tcp_layer.flags & 0x12:  # SYN-ACK
                print(f"{ttl}\t{reply.src}\t{rtt:.2f} ms (Port Open)")
                break
            elif tcp_layer.flags & 0x14:  # RST-ACK
                print(f"{ttl}\t{reply.src}\t{rtt:.2f} ms (Port Closed)")
                break
            else:
                print(f"{ttl}\t{reply.src}\t{rtt:.2f} ms (Unexpected TCP flags: {tcp_layer.flags})")
        else:
            # Other unexpected reply
            print(f"{ttl}\t{reply.src}\t(Unexpected reply type)")


if __name__ == "__main__":
    main()
