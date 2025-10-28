from scapy.all import *
from scapy.layers.inet import IP, TCP
import threading
import time
import ipaddress

TIME_INTERVAL_SCAN = 5
TIME_INTERVAL_DOS = 5
SCAN_THRESHOLD = 5  # Thresholds are for warning not point of failure, will be adjusted via RL
DOS_THRESHOLD = 100
CLEANUP_TIME = 120
syn_dict = {}
dos_dict = {}
alerts = []
lock = threading.Lock()  # Single lock is sufficient for our use case and scapy is single thread by default


def packet_callback(pkt):
    if pkt.haslayer(IP):
        src_ip = pkt[IP].src
        dst_ip = pkt[IP].dst
        timestamp = time.time()

        # Validate input
        try:
            ipaddress.ip_address(src_ip) and ipaddress.ip_address(dst_ip)
        except ValueError:
            print(f"Warning: Invalid IP address {src_ip} or {dst_ip}")

        if pkt.haslayer(TCP):
            dst_port = pkt[TCP].dport
            if not (1 <= dst_port <= 65535):  # Consider port 0 suspicious
                print(f"Warning: Suspicious destination port from {src_ip} to {dst_ip}")

        if not (20 <= len(pkt) <= 1500):
            print(f"Warning: Suspicious packet size from {src_ip} to {dst_ip}")

        # Look for port scans on a host in the network from a source ip
        if pkt.haslayer(TCP) and pkt[TCP].flags == "S":
            with lock:
                if src_ip not in syn_dict:
                    syn_dict[src_ip] = {dst_ip: [(dst_port, timestamp)]}
                elif dst_ip not in syn_dict[src_ip]:
                    syn_dict[src_ip][dst_ip] = [(dst_port, timestamp)]
                elif any(tup[0] == dst_port for tup in syn_dict[src_ip][dst_ip]):
                    syn_dict[src_ip][dst_ip].remove(next(tup for tup in syn_dict[src_ip][dst_ip] if tup[0] == dst_port))
                    syn_dict[src_ip][dst_ip].append((dst_port, timestamp))
                elif len(syn_dict[src_ip][dst_ip]) < SCAN_THRESHOLD:
                    syn_dict[src_ip][dst_ip].append((dst_port, timestamp))
                elif (timestamp - syn_dict[src_ip][dst_ip][0][1]) > TIME_INTERVAL_SCAN:
                    syn_dict[src_ip][dst_ip].pop(0)
                    syn_dict[src_ip][dst_ip].append((dst_port, timestamp))
                else:
                    print(f"Warning: Possible port scan from {src_ip} to {dst_ip}")
                    alerts.append((0, 1))
                    del syn_dict[src_ip][dst_ip]  # Clear to not send warning per packet

        #  Look for possible dos attack
        if dst_ip not in dos_dict:
            dos_dict[dst_ip] = [timestamp]
        else:
            dos_dict[dst_ip].append(timestamp)
        if len(dos_dict[dst_ip]) > DOS_THRESHOLD:
            if dos_dict[dst_ip][-1] - dos_dict[dst_ip][0] < TIME_INTERVAL_DOS:
                print(f"Warning: Possible dos attack on {dst_ip}")
                alerts.append((1, 0))
                dos_dict[dst_ip].clear()  # Clear in case of a dos attack to avoid flooding
            else:
                del dos_dict[dst_ip]


def dict_cleanup():
    check_time = time.time()

    with lock:
        if syn_dict:  # Clear stale entries to avoid flooding
            for src_ip in list(syn_dict.keys()):
                for dst_ip in list(syn_dict[src_ip].keys()):
                    if check_time - syn_dict[src_ip][dst_ip][-1][1] > CLEANUP_TIME:
                        del syn_dict[src_ip][dst_ip]
                if not syn_dict[src_ip]:
                    del syn_dict[src_ip]

        if len(syn_dict) > 10000:  # Clear if syn_dict is too large to avoid flooding
            syn_dict.clear()


def cleanup_thread():
    while True:
        time.sleep(360)
        dict_cleanup()


clean_thread = threading.Thread(target=cleanup_thread, daemon=True)


def clear_state():  # will be called when sniffing is off, no need for locks
    syn_dict.clear()
    dos_dict.clear()
    alerts.clear()


# get-set methods
def get_params():
    return {
        "TIME_INTERVAL_SCAN": TIME_INTERVAL_SCAN,
        "TIME_INTERVAL_DOS": TIME_INTERVAL_DOS,
        "SCAN_THRESHOLD": SCAN_THRESHOLD,
        "DOS_THRESHOLD": DOS_THRESHOLD
    }


def set_params(params):
    global TIME_INTERVAL_SCAN, TIME_INTERVAL_DOS, SCAN_THRESHOLD, DOS_THRESHOLD
    TIME_INTERVAL_SCAN = params.get("TIME_INTERVAL_SCAN")
    TIME_INTERVAL_DOS = params.get("TIME_INTERVAL_DOS")
    SCAN_THRESHOLD = params.get("SCAN_THRESHOLD")
    DOS_THRESHOLD = params.get("DOS_THRESHOLD")


def start_sniffing(shared_alerts):
    global alerts
    alerts = shared_alerts  # Redirect to shared memory
    clean_thread.start()  # Cleanup thread running in the background
    sniff(prn=packet_callback, store=0)
