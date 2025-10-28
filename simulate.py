from scapy.all import *
from scapy.layers.inet import IP, TCP, UDP, ICMP
import time
import random


ip_addresses = ["172.30.240.2", "172.30.240.3", "172.30.240.4", "172.30.240.5", "172.30.240.6"]
common_ports = [21, 22, 53, 143, 993, 995]
default_payload = b"This is the default payload"
classes = []


# We can't wait for responses as we are using dummy IPs
def harmless_traffic():
    ping = IP(dst=random.choice(ip_addresses))/ICMP()
    send(ping)
    time.sleep(0.1)
    syn = IP(dst=random.choice(ip_addresses))/TCP(dport=random.choice(common_ports), flags="S")
    send(syn)
    time.sleep(0.1)
    payload = IP(dst=random.choice(ip_addresses))/UDP(dport=random.choice(common_ports))/Raw(default_payload)
    send(payload)
    time.sleep(0.1)


def port_scan():
    dst_ip = random.choice(ip_addresses)
    for i in range(1, 1024):  # Sequential scan. In our case randomizing is irrelevant
        syn = IP(dst=dst_ip)/TCP(dport=i, flags="S")
        send(syn)
        time.sleep(0.02)  # Try to avoid detection


def dos_attack():
    dst_ip = random.choice(ip_addresses)
    syn = IP(dst=dst_ip)/TCP(dport=80, flags="S")
    send(syn, count=1000, inter=0.01)  # Keeping the number and rate low to not actually crash


def simulation(shared_classes):
    global classes
    classes = shared_classes  # Redirect to shared memory
    functions = [harmless_traffic, port_scan, dos_attack]
    weights = [0.7, 0.15, 0.15]

    start_time = time.time()
    # Run each of them once first
    harmless_traffic()
    port_scan()
    classes.append((0, 1))
    dos_attack()
    classes.append((1, 0))

    while time.time() - start_time < 120:  # Keep duration low as we will run the simulation multiple times for RL
        chosen_func = random.choices(functions, weights=weights, k=1)[0]
        chosen_func()
        if chosen_func == port_scan:
            classes.append((0, 1))
        elif chosen_func == dos_attack:
            classes.append((1, 0))


def clear_state():  # Will be called when simulation is off, no need for locks
    classes.clear()
