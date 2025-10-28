# Intrusion Detection System With Reinforcement Learning

In this project I built an intrusion detection system(IDS), simulated harmless traffic and attacks and optimized the IDS using reinforcement learning.

Our IDS checks for:

* Suspicious inputs(packets)
* Port scans
* DoS attacks

## Methodology

Using scapy I set the detection rules for port scans and DoS attacks with variables:

* `SCAN_THRESHOLD`
* `DOS_THRESHOLD`
* `TIME_INTERVAL_SCAN`
* `TIME_INTERVAL_DOS`

Detection for suspicious inputs were hard coded(packet size, unusual ports etc.).

To avoid flooding due to certain detection methods I used a cleanup thread that runs in the background and ensured safety using locks.

For traffic simulation I also used scapy. First I ran each function once, then gave them probabilities:

* `harmless_traffic()` : 0.7
* `port_scan()`: 0.15
* `dos_attack()`: 0.15

And let the simulation run for a certain amount of time.

Within `reinforce.py` Evolutionary Algorithm and Hill Climbing Algorithm were combined to optimize the parameters specified above(detection rules). I used multiprocessing to run both my sniffing and simulation functions at the same time and used a manager process to have shared objects relevant to our evaluation.

After evaluating the reward for given parameters a random population is generated around these parameters using gaussian distribution and the simulation runs again to calculate the reward for each member of the population. If the member with the best reward score has a better score then the initial parameters(center) the center is shifted towards that member proportional to the learning rate. This repeats for set generations shifting the center towards optimal parameters each time.

## Requirements

Linux(tested on Ubuntu virtual machine)

## Legal Disclaimer

This project is intended for educational and research purposes only.    
The author is not responsible for any misuse, damage, or legal consequences arising from running this software.
