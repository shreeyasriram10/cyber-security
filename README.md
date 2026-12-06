# Network Packet Sniffer & Phishing Awareness Deck

Two small cybersecurity learning pieces: a raw-socket packet sniffer in Python with a basic traffic-burst alert, and a six-slide phishing awareness presentation.

![Python](https://img.shields.io/badge/Python-3-3776AB?style=flat-square&logo=python&logoColor=white) ![Linux](https://img.shields.io/badge/Linux-only-FCC624?style=flat-square&logo=linux&logoColor=black)

## packet_sniffer.py
- Opens an `AF_PACKET` raw socket and decodes Ethernet frames and IPv4 headers (source/destination IP, TTL, protocol)
- Counts packets per source IP and flags any source that has sent more than 100 packets as a "potential anomaly", writing it to `anomalies.log`
- Uses the standard library only

```bash
sudo python3 packet_sniffer.py    # Linux only, needs root. Ctrl+C to stop
```
Limitations: the counter never resets, so a busy host is flagged on every packet after the 100th. It is a simple threshold, not real anomaly detection. Only capture traffic on networks you own or are allowed to monitor.

## Phishing_Awareness_Training.pptx
A six-slide deck: what phishing is, attack types (email, spear, vishing and others), warning signs, how to protect yourself, and real-world cases.

Built by [Shreeya S](https://github.com/shreeyasriram10). License: not yet specified.
