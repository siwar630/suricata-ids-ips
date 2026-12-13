# Suricata IDS/IPS Labs

The objective is to understand how Suricata can monitor network traffic, detect suspicious activities, analyze threats, and actively prevent malicious traffic.

<img width="1344" height="756" alt="suricata" src="https://github.com/user-attachments/assets/ced61995-6067-4a2b-b54c-780326740972" />


## Project Overview

The repository is divided into two complementary laboratories:

| Laboratory | Focus | Main Objective |
|---|---|---|
| Lab 01 | Intrusion Detection System (IDS) | Monitor network traffic and identify suspicious activities using signatures and custom rules. |
| Lab 02 | Intrusion Prevention System (IPS) | Inspect network traffic and prevent selected malicious activities using inline packet processing. |

## Laboratories

### Lab 01 – Network Intrusion Detection

Explore Suricata in IDS mode to monitor network traffic and generate alerts.

**Main topics:**
- Suricata installation and configuration.
- Network interface monitoring using AF_PACKET.
- Emerging Threats rules integration.
- Custom signature development.
- Detection of suspicious network traffic.
- PCAP analysis using Wireshark and Suricata.
- Investigation of suspicious DNS requests and application-layer traffic.


### Lab 02 – Network Intrusion Prevention

Explore Suricata in IPS mode to inspect and control network traffic.

**Main topics:**
- IPS configuration and inline traffic inspection.
- NFQUEUE integration.
- Custom detection and blocking rules.
- Traffic filtering and prevention testing.
- Analysis of Suricata alerts and logs.


## Technologies and Tools

- **Suricata** – Network IDS/IPS engine.
- **Linux / Ubuntu** – Security monitoring environment.
- **Kali Linux** – Testing and analysis environment.
- **Wireshark** – Network protocol analysis.
- **Tcpreplay** – PCAP traffic replay.
- **Hping3** – Network traffic testing.
- **NFQUEUE** – Inline packet processing for IPS mode.


## Learning Outcomes

Through these laboratories, I explored:

- The differences between IDS and IPS operating modes.
- Network traffic inspection and signature-based detection.
- Writing and testing custom Suricata rules.
- Investigating suspicious network communications.
- Understanding inline traffic inspection and packet prevention.
- Analyzing alerts and validating security configurations.

## Disclaimer

All experiments were conducted in a controlled laboratory environment for educational purposes. Testing was limited to authorized systems and isolated networks.

