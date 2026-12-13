# Lab 01 – Network Intrusion Detection with Suricata
## 1. Overview

This laboratory focuses on deploying and configuring **Suricata as a Network Intrusion Detection System (NIDS)** to monitor network traffic, identify suspicious activities, and generate security alerts.

The main objective was to understand signature-based network detection, configure Suricata rules, analyze captured traffic, and investigate suspicious network communications.

The experiments were conducted in a controlled virtual laboratory environment involving Ubuntu, Kali Linux, and Windows systems.

## 2. Objectives

- Install and configure Suricata on Ubuntu.
- Monitor network traffic using the AF_PACKET capture mechanism.
- Integrate Emerging Threats community rules.
- Develop and test custom Suricata signatures.
- Detect suspicious network activities.
- Analyze PCAP files and inspect network protocols.
- Investigate suspicious DNS queries and application-layer traffic.
- Examine security risks associated with cleartext communications.

## 3. Laboratory Environment

| Component | Description |
|---|---|
| IDS Engine | Suricata 8.0.7 |
| Operating System | Ubuntu 22.04 |
| Testing System | Kali Linux |
| Additional System | Windows |
| Traffic Analysis | Wireshark |
| Traffic Replay | Tcpreplay |
| Network Testing | Hping3 |
| Hexadecimal Analysis | Bless |
| Capture Interface | `enp0s3` |
| Additional Interface | `enp0s8` |

## 4. Installation and Configuration

### 4.1. Installing Suricata

Suricata was installed on Ubuntu using the official OISF stable repository.

The installation also included supporting tools for network analysis and traffic testing.

```bash
sudo apt update
sudo apt install software-properties-common
sudo add-apt-repository ppa:oisf/suricata-stable
sudo apt update
sudo apt install suricata
```

Verify the installation:

```bash
suricata -V
```

### 4.2. Configuration

The main configuration file is:

```text
/etc/suricata/suricata.yaml
```

The configuration included:

- Network interface selection.
- `HOME_NET` and `EXTERNAL_NET` definitions.
- AF_PACKET packet capture configuration.
- Rule file configuration.
- Logging configuration.

The configuration was validated before running Suricata:

```bash
sudo suricata -T -c /etc/suricata/suricata.yaml
```

### 4.3. Community Rules

Emerging Threats rules were downloaded and updated using:

```bash
sudo suricata-update
```

These rules provide predefined signatures for detecting known suspicious network activities.

### 4.4. Running Suricata in IDS Mode

Suricata was launched in foreground mode to monitor the selected network interface:

```bash
sudo suricata -c /etc/suricata/suricata.yaml \
-i enp0s3
```

The main log directory is:

```text
/var/log/suricata/
```

Important logs include:

- `fast.log` – Human-readable alerts.
- `eve.json` – Structured event and alert information.
- `stats.log` – Suricata statistics.

## 5. Built-in Signature Testing

The laboratory included tests using predefined Suricata signatures.

| SID | Detection | Purpose |
|---|---|---|
| 2100498 | Root-level response indicator | Identify a response containing `uid=0(root)`. |
| 2008983 | BlackSun User-Agent | Identify traffic containing a suspicious User-Agent string. |
| 2400000 | Spamhaus DROP | Identify traffic associated with listed DROP network ranges. |

These tests helped demonstrate how existing signatures can identify suspicious traffic without requiring every detection rule to be written manually.

## 6. Custom Rule Development

Custom Suricata signatures were created to investigate specific network traffic patterns.

| SID | Detection | Description |
|---|---|---|
| 1000002 | ICMP Flood | Rule designed to detect excessive ICMP traffic. |
| 1000008 | Executable File | Detection based on the Windows executable `MZ` signature. |
| 1000009 | Sensitive Payment Data | Inspection of cleartext SMTP traffic for payment-card-like patterns. |
| 1000010 | Suspicious DNS Query | Identification of suspicious DNS requests containing a PayPal-related domain string. |

Additional signature investigations included:

- ICMP Echo Reply traffic.
- PDF file signature detection using `%PDF-`.
- Analysis of JavaScript embedded in PDF files.

**Note:** A custom rule definition does not by itself prove that the corresponding traffic triggered an alert. Detection results should be supported by the relevant screenshots or log entries.

## 7. Network Traffic Analysis

### 7.1. PDF File Detection

Wireshark was used to investigate PDF signatures inside captured network traffic.

The following display filter was used:

```text
tcp contains 25:50:44:46:2d
```

These hexadecimal bytes correspond to:

```text
%PDF-
```

The investigation included identifying matching packets and examining the associated traffic.

### 7.2. SMTP Traffic and Sensitive Data Exposure

SMTP traffic was analyzed to understand the risks of transmitting sensitive information through unencrypted communications.

The investigation involved:

- Inspecting SMTP packets.
- Following the TCP stream.
- Examining application-layer content.
- Investigating payment-card-like data patterns.

**Security takeaway:** Sensitive information transmitted in cleartext can be exposed to anyone able to capture and inspect the traffic.

Sensitive values must be masked in published screenshots and must never be committed to the repository.

### 7.3. Suspicious DNS Query Investigation

A suspicious DNS request was identified during PCAP analysis:

```text
www.paypal.com4uswebappsresetaccountrecovery.timeseaways.com
```

The domain structure was suspicious because it included a recognizable brand name inside a longer, unrelated domain.

A custom DNS signature was developed using Suricata's DNS inspection capabilities to investigate this pattern.

This exercise demonstrated how DNS traffic inspection can contribute to identifying potential phishing activity.

## 8. Technical Challenges and Solutions

During the laboratory, some compatibility and configuration issues were encountered.

| Challenge | Investigation / Solution |
|---|---|
| Initial test URL unavailable | An alternative test endpoint was used to investigate the response indicator. |
| SMTP rule compatibility | The `smtp.body` keyword was unsupported in the tested Suricata version. The rule was adapted using `frame:smtp.data` and PCRE. |
| Rule behavior | Signature behavior was examined through traffic inspection and log analysis. |
| PCAP investigation | Wireshark filters and TCP stream inspection were used to examine application-layer traffic. |

These challenges helped improve understanding of Suricata rule syntax, protocol inspection, and version-specific compatibility.


## 9. Key Learning Outcomes

Through this laboratory, I gained practical experience in:

- Deploying and configuring a network IDS.
- Monitoring network traffic with Suricata.
- Understanding signature-based detection.
- Writing and adapting custom detection rules.
- Investigating DNS, ICMP, HTTP, and SMTP traffic.
- Analyzing PCAP files with Wireshark.
- Understanding the security implications of cleartext protocols.
- Troubleshooting rule compatibility issues.


##  Disclaimer

All experiments were performed in an isolated and controlled educational laboratory environment. The purpose of this work was to study network monitoring, intrusion detection, and defensive security techniques.

