# Lab 02 – Network Intrusion Prevention with Suricata

## 1. Overview

This laboratory focuses on deploying **Suricata as an inline Intrusion Prevention System (IPS)**.

Unlike an IDS, which primarily monitors traffic and generates alerts, an IPS operates directly in the network traffic path. It inspects packets and can actively prevent suspicious communications by dropping packets that match configured security rules.

In this lab, Linux `iptables` forwards selected packets to Suricata through **NFQUEUE**. Suricata inspects the traffic and returns a verdict to the Linux kernel.

The laboratory covers ICMP filtering, HTTP traffic control, TLS inspection, file extraction, and offline malware traffic analysis.

## 2. Objectives

- Configure Suricata in IPS mode.
- Understand inline packet inspection using NFQUEUE.
- Integrate Suricata with Linux iptables.
- Develop custom rules using the `drop` action.
- Block selected ICMP echo requests.
- Filter HTTP traffic independently of destination ports.
- Inspect TLS metadata, including certificate expiration and SNI.
- Extract transferred files from HTTP traffic.
- Analyze malware-related PCAP files.
- Explore EVE JSON logs using `jq`.

## 3. Laboratory Environment

| Component | Description |
|---|---|
| Operating System | Ubuntu 22.04.5 |
| Suricata | 8.0.8 |
| Operating Mode | Inline IPS |
| Packet Queue | NFQUEUE 0 |
| Network Interface | `enp0s8` |
| HOME_NET | Private laboratory network (`192.168.100.0/24`) |
| Firewall | iptables |
| Log Analysis | jq |
| Network Testing | curl, ping, wget |
| Traffic Analysis | Suricata, Wireshark |

## 4. IPS Architecture and Configuration

### 4.1. Understanding NFQUEUE

NFQUEUE allows Linux Netfilter to send selected packets to a userspace application for inspection.

The traffic-processing workflow is:

1. iptables forwards selected packets to NFQUEUE.
2. Suricata receives and inspects the packets.
3. Suricata evaluates the configured detection rules.
4. Suricata returns a verdict.
5. The kernel handles the packet according to that verdict.

The main verdicts discussed in this lab are:

| Verdict | Description |
|---|---|
| `accept` | Allows the packet to continue through the networking stack. |
| `drop` | Prevents the packet from being forwarded. |
| `repeat` | Requests another pass through Netfilter processing. |
| `route` | Directs traffic to another configured processing destination where supported. |

### 4.2. Checking NFQUEUE Support

Verify that the installed Suricata binary includes NFQ support:

```bash
sudo suricata --build-info
```

NFQUEUE support is required to run Suricata in this inline configuration.

### 4.3. Configuring iptables

The laboratory used iptables to forward incoming and outgoing traffic to queue 0.

```bash
sudo iptables -F

sudo iptables -A OUTPUT -j NFQUEUE --queue-num 0
sudo iptables -A INPUT -j NFQUEUE --queue-num 0
```

Inspect the active firewall rules:

```bash
sudo iptables -L -n -v
```

**Important:** These commands are broad laboratory rules. Flushing existing firewall rules can disrupt connectivity or remove protections. They should only be used in an isolated environment after reviewing the current rules and preparing a recovery plan.

### 4.4. Suricata Configuration

The main configuration file is:

```text
/etc/suricata/suricata.yaml
```

The configuration was adapted to support:

- NFQ run mode.
- Inline stream processing.
- Custom rules.
- File extraction.
- EVE JSON logging.

Inline stream handling was enabled in the stream configuration.

The configuration was validated before launching Suricata:

```bash
sudo suricata -T -c /etc/suricata/suricata.yaml
```

### 4.5. Starting Suricata in IPS Mode

Suricata was launched using NFQUEUE 0:

```bash
sudo suricata -c /etc/suricata/suricata.yaml -q 0
```

Suricata must be running and listening on the selected queue while iptables forwards packets to it.

## 5. Custom IPS Rules

The laboratory introduced custom signatures to block selected network activities.

The rules were stored in:

```text
/var/lib/suricata/rules/custom.rules
```

### 5.1. Blocking ICMP Echo Requests

**SID: 1000001**

```suricata
drop icmp $HOME_NET any -> 8.8.8.8 any (icode:0; itype:8; msg:"Ping Detected & Blocked"; classtype:icmp-event; sid:1000001; rev:1;)
```

This rule blocks ICMP echo requests sent from the protected network to `8.8.8.8`.

The test compared requests to two different destinations:

```bash
ping -c 4 8.8.8.8
ping -c 4 8.8.4.4
```

The first destination matched the custom rule, while the second did not match this destination-specific signature.

The alert was checked in:

```bash
sudo tail -f /var/log/suricata/fast.log
```

### 5.2. Blocking HTTP Traffic by Destination Port

**SID: 1000002**

```suricata
drop tcp $HOME_NET any -> $EXTERNAL_NET $HTTP_PORTS (msg:"Dropped HTTP traffic"; classtype:policy-violation; priority:1; sid:1000002; rev:1;)
```

This rule blocks TCP traffic from the protected network to external destinations using ports included in `$HTTP_PORTS`.

The tests used:

```bash
curl -v --max-time 10 http://portquiz.net/
curl -v --max-time 10 http://portquiz.net:445/
```

**Observed behavior:**

- Port 80: the HTTP connection was blocked.
- Port 445: the HTTP connection succeeded and returned `HTTP/1.1 200 OK`.

This demonstrated a limitation of port-based filtering: an application protocol can operate on a port that is not included in the configured HTTP port list.

### 5.3. Blocking HTTP Independently of Destination Port

**SID: 1000003**

```suricata
drop tcp $HOME_NET any -> $EXTERNAL_NET any (msg:"Dropped HTTP traffic"; content:"User-Agent:"; http_header; nocase; classtype:policy-violation; priority:1; sid:1000003; rev:1;)
```

This improved rule uses application-layer inspection rather than relying exclusively on destination ports.

It looks for the `User-Agent:` field in the parsed HTTP request headers.

The two portquiz tests were repeated. Both HTTP connections were then blocked because Suricata could identify the HTTP request even when it used port 445.

This demonstrated the advantage of application-layer inspection over simple port filtering.

### 5.4. Blocking Expired TLS Certificates

**SID: 1000004**

```suricata
drop tls any any -> any any (msg:"Expired TLS cert blocked"; tls_cert_expired; classtype:policy-violation; priority:1; sid:1000004; rev:1;)
```

This rule uses `tls_cert_expired` to identify TLS certificates that have expired, when the certificate information is available for inspection.

The test used:

```bash
curl -v --tlsv1.2 --tls-max 1.2 https://expired.badssl.com/
```

The TLS 1.2 test was used because the server certificate is visible to passive inspection during the conventional TLS 1.2 handshake.

**TLS 1.3 limitation:** In standard TLS 1.3, the server certificate is encrypted. A passive inspection engine cannot normally inspect its validity dates in the same way.

### 5.5. Blocking Facebook Using TLS SNI

**SID: 1000005**

```suricata
drop tls any any -> any any (msg:"Facebook access blocked using TLS SNI"; tls.sni; pcre:"/(^|\.)facebook\.com$/i"; classtype:policy-violation; priority:1; sid:1000005; rev:1;)
```

This rule inspects the Server Name Indication (SNI) field in the TLS ClientHello.

It matches:

- `facebook.com`
- `www.facebook.com`
- Other subdomains ending in `.facebook.com`

The rule uses a regular expression with case-insensitive matching.

The test consisted of attempting to access:

```text
https://www.facebook.com/
```

**Technical considerations:**

- Conventional TLS handshakes generally expose SNI in both TLS 1.2 and TLS 1.3.
- Encrypted Client Hello (ECH) can conceal the actual SNI.
- HTTP/3 uses QUIC rather than conventional TLS over TCP, so the rule may not inspect it through the same path.
- Traffic must traverse the configured NFQUEUE path for the IPS to enforce the rule.

## 6. HTTP File Extraction

### 6.1. Enabling File Extraction

File extraction was enabled in the `file-store` configuration under the output section of `suricata.yaml`.

The intended extraction directory was:

```text
/var/log/suricata/filestore/
```

### 6.2. Adding a File-Storage Rule

```suricata
alert http any any -> any any (msg:"FILE store all"; filestore; sid:1; rev:1;)
```

The `filestore` keyword instructs Suricata to store files associated with matching HTTP transactions.

The `alert` action records the event; it does not block the HTTP transfer.

For a reusable ruleset, a unique local SID should be used instead of SID 1 if that identifier conflicts with another loaded rule.

### 6.3. Testing File Extraction

A GIF image was downloaded over plaintext HTTP:

```bash
wget http://www.w3.org/Icons/w3c_home.gif
```

The extracted files were inspected using:

```bash
cd /var/log/suricata/filestore/

sudo find . -type f -exec file {} \;
```

The `file` command helped identify the extracted object type.

To install the image viewer on Ubuntu:

```bash
sudo apt update
sudo apt install imagemagick
```

The extracted image could then be opened using:

```bash
display <actual-path-to-extracted-GIF>
```

## 7. Offline Malware Traffic Analysis

In addition to inline IPS testing, the laboratory included offline analysis of a WannaCry-related PCAP.

This is a separate analysis workflow: reading a PCAP file does not mean Suricata is actively blocking live traffic.

### 7.1. Preparing the PCAP

The WannaCry-related PCAP supplied for the exercise was downloaded and inspected.

Before analyzing malware-related traffic, the file type and integrity were checked.

```bash
file wannacry.pcap
```

The PCAP was used as a traffic-analysis artifact, not as an executable malware sample.

### 7.2. Analyzing the PCAP with Suricata

The capture was processed offline:

```bash
sudo suricata -r wannacry.pcap \
-c /etc/suricata/suricata.yaml \
-l /var/log/suricata/ \
-k none
```

Command options:

| Option | Purpose |
|---|---|
| `-r` | Read packets from a PCAP file. |
| `-c` | Specify the Suricata configuration file. |
| `-l` | Select the output log directory. |
| `-k none` | Disable checksum validation during analysis. |

### 7.3. Investigating Exploit Alerts

Alerts were reviewed using:

```bash
sudo less /var/log/suricata/fast.log
```

To search for exploit-related alerts:

```bash
sudo grep -in "exploit" /var/log/suricata/fast.log
```

**Reported result:**

Suricata identified suspicious activity in the WannaCry-related PCAP. The report recorded alerts named:

```text
ET EXPLOIT Possible DOUBLEPULSAR Beacon Response
```

The alerts involved TCP traffic associated with port 445 (SMB).

The report also identified the following signature:

```text
ET EXPLOIT Possible ETERNALBLUE Probe MS17-010 (Generic Flags)
```

**SID:** `2025992`  
**Revision:** `2`

These signatures demonstrate how an established ruleset can identify traffic patterns associated with known exploitation activity.

## 8. EVE JSON Log Analysis

Suricata's EVE JSON output provides structured event records containing timestamps, IP addresses, ports, protocols, and alert information.

### 8.1. Reviewing EVE JSON

The EVE log is located at:

```text
/var/log/suricata/eve.json
```

To inspect its contents:

```bash
cd /var/log/suricata/
sudo jq . eve.json | less
```

### 8.2. Extracting Severity 1 Alerts

```bash
sudo jq -c 'select(.alert.severity == 1) | [.src_ip, .dest_ip, .alert.signature]' \
/var/log/suricata/eve.json | less
```

This command extracts:

- Source IP address.
- Destination IP address.
- Alert signature.

Only severity 1 alerts are selected.

### 8.3. Counting Repeated Alerts

```bash
sudo jq -c 'select(.alert.severity == 1) | [.src_ip, .dest_ip, .alert.signature]' \
/var/log/suricata/eve.json | sort | uniq -c | sort -rn | more
```

This command groups identical alert records and sorts them by frequency.

It helps identify repeated high-severity events.

### 8.4. Displaying Detailed Alert Information

```bash
sudo grep '"event_type":"alert"' /var/log/suricata/eve.json | jq -r '"\(.timestamp) | \(.alert.gid):\(.alert.signature_id):\(.alert.rev) | \(.alert.signature) | \(.alert.category) | \(.src_ip):\(.src_port) -> \(.dest_ip):\(.dest_port)"'
```

This provides a readable summary containing:

- Timestamp.
- Generator ID.
- Signature ID.
- Signature revision.
- Alert signature.
- Alert category.
- Source IP and port.
- Destination IP and port.

### 8.5. Identifying the ETERNALBLUE Rule

The ETERNALBLUE alert was associated with SID `2025992`, revision 2.

The corresponding signature can be searched in the loaded rules:

```bash
sudo grep -i -F "ET EXPLOIT Possible ETERNALBLUE Probe MS17-010" \
/var/lib/suricata/rules/suricata.rules
```

This connects an alert found in the logs to the signature responsible for generating it.

## 9. Key Findings

| Experiment | Finding |
|---|---|
| ICMP filtering | A destination-specific rule can block selected echo requests. |
| HTTP port filtering | Port-based filtering can miss HTTP traffic on non-standard ports. |
| HTTP header inspection | Application-layer inspection can identify HTTP independently of the destination port. |
| TLS certificate inspection | Certificate expiration can be inspected when certificate information is visible. |
| TLS SNI filtering | Visible SNI can be used to block connections to selected domains. |
| File extraction | Suricata can extract supported files from inspected HTTP traffic. |
| PCAP analysis | Existing signatures can identify suspicious malware-related network activity. |
| EVE JSON | Structured logs make filtering, grouping, and investigating alerts easier. |

## 10. Troubleshooting and Technical Considerations

During the laboratory, several technical aspects required particular attention:

- **NFQUEUE availability:** The Suricata binary must be compiled with NFQ support.
- **Packet forwarding:** iptables must direct the intended traffic to the queue monitored by Suricata.
- **IPS availability:** If Suricata stops while firewall rules still forward traffic to NFQUEUE, connectivity may be interrupted.
- **HTTP filtering:** Destination-port rules do not reliably identify application protocols on non-standard ports.
- **TLS visibility:** SNI and certificate information have different visibility characteristics across TLS versions.
- **File extraction:** File-store configuration and supported protocols determine what Suricata can extract.
- **Offline analysis:** PCAP analysis is distinct from live inline prevention.
- **Rule validation:** Custom signatures should be tested with `suricata -T` before deployment.

## 11. Evidence and Screenshots

Recommended screenshots to include in the `screenshots/` directory:

| Filename | Evidence |
|---|---|
| `environment.png` | Ubuntu version, Suricata version, and network interface. |
| `nfqueue-build-info.png` | NFQUEUE support in Suricata build information. |
| `iptables-rules.png` | iptables rules forwarding traffic to NFQUEUE. |
| `icmp-block.png` | ICMP blocking test and corresponding alert. |
| `http-port-filtering.png` | Port 80 blocked and port 445 initially allowed. |
| `http-header-block.png` | HTTP blocking after application-layer inspection. |
| `tls-expired-certificate.png` | Expired TLS certificate inspection. |
| `tls-sni-block.png` | TLS SNI rule and corresponding test evidence. |
| `file-extraction.png` | Extracted GIF identified in the filestore. |
| `wannacry-alerts.png` | Exploit-related alerts from offline PCAP analysis. |
| `eve-json-analysis.png` | EVE JSON filtering and severity analysis. |

Only label a screenshot as a successful block when the corresponding test and alert support that result.

## 12. Learning Outcomes

Through this laboratory, I gained practical experience in:

- Deploying Suricata in inline IPS mode.
- Understanding NFQUEUE and Netfilter integration.
- Creating packet-dropping rules.
- Comparing network-layer and application-layer filtering.
- Inspecting TLS metadata and SNI.
- Understanding limitations related to encrypted traffic.
- Extracting files from HTTP transactions.
- Investigating malware-related network captures.
- Querying and analyzing structured security events with jq.

