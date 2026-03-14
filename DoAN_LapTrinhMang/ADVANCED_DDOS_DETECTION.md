# Advanced DDoS Detection System

## Overview

This document describes the upgraded multi-level DDoS detection system with entropy-based analysis and protocol-specific attack detection.

## Detection Methods

### 1. Per-IP Packet Rate Detection (Original + Enhanced)

**Threshold:** 1000 packets/minute from a single source IP  
**Severity:** 5 (Single-source attack)

**How it works:**
- Tracks packet count per source IP within 1-minute windows
- Triggers when a single IP exceeds the threshold
- Uses time-keyed maps for efficient windowed counting

**Example Alert:**
```
Single-source DDoS: 1523 packets/min, 12.5 MB/min from 192.168.1.100
```

---

### 2. Aggregate Traffic Threshold (NEW)

**Thresholds:**
- Packets: 50,000 packets/minute system-wide
- Bandwidth: 500 MB/minute system-wide

**Severity:** 9 (Large-scale flood)

**How it works:**
- Monitors total traffic across ALL source IPs
- Detects overwhelming floods that individually don't exceed per-IP limits
- Uses atomic counters for thread-safe aggregation

**Example Alert:**
```
Large-scale DDoS: 67,432 packets/min system-wide (threshold: 50,000)
```

---

### 3. Entropy-Based Detection (NEW)

**Formula:** Shannon Entropy `H = -∑(p_i * log₂(p_i))`

where:
- `p_i` = probability of packets from IP `i` = `packets_from_IP_i / total_packets`
- Higher entropy = more distributed sources
- Lower entropy = concentrated from few sources

**Thresholds:**
- Baseline entropy: 3.0 (adaptive, learned from traffic)
- Anomaly multiplier: 1.5x baseline
- Minimum sources: 10 IPs required for calculation

**Severity:** 9 (Distributed DDoS)

**How it works:**
1. Calculates packet distribution across source IPs
2. Computes Shannon entropy for the distribution
3. Maintains rolling baseline from recent history (last 10 windows)
4. Alerts when current entropy exceeds `baseline × 1.5`

**Why it's effective:**
- **Distributed DDoS:** Many IPs sending moderate traffic → HIGH entropy → Alert
- **Normal traffic:** Few IPs sending most traffic → LOW entropy → No alert
- **Sudden change:** Entropy spike indicates botnet activation

**Example Alert:**
```
Distributed DDoS detected via entropy analysis: H=5.23 (baseline=3.12, threshold=4.68), 47 source IPs
```

**Visual Example:**

```
Normal Traffic (Low Entropy):
IP1: ████████████████████ (50% of traffic)
IP2: ████████ (20%)
IP3: ████ (10%)
...
Entropy ≈ 2.5 (concentrated) ✓ Normal

DDoS Attack (High Entropy):
IP1: ███ (5%)
IP2: ███ (5%)
IP3: ███ (5%)
... (50 more IPs each with ~2%)
Entropy ≈ 5.6 (distributed) ⚠️ Alert!
```

---

### 4. Multi-Level Severity Assessment (NEW)

**Severity 5:** Single IP exceeds threshold
- One attacker
- Targeted attack
- Easy to block

**Severity 7:** Multiple IPs exceed threshold (≥5 IPs)
- Coordinated attack
- Small botnet
- Requires investigation

**Severity 9:** Large-scale flood OR high entropy
- Massive distributed attack
- Large botnet (hundreds/thousands of IPs)
- Critical threat

**Decision Logic:**
```
if (suspicious_IPs == 1)
    → Severity 5 (Single-source DDoS)
else if (suspicious_IPs >= 5)
    → Severity 7 (Coordinated DDoS)
    
if (aggregate_packets > threshold OR entropy_anomaly)
    → Severity 9 (Distributed DDoS)
```

---

### 5. Protocol-Specific Attack Detection (NEW)

#### A. SYN Flood Detection

**Thresholds:**
- SYN packets: 500/minute from single IP
- ACK/SYN ratio: < 30%

**Severity:** 7

**How it works:**
- Tracks SYN and ACK TCP flags separately
- Calculates ACK/SYN ratio
- Low ratio indicates incomplete handshakes (SYN flood)

**Attack Characteristics:**
```
Normal TCP Handshake:
Client → SYN → Server
Client ← SYN-ACK ← Server
Client → ACK → Server
(ACK/SYN ratio ≈ 100%)

SYN Flood Attack:
Attacker → SYN → Server (spoofed source)
Server ← (no response, server waits)
(ACK/SYN ratio ≈ 0-10%)
```

**Example Alert:**
```
SYN Flood detected: 723 SYN packets, ACK/SYN ratio=8% from 10.0.0.45
```

#### B. UDP Flood Detection

**Thresholds:**
- UDP packets: 1000/minute from single IP
- Random high ports (>1024): 20 unique ports

**Severity:** 6

**How it works:**
- Counts UDP packets per source
- Tracks unique destination ports > 1024
- Many random ports indicate scanning/flooding

**Attack Characteristics:**
- UDP has no handshake (easier to spoof)
- Attackers send to random ports to overwhelm processing
- Common in gaming/VoIP DDoS

**Example Alert:**
```
UDP Flood detected: 1543 UDP packets to 37 random ports from 172.16.5.99
```

#### C. HTTP Flood Detection (Layer 7 DDoS)

**Threshold:** 200 HTTP requests/minute from single IP

**Severity:** 6

**How it works:**
- Detects traffic to HTTP ports (80, 443, 8080)
- Counts connections per source IP
- High request rate indicates application-layer attack

**Attack Characteristics:**
- Targets web servers with legitimate-looking requests
- Exhausts server resources (CPU, memory, database)
- Harder to detect than network-layer attacks

**Example Alert:**
```
HTTP Flood detected: 347 HTTP requests/min from 203.0.113.42
```

---

## Configuration Guide

### File: `Config.java`

```java
// Per-IP DDoS thresholds
public long ddosPacketThreshold = 1000;          // packets/min per IP
public long ddosBandwidthThreshold = 100 * MB;   // bytes/min per IP

// Aggregate (system-wide) DDoS thresholds
public long ddosAggregatePacketThreshold = 50000;  // total packets/min
public long ddosAggregateByteThreshold = 500 * MB; // total bytes/min
public int ddosMultipleIPsThreshold = 5;           // IPs for severity 7

// Entropy-based detection
public double entropyBaselineThreshold = 3.0;      // initial baseline
public double entropyAnomalyMultiplier = 1.5;      // alert threshold
public int entropyMinimumSources = 10;             // min IPs for calculation

// SYN Flood detection
public long synFloodThreshold = 500;               // SYN packets/min
public double synAckRatioThreshold = 0.3;          // alert if ratio < 30%

// UDP Flood detection
public long udpFloodThreshold = 1000;              // UDP packets/min
public int udpRandomPortThreshold = 20;            // unique random ports

// HTTP Flood detection
public long httpFloodThreshold = 200;              // HTTP requests/min
public double httpGetPostRatio = 5.0;              // (reserved for future use)

// Alert rate limiting
public long alertCooldownMs = 60000;               // 1 minute cooldown
```

### Tuning Recommendations

#### Small Business / Home Network
```java
ddosPacketThreshold = 500;
ddosAggregatePacketThreshold = 10000;
synFloodThreshold = 250;
udpFloodThreshold = 500;
httpFloodThreshold = 100;
entropyMinimumSources = 5;
```

#### Medium Enterprise
```java
ddosPacketThreshold = 1000;         // (default)
ddosAggregatePacketThreshold = 50000;
synFloodThreshold = 500;
udpFloodThreshold = 1000;
httpFloodThreshold = 200;
entropyMinimumSources = 10;
```

#### Large Data Center / ISP
```java
ddosPacketThreshold = 5000;
ddosAggregatePacketThreshold = 200000;
synFloodThreshold = 2000;
udpFloodThreshold = 5000;
httpFloodThreshold = 1000;
entropyMinimumSources = 20;
```

---

## Technical Architecture

### Data Structures

```java
// Basic tracking (per time window)
Map<TimeKey, Map<SourceIP, PacketCount>>
Map<TimeKey, Map<SourceIP, ByteCount>>

// Protocol-specific tracking
Map<TimeKey, Map<SourceIP, SynCount>>
Map<TimeKey, Map<SourceIP, AckCount>>
Map<TimeKey, Map<SourceIP, UdpCount>>
Map<TimeKey, Map<SourceIP, Set<UdpPorts>>>
Map<TimeKey, Map<SourceIP, HttpRequestCount>>

// Aggregate tracking
Map<TimeKey, AtomicLong totalPackets>
Map<TimeKey, AtomicLong totalBytes>

// Entropy baseline
List<Double> recentEntropyValues (rolling window of 10)
```

### Time Windowing

- **Window Size:** 1 minute (60,000 milliseconds)
- **Time Key:** Floored to minute boundaries
  ```java
  timeKey = (currentTime / 60000) * 60000
  // Example: 14:23:47 → 14:23:00
  ```
- **Data Retention:** 5 minutes
- **Cleanup:** Automatic removal of old windows

### Analysis Flow

```
Packet Arrives
    ↓
Extract: srcIP, dstIP, protocol, size, flags
    ↓
Update Tracking Maps:
  - Packet counts (per-IP, aggregate)
  - Protocol counters (SYN/ACK/UDP/HTTP)
  - Port lists (for scanning detection)
    ↓
Detect DDoS Attacks:
  1. Check per-IP threshold (severity 5)
  2. Count multiple IPs (severity 7)
  3. Check aggregate threshold (severity 9)
  4. Calculate entropy anomaly (severity 9)
    ↓
Detect Protocol Attacks:
  - SYN flood (ACK/SYN ratio)
  - UDP flood (random ports)
  - HTTP flood (request rate)
    ↓
Rate Limiting Check:
  - Has this IP + ThreatType been alerted recently?
  - If yes: skip (prevent spam)
  - If no: emit alert
    ↓
Alert Emitted → UI + Database
```

---

## Alert Examples

### Example 1: Single-Source Attack

```
Type: DDOS_ATTACK
Severity: 5
Source IP: 192.168.1.100
Description: Single-source DDoS: 1523 packets/min, 12.5 MB/min from 192.168.1.100
Time: 2025-10-03 14:23:00

Recommended Action: Block IP 192.168.1.100
```

### Example 2: Coordinated Botnet

```
Type: DDOS_DISTRIBUTED
Severity: 7
Source IP: 10.0.5.23 (primary)
Description: Coordinated DDoS: 8 source IPs exceeding threshold (14,342 packets/min total)
Time: 2025-10-03 14:24:00

IPs involved: 10.0.5.23, 10.0.5.24, 10.0.5.27, ...

Recommended Action: Investigate source network, contact ISP
```

### Example 3: Large-Scale Distributed DDoS

```
Type: DDOS_DISTRIBUTED
Severity: 9
Source IP: MULTIPLE_SOURCES
Description: Large-scale DDoS: 67,432 packets/min system-wide (threshold: 50,000)
Time: 2025-10-03 14:25:00

Recommended Action: Enable DDoS mitigation service, contact upstream provider
```

### Example 4: Entropy-Detected Distributed Attack

```
Type: DDOS_DISTRIBUTED
Severity: 9
Source IP: MULTIPLE_SOURCES
Description: Distributed DDoS detected via entropy analysis: H=5.23 (baseline=3.12, threshold=4.68), 47 source IPs
Time: 2025-10-03 14:26:00

Recommended Action: Large botnet detected, enable DDoS scrubbing
```

### Example 5: SYN Flood

```
Type: DDOS_SYN_FLOOD
Severity: 7
Source IP: 203.0.113.15
Description: SYN Flood detected: 723 SYN packets, ACK/SYN ratio=8% from 203.0.113.15
Time: 2025-10-03 14:27:00

Recommended Action: Enable SYN cookies, block source IP
```

---

## Performance Considerations

### Memory Usage

- **Per-IP Tracking:** ~200 bytes per IP per time window
- **5-minute retention:** ~5 windows × IPs × 200 bytes
- **Example:** 1000 unique IPs = 1000 × 5 × 200 = ~1 MB
- **Auto-cleanup:** Removes data older than 5 minutes

### CPU Usage

- **Per-packet overhead:** ~0.1-0.5 ms
- **Entropy calculation:** Only when ≥ 10 IPs (minimal impact)
- **Thread-safe:** ConcurrentHashMap for multi-threaded capture

### Alert Rate Limiting

- **Cooldown:** 1 minute per (IP, ThreatType) pair
- **Effect:** Reduces duplicate alerts by 99%
- **Example:** If IP triggers 1000 SYN flood detections in 1 minute, only 1 alert is sent

---

## Troubleshooting

### High False Positive Rate

**Symptoms:** Alerts for legitimate traffic

**Solutions:**
1. Increase thresholds (e.g., `ddosPacketThreshold = 2000`)
2. Add legitimate sources to whitelist
3. Adjust entropy baseline after observing normal traffic

### Missing Attacks

**Symptoms:** Real attacks not detected

**Solutions:**
1. Decrease thresholds (e.g., `ddosPacketThreshold = 500`)
2. Lower entropy anomaly multiplier (e.g., `1.3`)
3. Check if attacker IPs are whitelisted

### Entropy Not Triggering

**Symptoms:** Distributed attack not detected by entropy

**Solutions:**
1. Lower `entropyMinimumSources` (e.g., `5`)
2. Lower `entropyAnomalyMultiplier` (e.g., `1.3`)
3. Wait for baseline to stabilize (10 time windows)

---

## Best Practices

### 1. Establish Baselines

Monitor your network for 24-48 hours to understand:
- Normal packet rates per IP
- Typical number of concurrent sources
- Expected entropy range

### 2. Gradual Tuning

Start with conservative (high) thresholds and gradually lower them:
```
Week 1: ddosPacketThreshold = 5000 (learn)
Week 2: ddosPacketThreshold = 2000 (adjust)
Week 3: ddosPacketThreshold = 1000 (fine-tune)
```

### 3. Whitelist Management

Add to whitelist:
- Internal servers
- Known API clients
- Backup systems
- Monitoring tools

### 4. Alert Response

**Severity 5:** Investigate, consider blocking
**Severity 7:** Block IPs, investigate patterns
**Severity 9:** Activate DDoS mitigation, contact ISP

### 5. Database Logging

Enable database logging for:
- Historical analysis
- Trend identification
- Forensic investigation
- Reporting to authorities

---

## Future Enhancements

### Planned Features

1. **Machine Learning Integration**
   - Automatic baseline learning
   - Anomaly detection with ML models
   - Predictive attack detection

2. **Geographic IP Filtering**
   - GeoIP database integration
   - Block traffic from specific countries
   - Detect geographic patterns in attacks

3. **Automated Response**
   - Automatic firewall rule updates
   - Dynamic IP blocking
   - Rate limiting enforcement

4. **Advanced HTTP Analysis**
   - Parse HTTP headers
   - Detect GET/POST ratio anomalies
   - Identify bot user-agents

5. **Correlation Analysis**
   - Link related attack sources
   - Identify attack campaigns
   - Track attack evolution

---

## References

### Academic Papers

- **Shannon Entropy:** C. Shannon, "A Mathematical Theory of Communication" (1948)
- **DDoS Detection:** Mirkovic & Reiher, "A Taxonomy of DDoS Attack and DDoS Defense Mechanisms" (2004)

### Standards

- **TCP SYN Flood:** RFC 4987 - TCP SYN Flooding Attacks and Common Mitigations
- **DDoS Mitigation:** RFC 8612 - DDoS Open Threat Signaling (DOTS) Requirements

### Tools & Libraries

- **Pcap4J:** Packet capture library (https://www.pcap4j.org/)
- **SLF4J:** Logging framework

---

## Support & Contribution

For questions, issues, or contributions:
1. Check the configuration guide above
2. Review the troubleshooting section
3. Examine the log files for detailed error messages
4. Test with simulated attacks in a safe environment

---

**Document Version:** 1.0  
**Last Updated:** 2025-10-03  
**System Version:** Advanced DDoS Detection v2.0

