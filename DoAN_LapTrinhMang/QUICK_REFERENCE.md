# DDoS Detection Quick Reference Card

## Alert Severity Levels

| Severity | Meaning | Detection Method | Example |
|----------|---------|------------------|---------|
| **5** | Single-source attack | 1 IP > 1000 pkt/min | `192.168.1.100` sending 1523 pkt/min |
| **7** | Coordinated attack | 5+ IPs > threshold | 8 IPs each > 1000 pkt/min |
| **7** | SYN flood | High SYN, low ACK/SYN | 723 SYN, ratio 8% |
| **9** | Large-scale flood | > 50K pkt/min total | 67,432 packets system-wide |
| **9** | Distributed DDoS | High entropy | H=5.23 from 47 IPs |

## Detection Methods Cheat Sheet

### 1. Per-IP Rate (Severity 5)
```
Threshold: 1000 packets/min
Alert: "Single-source DDoS: {count} packets/min from {IP}"
```

### 2. Multiple IPs (Severity 7)
```
Threshold: ≥5 IPs exceeding limit
Alert: "Coordinated DDoS: {count} source IPs exceeding threshold"
```

### 3. Aggregate Flood (Severity 9)
```
Threshold: 50,000 packets/min OR 500 MB/min (total)
Alert: "Large-scale DDoS: {count} packets/min system-wide"
```

### 4. Entropy Anomaly (Severity 9)
```
Formula: H = -∑(p_i * log₂(p_i))
Threshold: H > baseline × 1.5
Alert: "Distributed DDoS detected via entropy analysis"
```

### 5. SYN Flood (Severity 7)
```
Threshold: >500 SYN/min AND ACK/SYN < 30%
Alert: "SYN Flood: {syn_count} SYN, ratio={ratio}%"
```

### 6. UDP Flood (Severity 6)
```
Threshold: >1000 UDP/min OR >20 random ports
Alert: "UDP Flood: {count} UDP packets to {ports} random ports"
```

### 7. HTTP Flood (Severity 6)
```
Threshold: >200 requests/min on ports 80/443/8080
Alert: "HTTP Flood: {count} HTTP requests/min"
```

## Configuration Quick Adjust

### Conservative (Low False Positives)
```java
ddosPacketThreshold = 5000;
ddosAggregatePacketThreshold = 200000;
entropyAnomalyMultiplier = 2.0;
synFloodThreshold = 2000;
```

### Balanced (Default)
```java
ddosPacketThreshold = 1000;
ddosAggregatePacketThreshold = 50000;
entropyAnomalyMultiplier = 1.5;
synFloodThreshold = 500;
```

### Sensitive (High Detection)
```java
ddosPacketThreshold = 500;
ddosAggregatePacketThreshold = 10000;
entropyAnomalyMultiplier = 1.3;
synFloodThreshold = 250;
```

## Entropy Explained (Simple)

| Entropy Value | Meaning | Traffic Pattern |
|---------------|---------|-----------------|
| **H ≈ 0-2** | Concentrated | 1-2 IPs dominate traffic |
| **H ≈ 3-4** | Normal | Typical mixed traffic |
| **H ≈ 5-6** | Distributed | Many IPs, moderate each |
| **H ≈ 7+** | Highly distributed | Large botnet attack |

**Formula:**
```
H = -∑(p_i * log₂(p_i))
where p_i = packets_from_IP_i / total_packets
```

**Example:**
- 1 IP sends 100% traffic → H ≈ 0 (low)
- 100 IPs send 1% each → H ≈ 6.6 (high) ⚠️ Alert!

## Response Actions

| Severity | Action | Tools |
|----------|--------|-------|
| **5** | Block single IP | Firewall, iptables |
| **7** | Investigate + Block | Network analysis, SIEM |
| **9** | DDoS Mitigation Service | CloudFlare, Akamai, AWS Shield |

## Troubleshooting

### Too Many Alerts?
```java
// Increase cooldown
alertCooldownMs = 120000; // 2 minutes

// OR increase thresholds
ddosPacketThreshold = 2000;
```

### Missing Attacks?
```java
// Decrease thresholds
ddosPacketThreshold = 500;
entropyAnomalyMultiplier = 1.3;
```

### Whitelist Legitimate Traffic
```java
// In UI: Security & Threats → IP Management → Add to Whitelist
// Or programmatically:
threatDetector.addToWhitelist("192.168.1.100");
```

## Code Example: Custom Threshold

```java
// In Config.java
public long ddosPacketThreshold = 1000; // Change this

// In DashboardFrame.java (already done)
ThreatDetector threatDetector = new ThreatDetector(
    listener,
    cfg.ddosPacketThreshold,        // Uses your config
    cfg.ddosBandwidthThreshold,
    // ... other params
);
```

## Monitoring Tips

1. **Watch Entropy Baseline:** `getThreatStatistics()` includes current entropy
2. **Check Multiple Tabs:** Network Monitoring + Security & Threats
3. **Enable Database:** Set `dbEnabled = true` for historical analysis
4. **Review Logs:** Check console for detailed threat detection logs

## Mathematical Reference

### Shannon Entropy
```
H = -∑(p_i × log₂(p_i))

Properties:
- H = 0 when all packets from 1 IP
- H = log₂(N) when packets evenly distributed across N IPs
- Higher H = more distributed sources
```

### Example Calculation
```
Given:
- IP1: 50 packets
- IP2: 30 packets  
- IP3: 20 packets
- Total: 100 packets

p1 = 50/100 = 0.5
p2 = 30/100 = 0.3
p3 = 20/100 = 0.2

H = -(0.5×log₂(0.5) + 0.3×log₂(0.3) + 0.2×log₂(0.2))
H = -(0.5×(-1) + 0.3×(-1.737) + 0.2×(-2.322))
H = -(-0.5 - 0.521 - 0.464)
H = 1.485

Interpretation: Low entropy (concentrated traffic)
```

## File Locations

| File | Purpose |
|------|---------|
| `ThreatDetector.java` | Main detection engine |
| `Config.java` | All configurable thresholds |
| `DashboardFrame.java` | UI integration |
| `ADVANCED_DDOS_DETECTION.md` | Full documentation |
| `UPGRADE_SUMMARY.md` | Implementation details |

---

**Version:** 2.0  
**Last Updated:** 2025-10-03  
**Print this card for quick reference!**

