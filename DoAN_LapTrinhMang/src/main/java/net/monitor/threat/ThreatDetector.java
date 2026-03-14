package net.monitor.threat;

import org.pcap4j.packet.IpV4Packet;
import org.pcap4j.packet.TcpPacket;
import org.pcap4j.packet.UdpPacket;
import org.pcap4j.packet.Packet;
import java.net.Inet4Address;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Advanced DDoS Threat Detector with Multi-Level Analysis
 * 
 * Features:
 * - Per-IP packet rate detection
 * - Aggregate system-wide traffic analysis
 * - Entropy-based IP distribution detection
 * - Protocol-specific attack detection (SYN, UDP, HTTP floods)
 * - Multi-level severity assessment (5, 7, 9)
 * - Rate-limited alerting to prevent notification spam
 */
public class ThreatDetector {
    private static final Logger logger = LoggerFactory.getLogger(ThreatDetector.class);
    
    public interface ThreatListener {
        void onThreatDetected(ThreatType type, String description, String sourceIp, Instant time, int severity);
    }

    public enum ThreatType {
        DDOS_ATTACK("DDoS Attack"),
        DDOS_SYN_FLOOD("SYN Flood Attack"),
        DDOS_UDP_FLOOD("UDP Flood Attack"),
        DDOS_HTTP_FLOOD("HTTP Flood Attack"),
        DDOS_DISTRIBUTED("Distributed DDoS Attack"),
        PORT_SCAN("Port Scan"),
        SUSPICIOUS_BANDWIDTH("Suspicious Bandwidth"),
        UNKNOWN_CONNECTION("Unknown Connection"),
        HIGH_FREQUENCY("High Frequency Traffic"),
        LARGE_PACKETS("Large Packet Attack"),
        SUSPICIOUS_PROTOCOL("Suspicious Protocol Usage");

        private final String description;
        
        ThreatType(String description) {
            this.description = description;
        }
        
        public String getDescription() {
            return description;
        }
    }

    // ==================== Configuration Thresholds ====================
    // Per-IP thresholds
    private final long ddosPacketThreshold;
    @SuppressWarnings("unused") // Reserved for future bandwidth-specific severity levels
    private final long ddosBandwidthThreshold;
    
    // Aggregate thresholds
    private final long ddosAggregatePacketThreshold;
    private final long ddosAggregateByteThreshold;
    private final int ddosMultipleIPsThreshold;
    
    // Entropy detection
    private final double entropyBaselineThreshold;
    private final double entropyAnomalyMultiplier;
    private final int entropyMinimumSources;
    
    // Protocol-specific thresholds
    private final long synFloodThreshold;
    private final double synAckRatioThreshold;
    private final long udpFloodThreshold;
    private final int udpRandomPortThreshold;
    private final long httpFloodThreshold;
    @SuppressWarnings("unused") // Reserved for future HTTP GET/POST ratio analysis
    private final double httpGetPostRatio;
    
    // Other thresholds
    private final int portScanThreshold;
    private final long highFrequencyThreshold;
    private final int largePacketThreshold;
    private final int suspiciousConnectionsThreshold;
    private final long ALERT_COOLDOWN_MS;

    // ==================== Tracking Data Structures ====================
    // Basic packet tracking
    private final Map<String, Map<String, Long>> packetCountsPerSource = new ConcurrentHashMap<>();
    private final Map<String, Map<String, Long>> bandwidthPerSource = new ConcurrentHashMap<>();
    private final Map<String, Map<String, Set<Integer>>> portsPerSource = new ConcurrentHashMap<>();
    private final Map<String, Map<String, Set<String>>> destinationsPerSource = new ConcurrentHashMap<>();
    private final Map<String, Long> packetFrequencyPerSource = new ConcurrentHashMap<>();
    private final Map<String, Long> lastPacketTimePerSource = new ConcurrentHashMap<>();
    
    // Protocol-specific tracking for advanced DDoS detection
    private final Map<String, Map<String, Long>> synPacketsPerSource = new ConcurrentHashMap<>();
    private final Map<String, Map<String, Long>> ackPacketsPerSource = new ConcurrentHashMap<>();
    private final Map<String, Map<String, Long>> udpPacketsPerSource = new ConcurrentHashMap<>();
    private final Map<String, Map<String, Set<Integer>>> udpRandomPortsPerSource = new ConcurrentHashMap<>();
    private final Map<String, Map<String, Long>> httpRequestsPerSource = new ConcurrentHashMap<>();
    
    // Aggregate tracking (system-wide)
    private final Map<String, AtomicLong> aggregatePacketsPerWindow = new ConcurrentHashMap<>();
    private final Map<String, AtomicLong> aggregateBytesPerWindow = new ConcurrentHashMap<>();
    
    // Entropy baseline tracking
    private double entropyBaseline = 3.0; // Initial baseline, will be updated
    private final List<Double> recentEntropyValues = Collections.synchronizedList(new ArrayList<>());
    
    // Blacklist and whitelist
    private final Set<String> blacklistedIPs = ConcurrentHashMap.newKeySet();
    private final Set<String> whitelistedIPs = ConcurrentHashMap.newKeySet();
    private final Set<String> knownGoodIPs = ConcurrentHashMap.newKeySet();
    
    // Alert rate limiting
    private final Map<String, Map<ThreatType, Long>> lastAlertTimePerIP = new ConcurrentHashMap<>();
    
    private final ThreatListener threatListener;
    private final AtomicLong totalPackets = new AtomicLong(0);
    private final AtomicLong totalBytes = new AtomicLong(0);

    // ==================== Constructors ====================
    
    /**
     * Constructor with default thresholds
     */
    public ThreatDetector(ThreatListener threatListener) {
        this(threatListener, 
            1000, 100 * 1024 * 1024,                    // Per-IP thresholds
            50000, 500L * 1024L * 1024L, 5,             // Aggregate thresholds
            3.0, 1.5, 10,                                // Entropy thresholds
            500, 0.3, 1000, 20, 200, 5.0,               // Protocol-specific
            50, 500, 1500, 100, 60000);                 // Other
    }
    
    /**
     * Constructor with custom thresholds from Config
     */
    public ThreatDetector(ThreatListener threatListener, 
                         long ddosPacketThreshold,
                         long ddosBandwidthThreshold,
                         long ddosAggregatePacketThreshold,
                         long ddosAggregateByteThreshold,
                         int ddosMultipleIPsThreshold,
                         double entropyBaselineThreshold,
                         double entropyAnomalyMultiplier,
                         int entropyMinimumSources,
                         long synFloodThreshold,
                         double synAckRatioThreshold,
                         long udpFloodThreshold,
                         int udpRandomPortThreshold,
                         long httpFloodThreshold,
                         double httpGetPostRatio,
                         int portScanThreshold,
                         long highFrequencyThreshold,
                         int largePacketThreshold,
                         int suspiciousConnectionsThreshold,
                         long alertCooldownMs) {
        this.threatListener = threatListener;
        this.ddosPacketThreshold = ddosPacketThreshold;
        this.ddosBandwidthThreshold = ddosBandwidthThreshold;
        this.ddosAggregatePacketThreshold = ddosAggregatePacketThreshold;
        this.ddosAggregateByteThreshold = ddosAggregateByteThreshold;
        this.ddosMultipleIPsThreshold = ddosMultipleIPsThreshold;
        this.entropyBaselineThreshold = entropyBaselineThreshold;
        this.entropyAnomalyMultiplier = entropyAnomalyMultiplier;
        this.entropyMinimumSources = entropyMinimumSources;
        this.synFloodThreshold = synFloodThreshold;
        this.synAckRatioThreshold = synAckRatioThreshold;
        this.udpFloodThreshold = udpFloodThreshold;
        this.udpRandomPortThreshold = udpRandomPortThreshold;
        this.httpFloodThreshold = httpFloodThreshold;
        this.httpGetPostRatio = httpGetPostRatio;
        this.portScanThreshold = portScanThreshold;
        this.highFrequencyThreshold = highFrequencyThreshold;
        this.largePacketThreshold = largePacketThreshold;
        this.suspiciousConnectionsThreshold = suspiciousConnectionsThreshold;
        this.ALERT_COOLDOWN_MS = alertCooldownMs;
        this.entropyBaseline = entropyBaselineThreshold;
        initializeKnownGoodIPs();
    }

    // ==================== Main Analysis Entry Point ====================

    public void analyzePacket(Packet packet, long timestampNanos, String deviceName) {
        IpV4Packet ip = packet.get(IpV4Packet.class);
        if (ip == null) return;

        String srcIp = ((Inet4Address) ip.getHeader().getSrcAddr()).getHostAddress();
        String dstIp = ((Inet4Address) ip.getHeader().getDstAddr()).getHostAddress();
        int packetSize = ip.length();
        
        totalPackets.incrementAndGet();
        totalBytes.addAndGet(packetSize);

        // Check blacklist first
        if (blacklistedIPs.contains(srcIp) && shouldSendAlert(srcIp, ThreatType.UNKNOWN_CONNECTION)) {
            threatListener.onThreatDetected(ThreatType.UNKNOWN_CONNECTION, 
                "Connection from blacklisted IP", srcIp, Instant.now(), 10);
            return;
        }
        
        // Skip further analysis if blacklisted (but alert was already sent recently)
        if (blacklistedIPs.contains(srcIp)) {
            return;
        }

        // Skip whitelisted IPs for most checks
        if (whitelistedIPs.contains(srcIp)) {
            return;
        }

        long currentTime = System.currentTimeMillis();
        String timeKey = getTimeKey(currentTime);

        // Update all tracking maps
        updateTrackingMaps(srcIp, dstIp, packet, packetSize, timeKey);
        updateProtocolSpecificTracking(srcIp, packet, timeKey);
        updateAggregateTracking(timeKey, packetSize);

        // Perform comprehensive threat detection
        detectAdvancedDDoSAttack(timeKey);
        detectProtocolSpecificAttacks(srcIp, timeKey);
        detectPortScan(srcIp, timeKey, packet);
        detectHighFrequencyTraffic(srcIp, currentTime);
        detectLargePackets(srcIp, packetSize);
        detectSuspiciousConnections(srcIp, timeKey);
        detectSuspiciousProtocolUsage(srcIp, packet);
    }

    // ==================== Tracking Updates ====================

    private void updateTrackingMaps(String srcIp, String dstIp, Packet packet, int packetSize, String timeKey) {
        // Packet counts
        packetCountsPerSource.computeIfAbsent(timeKey, k -> new ConcurrentHashMap<>())
            .merge(srcIp, 1L, Long::sum);
        
        // Bandwidth tracking
        bandwidthPerSource.computeIfAbsent(timeKey, k -> new ConcurrentHashMap<>())
            .merge(srcIp, (long) packetSize, Long::sum);
        
        // Port tracking
        TcpPacket tcp = packet.get(TcpPacket.class);
        UdpPacket udp = packet.get(UdpPacket.class);
        if (tcp != null) {
            portsPerSource.computeIfAbsent(timeKey, k -> new ConcurrentHashMap<>())
                .computeIfAbsent(srcIp, k -> ConcurrentHashMap.newKeySet())
                .add(tcp.getHeader().getDstPort().valueAsInt());
        } else if (udp != null) {
            portsPerSource.computeIfAbsent(timeKey, k -> new ConcurrentHashMap<>())
                .computeIfAbsent(srcIp, k -> ConcurrentHashMap.newKeySet())
                .add(udp.getHeader().getDstPort().valueAsInt());
        }
        
        // Destination tracking
        destinationsPerSource.computeIfAbsent(timeKey, k -> new ConcurrentHashMap<>())
            .computeIfAbsent(srcIp, k -> ConcurrentHashMap.newKeySet())
            .add(dstIp);
        
        // Frequency tracking
        long currentTime = System.currentTimeMillis();
        Long lastTime = lastPacketTimePerSource.put(srcIp, currentTime);
        if (lastTime != null && (currentTime - lastTime) < 1000) { // Within 1 second
            packetFrequencyPerSource.merge(srcIp, 1L, Long::sum);
        } else {
            packetFrequencyPerSource.put(srcIp, 1L);
        }
    }

    /**
     * Track protocol-specific metrics for SYN/UDP/HTTP flood detection
     */
    private void updateProtocolSpecificTracking(String srcIp, Packet packet, String timeKey) {
        TcpPacket tcp = packet.get(TcpPacket.class);
        UdpPacket udp = packet.get(UdpPacket.class);
        
        // SYN/ACK tracking for SYN flood detection
        if (tcp != null) {
            boolean isSyn = tcp.getHeader().getSyn();
            boolean isAck = tcp.getHeader().getAck();
            
            if (isSyn && !isAck) {
                synPacketsPerSource.computeIfAbsent(timeKey, k -> new ConcurrentHashMap<>())
                    .merge(srcIp, 1L, Long::sum);
            }
            
            if (isAck) {
                ackPacketsPerSource.computeIfAbsent(timeKey, k -> new ConcurrentHashMap<>())
                    .merge(srcIp, 1L, Long::sum);
            }
            
            // HTTP flood detection (simplified - checks for ports 80, 443, 8080)
            int dstPort = tcp.getHeader().getDstPort().valueAsInt();
            if (dstPort == 80 || dstPort == 443 || dstPort == 8080) {
                httpRequestsPerSource.computeIfAbsent(timeKey, k -> new ConcurrentHashMap<>())
                    .merge(srcIp, 1L, Long::sum);
            }
        }
        
        // UDP tracking for UDP flood detection
        if (udp != null) {
            udpPacketsPerSource.computeIfAbsent(timeKey, k -> new ConcurrentHashMap<>())
                .merge(srcIp, 1L, Long::sum);
            
            // Track random high ports (> 1024)
            int dstPort = udp.getHeader().getDstPort().valueAsInt();
            if (dstPort > 1024) {
                udpRandomPortsPerSource.computeIfAbsent(timeKey, k -> new ConcurrentHashMap<>())
                    .computeIfAbsent(srcIp, k -> ConcurrentHashMap.newKeySet())
                    .add(dstPort);
            }
        }
    }

    /**
     * Track aggregate (system-wide) traffic for distributed DDoS detection
     */
    private void updateAggregateTracking(String timeKey, int packetSize) {
        aggregatePacketsPerWindow.computeIfAbsent(timeKey, k -> new AtomicLong(0))
            .incrementAndGet();
        aggregateBytesPerWindow.computeIfAbsent(timeKey, k -> new AtomicLong(0))
            .addAndGet(packetSize);
    }

    // ==================== Advanced DDoS Detection ====================
    
    /**
     * Multi-level DDoS detection combining per-IP, aggregate, and entropy analysis
     * Severity levels:
     * - 5: Single IP exceeds threshold
     * - 7: Multiple IPs exceed threshold (coordinated attack)
     * - 9: Large-scale flood or high entropy (distributed DDoS)
     */
    private void detectAdvancedDDoSAttack(String timeKey) {
        Map<String, Long> packetCounts = packetCountsPerSource.get(timeKey);
        Map<String, Long> bandwidth = bandwidthPerSource.get(timeKey);
        
        if (packetCounts == null || bandwidth == null) return;
        
        // Count IPs exceeding threshold
        List<String> suspiciousIPs = new ArrayList<>();
        long totalPacketsThisWindow = 0;
        
        for (Map.Entry<String, Long> entry : packetCounts.entrySet()) {
            String srcIp = entry.getKey();
            long packets = entry.getValue();
            totalPacketsThisWindow += packets;
            
            if (packets > ddosPacketThreshold) {
                suspiciousIPs.add(srcIp);
            }
        }
        
        // Level 1: Single IP exceeds threshold (Severity 5)
        if (suspiciousIPs.size() == 1) {
            String srcIp = suspiciousIPs.get(0);
            Long packetsObj = packetCounts.get(srcIp);
            if (packetsObj != null) {
                long packets = packetsObj;
                long bytes = bandwidth.getOrDefault(srcIp, 0L);
                
                if (shouldSendAlert(srcIp, ThreatType.DDOS_ATTACK)) {
                threatListener.onThreatDetected(ThreatType.DDOS_ATTACK,
                        String.format("Single-source DDoS: %d packets/min, %.2f MB/min from %s", 
                            packets, bytes / (1024.0 * 1024.0), srcIp),
                        srcIp, Instant.now(), 5);
                }
            }
        }
        
        // Level 2: Multiple IPs exceed threshold (Severity 7)
        else if (suspiciousIPs.size() >= ddosMultipleIPsThreshold) {
            String primaryIp = suspiciousIPs.get(0); // Use first IP for alert tracking
            
            if (shouldSendAlert(primaryIp, ThreatType.DDOS_DISTRIBUTED)) {
                threatListener.onThreatDetected(ThreatType.DDOS_DISTRIBUTED,
                    String.format("Coordinated DDoS: %d source IPs exceeding threshold (%d packets/min total)",
                        suspiciousIPs.size(), totalPacketsThisWindow),
                    primaryIp, Instant.now(), 7);
                
                logger.warn("Coordinated DDoS from IPs: {}", suspiciousIPs);
            }
        }
        
        // Level 3: Aggregate traffic threshold (Severity 9)
        AtomicLong aggPackets = aggregatePacketsPerWindow.get(timeKey);
        AtomicLong aggBytes = aggregateBytesPerWindow.get(timeKey);
        
        if (aggPackets != null && aggPackets.get() > ddosAggregatePacketThreshold) {
            if (shouldSendAlert("AGGREGATE", ThreatType.DDOS_DISTRIBUTED)) {
                threatListener.onThreatDetected(ThreatType.DDOS_DISTRIBUTED,
                    String.format("Large-scale DDoS: %d packets/min system-wide (threshold: %d)",
                        aggPackets.get(), ddosAggregatePacketThreshold),
                    "MULTIPLE_SOURCES", Instant.now(), 9);
            }
        }
        
        if (aggBytes != null && aggBytes.get() > ddosAggregateByteThreshold) {
            if (shouldSendAlert("AGGREGATE_BYTES", ThreatType.DDOS_DISTRIBUTED)) {
                threatListener.onThreatDetected(ThreatType.DDOS_DISTRIBUTED,
                    String.format("Bandwidth flood: %.2f MB/min system-wide (threshold: %.2f MB)",
                        aggBytes.get() / (1024.0 * 1024.0), 
                        ddosAggregateByteThreshold / (1024.0 * 1024.0)),
                    "MULTIPLE_SOURCES", Instant.now(), 9);
            }
        }
        
        // Level 4: Entropy-based detection (Severity 9)
        detectEntropyAnomaly(timeKey, packetCounts);
    }

    /**
     * Entropy-based detection: H = -∑(p_i * log2(p_i))
     * High entropy indicates distributed attack with many source IPs
     * Low entropy indicates focused attack from few IPs
     * Sudden increase in entropy signals start of distributed DDoS
     */
    private void detectEntropyAnomaly(String timeKey, Map<String, Long> packetCounts) {
        if (packetCounts.size() < entropyMinimumSources) {
            return; // Not enough sources for meaningful entropy calculation
        }
        
        // Calculate total packets
        long entropyTotalPackets = packetCounts.values().stream().mapToLong(Long::longValue).sum();
        if (entropyTotalPackets == 0) return;
        
        // Calculate Shannon entropy: H = -∑(p_i * log2(p_i))
        double entropy = 0.0;
        for (Long count : packetCounts.values()) {
            double probability = (double) count / entropyTotalPackets;
            if (probability > 0) {
                entropy -= probability * (Math.log(probability) / Math.log(2));
            }
        }
        
        // Update baseline (exponential moving average)
        synchronized (recentEntropyValues) {
            recentEntropyValues.add(entropy);
            if (recentEntropyValues.size() > 10) {
                recentEntropyValues.remove(0);
                // Calculate baseline as average of recent values
                entropyBaseline = recentEntropyValues.stream()
                    .mapToDouble(Double::doubleValue)
                    .average()
                    .orElse(entropyBaselineThreshold);
            }
        }
        
        // Detect anomaly: entropy significantly higher than baseline
        double anomalyThreshold = Math.max(entropyBaseline * entropyAnomalyMultiplier, entropyBaselineThreshold);
        
        if (entropy > anomalyThreshold) {
            if (shouldSendAlert("ENTROPY_ANOMALY", ThreatType.DDOS_DISTRIBUTED)) {
                threatListener.onThreatDetected(ThreatType.DDOS_DISTRIBUTED,
                    String.format("Distributed DDoS detected via entropy analysis: H=%.2f (baseline=%.2f, threshold=%.2f), %d source IPs",
                        entropy, entropyBaseline, anomalyThreshold, packetCounts.size()),
                    "MULTIPLE_SOURCES", Instant.now(), 9);
                
                logger.info("Entropy anomaly: current={}, baseline={}, sources={}", 
                    entropy, entropyBaseline, packetCounts.size());
            }
        }
    }

    // ==================== Protocol-Specific Attack Detection ====================
    
    /**
     * Detect protocol-specific DDoS attacks:
     * - SYN Flood: Many SYN packets without corresponding ACKs
     * - UDP Flood: High volume UDP to random ports
     * - HTTP Flood: Abnormal spike in HTTP requests
     */
    private void detectProtocolSpecificAttacks(String srcIp, String windowKey) {
        detectSynFlood(srcIp, windowKey);
        detectUdpFlood(srcIp, windowKey);
        detectHttpFlood(srcIp, windowKey);
    }

    /**
     * SYN Flood Detection
     * Characteristics: Many SYN packets without ACK responses (incomplete handshakes)
     */
    private void detectSynFlood(String srcIp, String timeKey) {
        Map<String, Long> synCounts = synPacketsPerSource.get(timeKey);
        Map<String, Long> ackCounts = ackPacketsPerSource.get(timeKey);
        
        if (synCounts == null) return;
        
        Long synPacketsObj = synCounts.get(srcIp);
        if (synPacketsObj == null) return;
        long synPackets = synPacketsObj;
        long ackPackets = ackCounts != null ? ackCounts.getOrDefault(srcIp, 0L) : 0L;
        
        if (synPackets > synFloodThreshold) {
            double ackRatio = synPackets > 0 ? (double) ackPackets / synPackets : 0.0;
            
            // Low ACK/SYN ratio indicates SYN flood (many incomplete handshakes)
            if (ackRatio < synAckRatioThreshold) {
                if (shouldSendAlert(srcIp, ThreatType.DDOS_SYN_FLOOD)) {
                    threatListener.onThreatDetected(ThreatType.DDOS_SYN_FLOOD,
                        String.format("SYN Flood detected: %d SYN packets, ACK/SYN ratio=%.2f%% from %s",
                            synPackets, ackRatio * 100, srcIp),
                        srcIp, Instant.now(), 7);
                }
            }
        }
    }

    /**
     * UDP Flood Detection
     * Characteristics: High volume UDP traffic to many random ports
     */
    private void detectUdpFlood(String srcIp, String timeKey) {
        Map<String, Long> udpCounts = udpPacketsPerSource.get(timeKey);
        Map<String, Set<Integer>> randomPorts = udpRandomPortsPerSource.get(timeKey);
        
        if (udpCounts == null) return;
        
        long udpPackets = udpCounts.getOrDefault(srcIp, 0L);
        int uniqueRandomPorts = randomPorts != null && randomPorts.containsKey(srcIp) 
            ? randomPorts.get(srcIp).size() : 0;
        
        if (udpPackets > udpFloodThreshold || uniqueRandomPorts > udpRandomPortThreshold) {
            if (shouldSendAlert(srcIp, ThreatType.DDOS_UDP_FLOOD)) {
                threatListener.onThreatDetected(ThreatType.DDOS_UDP_FLOOD,
                    String.format("UDP Flood detected: %d UDP packets to %d random ports from %s",
                        udpPackets, uniqueRandomPorts, srcIp),
                    srcIp, Instant.now(), 6);
            }
        }
    }

    /**
     * HTTP Flood Detection (Layer 7 DDoS)
     * Characteristics: Abnormal spike in HTTP GET/POST requests
     */
    private void detectHttpFlood(String srcIp, String timeKey) {
        Map<String, Long> httpCounts = httpRequestsPerSource.get(timeKey);
        
        if (httpCounts == null) return;
        
        long httpRequests = httpCounts.getOrDefault(srcIp, 0L);
        
        if (httpRequests > httpFloodThreshold) {
            if (shouldSendAlert(srcIp, ThreatType.DDOS_HTTP_FLOOD)) {
                threatListener.onThreatDetected(ThreatType.DDOS_HTTP_FLOOD,
                    String.format("HTTP Flood detected: %d HTTP requests/min from %s",
                        httpRequests, srcIp),
                    srcIp, Instant.now(), 6);
            }
        }
    }

    // ==================== Other Threat Detection Methods ====================

    private void detectPortScan(String srcIp, String timeKey, Packet unusedPacket) {
        Map<String, Set<Integer>> ports = portsPerSource.get(timeKey);
        if (ports != null) {
            Set<Integer> scannedPorts = ports.get(srcIp);
            if (scannedPorts != null && scannedPorts.size() > portScanThreshold 
                && shouldSendAlert(srcIp, ThreatType.PORT_SCAN)) {
                threatListener.onThreatDetected(ThreatType.PORT_SCAN,
                    String.format("Port scan detected: %d unique ports scanned by %s", 
                        scannedPorts.size(), srcIp),
                    srcIp, Instant.now(), 7);
            }
        }
    }

    private void detectHighFrequencyTraffic(String srcIp, long unusedCurrentTime) {
        Long frequency = packetFrequencyPerSource.get(srcIp);
        if (frequency != null && frequency > highFrequencyThreshold 
            && shouldSendAlert(srcIp, ThreatType.HIGH_FREQUENCY)) {
            threatListener.onThreatDetected(ThreatType.HIGH_FREQUENCY,
                String.format("High frequency traffic: %d packets/sec from %s", frequency, srcIp),
                srcIp, Instant.now(), 6);
        }
    }

    private void detectLargePackets(String srcIp, int packetSize) {
        if (packetSize > largePacketThreshold && shouldSendAlert(srcIp, ThreatType.LARGE_PACKETS)) {
            threatListener.onThreatDetected(ThreatType.LARGE_PACKETS,
                String.format("Large packet detected: %d bytes from %s", packetSize, srcIp),
                srcIp, Instant.now(), 5);
        }
    }

    private void detectSuspiciousConnections(String srcIp, String timeKey) {
        Map<String, Set<String>> destinations = destinationsPerSource.get(timeKey);
        if (destinations != null) {
            Set<String> dests = destinations.get(srcIp);
            if (dests != null && dests.size() > suspiciousConnectionsThreshold 
                && shouldSendAlert(srcIp, ThreatType.UNKNOWN_CONNECTION)) {
                threatListener.onThreatDetected(ThreatType.UNKNOWN_CONNECTION,
                    String.format("Suspicious connection pattern: %d unique destinations from %s", 
                        dests.size(), srcIp),
                    srcIp, Instant.now(), 6);
            }
        }
    }

    private void detectSuspiciousProtocolUsage(String srcIp, Packet packet) {
        // Detect unusual protocol combinations or patterns
        TcpPacket tcp = packet.get(TcpPacket.class);
        UdpPacket udp = packet.get(UdpPacket.class);
        
        if (tcp != null && tcp.getHeader().getDstPort().valueAsInt() > 65535 
            && shouldSendAlert(srcIp, ThreatType.SUSPICIOUS_PROTOCOL)) {
            threatListener.onThreatDetected(ThreatType.SUSPICIOUS_PROTOCOL,
                String.format("Invalid TCP port from %s", srcIp), srcIp, Instant.now(), 4);
        }
        
        if (udp != null && udp.getHeader().getDstPort().valueAsInt() > 65535 
            && shouldSendAlert(srcIp, ThreatType.SUSPICIOUS_PROTOCOL)) {
            threatListener.onThreatDetected(ThreatType.SUSPICIOUS_PROTOCOL,
                String.format("Invalid UDP port from %s", srcIp), srcIp, Instant.now(), 4);
        }
    }

    // ==================== Alert Rate Limiting ====================
    
    /**
     * Check if we should send an alert for this IP and threat type
     * Returns true if enough time has passed since the last alert (rate limiting)
     */
    private boolean shouldSendAlert(String srcIp, ThreatType type) {
        long currentTime = System.currentTimeMillis();
        Map<ThreatType, Long> ipAlerts = lastAlertTimePerIP.computeIfAbsent(srcIp, k -> new ConcurrentHashMap<>());
        
        Long lastAlertTime = ipAlerts.get(type);
        if (lastAlertTime == null || (currentTime - lastAlertTime) >= ALERT_COOLDOWN_MS) {
            ipAlerts.put(type, currentTime);
            return true;
        }
        return false;
    }

    // ==================== Utility Methods ====================

    private String getTimeKey(long currentTime) {
        // Create time key for 1-minute windows
        return String.valueOf((currentTime / 60000) * 60000);
    }

    private void initializeKnownGoodIPs() {
        // Add common legitimate IP ranges
        knownGoodIPs.add("127.0.0.1"); // Localhost
        knownGoodIPs.add("::1"); // IPv6 localhost
        // Add more known good IPs as needed
    }

    // ==================== IP Management ====================

    public void addToBlacklist(String ip) {
        blacklistedIPs.add(ip);
        logger.info("Added IP to blacklist: {}", ip);
    }

    public void removeFromBlacklist(String ip) {
        blacklistedIPs.remove(ip);
        logger.info("Removed IP from blacklist: {}", ip);
    }

    public void addToWhitelist(String ip) {
        whitelistedIPs.add(ip);
        logger.info("Added IP to whitelist: {}", ip);
    }

    public void removeFromWhitelist(String ip) {
        whitelistedIPs.remove(ip);
        logger.info("Removed IP from whitelist: {}", ip);
    }

    public Set<String> getBlacklistedIPs() {
        return new HashSet<>(blacklistedIPs);
    }

    public Set<String> getWhitelistedIPs() {
        return new HashSet<>(whitelistedIPs);
    }

    // ==================== Data Management ====================

    public void clearOldData() {
        long currentTime = System.currentTimeMillis();
        long cutoff = currentTime - (5 * 60 * 1000); // Keep 5 minutes of data
        
        // Clear basic tracking
        packetCountsPerSource.entrySet().removeIf(entry -> 
            Long.parseLong(entry.getKey()) < cutoff);
        bandwidthPerSource.entrySet().removeIf(entry -> 
            Long.parseLong(entry.getKey()) < cutoff);
        portsPerSource.entrySet().removeIf(entry -> 
            Long.parseLong(entry.getKey()) < cutoff);
        destinationsPerSource.entrySet().removeIf(entry -> 
            Long.parseLong(entry.getKey()) < cutoff);
        
        // Clear protocol-specific tracking
        synPacketsPerSource.entrySet().removeIf(entry -> 
            Long.parseLong(entry.getKey()) < cutoff);
        ackPacketsPerSource.entrySet().removeIf(entry -> 
            Long.parseLong(entry.getKey()) < cutoff);
        udpPacketsPerSource.entrySet().removeIf(entry -> 
            Long.parseLong(entry.getKey()) < cutoff);
        udpRandomPortsPerSource.entrySet().removeIf(entry -> 
            Long.parseLong(entry.getKey()) < cutoff);
        httpRequestsPerSource.entrySet().removeIf(entry -> 
            Long.parseLong(entry.getKey()) < cutoff);
        
        // Clear aggregate tracking
        aggregatePacketsPerWindow.entrySet().removeIf(entry -> 
            Long.parseLong(entry.getKey()) < cutoff);
        aggregateBytesPerWindow.entrySet().removeIf(entry -> 
            Long.parseLong(entry.getKey()) < cutoff);
        
        // Clear old alert tracking data (cleanup IPs that haven't been seen recently)
        lastAlertTimePerIP.entrySet().removeIf(entry -> {
            Map<ThreatType, Long> alerts = entry.getValue();
            return alerts.values().stream().allMatch(time -> currentTime - time > (10 * 60 * 1000)); // 10 minutes
        });
    }

    public Map<String, Object> getThreatStatistics() {
        Map<String, Object> stats = new HashMap<>();
        stats.put("totalPackets", totalPackets.get());
        stats.put("totalBytes", totalBytes.get());
        stats.put("blacklistedIPs", blacklistedIPs.size());
        stats.put("whitelistedIPs", whitelistedIPs.size());
        stats.put("currentEntropy", recentEntropyValues.isEmpty() ? 0.0 : 
            recentEntropyValues.get(recentEntropyValues.size() - 1));
        stats.put("entropyBaseline", entropyBaseline);
        return stats;
    }
}
