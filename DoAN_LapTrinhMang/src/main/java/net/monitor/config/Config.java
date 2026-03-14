package net.monitor.config;

public class Config {
	// Traffic Analyzer thresholds
	public long packetRatePerMinuteThreshold = 1000; // per source
	public long bytesPerMinuteThreshold = 50L * 1024L * 1024L; // per source
	public int uniqueDestinationsThreshold = 200; // per 5 minutes per source

	// ==================== Advanced DDoS Detection Thresholds ====================
	
	// Per-IP DDoS thresholds
	public long ddosPacketThreshold = 1000; // packets per minute from single source IP
	public long ddosBandwidthThreshold = 100 * 1024 * 1024; // 100MB per minute per IP
	
	// Aggregate (system-wide) DDoS thresholds
	public long ddosAggregatePacketThreshold = 50000; // total packets/min across all IPs
	public long ddosAggregateByteThreshold = 500L * 1024L * 1024L; // 500MB/min system-wide
	public int ddosMultipleIPsThreshold = 5; // number of IPs exceeding threshold for severity 7
	
	// Entropy-based detection (measures IP distribution randomness)
	public double entropyBaselineThreshold = 3.0; // normal baseline entropy (H)
	public double entropyAnomalyMultiplier = 1.5; // alert if entropy > baseline * multiplier
	public int entropyMinimumSources = 10; // minimum IPs needed for entropy calculation
	
	// Protocol-specific DDoS detection
	// SYN Flood detection
	public long synFloodThreshold = 500; // SYN packets/min from single IP
	public double synAckRatioThreshold = 0.3; // alert if ACK/SYN ratio < 30%
	
	// UDP Flood detection
	public long udpFloodThreshold = 1000; // UDP packets/min from single IP
	public int udpRandomPortThreshold = 20; // unique random ports (>1024) per minute
	
	// HTTP Flood detection
	public long httpFloodThreshold = 200; // HTTP requests/min from single IP
	public double httpGetPostRatio = 5.0; // alert if GET or POST > ratio * normal
	
	// Other threat detection thresholds
	public int portScanThreshold = 50; // unique ports per minute
	public long highFrequencyThreshold = 500; // packets per second
	public int largePacketThreshold = 1500; // bytes
	public int suspiciousConnectionsThreshold = 100; // unique destinations per minute
	
	// Alert rate limiting (reduce notification spam)
	public long alertCooldownMs = 60000; // 1 minute cooldown between duplicate alerts

	// Database settings
	public boolean dbEnabled = false; // Database logging enabled
	public String dbUrl = "jdbc:sqlserver://localhost:1433;databaseName=network_monitor;encrypt=false";
	public String dbUser = "LTM";
	public String dbPassword = "1234567890";

	// Packet capture settings
	public int snapLen = 65536;
	public boolean promiscuous = true;
	public int timeoutMs = 10;
	public String bpfFilter = "";
}
