package net.monitor.analyze;

import org.pcap4j.packet.IpV4Packet;
import org.pcap4j.packet.TcpPacket;
import org.pcap4j.packet.UdpPacket;
import org.pcap4j.packet.IcmpV4CommonPacket;
import org.pcap4j.packet.Packet;

import java.net.Inet4Address;
import java.time.Instant;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import net.monitor.database.DatabaseHelper;
import java.sql.Timestamp;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public class TrafficAnalyzer {
	public interface AlertListener {
		void onAlert(String type, String message, Instant time);
	}

	// Per-device tracking
	private final Map<String, Map<String, Long>> packetCountPerSourcePerDevice = new ConcurrentHashMap<>();
	private final Map<String, Map<String, Long>> bytesPerSourcePerDevice = new ConcurrentHashMap<>();
	private final Map<String, Map<String, Set<String>>> destPerSourcePerDevice = new ConcurrentHashMap<>();
	private final Map<String, Long> bytesPerDevice = new ConcurrentHashMap<>();
	
	// Packet type tracking per device
	private final Map<String, Long> tcpPacketsPerDevice = new ConcurrentHashMap<>();
	private final Map<String, Long> udpPacketsPerDevice = new ConcurrentHashMap<>();
	private final Map<String, Long> icmpPacketsPerDevice = new ConcurrentHashMap<>();
	private final Map<String, Long> otherPacketsPerDevice = new ConcurrentHashMap<>();

	private final AlertListener alertListener;

	private final long packetRateThreshold;
	private final long bytesPerMinuteThreshold;
	private final int uniqueDestThreshold;
	private final ExecutorService dbExecutor = Executors.newSingleThreadExecutor(r -> new Thread(r, "stats-db-writer"));
	private static final Logger logger = LoggerFactory.getLogger(TrafficAnalyzer.class);

	public TrafficAnalyzer(AlertListener alertListener, long packetRateThreshold, long bytesPerMinuteThreshold, int uniqueDestThreshold) {
		this.alertListener = alertListener;
		this.packetRateThreshold = packetRateThreshold;
		this.bytesPerMinuteThreshold = bytesPerMinuteThreshold;
		this.uniqueDestThreshold = uniqueDestThreshold;
	}

	public void onPacket(Packet packet, long timestampNanos, String deviceName) {
		IpV4Packet ip = packet.get(IpV4Packet.class);
		if (ip == null) return;
		String src = ((Inet4Address) ip.getHeader().getSrcAddr()).getHostAddress();
		String dst = ((Inet4Address) ip.getHeader().getDstAddr()).getHostAddress();
		int length = ip.length();

		// Track per device
		bytesPerDevice.merge(deviceName, (long) length, Long::sum);
		
		// Track per device and source
		packetCountPerSourcePerDevice.computeIfAbsent(deviceName, k -> new ConcurrentHashMap<>())
			.merge(src, 1L, Long::sum);
		bytesPerSourcePerDevice.computeIfAbsent(deviceName, k -> new ConcurrentHashMap<>())
			.merge(src, (long) length, Long::sum);
		destPerSourcePerDevice.computeIfAbsent(deviceName, k -> new ConcurrentHashMap<>())
			.computeIfAbsent(src, k -> ConcurrentHashMap.newKeySet()).add(dst);

		// Detect and track packet types
		TcpPacket tcp = packet.get(TcpPacket.class);
		UdpPacket udp = packet.get(UdpPacket.class);
		IcmpV4CommonPacket icmp = packet.get(IcmpV4CommonPacket.class);
		
		if (tcp != null) {
			tcpPacketsPerDevice.merge(deviceName, 1L, Long::sum);
		} else if (udp != null) {
			udpPacketsPerDevice.merge(deviceName, 1L, Long::sum);
		} else if (icmp != null) {
			icmpPacketsPerDevice.merge(deviceName, 1L, Long::sum);
		} else {
			otherPacketsPerDevice.merge(deviceName, 1L, Long::sum);
		}
	}

	// Legacy method for backward compatibility
	public void onPacket(Packet packet, long timestampNanos) {
		onPacket(packet, timestampNanos, "unknown");
	}

	public Map<String, Long> getBytesPerDevice() {
		return new ConcurrentHashMap<>(bytesPerDevice);
	}

	public Map<String, Long> getTcpPacketsPerDevice() {
		return new ConcurrentHashMap<>(tcpPacketsPerDevice);
	}

	public Map<String, Long> getUdpPacketsPerDevice() {
		return new ConcurrentHashMap<>(udpPacketsPerDevice);
	}

	public Map<String, Long> getIcmpPacketsPerDevice() {
		return new ConcurrentHashMap<>(icmpPacketsPerDevice);
	}

	public Map<String, Long> getOtherPacketsPerDevice() {
		return new ConcurrentHashMap<>(otherPacketsPerDevice);
	}

	public void clearDeviceData(String deviceName) {
		packetCountPerSourcePerDevice.remove(deviceName);
		bytesPerSourcePerDevice.remove(deviceName);
		destPerSourcePerDevice.remove(deviceName);
		bytesPerDevice.remove(deviceName);
		tcpPacketsPerDevice.remove(deviceName);
		udpPacketsPerDevice.remove(deviceName);
		icmpPacketsPerDevice.remove(deviceName);
		otherPacketsPerDevice.remove(deviceName);
	}

	public void evaluateAndEmit(long windowMillis) {
		Instant now = Instant.now();
		int totalPackets = 0;
		int tcpPackets = 0;
		int udpPackets = 0;
		int icmpPackets = 0;
		long totalBandwidth = 0L;

		// Count packet types across all devices
		for (Long count : tcpPacketsPerDevice.values()) {
			tcpPackets += count.intValue();
		}
		for (Long count : udpPacketsPerDevice.values()) {
			udpPackets += count.intValue();
		}
		for (Long count : icmpPacketsPerDevice.values()) {
			icmpPackets += count.intValue();
		}

		// Process alerts per device
		for (Map.Entry<String, Map<String, Long>> deviceEntry : packetCountPerSourcePerDevice.entrySet()) {
			String deviceName = deviceEntry.getKey();
			Map<String, Long> packetCounts = deviceEntry.getValue();
			
			for (Map.Entry<String, Long> e : packetCounts.entrySet()) {
				String src = e.getKey();
				long pkts = e.getValue();
				totalPackets += pkts;
				long ratePerMin = (long) (pkts * (60_000.0 / windowMillis));
				if (ratePerMin > packetRateThreshold) {
					alertListener.onAlert("HighPacketRate", "Device " + deviceName + " - Nguồn " + src + " gửi tần suất gói cao: " + ratePerMin + "/phút", now);
				}
			}
		}

		for (Map.Entry<String, Map<String, Long>> deviceEntry : bytesPerSourcePerDevice.entrySet()) {
			String deviceName = deviceEntry.getKey();
			Map<String, Long> byteCounts = deviceEntry.getValue();
			
			for (Map.Entry<String, Long> e : byteCounts.entrySet()) {
				String src = e.getKey();
				long bytes = (long) (e.getValue() * (60_000.0 / windowMillis));
				totalBandwidth += bytes;
				if (bytes > bytesPerMinuteThreshold) {
					alertListener.onAlert("HighBandwidth", "Device " + deviceName + " - Nguồn " + src + " sử dụng băng thông lớn: " + humanBytes(bytes) + "/phút", now);
				}
			}
		}

		for (Map.Entry<String, Map<String, Set<String>>> deviceEntry : destPerSourcePerDevice.entrySet()) {
			String deviceName = deviceEntry.getKey();
			Map<String, Set<String>> destCounts = deviceEntry.getValue();
			
			for (Map.Entry<String, Set<String>> e : destCounts.entrySet()) {
				String src = e.getKey();
				int unique = e.getValue().size();
				if (unique > uniqueDestThreshold) {
					alertListener.onAlert("PortScanSuspect", "Device " + deviceName + " - Nguồn " + src + " kết nối nhiều đích: " + unique + " host/5ph", now);
				}
			}
		}

		final int finalTotal = totalPackets;
		final int finalTcpPackets = tcpPackets;
		final int finalUdpPackets = udpPackets;
		final int finalIcmpPackets = icmpPackets;
		final long finalBandwidth = totalBandwidth;
		dbExecutor.submit(() -> {
			try (DatabaseHelper db = new DatabaseHelper()) {
				db.insertStats(Timestamp.from(now), finalTotal, finalTcpPackets, finalUdpPackets, finalIcmpPackets, finalBandwidth);
				
				// Save packet type stats per device
				for (String deviceName : tcpPacketsPerDevice.keySet()) {
					long tcp = tcpPacketsPerDevice.getOrDefault(deviceName, 0L);
					long udp = udpPacketsPerDevice.getOrDefault(deviceName, 0L);
					long icmp = icmpPacketsPerDevice.getOrDefault(deviceName, 0L);
					long other = otherPacketsPerDevice.getOrDefault(deviceName, 0L);
					
					db.insertPacketTypeStats(Timestamp.from(now), deviceName, tcp, udp, icmp, other);
				}
			} catch (Exception ex) {
				logger.error("Failed to persist stats", ex);
			}
		});

		// Clear all data
		packetCountPerSourcePerDevice.clear();
		bytesPerSourcePerDevice.clear();
		destPerSourcePerDevice.clear();
		bytesPerDevice.clear();
		tcpPacketsPerDevice.clear();
		udpPacketsPerDevice.clear();
		icmpPacketsPerDevice.clear();
		otherPacketsPerDevice.clear();
	}

	private String humanBytes(long bytes) {
		double b = bytes;
		String[] units = {"B/s", "KB/s", "MB/s", "GB/s"};
		int idx = 0;
		while (b > 1024 && idx < units.length - 1) {
			b /= 1024;
			idx++;
		}
		return String.format("%.1f %s", b, units[idx]);
	}
}
