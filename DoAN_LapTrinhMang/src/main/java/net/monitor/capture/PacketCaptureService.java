package net.monitor.capture;

import org.pcap4j.core.PcapHandle;
import org.pcap4j.core.PcapNetworkInterface;
import org.pcap4j.core.Pcaps;
import org.pcap4j.core.PcapNativeException;
import org.pcap4j.packet.Packet;
import org.pcap4j.core.BpfProgram;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import java.util.List;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;

public class PacketCaptureService {
	private static final Logger logger = LoggerFactory.getLogger(PacketCaptureService.class);
	public interface PacketListener {
		void onPacket(Packet packet, long timestampNanos, String deviceName);
		void onError(Exception e, String deviceName);
	}

	private final List<PacketListener> listeners = new CopyOnWriteArrayList<>();
	private final ConcurrentHashMap<String, DeviceCapture> deviceCaptures = new ConcurrentHashMap<>();
	private final AtomicBoolean running = new AtomicBoolean(false);

	private static class DeviceCapture {
		final PcapNetworkInterface networkInterface;
		final PcapHandle handle;
		final ExecutorService executor;
		final AtomicBoolean deviceRunning;

		DeviceCapture(PcapNetworkInterface networkInterface, PcapHandle handle) {
			this.networkInterface = networkInterface;
			this.handle = handle;
			this.executor = Executors.newSingleThreadExecutor(r -> new Thread(r, "capture-" + networkInterface.getName()));
			this.deviceRunning = new AtomicBoolean(true);
		}
	}

	public List<PcapNetworkInterface> listDevices() throws PcapNativeException {
		return Pcaps.findAllDevs();
	}

	public void addListener(PacketListener listener) {
		listeners.add(listener);
	}

	public void removeListener(PacketListener listener) {
		listeners.remove(listener);
	}

	public void startAllDevices(int snapLen, boolean promiscuous, int timeoutMs, String bpfFilter) throws PcapNativeException {
		List<PcapNetworkInterface> devices = listDevices();
		if (devices == null || devices.isEmpty()) {
			throw new PcapNativeException("No network devices found");
		}

		running.set(true);
		
		int successCount = 0;
		int skippedCount = 0;
		int failedCount = 0;
		StringBuilder failedDevices = new StringBuilder();
		
		for (PcapNetworkInterface nif : devices) {
			String deviceName = nif.getName();
			
			// Skip if this device is already running
			if (deviceCaptures.containsKey(deviceName)) {
				logger.info("Device {} already running, skipping", deviceName);
				skippedCount++;
				continue;
			}
			
			// Skip devices that are likely not usable
			if (nif.getAddresses().isEmpty()) {
				logger.debug("Skipping device {} (no addresses assigned)", deviceName);
				continue;
			}
			
			try {
				startDevice(nif, snapLen, promiscuous, timeoutMs, bpfFilter);
				successCount++;
				logger.info("Successfully started device: {}", deviceName);
			} catch (Exception e) {
				failedCount++;
				logger.warn("Failed to start device {}: {}", deviceName, e.getMessage());
				failedDevices.append("\n- ").append(deviceName).append(": ").append(e.getMessage());
				// Continue trying other devices
			}
		}
		
		if (successCount == 0 && skippedCount == 0) {
			throw new PcapNativeException("Failed to start any devices. Errors:" + failedDevices.toString());
		}
		
		logger.info("Successfully started {} out of {} devices ({} skipped, {} failed)", 
			successCount, devices.size(), skippedCount, failedCount);
	}

	public void startDevice(PcapNetworkInterface nif, int snapLen, boolean promiscuous, int timeoutMs, String bpfFilter) throws PcapNativeException {
		String deviceName = nif.getName();
		if (deviceCaptures.containsKey(deviceName)) {
			return; // Already capturing on this device
		}

		PcapNetworkInterface.PromiscuousMode mode = promiscuous ? 
			PcapNetworkInterface.PromiscuousMode.PROMISCUOUS : 
			PcapNetworkInterface.PromiscuousMode.NONPROMISCUOUS;
		
		try {
			PcapHandle handle = nif.openLive(snapLen, mode, timeoutMs);
			if (bpfFilter != null && !bpfFilter.isEmpty()) {
				handle.setFilter(bpfFilter, BpfProgram.BpfCompileMode.OPTIMIZE);
			}
			
			DeviceCapture deviceCapture = new DeviceCapture(nif, handle);
			deviceCaptures.put(deviceName, deviceCapture);
			
			deviceCapture.executor.submit(() -> captureLoop(deviceName, deviceCapture));
			
			logger.info("Started capture on device: {}", deviceName);
		} catch (Exception e) {
			logger.error("Failed to start capture on device: {}", deviceName, e);
			for (PacketListener l : listeners) {
				l.onError(e, deviceName);
			}
		}
	}

	private void captureLoop(String deviceName, DeviceCapture deviceCapture) {
		try {
			while (deviceCapture.deviceRunning.get() && running.get()) {
				try {
					Packet packet = deviceCapture.handle.getNextPacketEx();
					long ts = System.nanoTime();
					for (PacketListener l : listeners) {
						l.onPacket(packet, ts, deviceName);
					}
				} catch (TimeoutException te) {
					// Timeout waiting for packet is normal; continue the loop
				}
			}
		} catch (Exception e) {
			logger.error("Error in capture loop for device: {}", deviceName, e);
			for (PacketListener l : listeners) {
				l.onError(e, deviceName);
			}
		} finally {
			closeDeviceHandle(deviceName, deviceCapture);
		}
	}

	public void stop() {
		running.set(false);
		
		for (DeviceCapture deviceCapture : deviceCaptures.values()) {
			deviceCapture.deviceRunning.set(false);
			deviceCapture.executor.shutdownNow();
		}
		
		for (String deviceName : deviceCaptures.keySet()) {
			DeviceCapture deviceCapture = deviceCaptures.remove(deviceName);
			if (deviceCapture != null) {
				closeDeviceHandle(deviceName, deviceCapture);
			}
		}
		
		deviceCaptures.clear();
	}

	public void stopDevice(String deviceName) {
		DeviceCapture deviceCapture = deviceCaptures.remove(deviceName);
		if (deviceCapture != null) {
			deviceCapture.deviceRunning.set(false);
			deviceCapture.executor.shutdownNow();
			closeDeviceHandle(deviceName, deviceCapture);
			logger.info("Stopped capture on device: {}", deviceName);
		}
	}

	private void closeDeviceHandle(String deviceName, DeviceCapture deviceCapture) {
		if (deviceCapture.handle != null && deviceCapture.handle.isOpen()) {
			try { 
				deviceCapture.handle.close(); 
				logger.info("Closed handle for device: {}", deviceName);
			} catch (Exception ignored) {}
		}
	}

	public boolean isRunning() {
		return running.get();
	}

	public boolean isDeviceRunning(String deviceName) {
		DeviceCapture deviceCapture = deviceCaptures.get(deviceName);
		return deviceCapture != null && deviceCapture.deviceRunning.get();
	}
	
	public int getActiveDeviceCount() {
		return deviceCaptures.size();
	}
	
	public java.util.Set<String> getActiveDeviceNames() {
		return new java.util.HashSet<>(deviceCaptures.keySet());
	}
}
