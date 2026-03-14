package net.monitor.ui;

import net.monitor.alert.AlertService;
import net.monitor.capture.PacketCaptureService;
import net.monitor.analyze.TrafficAnalyzer;
import net.monitor.threat.ThreatDetector;
import net.monitor.config.ConfigService;
import net.monitor.config.Config;
import org.pcap4j.core.PcapNetworkInterface;
import org.pcap4j.core.Pcaps;
import org.pcap4j.core.PcapNativeException;
import org.pcap4j.packet.Packet;

import javax.swing.JFrame;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JLabel;
import javax.swing.JToolBar;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JOptionPane;
import javax.swing.JTextField;
import javax.swing.JTabbedPane;
import java.awt.BorderLayout;
import java.util.List;
import java.util.Timer;
import java.util.TimerTask;

public class DashboardFrame extends JFrame {
	private final AlertService alertService = new AlertService();
	private final PacketCaptureService captureService = new PacketCaptureService();
	private final ChartsPanel chartsPanel = new ChartsPanel();
	private final AlertsPanel alertsPanel = new AlertsPanel(alertService);
	private final PacketTypesPanel packetTypesPanel = new PacketTypesPanel();
	private final ConfigService configService = new ConfigService();
	private final Config cfg = configService.get();
	private final ThreatDetector threatDetector = new ThreatDetector(
		(type, description, sourceIp, time, severity) -> alertService.emitThreatAlert(type, description, sourceIp, severity),
		cfg.ddosPacketThreshold,
		cfg.ddosBandwidthThreshold,
		cfg.ddosAggregatePacketThreshold,
		cfg.ddosAggregateByteThreshold,
		cfg.ddosMultipleIPsThreshold,
		cfg.entropyBaselineThreshold,
		cfg.entropyAnomalyMultiplier,
		cfg.entropyMinimumSources,
		cfg.synFloodThreshold,
		cfg.synAckRatioThreshold,
		cfg.udpFloodThreshold,
		cfg.udpRandomPortThreshold,
		cfg.httpFloodThreshold,
		cfg.httpGetPostRatio,
		cfg.portScanThreshold,
		cfg.highFrequencyThreshold,
		cfg.largePacketThreshold,
		cfg.suspiciousConnectionsThreshold,
		cfg.alertCooldownMs
	);
	private final ThreatDetectionPanel threatDetectionPanel = new ThreatDetectionPanel();
	private final IPManagementPanel ipManagementPanel = new IPManagementPanel(threatDetector);
	private final BandwidthMonitorPanel bandwidthMonitorPanel = new BandwidthMonitorPanel();
	private final TrafficAnalyzer analyzer = new TrafficAnalyzer((type, message, time) -> alertService.emit(type, message), cfg.packetRatePerMinuteThreshold, cfg.bytesPerMinuteThreshold, cfg.uniqueDestinationsThreshold);

	private final JComboBox<PcapNetworkInterface> deviceCombo = new JComboBox<>();
	private final JTextField filterField = new JTextField(20);
	private final JButton startAllBtn = new JButton("Start All Devices");
	private Timer evalTimer;
	private final java.util.Map<String, Long> deviceBytesAccum = new java.util.concurrent.ConcurrentHashMap<>();
	private final java.util.Map<String, Long> deviceLastTs = new java.util.concurrent.ConcurrentHashMap<>();

	public DashboardFrame() {
		super("Network Monitor - Real-Time");
		setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
		setSize(1200, 800);
		setLocationRelativeTo(null);

		JToolBar toolbar = new JToolBar();
		toolbar.setFloatable(false);
		JButton startBtn = new JButton("Start Single");
		JButton stopBtn = new JButton("Stop");
		JButton clearBtn = new JButton("Clear Data");
		toolbar.add(startBtn);
		toolbar.add(startAllBtn);
		toolbar.add(stopBtn);
		toolbar.add(clearBtn);
		toolbar.addSeparator();
		toolbar.add(new JLabel("  Device:"));
		toolbar.add(deviceCombo);
		toolbar.add(new JLabel("  BPF:"));
		filterField.setText(cfg.bpfFilter);
		toolbar.add(filterField);

		// Create tabbed pane for different monitoring views
		JTabbedPane mainTabs = new JTabbedPane();
		
		// Network Monitoring Tab
		JPanel networkTab = new JPanel(new BorderLayout());
		JSplitPane networkSplit = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT);
		networkSplit.setResizeWeight(0.6);
		
		JPanel chartsContainer = new JPanel(new BorderLayout());
		chartsContainer.add(chartsPanel, BorderLayout.CENTER);
		networkSplit.setLeftComponent(chartsContainer);
		networkSplit.setRightComponent(packetTypesPanel);
		
		JScrollPane alertsScroll = new JScrollPane(alertsPanel);
		JSplitPane networkVertical = new JSplitPane(JSplitPane.VERTICAL_SPLIT);
		networkVertical.setResizeWeight(0.6);
		networkVertical.setTopComponent(networkSplit);
		networkVertical.setBottomComponent(alertsScroll);
		
		networkTab.add(networkVertical, BorderLayout.CENTER);
		mainTabs.addTab("Network Monitoring", networkTab);
		
		// Security & Threats Tab
		JPanel securityTab = new JPanel(new BorderLayout());
		JSplitPane securitySplit = new JSplitPane(JSplitPane.VERTICAL_SPLIT);
		securitySplit.setResizeWeight(0.5);
		securitySplit.setTopComponent(threatDetectionPanel);
		securitySplit.setBottomComponent(ipManagementPanel);
		
		securityTab.add(securitySplit, BorderLayout.CENTER);
		mainTabs.addTab("Security & Threats", securityTab);
		
		// Bandwidth Monitoring Tab
		JPanel bandwidthTab = new JPanel(new BorderLayout());
		bandwidthTab.add(bandwidthMonitorPanel, BorderLayout.CENTER);
		mainTabs.addTab("Bandwidth Monitoring", bandwidthTab);

		getContentPane().setLayout(new BorderLayout());
		getContentPane().add(toolbar, BorderLayout.NORTH);
		getContentPane().add(mainTabs, BorderLayout.CENTER);

		loadDevices();

		// Register threat observer
		alertService.addThreatObserver(threatDetectionPanel);

		startBtn.addActionListener(e -> onStart());
		startAllBtn.addActionListener(e -> onStartAll());
		stopBtn.addActionListener(e -> onStop());
		clearBtn.addActionListener(e -> onClearData());

		captureService.addListener(new PacketCaptureService.PacketListener() {
			@Override
			public void onPacket(Packet packet, long ts, String deviceName) {
				// Track bytes per device
				long currentBytes = deviceBytesAccum.merge(deviceName, (long) packet.length(), Long::sum);
				Long lastTs = deviceLastTs.get(deviceName);
				
				if (lastTs == null) {
					deviceLastTs.put(deviceName, ts);
					// Log first packet received for this device
					System.out.println("DashboardFrame: First packet received from device: " + deviceName);
					
					// Add device to charts immediately on first packet
					javax.swing.SwingUtilities.invokeLater(() -> {
						chartsPanel.addDevice(deviceName);
						bandwidthMonitorPanel.addDevice(deviceName);
					});
				} else {
					long dt = ts - lastTs;
					if (dt > 1_000_000_000L) { // 1 second
						final long bps = currentBytes;
						final String finalDeviceName = deviceName;
						deviceBytesAccum.put(deviceName, 0L);
						deviceLastTs.put(deviceName, ts);
						
						// Calculate packet rate (packets per second)
						final long packetRate = currentBytes / 1000; // Approximate based on avg packet size
						
						javax.swing.SwingUtilities.invokeLater(() -> {
							chartsPanel.addBandwidthSample(finalDeviceName, bps);
							bandwidthMonitorPanel.updateBandwidth(finalDeviceName, bps, packetRate);
						});
					}
				}
				
				analyzer.onPacket(packet, ts, deviceName);
				threatDetector.analyzePacket(packet, ts, deviceName);
			}
			
			@Override
			public void onError(Exception ex, String deviceName) {
				// Log full exception to console (logback will also capture it)
				ex.printStackTrace();
				// Show scrollable stacktrace to user for debugging
				javax.swing.SwingUtilities.invokeLater(() -> {
					java.io.StringWriter sw = new java.io.StringWriter();
					java.io.PrintWriter pw = new java.io.PrintWriter(sw);
					ex.printStackTrace(pw);
					pw.flush();
					javax.swing.JTextArea ta = new javax.swing.JTextArea("Device: " + deviceName + "\n\n" + sw.toString());
					ta.setEditable(false);
					ta.setColumns(80);
					ta.setRows(20);
					javax.swing.JScrollPane sp = new javax.swing.JScrollPane(ta);
					JOptionPane.showMessageDialog(DashboardFrame.this, sp, "Capture Error - " + deviceName, JOptionPane.ERROR_MESSAGE);
				});
			}
		});
	}

	private void loadDevices() {
		try {
			List<PcapNetworkInterface> devs = Pcaps.findAllDevs();
			if (devs == null || devs.isEmpty()) {
				JOptionPane.showMessageDialog(this, "Không tìm thấy card mạng. Hãy cài Npcap (WinPcap API mode).");
				return;
			}
			for (PcapNetworkInterface d : devs) deviceCombo.addItem(d);
			deviceCombo.setRenderer((list, value, index, isSelected, cellHasFocus) -> new javax.swing.JLabel(value == null ? "" : value.getName() + " - " + value.getDescription()));
		} catch (PcapNativeException e) {
			JOptionPane.showMessageDialog(this, e.getMessage(), "Pcap Error", JOptionPane.ERROR_MESSAGE);
		}
	}

	private void onStart() {
		PcapNetworkInterface nif = (PcapNetworkInterface) deviceCombo.getSelectedItem();
		if (nif == null) {
			JOptionPane.showMessageDialog(this, "Vui lòng chọn thiết bị");
			return;
		}
		try {
			String filter = filterField.getText();
			captureService.startDevice(nif, cfg.snapLen, cfg.promiscuous, cfg.timeoutMs, filter);
			if (evalTimer != null) evalTimer.cancel();
			evalTimer = new Timer(true);
			evalTimer.scheduleAtFixedRate(new TimerTask() {
				@Override public void run() { 
					// Snapshot per-device packet type counts BEFORE analyzer clears them
					java.util.Map<String, Long> tcp = analyzer.getTcpPacketsPerDevice();
					java.util.Map<String, Long> udp = analyzer.getUdpPacketsPerDevice();
					java.util.Map<String, Long> icmp = analyzer.getIcmpPacketsPerDevice();
					java.util.Map<String, Long> other = analyzer.getOtherPacketsPerDevice();
					
					// Update UI with the snapshot
					javax.swing.SwingUtilities.invokeLater(() -> {
						packetTypesPanel.updatePacketTypes(tcp, udp, icmp, other);
					});
					
					// Now evaluate and emit (which will clear internal counters)
					analyzer.evaluateAndEmit(5000);
				}
			}, 5000, 5000);
		} catch (PcapNativeException ex) {
			JOptionPane.showMessageDialog(this, "Pcap Error: " + ex.getMessage(), "Start Error", JOptionPane.ERROR_MESSAGE);
		} catch (Exception ex) {
			JOptionPane.showMessageDialog(this, "Error: " + ex.getMessage(), "Start Error", JOptionPane.ERROR_MESSAGE);
		}
	}

	private void onStartAll() {
		try {
			String filter = filterField.getText();
			
			// Get list of devices before starting
			java.util.List<PcapNetworkInterface> devices = captureService.listDevices();
			int totalDevices = devices != null ? devices.size() : 0;
			
			captureService.startAllDevices(cfg.snapLen, cfg.promiscuous, cfg.timeoutMs, filter);
			
			if (evalTimer != null) evalTimer.cancel();
			evalTimer = new Timer(true);
			evalTimer.scheduleAtFixedRate(new TimerTask() {
				@Override public void run() { 
					// Snapshot per-device packet type counts BEFORE analyzer clears them
					java.util.Map<String, Long> tcp = analyzer.getTcpPacketsPerDevice();
					java.util.Map<String, Long> udp = analyzer.getUdpPacketsPerDevice();
					java.util.Map<String, Long> icmp = analyzer.getIcmpPacketsPerDevice();
					java.util.Map<String, Long> other = analyzer.getOtherPacketsPerDevice();
					
					// Update UI with the snapshot
					javax.swing.SwingUtilities.invokeLater(() -> {
						packetTypesPanel.updatePacketTypes(tcp, udp, icmp, other);
					});
					
					// Now evaluate and emit (which will clear internal counters)
					analyzer.evaluateAndEmit(5000);
				}
			}, 5000, 5000);
			
			// Show detailed success message with device list
			javax.swing.SwingUtilities.invokeLater(() -> {
				int activeDevices = captureService.getActiveDeviceCount();
				java.util.Set<String> activeNames = captureService.getActiveDeviceNames();
				
				StringBuilder deviceList = new StringBuilder();
				for (String name : activeNames) {
					deviceList.append("\n  - ").append(name);
				}
				
				String message = String.format(
					"Multi-Device Capture Started\n\n" +
					"Total devices found: %d\n" +
					"Successfully started: %d\n" +
					"Failed/Skipped: %d\n\n" +
					"Active devices:%s\n\n" +
					"Note: Only devices with assigned IP addresses can be captured.\n" +
					"Check console logs for detailed error information.",
					totalDevices, activeDevices, (totalDevices - activeDevices), 
					deviceList.length() > 0 ? deviceList.toString() : " None"
				);
				
				JOptionPane.showMessageDialog(this, message, "Multi-Device Capture", 
					activeDevices > 0 ? JOptionPane.INFORMATION_MESSAGE : JOptionPane.WARNING_MESSAGE);
			});
			
		} catch (PcapNativeException ex) {
			JOptionPane.showMessageDialog(this, "Pcap Error:\n" + ex.getMessage(), "Start All Error", JOptionPane.ERROR_MESSAGE);
		} catch (Exception ex) {
			JOptionPane.showMessageDialog(this, "Error:\n" + ex.getMessage(), "Start All Error", JOptionPane.ERROR_MESSAGE);
		}
	}

	private void onStop() {
		captureService.stop();
		if (evalTimer != null) evalTimer.cancel();
		
		// Clear device tracking data (but preserve statistics)
		deviceBytesAccum.clear();
		deviceLastTs.clear();
		
		// Only clear real-time charts, keep historical data
		// Note: Threat detection data is preserved for security analysis
		// Charts and bandwidth monitor will stop updating but keep existing data
		
		// Clear old threat detector data (cleanup old tracking maps)
		threatDetector.clearOldData();
		
		// Show stop confirmation
		javax.swing.SwingUtilities.invokeLater(() -> {
			JOptionPane.showMessageDialog(this, 
				"Packet capture stopped.\nThreat alerts and statistics are preserved.", 
				"Capture Stopped", JOptionPane.INFORMATION_MESSAGE);
		});
	}
	
	private void onClearData() {
		int response = JOptionPane.showConfirmDialog(this,
			"This will clear all charts, statistics, and threat alerts.\n" +
			"Blacklist and Whitelist will be preserved.\n\n" +
			"Are you sure?",
			"Clear All Data", 
			JOptionPane.YES_NO_OPTION,
			JOptionPane.WARNING_MESSAGE);
		
		if (response == JOptionPane.YES_OPTION) {
			// Clear all UI panels
			chartsPanel.clearAllDevices();
			packetTypesPanel.clearData();
			threatDetectionPanel.clearData();
			bandwidthMonitorPanel.clearAllDevices();
			
			// Clear tracking data
			deviceBytesAccum.clear();
			deviceLastTs.clear();
			
			// Note: Blacklist and Whitelist in threatDetector are NOT cleared
			// They are preserved as they are important security configurations
			
			JOptionPane.showMessageDialog(this, 
				"All data has been cleared.\n" +
				"Blacklist and Whitelist are preserved.", 
				"Data Cleared", JOptionPane.INFORMATION_MESSAGE);
		}
	}

	public static void main(String[] args) {
		javax.swing.SwingUtilities.invokeLater(() -> {
			DashboardFrame frame = new DashboardFrame();
			frame.setVisible(true);
		});
	}
}
