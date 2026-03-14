package net.monitor.ui;

import javax.swing.*;
import org.jfree.chart.ChartFactory;
import org.jfree.chart.ChartPanel;
import org.jfree.chart.JFreeChart;
import org.jfree.chart.plot.PlotOrientation;
import org.jfree.chart.plot.XYPlot;
import org.jfree.chart.renderer.xy.XYLineAndShapeRenderer;
import org.jfree.data.time.Millisecond;
import org.jfree.data.time.TimeSeries;
import org.jfree.data.time.TimeSeriesCollection;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import java.awt.*;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

public class BandwidthMonitorPanel extends JPanel {
    private static final Logger logger = LoggerFactory.getLogger(BandwidthMonitorPanel.class);
    
    private final TimeSeriesCollection dataset = new TimeSeriesCollection();
    private final Map<String, TimeSeries> deviceSeries = new ConcurrentHashMap<>();
    private final Map<String, Color> deviceColors = new ConcurrentHashMap<>();
    private final Color[] colorPalette = {
        new Color(255, 0, 0),      // Red
        new Color(0, 0, 255),      // Blue
        new Color(0, 200, 0),      // Green
        new Color(255, 165, 0),    // Orange
        new Color(255, 0, 255),    // Magenta
        new Color(0, 255, 255),    // Cyan
        new Color(139, 0, 139),    // Dark Magenta
        new Color(255, 215, 0),    // Gold
        new Color(128, 0, 128),    // Purple
        new Color(0, 128, 128)     // Teal
    };
    private int colorIndex = 0;
    
    // Bandwidth thresholds (configurable)
    private long bandwidthThreshold = 10 * 1024 * 1024; // 10MB/s
    private long packetRateThreshold = 1000; // 1000 packets/s
    
    // Current bandwidth tracking
    private final Map<String, Long> currentBandwidth = new ConcurrentHashMap<>();
    private final Map<String, Long> currentPacketRate = new ConcurrentHashMap<>();
    
    // Statistics labels
    private JLabel totalBandwidthLabel;
    private JLabel peakBandwidthLabel;
    private JLabel alertStatusLabel;
    private long peakBandwidth = 0;

    public BandwidthMonitorPanel() {
        setLayout(new BorderLayout());
        setBorder(BorderFactory.createTitledBorder("Real-Time Bandwidth Monitoring"));
        
        // Create chart
        JFreeChart chart = ChartFactory.createTimeSeriesChart(
                "Bandwidth Usage (Bytes/sec)", "Time", "Bandwidth (B/s)", dataset,
                true, true, true);  // Enable tooltips
        
        // Customize the plot
        XYPlot plot = chart.getXYPlot();
        XYLineAndShapeRenderer renderer = new XYLineAndShapeRenderer(true, false);
        
        // Enable custom tooltips with formatted bandwidth
        renderer.setDefaultToolTipGenerator(new org.jfree.chart.labels.XYToolTipGenerator() {
            @Override
            public String generateToolTip(org.jfree.data.xy.XYDataset dataset, int series, int item) {
                String deviceName = (String) dataset.getSeriesKey(series);
                Number y = dataset.getY(series, item);
                Number x = dataset.getX(series, item);
                
                long bytes = y.longValue();
                String formattedBytes = formatBytes(bytes);
                
                java.text.SimpleDateFormat sdf = new java.text.SimpleDateFormat("HH:mm:ss");
                String time = sdf.format(new java.util.Date(x.longValue()));
                
                return String.format("<html><b>%s</b><br>Bandwidth: %s/s<br>Time: %s</html>", 
                    deviceName, formattedBytes, time);
            }
        });
        
        plot.setRenderer(renderer);
        
        ChartPanel chartPanel = new ChartPanel(chart);
        chartPanel.setPreferredSize(new Dimension(600, 300));
        chartPanel.setMouseWheelEnabled(true);  // Enable zoom with mouse wheel
        chartPanel.setDomainZoomable(true);     // Enable horizontal zoom
        chartPanel.setRangeZoomable(true);      // Enable vertical zoom
        
        // Create statistics panel
        JPanel statsPanel = createStatisticsPanel();
        
        // Create control panel
        JPanel controlPanel = createControlPanel();
        
        // Add components
        add(statsPanel, BorderLayout.NORTH);
        add(chartPanel, BorderLayout.CENTER);
        add(controlPanel, BorderLayout.SOUTH);
    }

    private JPanel createStatisticsPanel() {
        JPanel panel = new JPanel(new FlowLayout(FlowLayout.LEFT));
        panel.setBorder(BorderFactory.createTitledBorder("Bandwidth Statistics"));
        
        totalBandwidthLabel = new JLabel("Current: 0 B/s");
        peakBandwidthLabel = new JLabel("Peak: 0 B/s");
        alertStatusLabel = new JLabel("Status: Normal");
        
        totalBandwidthLabel.setFont(new Font(Font.SANS_SERIF, Font.BOLD, 12));
        peakBandwidthLabel.setFont(new Font(Font.SANS_SERIF, Font.BOLD, 12));
        alertStatusLabel.setFont(new Font(Font.SANS_SERIF, Font.BOLD, 12));
        
        panel.add(totalBandwidthLabel);
        panel.add(Box.createHorizontalStrut(20));
        panel.add(peakBandwidthLabel);
        panel.add(Box.createHorizontalStrut(20));
        panel.add(alertStatusLabel);
        
        return panel;
    }

    private JPanel createControlPanel() {
        JPanel panel = new JPanel(new FlowLayout(FlowLayout.LEFT));
        
        JLabel thresholdLabel = new JLabel("Bandwidth Threshold (MB/s):");
        JSpinner thresholdSpinner = new JSpinner(new SpinnerNumberModel(
            bandwidthThreshold / (1024.0 * 1024.0), 0.1, 1000.0, 0.1));
        thresholdSpinner.addChangeListener(e -> {
            bandwidthThreshold = (long) ((Double) thresholdSpinner.getValue() * 1024 * 1024);
        });
        
        JLabel packetThresholdLabel = new JLabel("Packet Rate Threshold (packets/s):");
        JSpinner packetThresholdSpinner = new JSpinner(new SpinnerNumberModel(
            packetRateThreshold, 10, 10000, 10));
        packetThresholdSpinner.addChangeListener(e -> {
            packetRateThreshold = (Integer) packetThresholdSpinner.getValue();
        });
        
        JButton resetButton = new JButton("Reset Statistics");
        resetButton.addActionListener(e -> resetStatistics());
        
        panel.add(thresholdLabel);
        panel.add(thresholdSpinner);
        panel.add(Box.createHorizontalStrut(10));
        panel.add(packetThresholdLabel);
        panel.add(packetThresholdSpinner);
        panel.add(Box.createHorizontalStrut(20));
        panel.add(resetButton);
        
        return panel;
    }

    public void addDevice(String deviceName) {
        if (!deviceSeries.containsKey(deviceName)) {
            TimeSeries series = new TimeSeries(deviceName);
            deviceSeries.put(deviceName, series);
            dataset.addSeries(series);
            
            // Assign unique color to device
            Color deviceColor;
            if (colorIndex < colorPalette.length) {
                deviceColor = colorPalette[colorIndex];
            } else {
                // Generate random distinct color if we run out of palette colors
                int hue = (colorIndex * 360 / 20) % 360;
                deviceColor = Color.getHSBColor(hue / 360f, 0.7f, 0.9f);
            }
            deviceColors.put(deviceName, deviceColor);
            colorIndex++;
            
            // Update renderer with device color
            XYPlot plot = ((ChartPanel) getComponent(1)).getChart().getXYPlot();
            XYLineAndShapeRenderer renderer = (XYLineAndShapeRenderer) plot.getRenderer();
            int seriesIndex = dataset.getSeriesCount() - 1;
            renderer.setSeriesPaint(seriesIndex, deviceColor);
            renderer.setSeriesStroke(seriesIndex, new java.awt.BasicStroke(2.0f));
            
            logger.info("Added device {} with color index {}", deviceName, colorIndex - 1);
        }
    }

    public void updateBandwidth(String deviceName, long bytesPerSecond, long packetRate) {
        SwingUtilities.invokeLater(() -> {
            // Add device if not exists
            addDevice(deviceName);
            
            // Update current values
            currentBandwidth.put(deviceName, bytesPerSecond);
            currentPacketRate.put(deviceName, packetRate);
            
            // Add data point to chart
            TimeSeries series = deviceSeries.get(deviceName);
            if (series != null) {
                series.addOrUpdate(new Millisecond(), bytesPerSecond);
            }
            
            // Update statistics
            updateStatistics();
            
            // Check for alerts
            checkBandwidthAlerts(deviceName, bytesPerSecond, packetRate);
        });
    }

    private void updateStatistics() {
        long totalBandwidth = currentBandwidth.values().stream().mapToLong(Long::longValue).sum();
        
        if (totalBandwidth > peakBandwidth) {
            peakBandwidth = totalBandwidth;
        }
        
        totalBandwidthLabel.setText("Current: " + formatBytes(totalBandwidth) + "/s");
        peakBandwidthLabel.setText("Peak: " + formatBytes(peakBandwidth) + "/s");
    }

    private void checkBandwidthAlerts(String deviceName, long bytesPerSecond, long packetRate) {
        boolean bandwidthAlert = bytesPerSecond > bandwidthThreshold;
        boolean packetRateAlert = packetRate > packetRateThreshold;
        
        if (bandwidthAlert || packetRateAlert) {
            alertStatusLabel.setText("Status: ALERT - High bandwidth detected on " + deviceName);
            alertStatusLabel.setForeground(Color.RED);
            
            // Show popup for critical bandwidth usage
            if (bytesPerSecond > bandwidthThreshold * 2) {
                SwingUtilities.invokeLater(() -> {
                    JOptionPane.showMessageDialog(this,
                        String.format("CRITICAL BANDWIDTH ALERT!\n\nDevice: %s\nBandwidth: %s/s\nThreshold: %s/s",
                            deviceName, formatBytes(bytesPerSecond), formatBytes(bandwidthThreshold)),
                        "Bandwidth Alert", JOptionPane.WARNING_MESSAGE);
                });
            }
        } else {
            alertStatusLabel.setText("Status: Normal");
            alertStatusLabel.setForeground(Color.BLACK);
        }
    }

    private String formatBytes(long bytes) {
        if (bytes >= 1024 * 1024 * 1024) {
            return String.format("%.2f GB", bytes / (1024.0 * 1024.0 * 1024.0));
        } else if (bytes >= 1024 * 1024) {
            return String.format("%.2f MB", bytes / (1024.0 * 1024.0));
        } else if (bytes >= 1024) {
            return String.format("%.2f KB", bytes / 1024.0);
        } else {
            return bytes + " B";
        }
    }

    private void resetStatistics() {
        peakBandwidth = 0;
        currentBandwidth.clear();
        currentPacketRate.clear();
        alertStatusLabel.setText("Status: Normal");
        alertStatusLabel.setForeground(Color.BLACK);
        updateStatistics();
    }

    public void removeDevice(String deviceName) {
        TimeSeries series = deviceSeries.remove(deviceName);
        if (series != null) {
            dataset.removeSeries(series);
        }
        deviceColors.remove(deviceName);
        currentBandwidth.remove(deviceName);
        currentPacketRate.remove(deviceName);
    }

    public void clearAllDevices() {
        deviceSeries.clear();
        deviceColors.clear();
        dataset.removeAllSeries();
        colorIndex = 0;
        resetStatistics();
    }

    public long getCurrentBandwidth(String deviceName) {
        return currentBandwidth.getOrDefault(deviceName, 0L);
    }

    public long getCurrentPacketRate(String deviceName) {
        return currentPacketRate.getOrDefault(deviceName, 0L);
    }

    public long getPeakBandwidth() {
        return peakBandwidth;
    }

    public void setBandwidthThreshold(long threshold) {
        this.bandwidthThreshold = threshold;
    }

    public void setPacketRateThreshold(long threshold) {
        this.packetRateThreshold = threshold;
    }
}
