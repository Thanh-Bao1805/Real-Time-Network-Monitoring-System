package net.monitor.ui;

import org.jfree.chart.ChartFactory;
import org.jfree.chart.ChartPanel;
import org.jfree.chart.JFreeChart;
import org.jfree.chart.plot.XYPlot;
import org.jfree.chart.renderer.xy.XYLineAndShapeRenderer;
import org.jfree.data.time.Millisecond;
import org.jfree.data.time.TimeSeries;
import org.jfree.data.time.TimeSeriesCollection;

import javax.swing.JPanel;
import java.awt.BorderLayout;
import java.awt.Color;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

public class ChartsPanel extends JPanel {
	private final TimeSeriesCollection dataset = new TimeSeriesCollection();
	private final Map<String, TimeSeries> deviceSeries = new ConcurrentHashMap<>();
	private final Map<String, Color> deviceColors = new ConcurrentHashMap<>();
	private final Color[] colorPalette = {
		Color.RED, Color.BLUE, Color.GREEN, Color.ORANGE, Color.MAGENTA,
		Color.CYAN, Color.PINK, Color.YELLOW, Color.GRAY, Color.DARK_GRAY
	};
	private int colorIndex = 0;

	public ChartsPanel() {
		super(new BorderLayout());
		
		JFreeChart chart = ChartFactory.createTimeSeriesChart(
				"Network Throughput by Device", "Time", "Bytes/s", dataset,
				true, true, true);  // Enable tooltips
		
		// Customize the plot
		XYPlot plot = chart.getXYPlot();
		XYLineAndShapeRenderer renderer = new XYLineAndShapeRenderer(true, false);
		
		// Enable tooltips with custom format
		renderer.setDefaultToolTipGenerator(
			new org.jfree.chart.labels.StandardXYToolTipGenerator(
				"{0}: {2} B/s at {1}",
				new java.text.SimpleDateFormat("HH:mm:ss"),
				new java.text.DecimalFormat("#,##0.00")
			)
		);
		
		plot.setRenderer(renderer);
		
		ChartPanel chartPanel = new ChartPanel(chart);
		chartPanel.setMouseWheelEnabled(true);  // Enable zoom with mouse wheel
		chartPanel.setDomainZoomable(true);     // Enable horizontal zoom
		chartPanel.setRangeZoomable(true);      // Enable vertical zoom
		
		add(chartPanel, BorderLayout.CENTER);
	}

	public synchronized void addDevice(String deviceName) {
		if (!deviceSeries.containsKey(deviceName)) {
			javax.swing.SwingUtilities.invokeLater(() -> {
				if (!deviceSeries.containsKey(deviceName)) {  // Double-check
					TimeSeries series = new TimeSeries(deviceName);
					deviceSeries.put(deviceName, series);
					dataset.addSeries(series);
					
					// Assign color to device
					Color deviceColor = colorPalette[colorIndex % colorPalette.length];
					deviceColors.put(deviceName, deviceColor);
					colorIndex++;
					
					// Update renderer with device color
					XYPlot plot = ((ChartPanel) getComponent(0)).getChart().getXYPlot();
					XYLineAndShapeRenderer renderer = (XYLineAndShapeRenderer) plot.getRenderer();
					int seriesIndex = dataset.getSeriesCount() - 1;
					renderer.setSeriesPaint(seriesIndex, deviceColor);
					renderer.setSeriesStroke(seriesIndex, new java.awt.BasicStroke(2.0f));
					
					System.out.println("ChartsPanel: Added device " + deviceName + " with color index " + (colorIndex - 1));
				}
			});
		}
	}

	public void addBandwidthSample(String deviceName, long bytesPerSecond) {
		// Ensure device exists first
		if (!deviceSeries.containsKey(deviceName)) {
			addDevice(deviceName);
		}
		
		TimeSeries series = deviceSeries.get(deviceName);
		if (series != null) {
			try {
				series.addOrUpdate(new Millisecond(), bytesPerSecond);
			} catch (Exception e) {
				System.err.println("Error adding bandwidth sample for " + deviceName + ": " + e.getMessage());
			}
		}
	}

	public void removeDevice(String deviceName) {
		TimeSeries series = deviceSeries.remove(deviceName);
		if (series != null) {
			dataset.removeSeries(series);
		}
		deviceColors.remove(deviceName);
	}

	public void clearAllDevices() {
		deviceSeries.clear();
		deviceColors.clear();
		dataset.removeAllSeries();
		colorIndex = 0;
	}
}
