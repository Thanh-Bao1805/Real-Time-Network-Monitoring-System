package net.monitor.ui;

import net.monitor.alert.AlertService;

import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.table.DefaultTableModel;
import java.awt.BorderLayout;
import java.time.format.DateTimeFormatter;
import java.time.ZoneId;
import java.time.Instant;

public class AlertsPanel extends JPanel implements AlertService.Observer {
	private final DefaultTableModel model;
	private final JTable table;
	private final DateTimeFormatter fmt = DateTimeFormatter.ofPattern("HH:mm:ss").withZone(ZoneId.systemDefault());

	public AlertsPanel(AlertService alertService) {
		super(new BorderLayout());
		this.model = new DefaultTableModel(new Object[]{"Time", "Type", "Message"}, 0);
		this.table = new JTable(model);
		add(new JScrollPane(table), BorderLayout.CENTER);
		alertService.addObserver(this);
	}

	@Override
	public void onAlert(String type, String message, Instant time) {
		String t = fmt.format(time);
		javax.swing.SwingUtilities.invokeLater(() -> model.addRow(new Object[]{t, type, message}));
	}
}
