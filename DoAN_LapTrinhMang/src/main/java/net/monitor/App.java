package net.monitor;

import net.monitor.ui.DashboardFrame;

import javax.swing.SwingUtilities;

public class App {
	public static void main(String[] args) {
		SwingUtilities.invokeLater(() -> {
			DashboardFrame frame = new DashboardFrame();
			frame.setVisible(true);
		});
	}
}
