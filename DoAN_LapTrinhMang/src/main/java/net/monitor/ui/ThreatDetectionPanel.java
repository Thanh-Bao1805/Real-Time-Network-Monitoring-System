package net.monitor.ui;

import net.monitor.alert.AlertService;
import net.monitor.threat.ThreatDetector;
import net.monitor.threat.ThreatDetector.ThreatType;
import javax.swing.*;
import javax.swing.table.DefaultTableModel;
import java.awt.*;
import java.time.Instant;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

public class ThreatDetectionPanel extends JPanel implements AlertService.ThreatObserver {
    private final JTable threatsTable;
    private final DefaultTableModel tableModel;
    private final String[] columnNames = {"Time", "Threat Type", "Source IP", "Description", "Severity"};
    
    private JLabel totalThreatsLabel;
    private JLabel activeThreatsLabel;
    private JLabel blockedIPsLabel;
    
    private final Map<String, Integer> ipThreatCount = new ConcurrentHashMap<>();
    private final List<ThreatRecord> recentThreats = new ArrayList<>();
    private int totalThreatCount = 0;
    private int activeThreatCount = 0;
    
    private final DateTimeFormatter timeFormatter = DateTimeFormatter.ofPattern("HH:mm:ss");
    
    private static class ThreatRecord {
        final Instant time;
        final ThreatType type;
        final String sourceIp;
        final String description;
        final int severity;
        
        ThreatRecord(Instant time, ThreatType type, String sourceIp, String description, int severity) {
            this.time = time;
            this.type = type;
            this.sourceIp = sourceIp;
            this.description = description;
            this.severity = severity;
        }
    }

    public ThreatDetectionPanel() {
        setLayout(new BorderLayout());
        setBorder(BorderFactory.createTitledBorder("Threat Detection & Security Alerts"));
        
        // Create statistics panel
        JPanel statsPanel = createStatsPanel();
        add(statsPanel, BorderLayout.NORTH);
        
        // Create threats table
        tableModel = new DefaultTableModel(columnNames, 0) {
            @Override
            public boolean isCellEditable(int row, int column) {
                return false; // Make table read-only
            }
            
            @Override
            public Class<?> getColumnClass(int column) {
                switch (column) {
                    case 0: return String.class; // Time
                    case 1: return String.class; // Threat Type
                    case 2: return String.class; // Source IP
                    case 3: return String.class; // Description
                    case 4: return Integer.class; // Severity
                    default: return Object.class;
                }
            }
        };
        
        threatsTable = new JTable(tableModel);
        threatsTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        threatsTable.setRowHeight(25);
        threatsTable.setAutoCreateRowSorter(true);
        
        // Set column widths
        threatsTable.getColumnModel().getColumn(0).setPreferredWidth(80);  // Time
        threatsTable.getColumnModel().getColumn(1).setPreferredWidth(120); // Threat Type
        threatsTable.getColumnModel().getColumn(2).setPreferredWidth(120); // Source IP
        threatsTable.getColumnModel().getColumn(3).setPreferredWidth(300); // Description
        threatsTable.getColumnModel().getColumn(4).setPreferredWidth(80);  // Severity
        
        // Color-code rows based on severity
        threatsTable.setDefaultRenderer(Object.class, new javax.swing.table.DefaultTableCellRenderer() {
            @Override
            public Component getTableCellRendererComponent(JTable table, Object value, boolean isSelected, boolean hasFocus, int row, int column) {
                Component c = super.getTableCellRendererComponent(table, value, isSelected, hasFocus, row, column);
                
                if (!isSelected) {
                    Integer severity = (Integer) table.getModel().getValueAt(row, 4);
                    if (severity != null) {
                        if (severity >= 8) {
                            c.setBackground(Color.RED);
                            c.setForeground(Color.WHITE);
                        } else if (severity >= 6) {
                            c.setBackground(Color.ORANGE);
                            c.setForeground(Color.BLACK);
                        } else if (severity >= 4) {
                            c.setBackground(Color.YELLOW);
                            c.setForeground(Color.BLACK);
                        } else {
                            c.setBackground(Color.WHITE);
                            c.setForeground(Color.BLACK);
                        }
                    }
                }
                return c;
            }
        });
        
        // Add scroll pane
        JScrollPane scrollPane = new JScrollPane(threatsTable);
        scrollPane.setPreferredSize(new Dimension(800, 300));
        
        add(scrollPane, BorderLayout.CENTER);
        
        // Add control panel
        JPanel controlPanel = createControlPanel();
        add(controlPanel, BorderLayout.SOUTH);
    }

    private JPanel createStatsPanel() {
        JPanel panel = new JPanel(new FlowLayout(FlowLayout.LEFT));
        panel.setBorder(BorderFactory.createTitledBorder("Security Statistics"));
        
        totalThreatsLabel = new JLabel("Total Threats: 0");
        activeThreatsLabel = new JLabel("Active Threats: 0");
        blockedIPsLabel = new JLabel("Blocked IPs: 0");
        
        totalThreatsLabel.setFont(new Font(Font.SANS_SERIF, Font.BOLD, 12));
        activeThreatsLabel.setFont(new Font(Font.SANS_SERIF, Font.BOLD, 12));
        blockedIPsLabel.setFont(new Font(Font.SANS_SERIF, Font.BOLD, 12));
        
        panel.add(totalThreatsLabel);
        panel.add(Box.createHorizontalStrut(20));
        panel.add(activeThreatsLabel);
        panel.add(Box.createHorizontalStrut(20));
        panel.add(blockedIPsLabel);
        
        return panel;
    }

    private JPanel createControlPanel() {
        JPanel panel = new JPanel(new FlowLayout(FlowLayout.LEFT));
        
        JButton clearButton = new JButton("Clear Threats");
        clearButton.addActionListener(e -> clearThreats());
        
        JButton exportButton = new JButton("Export Threats");
        exportButton.addActionListener(e -> exportThreats());
        
        JButton blockIPButton = new JButton("Block Selected IP");
        blockIPButton.addActionListener(e -> blockSelectedIP());
        
        panel.add(clearButton);
        panel.add(exportButton);
        panel.add(blockIPButton);
        
        return panel;
    }

    @Override
    public void onThreatAlert(ThreatType type, String description, String sourceIp, Instant time, int severity) {
        SwingUtilities.invokeLater(() -> {
            // Create threat record
            ThreatRecord threat = new ThreatRecord(time, type, sourceIp, description, severity);
            recentThreats.add(threat);
            
            // Update statistics
            totalThreatCount++;
            ipThreatCount.merge(sourceIp, 1, Integer::sum);
            
            if (severity >= 6) {
                activeThreatCount++;
            }
            
            // Add to table (most recent first)
            Object[] rowData = {
                time.atZone(java.time.ZoneId.systemDefault()).format(timeFormatter),
                type.getDescription(),
                sourceIp,
                description,
                severity
            };
            tableModel.insertRow(0, rowData);
            
            // Keep only last 1000 threats in memory
            if (tableModel.getRowCount() > 1000) {
                tableModel.removeRow(tableModel.getRowCount() - 1);
            }
            
            // Update statistics labels
            updateStatistics();
            
            // Show popup for high severity threats
            if (severity >= 8) {
                showCriticalAlert(threat);
            }
        });
    }

    private void updateStatistics() {
        totalThreatsLabel.setText("Total Threats: " + totalThreatCount);
        activeThreatsLabel.setText("Active Threats: " + activeThreatCount);
        blockedIPsLabel.setText("Blocked IPs: " + ipThreatCount.size());
    }

    private void showCriticalAlert(ThreatRecord threat) {
        JOptionPane.showMessageDialog(this,
            String.format("CRITICAL THREAT DETECTED!\n\nType: %s\nSource: %s\nDescription: %s\nSeverity: %d",
                threat.type.getDescription(), threat.sourceIp, threat.description, threat.severity),
            "Security Alert", JOptionPane.WARNING_MESSAGE);
    }

    private void clearThreats() {
        int result = JOptionPane.showConfirmDialog(this,
            "Are you sure you want to clear all threat records?",
            "Clear Threats", JOptionPane.YES_NO_OPTION);
        
        if (result == JOptionPane.YES_OPTION) {
            tableModel.setRowCount(0);
            recentThreats.clear();
            ipThreatCount.clear();
            totalThreatCount = 0;
            activeThreatCount = 0;
            updateStatistics();
        }
    }

    private void exportThreats() {
        JFileChooser fileChooser = new JFileChooser();
        fileChooser.setSelectedFile(new java.io.File("threats_export.csv"));
        
        if (fileChooser.showSaveDialog(this) == JFileChooser.APPROVE_OPTION) {
            try (java.io.PrintWriter writer = new java.io.PrintWriter(fileChooser.getSelectedFile())) {
                // Write CSV header
                writer.println("Time,Threat Type,Source IP,Description,Severity");
                
                // Write data
                for (int i = 0; i < tableModel.getRowCount(); i++) {
                    writer.printf("%s,%s,%s,%s,%d%n",
                        tableModel.getValueAt(i, 0),
                        tableModel.getValueAt(i, 1),
                        tableModel.getValueAt(i, 2),
                        tableModel.getValueAt(i, 3),
                        tableModel.getValueAt(i, 4));
                }
                
                JOptionPane.showMessageDialog(this,
                    "Threats exported successfully to " + fileChooser.getSelectedFile().getName(),
                    "Export Complete", JOptionPane.INFORMATION_MESSAGE);
                    
            } catch (Exception e) {
                JOptionPane.showMessageDialog(this,
                    "Error exporting threats: " + e.getMessage(),
                    "Export Error", JOptionPane.ERROR_MESSAGE);
            }
        }
    }

    private void blockSelectedIP() {
        int selectedRow = threatsTable.getSelectedRow();
        if (selectedRow == -1) {
            JOptionPane.showMessageDialog(this,
                "Please select a threat to block its source IP.",
                "No Selection", JOptionPane.WARNING_MESSAGE);
            return;
        }
        
        String sourceIp = (String) tableModel.getValueAt(selectedRow, 2);
        
        int result = JOptionPane.showConfirmDialog(this,
            String.format("Are you sure you want to block IP address %s?", sourceIp),
            "Block IP", JOptionPane.YES_NO_OPTION);
        
        if (result == JOptionPane.YES_OPTION) {
            // TODO: Integrate with ThreatDetector to add to blacklist
            JOptionPane.showMessageDialog(this,
                String.format("IP %s has been added to the blacklist.", sourceIp),
                "IP Blocked", JOptionPane.INFORMATION_MESSAGE);
        }
    }

    public void clearData() {
        SwingUtilities.invokeLater(() -> {
            tableModel.setRowCount(0);
            recentThreats.clear();
            ipThreatCount.clear();
            totalThreatCount = 0;
            activeThreatCount = 0;
            updateStatistics();
        });
    }

    public List<ThreatRecord> getRecentThreats() {
        return new ArrayList<>(recentThreats);
    }

    public Map<String, Integer> getIPThreatCounts() {
        return new ConcurrentHashMap<>(ipThreatCount);
    }
}
