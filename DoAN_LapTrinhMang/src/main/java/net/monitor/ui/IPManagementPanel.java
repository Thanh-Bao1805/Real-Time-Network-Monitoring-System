package net.monitor.ui;

import net.monitor.threat.ThreatDetector;
import javax.swing.*;
import javax.swing.table.DefaultTableModel;
import java.awt.*;
import java.awt.event.ActionEvent;
import java.awt.event.ActionListener;
import java.util.Set;

public class IPManagementPanel extends JPanel {
    private final ThreatDetector threatDetector;
    
    private JTable blacklistTable;
    private JTable whitelistTable;
    private DefaultTableModel blacklistModel;
    private DefaultTableModel whitelistModel;
    
    private JTextField ipInputField;
    private JButton addToBlacklistButton;
    private JButton addToWhitelistButton;
    private JButton removeFromBlacklistButton;
    private JButton removeFromWhitelistButton;

    public IPManagementPanel(ThreatDetector threatDetector) {
        this.threatDetector = threatDetector;
        
        setLayout(new BorderLayout());
        setBorder(BorderFactory.createTitledBorder("IP Address Management"));
        
        // Create main content panel
        JPanel contentPanel = new JPanel(new BorderLayout());
        
        // Create IP input panel
        JPanel inputPanel = createInputPanel();
        contentPanel.add(inputPanel, BorderLayout.NORTH);
        
        // Create tables panel
        JPanel tablesPanel = createTablesPanel();
        contentPanel.add(tablesPanel, BorderLayout.CENTER);
        
        add(contentPanel, BorderLayout.CENTER);
        
        // Refresh tables
        refreshTables();
    }

    private JPanel createInputPanel() {
        JPanel panel = new JPanel(new FlowLayout(FlowLayout.LEFT));
        panel.setBorder(BorderFactory.createTitledBorder("Add/Remove IP Addresses"));
        
        panel.add(new JLabel("IP Address:"));
        ipInputField = new JTextField(15);
        panel.add(ipInputField);
        
        addToBlacklistButton = new JButton("Add to Blacklist");
        addToBlacklistButton.addActionListener(e -> addToBlacklist());
        panel.add(addToBlacklistButton);
        
        addToWhitelistButton = new JButton("Add to Whitelist");
        addToWhitelistButton.addActionListener(e -> addToWhitelist());
        panel.add(addToWhitelistButton);
        
        panel.add(Box.createHorizontalStrut(20));
        
        removeFromBlacklistButton = new JButton("Remove from Blacklist");
        removeFromBlacklistButton.addActionListener(e -> removeFromBlacklist());
        panel.add(removeFromBlacklistButton);
        
        removeFromWhitelistButton = new JButton("Remove from Whitelist");
        removeFromWhitelistButton.addActionListener(e -> removeFromWhitelist());
        panel.add(removeFromWhitelistButton);
        
        // Add Enter key listener to input field
        ipInputField.addActionListener(e -> addToBlacklist());
        
        return panel;
    }

    private JPanel createTablesPanel() {
        JPanel panel = new JPanel(new GridLayout(1, 2, 10, 0));
        
        // Blacklist table
        blacklistModel = new DefaultTableModel(new String[]{"IP Address", "Added"}, 0) {
            @Override
            public boolean isCellEditable(int row, int column) {
                return false;
            }
        };
        blacklistTable = new JTable(blacklistModel);
        blacklistTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        blacklistTable.setRowHeight(25);
        
        JScrollPane blacklistScroll = new JScrollPane(blacklistTable);
        blacklistScroll.setBorder(BorderFactory.createTitledBorder("Blacklisted IPs"));
        blacklistScroll.setPreferredSize(new Dimension(300, 200));
        
        // Whitelist table
        whitelistModel = new DefaultTableModel(new String[]{"IP Address", "Added"}, 0) {
            @Override
            public boolean isCellEditable(int row, int column) {
                return false;
            }
        };
        whitelistTable = new JTable(whitelistModel);
        whitelistTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        whitelistTable.setRowHeight(25);
        
        JScrollPane whitelistScroll = new JScrollPane(whitelistTable);
        whitelistScroll.setBorder(BorderFactory.createTitledBorder("Whitelisted IPs"));
        whitelistScroll.setPreferredSize(new Dimension(300, 200));
        
        panel.add(blacklistScroll);
        panel.add(whitelistScroll);
        
        return panel;
    }

    private void addToBlacklist() {
        String ip = ipInputField.getText().trim();
        if (validateIP(ip)) {
            try {
                threatDetector.addToBlacklist(ip);
                SwingUtilities.invokeLater(() -> {
                    refreshTables();
                    ipInputField.setText("");
                    JOptionPane.showMessageDialog(this, "IP " + ip + " added to blacklist.", 
                        "Success", JOptionPane.INFORMATION_MESSAGE);
                });
            } catch (Exception e) {
                JOptionPane.showMessageDialog(this, "Error: " + e.getMessage(), 
                    "Error", JOptionPane.ERROR_MESSAGE);
            }
        }
    }

    private void addToWhitelist() {
        String ip = ipInputField.getText().trim();
        if (validateIP(ip)) {
            try {
                threatDetector.addToWhitelist(ip);
                SwingUtilities.invokeLater(() -> {
                    refreshTables();
                    ipInputField.setText("");
                    JOptionPane.showMessageDialog(this, "IP " + ip + " added to whitelist.", 
                        "Success", JOptionPane.INFORMATION_MESSAGE);
                });
            } catch (Exception e) {
                JOptionPane.showMessageDialog(this, "Error: " + e.getMessage(), 
                    "Error", JOptionPane.ERROR_MESSAGE);
            }
        }
    }

    private void removeFromBlacklist() {
        int selectedRow = blacklistTable.getSelectedRow();
        if (selectedRow == -1) {
            JOptionPane.showMessageDialog(this, "Please select an IP to remove from blacklist.", 
                "No Selection", JOptionPane.WARNING_MESSAGE);
            return;
        }
        
        String ip = (String) blacklistModel.getValueAt(selectedRow, 0);
        try {
            threatDetector.removeFromBlacklist(ip);
            SwingUtilities.invokeLater(() -> {
                refreshTables();
                JOptionPane.showMessageDialog(this, "IP " + ip + " removed from blacklist.", 
                    "Success", JOptionPane.INFORMATION_MESSAGE);
            });
        } catch (Exception e) {
            JOptionPane.showMessageDialog(this, "Error: " + e.getMessage(), 
                "Error", JOptionPane.ERROR_MESSAGE);
        }
    }

    private void removeFromWhitelist() {
        int selectedRow = whitelistTable.getSelectedRow();
        if (selectedRow == -1) {
            JOptionPane.showMessageDialog(this, "Please select an IP to remove from whitelist.", 
                "No Selection", JOptionPane.WARNING_MESSAGE);
            return;
        }
        
        String ip = (String) whitelistModel.getValueAt(selectedRow, 0);
        try {
            threatDetector.removeFromWhitelist(ip);
            SwingUtilities.invokeLater(() -> {
                refreshTables();
                JOptionPane.showMessageDialog(this, "IP " + ip + " removed from whitelist.", 
                    "Success", JOptionPane.INFORMATION_MESSAGE);
            });
        } catch (Exception e) {
            JOptionPane.showMessageDialog(this, "Error: " + e.getMessage(), 
                "Error", JOptionPane.ERROR_MESSAGE);
        }
    }

    private boolean validateIP(String ip) {
        if (ip.isEmpty()) {
            JOptionPane.showMessageDialog(this, "Please enter an IP address.", 
                "Invalid Input", JOptionPane.ERROR_MESSAGE);
            return false;
        }
        
        // Basic IP validation
        String[] parts = ip.split("\\.");
        if (parts.length != 4) {
            JOptionPane.showMessageDialog(this, "Invalid IP address format.", 
                "Invalid Input", JOptionPane.ERROR_MESSAGE);
            return false;
        }
        
        try {
            for (String part : parts) {
                int num = Integer.parseInt(part);
                if (num < 0 || num > 255) {
                    JOptionPane.showMessageDialog(this, "Invalid IP address range.", 
                        "Invalid Input", JOptionPane.ERROR_MESSAGE);
                    return false;
                }
            }
        } catch (NumberFormatException e) {
            JOptionPane.showMessageDialog(this, "Invalid IP address format.", 
                "Invalid Input", JOptionPane.ERROR_MESSAGE);
            return false;
        }
        
        return true;
    }

    public void refreshTables() {
        // Clear tables
        blacklistModel.setRowCount(0);
        whitelistModel.setRowCount(0);
        
        // Populate blacklist
        Set<String> blacklistedIPs = threatDetector.getBlacklistedIPs();
        if (blacklistedIPs != null) {
            for (String ip : blacklistedIPs) {
                blacklistModel.addRow(new Object[]{ip, java.time.LocalDateTime.now().toString()});
            }
        }
        
        // Populate whitelist
        Set<String> whitelistedIPs = threatDetector.getWhitelistedIPs();
        if (whitelistedIPs != null) {
            for (String ip : whitelistedIPs) {
                whitelistModel.addRow(new Object[]{ip, java.time.LocalDateTime.now().toString()});
            }
        }
    }

    public void clearData() {
        SwingUtilities.invokeLater(() -> {
            blacklistModel.setRowCount(0);
            whitelistModel.setRowCount(0);
            ipInputField.setText("");
        });
    }
}
