package net.monitor.ui;

import javax.swing.*;
import javax.swing.table.DefaultTableModel;
import java.awt.*;
import java.util.Map;

public class PacketTypesPanel extends JPanel {
    private final JTable packetTypesTable;
    private final DefaultTableModel tableModel;
    private final String[] columnNames = {"Device", "TCP", "UDP", "ICMP", "Other", "Total"};

    public PacketTypesPanel() {
        setLayout(new BorderLayout());
        setBorder(BorderFactory.createTitledBorder("Packet Types by Device"));
        
        // Create table model
        tableModel = new DefaultTableModel(columnNames, 0) {
            @Override
            public boolean isCellEditable(int row, int column) {
                return false; // Make table read-only
            }
        };
        
        packetTypesTable = new JTable(tableModel);
        packetTypesTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        packetTypesTable.setRowHeight(25);
        
        // Set column widths
        packetTypesTable.getColumnModel().getColumn(0).setPreferredWidth(200); // Device
        packetTypesTable.getColumnModel().getColumn(1).setPreferredWidth(80);  // TCP
        packetTypesTable.getColumnModel().getColumn(2).setPreferredWidth(80);  // UDP
        packetTypesTable.getColumnModel().getColumn(3).setPreferredWidth(80);  // ICMP
        packetTypesTable.getColumnModel().getColumn(4).setPreferredWidth(80);  // Other
        packetTypesTable.getColumnModel().getColumn(5).setPreferredWidth(100); // Total
        
        // Add scroll pane
        JScrollPane scrollPane = new JScrollPane(packetTypesTable);
        scrollPane.setPreferredSize(new Dimension(600, 200));
        
        add(scrollPane, BorderLayout.CENTER);
        
        // Add refresh button
        JButton refreshButton = new JButton("Refresh");
        refreshButton.addActionListener(e -> refreshData());
        add(refreshButton, BorderLayout.SOUTH);
    }

    public void updatePacketTypes(Map<String, Long> tcpPackets, 
                                  Map<String, Long> udpPackets,
                                  Map<String, Long> icmpPackets,
                                  Map<String, Long> otherPackets) {
        
        // Clear existing data
        tableModel.setRowCount(0);
        
        // Get all device names
        java.util.Set<String> allDevices = new java.util.HashSet<>();
        allDevices.addAll(tcpPackets.keySet());
        allDevices.addAll(udpPackets.keySet());
        allDevices.addAll(icmpPackets.keySet());
        allDevices.addAll(otherPackets.keySet());
        
        // Add data for each device
        for (String device : allDevices) {
            long tcp = tcpPackets.getOrDefault(device, 0L);
            long udp = udpPackets.getOrDefault(device, 0L);
            long icmp = icmpPackets.getOrDefault(device, 0L);
            long other = otherPackets.getOrDefault(device, 0L);
            long total = tcp + udp + icmp + other;
            
            Object[] rowData = {
                device,
                formatNumber(tcp),
                formatNumber(udp),
                formatNumber(icmp),
                formatNumber(other),
                formatNumber(total)
            };
            tableModel.addRow(rowData);
        }
        
        // Sort by total packets (descending)
        tableModel.getDataVector().sort((a, b) -> {
            Long totalA = Long.parseLong(((String) b.get(5)).replace(",", ""));
            Long totalB = Long.parseLong(((String) a.get(5)).replace(",", ""));
            return totalA.compareTo(totalB);
        });
        tableModel.fireTableDataChanged();
    }

    private String formatNumber(long number) {
        if (number >= 1000000) {
            return String.format("%.1fM", number / 1000000.0);
        } else if (number >= 1000) {
            return String.format("%.1fK", number / 1000.0);
        } else {
            return String.valueOf(number);
        }
    }

    private void refreshData() {
        // This method can be called to refresh the display
        // The actual data update should come from the main application
        tableModel.fireTableDataChanged();
    }

    public void clearData() {
        tableModel.setRowCount(0);
    }
}

