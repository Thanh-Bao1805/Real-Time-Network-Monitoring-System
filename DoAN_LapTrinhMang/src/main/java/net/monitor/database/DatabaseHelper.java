package net.monitor.database;

import javax.sql.DataSource;
import java.sql.*;
import net.monitor.config.Config;
import net.monitor.config.ConfigService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public class DatabaseHelper implements AutoCloseable {
    private static final Logger logger = LoggerFactory.getLogger(DatabaseHelper.class);

    private final DataSource ds;

    public DatabaseHelper() {
        // Use DataSourceProvider (Hikari) to get pooled connections
        this.ds = DataSourceProvider.getDataSource();
    }

    public void insertPacket(Timestamp timestamp, String srcIp, String dstIp, String protocol, int size) {
        if (ds == null || !DataSourceProvider.isDatabaseEnabled()) {
            logger.debug("Database not available, skipping packet insert");
            return;
        }
        String sql = "INSERT INTO packets ([timestamp], src_ip, dst_ip, protocol, size) VALUES (?, ?, ?, ?, ?)";
        try (Connection conn = ds.getConnection(); PreparedStatement stmt = conn.prepareStatement(sql)) {
            stmt.setTimestamp(1, timestamp);
            stmt.setString(2, srcIp);
            stmt.setString(3, dstIp);
            stmt.setString(4, protocol);
            stmt.setInt(5, size);
            stmt.executeUpdate();
        } catch (SQLException e) {
            logger.error("Failed to insert packet: " + e.getMessage(), e);
        }
    }

    public void insertAlert(Timestamp timestamp, String alertType, String description, String srcIp) {
        if (ds == null || !DataSourceProvider.isDatabaseEnabled()) {
            logger.debug("Database not available, skipping alert insert");
            return;
        }
        String sql = "INSERT INTO alerts ([timestamp], alert_type, description, src_ip) VALUES (?, ?, ?, ?)";
        try (Connection conn = ds.getConnection(); PreparedStatement stmt = conn.prepareStatement(sql)) {
            stmt.setTimestamp(1, timestamp);
            stmt.setString(2, alertType);
            stmt.setString(3, description);
            stmt.setString(4, srcIp);
            stmt.executeUpdate();
        } catch (SQLException e) {
            logger.error("Failed to insert alert: " + e.getMessage(), e);
        }
    }

    public void insertStats(Timestamp timestamp, int total, int tcp, int udp, int icmp, long bandwidth) {
        if (ds == null || !DataSourceProvider.isDatabaseEnabled()) {
            logger.debug("Database not available, skipping stats insert");
            return;
        }
        String sql = "INSERT INTO stats ([timestamp], total_packets, tcp_packets, udp_packets, icmp_packets, bandwidth) VALUES (?, ?, ?, ?, ?, ?)";
        try (Connection conn = ds.getConnection(); PreparedStatement stmt = conn.prepareStatement(sql)) {
            stmt.setTimestamp(1, timestamp);
            stmt.setInt(2, total);
            stmt.setInt(3, tcp);
            stmt.setInt(4, udp);
            stmt.setInt(5, icmp);
            stmt.setLong(6, bandwidth);
            stmt.executeUpdate();
        } catch (SQLException e) {
            logger.error("Failed to insert stats: " + e.getMessage(), e);
        }
    }

    public void insertPacketTypeStats(Timestamp timestamp, String deviceName, long tcp, long udp, long icmp, long other) {
        if (ds == null || !DataSourceProvider.isDatabaseEnabled()) {
            logger.debug("Database not available, skipping packet type stats insert");
            return;
        }
        String sql = "INSERT INTO packet_type_stats ([timestamp], device_name, tcp_packets, udp_packets, icmp_packets, other_packets) VALUES (?, ?, ?, ?, ?, ?)";
        try (Connection conn = ds.getConnection(); PreparedStatement stmt = conn.prepareStatement(sql)) {
            stmt.setTimestamp(1, timestamp);
            stmt.setString(2, deviceName);
            stmt.setLong(3, tcp);
            stmt.setLong(4, udp);
            stmt.setLong(5, icmp);
            stmt.setLong(6, other);
            stmt.executeUpdate();
        } catch (SQLException e) {
            logger.error("Failed to insert packet type stats: " + e.getMessage(), e);
        }
    }

    @Override
    public void close() {
        // Nothing to close here, connections are taken from pool per-operation
    }
}