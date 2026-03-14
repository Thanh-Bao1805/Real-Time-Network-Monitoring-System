-- Network Monitor Database Schema
-- Run this script in your SQL Server database

-- Create database if it doesn't exist
IF NOT EXISTS (SELECT * FROM sys.databases WHERE name = 'network_monitor')
BEGIN
    CREATE DATABASE network_monitor;
END
GO

USE network_monitor;
GO

-- Create alerts table
IF NOT EXISTS (SELECT * FROM sys.tables WHERE name = 'alerts')
BEGIN
    CREATE TABLE alerts (
        id BIGINT IDENTITY(1,1) PRIMARY KEY,
        [timestamp] DATETIME2 NOT NULL,
        alert_type NVARCHAR(50) NOT NULL,
        description NVARCHAR(MAX),
        src_ip NVARCHAR(45)
    );
END
GO

-- Create packets table
IF NOT EXISTS (SELECT * FROM sys.tables WHERE name = 'packets')
BEGIN
    CREATE TABLE packets (
        id BIGINT IDENTITY(1,1) PRIMARY KEY,
        [timestamp] DATETIME2 NOT NULL,
        src_ip NVARCHAR(45) NOT NULL,
        dst_ip NVARCHAR(45) NOT NULL,
        protocol NVARCHAR(10) NOT NULL,
        size INT NOT NULL
    );
END
GO

-- Create stats table
IF NOT EXISTS (SELECT * FROM sys.tables WHERE name = 'stats')
BEGIN
    CREATE TABLE stats (
        id BIGINT IDENTITY(1,1) PRIMARY KEY,
        [timestamp] DATETIME2 NOT NULL,
        total_packets INT NOT NULL,
        tcp_packets INT NOT NULL,
        udp_packets INT NOT NULL,
        icmp_packets INT NOT NULL,
        bandwidth BIGINT NOT NULL
    );
END
GO

-- Create packet_type_stats table (NEW)
IF NOT EXISTS (SELECT * FROM sys.tables WHERE name = 'packet_type_stats')
BEGIN
    CREATE TABLE packet_type_stats (
        id BIGINT IDENTITY(1,1) PRIMARY KEY,
        [timestamp] DATETIME2 NOT NULL,
        device_name NVARCHAR(100) NOT NULL,
        tcp_packets BIGINT NOT NULL DEFAULT 0,
        udp_packets BIGINT NOT NULL DEFAULT 0,
        icmp_packets BIGINT NOT NULL DEFAULT 0,
        other_packets BIGINT NOT NULL DEFAULT 0
    );
END
GO

-- Create indexes for better performance
CREATE INDEX IX_alerts_timestamp ON alerts([timestamp]);
CREATE INDEX IX_alerts_type ON alerts(alert_type);
CREATE INDEX IX_packets_timestamp ON packets([timestamp]);
CREATE INDEX IX_packets_src_ip ON packets(src_ip);
CREATE INDEX IX_stats_timestamp ON stats([timestamp]);
CREATE INDEX IX_packet_type_stats_timestamp ON packet_type_stats([timestamp]);
CREATE INDEX IX_packet_type_stats_device ON packet_type_stats(device_name);

-- Insert sample data (optional)
-- INSERT INTO alerts ([timestamp], alert_type, description, src_ip) 
-- VALUES (GETDATE(), 'HighPacketRate', 'Sample alert', '192.168.1.1');
GO

PRINT 'Database schema created successfully!';
PRINT 'Tables created: alerts, packets, stats, packet_type_stats';
PRINT 'Indexes created for optimal performance';

