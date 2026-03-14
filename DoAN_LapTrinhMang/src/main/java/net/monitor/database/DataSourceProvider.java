package net.monitor.database;

import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;
import net.monitor.config.Config;
import net.monitor.config.ConfigService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.sql.DataSource;

public class DataSourceProvider {
    private static final Logger logger = LoggerFactory.getLogger(DataSourceProvider.class);
    private static HikariDataSource ds;
    private static boolean databaseEnabled = false;

    public static DataSource getDataSource() {
        if (ds == null) {
            Config cfg = new ConfigService().get();
            if (!cfg.dbEnabled) {
                logger.info("Database logging is disabled in configuration");
                return null;
            }
            
            try {
                databaseEnabled = true;
                HikariConfig hc = new HikariConfig();
                hc.setJdbcUrl(cfg.dbUrl);
                hc.setUsername(cfg.dbUser);
                hc.setPassword(cfg.dbPassword);
                hc.setMaximumPoolSize(10);
                hc.setMinimumIdle(2);
                hc.setAutoCommit(true);
                hc.setConnectionTimeout(5000); // 5 second timeout
                hc.setInitializationFailTimeout(1000); // Fail fast
                ds = new HikariDataSource(hc);
                
                // Test connection
                try (var conn = ds.getConnection()) {
                    logger.info("Database connection established successfully");
                }
                
                // add shutdown hook if desired
                Runtime.getRuntime().addShutdownHook(new Thread(() -> {
                    if (ds != null) {
                        ds.close();
                        logger.info("Database connection pool closed");
                    }
                }));
            } catch (Exception e) {
                logger.warn("Failed to initialize database connection: " + e.getMessage());
                logger.warn("Application will continue without database logging");
                ds = null;
                databaseEnabled = false;
            }
        }
        return ds;
    }

    public static boolean isDatabaseEnabled() {
        return databaseEnabled && ds != null;
    }

    public static void setDatabaseEnabled(boolean enabled) {
        databaseEnabled = enabled;
    }
}