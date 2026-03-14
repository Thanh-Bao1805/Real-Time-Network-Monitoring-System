package net.monitor.config;

import java.io.FileInputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Properties;

public class ConfigService {
	private final Config config = new Config();

	public ConfigService() {
		load(Paths.get("config.properties"));
	}

	public Config get() {
		return config;
	}

	public void load(Path file) {
		if (!Files.exists(file)) return;
		Properties p = new Properties();
		try (FileInputStream in = new FileInputStream(file.toFile())) {
			p.load(in);
			config.packetRatePerMinuteThreshold = parseLong(p, "packetRatePerMinuteThreshold", config.packetRatePerMinuteThreshold);
			config.bytesPerMinuteThreshold = parseLong(p, "bytesPerMinuteThreshold", config.bytesPerMinuteThreshold);
			config.uniqueDestinationsThreshold = (int) parseLong(p, "uniqueDestinationsThreshold", config.uniqueDestinationsThreshold);
			config.snapLen = (int) parseLong(p, "snapLen", config.snapLen);
			config.promiscuous = Boolean.parseBoolean(p.getProperty("promiscuous", String.valueOf(config.promiscuous)));
			config.timeoutMs = (int) parseLong(p, "timeoutMs", config.timeoutMs);
			config.bpfFilter = p.getProperty("bpfFilter", config.bpfFilter);
			config.dbEnabled = Boolean.parseBoolean(p.getProperty("db.enabled", String.valueOf(config.dbEnabled)));
			config.dbUrl = p.getProperty("db.url", config.dbUrl);
			config.dbUser = p.getProperty("db.user", config.dbUser);
			config.dbPassword = p.getProperty("db.password", config.dbPassword);
		} catch (IOException ignored) { }
	}

	private long parseLong(Properties p, String key, long def) {
		try { return Long.parseLong(p.getProperty(key, String.valueOf(def))); }
		catch (Exception e) { return def; }
	}
}
