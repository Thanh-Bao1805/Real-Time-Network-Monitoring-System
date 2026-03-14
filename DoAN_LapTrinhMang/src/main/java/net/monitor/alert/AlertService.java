package net.monitor.alert;

import net.monitor.database.DatabaseHelper;
import net.monitor.database.DataSourceProvider;
import net.monitor.threat.ThreatDetector.ThreatType;
import java.time.Instant;
import java.sql.Timestamp;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public class AlertService {
	public interface Observer {
		void onAlert(String type, String message, Instant time);
	}

	public interface ThreatObserver {
		void onThreatAlert(ThreatType type, String description, String sourceIp, Instant time, int severity);
	}

	private static final Logger logger = LoggerFactory.getLogger(AlertService.class);

	private final List<Observer> observers = new CopyOnWriteArrayList<>();
	private final List<ThreatObserver> threatObservers = new CopyOnWriteArrayList<>();
	private final ExecutorService dbExecutor = Executors.newSingleThreadExecutor(r -> new Thread(r, "alert-db-writer"));

	public void addObserver(Observer observer) {
		observers.add(observer);
	}

	public void removeObserver(Observer observer) {
		observers.remove(observer);
	}

	public void addThreatObserver(ThreatObserver observer) {
		threatObservers.add(observer);
	}

	public void removeThreatObserver(ThreatObserver observer) {
		threatObservers.remove(observer);
	}

	public void emit(String type, String message) {
		Instant now = Instant.now();
		for (Observer o : observers) {
			try {
				o.onAlert(type, message, now);
			} catch (Exception ex) {
				logger.warn("Observer threw in onAlert", ex);
			}
		}

		// Persist alert asynchronously if database is enabled
		if (DataSourceProvider.isDatabaseEnabled()) {
			dbExecutor.submit(() -> {
				try (DatabaseHelper db = new DatabaseHelper()) {
					db.insertAlert(Timestamp.from(now), type, message, null);
				} catch (Exception e) {
					logger.error("Failed to persist alert", e);
				}
			});
		}
	}

	public void emitThreatAlert(ThreatType type, String description, String sourceIp, int severity) {
		Instant now = Instant.now();
		
		// Notify threat observers
		for (ThreatObserver o : threatObservers) {
			try {
				o.onThreatAlert(type, description, sourceIp, now, severity);
			} catch (Exception ex) {
				logger.warn("Threat observer threw in onThreatAlert", ex);
			}
		}
		
		// Also emit as regular alert for backward compatibility
		String alertMessage = String.format("[%s] %s - Source: %s (Severity: %d)", 
			type.getDescription(), description, sourceIp, severity);
		emit("THREAT_" + type.name(), alertMessage);
		
		// Persist threat alert asynchronously if database is enabled
		if (DataSourceProvider.isDatabaseEnabled()) {
			dbExecutor.submit(() -> {
				try (DatabaseHelper db = new DatabaseHelper()) {
					db.insertAlert(Timestamp.from(now), "THREAT_" + type.name(), alertMessage, sourceIp);
				} catch (Exception e) {
					logger.error("Failed to persist threat alert", e);
				}
			});
		}
	}

	public void shutdown() {
		dbExecutor.shutdownNow();
	}
}
