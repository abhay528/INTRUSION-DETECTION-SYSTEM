"""Alert management system with rate limiting and multi-channel delivery.

Handles alert creation, deduplication, rate limiting, and delivery
to multiple channels (WebSocket, email, log files).
"""

import asyncio
import time
from collections import deque, defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional

from loguru import logger

from src.config import settings


@dataclass
class Alert:
    """Represents a security alert."""
    id: str
    timestamp: datetime
    severity: str
    attack_type: str
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    confidence: float
    description: str
    acknowledged: bool = False


    def to_dict(self) -> dict:
        """Convert alert to dictionary for JSON serialization."""
        return {
            "id": self.id,
            "timestamp": self.timestamp.isoformat(),
            "severity": self.severity,
            "attack_type": self.attack_type,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "confidence": round(self.confidence, 4),
            "description": self.description,
            "acknowledged": self.acknowledged,
        }


class AlertManager:
    """Manages security alerts with rate limiting and deduplication.

    Features:
    - Rate limiting per source IP to prevent alert flooding
    - Alert deduplication within cooldown window
    - Priority queue for critical alerts
    - Multi-channel delivery (WebSocket, email, log)
    - Alert history with search/filter capability
    """

    def __init__(self):
        self._alerts: deque[Alert] = deque(maxlen=5000)
        self._rate_limiter: dict[str, deque] = defaultdict(
            lambda: deque(maxlen=settings.max_alerts_per_minute)
        )
        self._cooldown_tracker: dict[str, float] = {}
        self._ws_subscribers: list = []
        self._alert_count = 0
        self._suppressed_count = 0


    def _is_rate_limited(self, src_ip: str) -> bool:
        """Check if alerts from this IP are rate-limited."""
        now = time.time()
        recent = self._rate_limiter[src_ip]

        # Remove entries older than 60 seconds
        while recent and now - recent[0] > 60:
            recent.popleft()

        if len(recent) >= settings.max_alerts_per_minute:
            return True
        return False

    def _is_in_cooldown(self, key: str) -> bool:
        """Check if this alert signature is in cooldown."""
        last_time = self._cooldown_tracker.get(key)
        if last_time is None:
            return False
        return (time.time() - last_time) < settings.alert_cooldown_seconds

    def create_alert(self, detection_result) -> Optional[Alert]:
        """Create an alert from a detection result.

        Applies rate limiting and deduplication before creating.
        Returns the Alert if created, None if suppressed.
        """
        # Deduplication key
        dedup_key = (
            f"{detection_result.src_ip}:{detection_result.dst_ip}:"
            f"{detection_result.attack_type}"
        )

        # Rate limiting
        if self._is_rate_limited(detection_result.src_ip):
            self._suppressed_count += 1
            return None

        # Cooldown check
        if self._is_in_cooldown(dedup_key):
            self._suppressed_count += 1
            return None


        # Create the alert
        self._alert_count += 1
        alert = Alert(
            id=f"ALT-{self._alert_count:06d}",
            timestamp=detection_result.timestamp,
            severity=detection_result.severity,
            attack_type=detection_result.attack_type,
            src_ip=detection_result.src_ip,
            dst_ip=detection_result.dst_ip,
            src_port=detection_result.src_port,
            dst_port=detection_result.dst_port,
            protocol=detection_result.protocol,
            confidence=detection_result.confidence,
            description=(
                f"{detection_result.attack_type} attack detected from "
                f"{detection_result.src_ip}:{detection_result.src_port} → "
                f"{detection_result.dst_ip}:{detection_result.dst_port} "
                f"({detection_result.protocol}) "
                f"[confidence: {detection_result.confidence:.1%}]"
            ),
        )

        self._alerts.append(alert)
        self._rate_limiter[detection_result.src_ip].append(time.time())
        self._cooldown_tracker[dedup_key] = time.time()

        # Log the alert
        log_fn = logger.critical if alert.severity == "critical" else (
            logger.warning if alert.severity in ("high", "medium") else logger.info
        )
        log_fn(
            f"🚨 ALERT [{alert.severity.upper()}]: {alert.description}",
            category="alert",
        )

        # Notify WebSocket subscribers
        self._notify_subscribers(alert)
        return alert


    def _notify_subscribers(self, alert: Alert) -> None:
        """Send alert to all WebSocket subscribers."""
        for subscriber in self._ws_subscribers:
            try:
                asyncio.create_task(subscriber(alert.to_dict()))
            except RuntimeError:
                # No event loop running
                pass

    def subscribe_ws(self, callback) -> None:
        """Register a WebSocket subscriber for real-time alerts."""
        self._ws_subscribers.append(callback)

    def unsubscribe_ws(self, callback) -> None:
        """Remove a WebSocket subscriber."""
        self._ws_subscribers = [s for s in self._ws_subscribers if s != callback]

    def acknowledge_alert(self, alert_id: str) -> bool:
        """Mark an alert as acknowledged."""
        for alert in self._alerts:
            if alert.id == alert_id:
                alert.acknowledged = True
                return True
        return False

    def get_alerts(
        self,
        limit: int = 50,
        severity: str = None,
        acknowledged: bool = None,
    ) -> list[Alert]:
        """Get filtered alerts."""
        alerts = list(self._alerts)

        if severity:
            alerts = [a for a in alerts if a.severity == severity]
        if acknowledged is not None:
            alerts = [a for a in alerts if a.acknowledged == acknowledged]

        return alerts[-limit:]

    @property
    def stats(self) -> dict:
        """Return alert statistics."""
        severity_counts = defaultdict(int)
        for alert in self._alerts:
            severity_counts[alert.severity] += 1

        return {
            "total_alerts": self._alert_count,
            "suppressed_alerts": self._suppressed_count,
            "active_alerts": sum(1 for a in self._alerts if not a.acknowledged),
            "severity_breakdown": dict(severity_counts),
        }
