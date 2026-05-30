"""Tests for the alert management system."""

import time
from datetime import datetime
from unittest.mock import MagicMock

import pytest
from src.alerting.alert_manager import AlertManager


class MockDetectionResult:
    """Mock detection result for testing."""
    def __init__(self, src_ip="192.168.1.1", attack_type="DoS", severity="high"):
        self.timestamp = datetime.now()
        self.src_ip = src_ip
        self.dst_ip = "10.0.0.1"
        self.src_port = 54321
        self.dst_port = 80
        self.protocol = "TCP"
        self.confidence = 0.92
        self.attack_type = attack_type
        self.severity = severity


class TestAlertManager:
    """Test alert creation and management."""

    def setup_method(self):
        self.manager = AlertManager()

    def test_create_alert(self):
        result = MockDetectionResult()
        alert = self.manager.create_alert(result)
        assert alert is not None
        assert alert.severity == "high"
        assert "DoS" in alert.description

    def test_rate_limiting(self):
        """Alerts from same IP should be rate limited."""
        for i in range(35):
            result = MockDetectionResult(src_ip="192.168.1.1")
            self.manager.create_alert(result)

        # Some should be suppressed
        assert self.manager._suppressed_count > 0

    def test_acknowledge_alert(self):
        result = MockDetectionResult()
        alert = self.manager.create_alert(result)
        assert alert is not None
        success = self.manager.acknowledge_alert(alert.id)
        assert success is True

    def test_get_alerts_filtered(self):
        self.manager.create_alert(MockDetectionResult(severity="high"))
        self.manager.create_alert(
            MockDetectionResult(src_ip="10.0.0.2", severity="low", attack_type="Probe")
        )
        high_alerts = self.manager.get_alerts(severity="high")
        assert all(a.severity == "high" for a in high_alerts)

    def test_stats(self):
        self.manager.create_alert(MockDetectionResult())
        stats = self.manager.stats
        assert stats["total_alerts"] >= 1
        assert "severity_breakdown" in stats
