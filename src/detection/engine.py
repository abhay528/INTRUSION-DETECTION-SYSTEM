"""Real-time intrusion detection engine.

Orchestrates packet capture, feature extraction, and ML inference
to detect network attacks in real time.
"""

import asyncio
import time
from collections import deque
from dataclasses import dataclass
from datetime import datetime
from typing import Callable, Optional

from loguru import logger

from src.config import settings
from src.capture.packet_capture import PacketCapture, PacketInfo
from src.capture.feature_extractor import FeatureExtractor
from src.ml.model import IntrusionDetectionModel


@dataclass
class DetectionResult:
    """Result of analyzing a single packet/flow."""
    timestamp: datetime
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    label: int
    confidence: float
    attack_type: str
    is_threat: bool
    severity: str  # low, medium, high, critical



def _classify_severity(label: int, confidence: float) -> str:
    """Classify threat severity based on attack type and confidence."""
    if label == 0:
        return "none"
    if label == 4:  # U2R
        return "critical"
    if label == 3:  # R2L
        return "high" if confidence > 0.8 else "medium"
    if label == 1:  # DoS
        return "high" if confidence > 0.9 else "medium"
    if label == 2:  # Probe
        return "medium" if confidence > 0.8 else "low"
    return "medium"


class DetectionEngine:
    """Core detection engine coordinating capture and analysis.

    Manages the full pipeline from packet capture to alert generation.
    Supports both live capture and batch analysis modes.
    """

    def __init__(self, model: IntrusionDetectionModel = None):
        self.model = model
        self.feature_extractor = FeatureExtractor()
        self.capture = PacketCapture()
        self._alert_callbacks: list[Callable] = []
        self._results_buffer: deque[DetectionResult] = deque(maxlen=1000)
        self._running = False
        self._stats = {
            "packets_analyzed": 0,
            "threats_detected": 0,
            "false_positives_reported": 0,
            "last_threat_time": None,
        }


    def set_model(self, model: IntrusionDetectionModel) -> None:
        """Set or replace the detection model."""
        self.model = model
        logger.info(f"Detection model set (version: {model.model_version})")

    def register_alert_callback(self, callback: Callable) -> None:
        """Register a callback for when threats are detected."""
        self._alert_callbacks.append(callback)

    def analyze_packet(self, pkt: PacketInfo) -> Optional[DetectionResult]:
        """Analyze a single packet through the ML pipeline."""
        if self.model is None or not self.model.is_trained:
            return None

        # Extract features
        features = self.feature_extractor.extract_features(pkt)
        if features is None:
            return None

        # Run inference
        label, confidence, attack_type = self.model.predict(features)
        is_threat = label != 0
        severity = _classify_severity(label, confidence)

        result = DetectionResult(
            timestamp=datetime.now(),
            src_ip=pkt.src_ip,
            dst_ip=pkt.dst_ip,
            src_port=pkt.src_port,
            dst_port=pkt.dst_port,
            protocol=pkt.protocol,
            label=label,
            confidence=confidence,
            attack_type=attack_type,
            is_threat=is_threat,
            severity=severity,
        )

        self._results_buffer.append(result)
        self._stats["packets_analyzed"] += 1

        if is_threat:
            self._stats["threats_detected"] += 1
            self._stats["last_threat_time"] = result.timestamp.isoformat()
            self._trigger_alerts(result)

        return result


    def _trigger_alerts(self, result: DetectionResult) -> None:
        """Invoke alert callbacks for detected threats."""
        for callback in self._alert_callbacks:
            try:
                callback(result)
            except Exception as e:
                logger.error(f"Alert callback error: {e}")

    def _on_packet(self, pkt: PacketInfo) -> None:
        """Callback for packet capture - runs analysis."""
        self.analyze_packet(pkt)

    def start_live_detection(self, timeout: int = None) -> None:
        """Start live packet capture and detection (blocking)."""
        if self.model is None or not self.model.is_trained:
            raise RuntimeError("No trained model. Train or load a model first.")

        self._running = True
        self.capture.register_callback(self._on_packet)

        logger.info("Starting live intrusion detection...")
        self.capture.start(timeout=timeout)

    async def start_live_detection_async(self, timeout: int = None) -> None:
        """Start live detection in async context."""
        if self.model is None or not self.model.is_trained:
            raise RuntimeError("No trained model available.")

        self._running = True
        self.capture.register_callback(self._on_packet)

        logger.info("Starting async live intrusion detection...")
        await self.capture.start_async(timeout=timeout)

    def stop(self) -> None:
        """Stop the detection engine."""
        self._running = False
        self.capture.stop()
        logger.info("Detection engine stopped.")

    @property
    def stats(self) -> dict:
        """Return detection statistics."""
        return {
            **self._stats,
            "capture_stats": self.capture.stats,
            "active_flows": len(self.feature_extractor._flows),
        }

    def get_recent_results(self, n: int = 50) -> list[DetectionResult]:
        """Get recent detection results."""
        return list(self._results_buffer)[-n:]

    def get_threats(self, n: int = 20) -> list[DetectionResult]:
        """Get recent threats only."""
        threats = [r for r in self._results_buffer if r.is_threat]
        return threats[-n:]
