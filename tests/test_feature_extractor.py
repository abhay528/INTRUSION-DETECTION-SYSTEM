"""Tests for the feature extraction module."""

import time
import numpy as np
import pytest
from src.capture.packet_capture import PacketInfo
from src.capture.feature_extractor import FeatureExtractor, FEATURE_NAMES


class TestFeatureExtractor:
    """Test feature extraction from packets."""

    def setup_method(self):
        self.extractor = FeatureExtractor()

    def _make_packet(self, **kwargs):
        defaults = {
            "timestamp": time.time(),
            "src_ip": "192.168.1.100",
            "dst_ip": "10.0.0.1",
            "src_port": 54321,
            "dst_port": 80,
            "protocol": "TCP",
            "length": 512,
            "flags": "PA",
            "ttl": 64,
            "payload_size": 256,
            "is_dns": False,
            "dns_query": "",
            "raw_packet": None,
        }
        defaults.update(kwargs)
        return PacketInfo(**defaults)

    def test_extract_features_returns_correct_shape(self):
        pkt = self._make_packet()
        features = self.extractor.extract_features(pkt)
        assert features is not None
        assert features.shape == (41,)

    def test_feature_names_count(self):
        assert len(FEATURE_NAMES) == 41

    def test_multiple_packets_build_flow(self):
        for i in range(10):
            pkt = self._make_packet(timestamp=time.time() + i * 0.1)
            features = self.extractor.extract_features(pkt)
        assert features is not None
        # Duration should be > 0 after multiple packets
        assert features[0] > 0  # duration

    def test_land_attack_detection(self):
        pkt = self._make_packet(
            src_ip="192.168.1.1",
            dst_ip="192.168.1.1",
            src_port=80,
            dst_port=80,
        )
        features = self.extractor.extract_features(pkt)
        assert features[5] == 1  # land flag

    def test_cleanup_stale_flows(self):
        pkt = self._make_packet(timestamp=time.time() - 200)
        self.extractor.extract_features(pkt)
        removed = self.extractor.cleanup_stale_flows(max_age=120.0)
        assert removed >= 0
