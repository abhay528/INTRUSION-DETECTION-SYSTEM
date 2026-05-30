"""Feature extraction from network traffic flows.

Converts raw packet data into statistical features suitable for
ML model inference. Implements sliding window-based flow analysis.
"""

import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Optional

import numpy as np
from loguru import logger

from src.capture.packet_capture import PacketInfo


@dataclass
class FlowKey:
    """Uniquely identifies a network flow (bidirectional)."""
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str

    def __hash__(self):
        # Make flow bidirectional
        endpoints = tuple(sorted([
            (self.src_ip, self.src_port),
            (self.dst_ip, self.dst_port),
        ]))
        return hash((endpoints, self.protocol))

    def __eq__(self, other):
        if not isinstance(other, FlowKey):
            return False
        return hash(self) == hash(other)


@dataclass
class FlowStats:
    """Accumulated statistics for a single network flow."""
    packets: list = field(default_factory=list)
    start_time: float = 0.0
    last_time: float = 0.0
    fwd_packets: int = 0
    bwd_packets: int = 0
    fwd_bytes: int = 0
    bwd_bytes: int = 0
    flags: list = field(default_factory=list)
    packet_sizes: list = field(default_factory=list)
    inter_arrival_times: list = field(default_factory=list)


# Feature names for the ML model (41 features aligned with NSL-KDD-style)
FEATURE_NAMES = [
    "duration",
    "protocol_type",
    "src_bytes",
    "dst_bytes",
    "flag",
    "land",
    "wrong_fragment",
    "urgent",
    "count",
    "srv_count",
    "serror_rate",
    "rerror_rate",
    "same_srv_rate",
    "diff_srv_rate",
    "srv_diff_host_rate",
    "dst_host_count",
    "dst_host_srv_count",
    "dst_host_same_srv_rate",
    "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate",
    "dst_host_serror_rate",
    "dst_host_rerror_rate",
    "packet_count",
    "avg_packet_size",
    "std_packet_size",
    "max_packet_size",
    "min_packet_size",
    "avg_inter_arrival",
    "std_inter_arrival",
    "fwd_pkt_ratio",
    "payload_ratio",
    "syn_count",
    "fin_count",
    "rst_count",
    "psh_count",
    "ack_count",
    "unique_dst_ports",
    "bytes_per_second",
    "packets_per_second",
    "flow_iat_mean",
    "flow_iat_max",
]


class FeatureExtractor:
    """Extracts ML features from network traffic flows.

    Maintains a sliding window of flows and computes statistical
    features for anomaly detection. Uses connection-based and
    time-based feature windows.
    """

    def __init__(self, window_size: int = 100, window_time: float = 2.0):
        self.window_size = window_size
        self.window_time = window_time
        self._flows: dict[FlowKey, FlowStats] = defaultdict(FlowStats)
        self._recent_connections: deque = deque(maxlen=1000)
        self._connection_window: deque = deque(maxlen=window_size)
        self._dst_host_tracker: dict[str, deque] = defaultdict(
            lambda: deque(maxlen=256)
        )

    def _get_flow_key(self, pkt: PacketInfo) -> FlowKey:
        """Generate a flow key for the packet."""
        return FlowKey(
            src_ip=pkt.src_ip,
            dst_ip=pkt.dst_ip,
            src_port=pkt.src_port,
            dst_port=pkt.dst_port,
            protocol=pkt.protocol,
        )

    def _update_flow(self, pkt: PacketInfo, flow_key: FlowKey) -> FlowStats:
        """Update flow statistics with a new packet."""
        flow = self._flows[flow_key]

        if not flow.start_time:
            flow.start_time = pkt.timestamp

        # Inter-arrival time
        if flow.last_time > 0:
            iat = pkt.timestamp - flow.last_time
            flow.inter_arrival_times.append(iat)

        flow.last_time = pkt.timestamp
        flow.packet_sizes.append(pkt.length)
        flow.flags.append(pkt.flags)

        # Direction tracking
        if pkt.src_ip == flow_key.src_ip:
            flow.fwd_packets += 1
            flow.fwd_bytes += pkt.length
        else:
            flow.bwd_packets += 1
            flow.bwd_bytes += pkt.length

        # Track in connection window
        self._connection_window.append({
            "timestamp": pkt.timestamp,
            "dst_ip": pkt.dst_ip,
            "dst_port": pkt.dst_port,
            "protocol": pkt.protocol,
            "flags": pkt.flags,
        })

        # Track destination host
        self._dst_host_tracker[pkt.dst_ip].append({
            "timestamp": pkt.timestamp,
            "dst_port": pkt.dst_port,
            "src_port": pkt.src_port,
            "protocol": pkt.protocol,
            "flags": pkt.flags,
        })

        return flow

    def _encode_protocol(self, protocol: str) -> int:
        """Encode protocol to numeric value."""
        mapping = {"TCP": 0, "UDP": 1, "ICMP": 2, "OTHER": 3}
        return mapping.get(protocol, 3)

    def _encode_flags(self, flags: str) -> int:
        """Encode TCP flags to numeric value."""
        flag_map = {
            "S": 1, "SA": 2, "A": 3, "PA": 4,
            "FA": 5, "R": 6, "RA": 7, "F": 8,
            "": 0,
        }
        return flag_map.get(flags, 9)

    def _compute_window_features(self, pkt: PacketInfo) -> dict:
        """Compute time-window based features (connection-level)."""
        current_time = pkt.timestamp
        cutoff = current_time - self.window_time

        # Filter recent connections within window
        window = [
            c for c in self._connection_window
            if c["timestamp"] >= cutoff
        ]

        count = len(window)
        if count == 0:
            return {
                "count": 0,
                "srv_count": 0,
                "serror_rate": 0.0,
                "rerror_rate": 0.0,
                "same_srv_rate": 0.0,
                "diff_srv_rate": 0.0,
                "srv_diff_host_rate": 0.0,
            }

        # Same service connections
        same_srv = sum(
            1 for c in window if c["dst_port"] == pkt.dst_port
        )
        # SYN errors (connections with only SYN flag)
        syn_errors = sum(
            1 for c in window if "S" in c["flags"] and "A" not in c["flags"]
        )
        # RST errors
        rst_errors = sum(1 for c in window if "R" in c["flags"])
        # Different services
        unique_services = len(set(c["dst_port"] for c in window))

        return {
            "count": count,
            "srv_count": same_srv,
            "serror_rate": syn_errors / max(count, 1),
            "rerror_rate": rst_errors / max(count, 1),
            "same_srv_rate": same_srv / max(count, 1),
            "diff_srv_rate": 1.0 - (same_srv / max(count, 1)),
            "srv_diff_host_rate": unique_services / max(count, 1),
        }

    def _compute_dst_host_features(self, pkt: PacketInfo) -> dict:
        """Compute destination host-based features."""
        dst_conns = list(self._dst_host_tracker.get(pkt.dst_ip, []))
        count = len(dst_conns)

        if count == 0:
            return {
                "dst_host_count": 0,
                "dst_host_srv_count": 0,
                "dst_host_same_srv_rate": 0.0,
                "dst_host_diff_srv_rate": 0.0,
                "dst_host_same_src_port_rate": 0.0,
                "dst_host_serror_rate": 0.0,
                "dst_host_rerror_rate": 0.0,
            }

        same_srv = sum(1 for c in dst_conns if c["dst_port"] == pkt.dst_port)
        same_src_port = sum(1 for c in dst_conns if c["src_port"] == pkt.src_port)
        syn_errors = sum(
            1 for c in dst_conns if "S" in c["flags"] and "A" not in c["flags"]
        )
        rst_errors = sum(1 for c in dst_conns if "R" in c["flags"])

        return {
            "dst_host_count": count,
            "dst_host_srv_count": same_srv,
            "dst_host_same_srv_rate": same_srv / max(count, 1),
            "dst_host_diff_srv_rate": 1.0 - (same_srv / max(count, 1)),
            "dst_host_same_src_port_rate": same_src_port / max(count, 1),
            "dst_host_serror_rate": syn_errors / max(count, 1),
            "dst_host_rerror_rate": rst_errors / max(count, 1),
        }

    def extract_features(self, pkt: PacketInfo) -> Optional[np.ndarray]:
        """Extract a feature vector from a packet in its flow context.

        Returns a numpy array of shape (41,) with all features,
        or None if extraction fails.
        """
        try:
            flow_key = self._get_flow_key(pkt)
            flow = self._update_flow(pkt, flow_key)
            window_features = self._compute_window_features(pkt)
            dst_features = self._compute_dst_host_features(pkt)

            # Flow-level statistics
            duration = flow.last_time - flow.start_time
            pkt_sizes = flow.packet_sizes
            iats = flow.inter_arrival_times if flow.inter_arrival_times else [0]
            total_packets = flow.fwd_packets + flow.bwd_packets

            # Flag counting
            all_flags = " ".join(flow.flags)
            syn_count = all_flags.count("S")
            fin_count = all_flags.count("F")
            rst_count = all_flags.count("R")
            psh_count = all_flags.count("P")
            ack_count = all_flags.count("A")

            # Unique destination ports in flow window
            unique_dst_ports = len(set(
                c["dst_port"] for c in self._connection_window
            ))

            # Check if source == destination (land attack)
            is_land = 1 if (pkt.src_ip == pkt.dst_ip and pkt.src_port == pkt.dst_port) else 0

            features = np.array([
                duration,                                           # duration
                self._encode_protocol(pkt.protocol),                # protocol_type
                flow.fwd_bytes,                                     # src_bytes
                flow.bwd_bytes,                                     # dst_bytes
                self._encode_flags(pkt.flags),                      # flag
                is_land,                                            # land
                0,                                                  # wrong_fragment (placeholder)
                0,                                                  # urgent (placeholder)
                window_features["count"],                           # count
                window_features["srv_count"],                       # srv_count
                window_features["serror_rate"],                     # serror_rate
                window_features["rerror_rate"],                     # rerror_rate
                window_features["same_srv_rate"],                   # same_srv_rate
                window_features["diff_srv_rate"],                   # diff_srv_rate
                window_features["srv_diff_host_rate"],              # srv_diff_host_rate
                dst_features["dst_host_count"],                     # dst_host_count
                dst_features["dst_host_srv_count"],                 # dst_host_srv_count
                dst_features["dst_host_same_srv_rate"],             # dst_host_same_srv_rate
                dst_features["dst_host_diff_srv_rate"],             # dst_host_diff_srv_rate
                dst_features["dst_host_same_src_port_rate"],        # dst_host_same_src_port_rate
                dst_features["dst_host_serror_rate"],               # dst_host_serror_rate
                dst_features["dst_host_rerror_rate"],               # dst_host_rerror_rate
                total_packets,                                      # packet_count
                np.mean(pkt_sizes) if pkt_sizes else 0,             # avg_packet_size
                np.std(pkt_sizes) if len(pkt_sizes) > 1 else 0,     # std_packet_size
                max(pkt_sizes) if pkt_sizes else 0,                 # max_packet_size
                min(pkt_sizes) if pkt_sizes else 0,                 # min_packet_size
                np.mean(iats),                                      # avg_inter_arrival
                np.std(iats) if len(iats) > 1 else 0,              # std_inter_arrival
                flow.fwd_packets / max(total_packets, 1),           # fwd_pkt_ratio
                pkt.payload_size / max(pkt.length, 1),              # payload_ratio
                syn_count,                                          # syn_count
                fin_count,                                          # fin_count
                rst_count,                                          # rst_count
                psh_count,                                          # psh_count
                ack_count,                                          # ack_count
                unique_dst_ports,                                   # unique_dst_ports
                flow.fwd_bytes / max(duration, 0.001),              # bytes_per_second
                total_packets / max(duration, 0.001),               # packets_per_second
                np.mean(iats),                                      # flow_iat_mean
                max(iats) if iats else 0,                           # flow_iat_max
            ], dtype=np.float64)

            return features

        except Exception as e:
            logger.debug(f"Feature extraction error: {e}")
            return None

    def get_feature_names(self) -> list[str]:
        """Return the list of feature names."""
        return FEATURE_NAMES

    def cleanup_stale_flows(self, max_age: float = 120.0) -> int:
        """Remove flows older than max_age seconds."""
        current_time = time.time()
        stale_keys = [
            key for key, flow in self._flows.items()
            if current_time - flow.last_time > max_age
        ]
        for key in stale_keys:
            del self._flows[key]
        return len(stale_keys)
