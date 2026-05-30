"""Real-time network packet capture using Scapy.

Captures raw packets from the network interface, extracts relevant
header fields, and passes them to the feature extraction pipeline.
"""

import asyncio
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Callable, Optional
from datetime import datetime

from scapy.all import sniff, IP, TCP, UDP, ICMP, DNS, Raw
from loguru import logger

from src.config import settings


@dataclass
class PacketInfo:
    """Structured representation of a captured packet."""
    timestamp: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    length: int
    flags: str = ""
    ttl: int = 0
    payload_size: int = 0
    is_dns: bool = False
    dns_query: str = ""
    raw_packet: Optional[object] = field(default=None, repr=False)


class PacketCapture:
    """Asynchronous network packet capture engine.

    Uses Scapy's sniff function to capture packets and maintains
    a bounded buffer for processing. Supports callback-based
    packet delivery to downstream consumers.
    """

    def __init__(
        self,
        interface: str = None,
        bpf_filter: str = None,
        buffer_size: int = None,
    ):
        self.interface = interface or settings.capture_interface
        self.bpf_filter = bpf_filter or settings.capture_filter
        self.buffer_size = buffer_size or settings.max_packet_buffer
        self._buffer: deque[PacketInfo] = deque(maxlen=self.buffer_size)
        self._callbacks: list[Callable] = []
        self._running = False
        self._packet_count = 0
        self._start_time: Optional[float] = None
        self._stats = {
            "total_packets": 0,
            "tcp_packets": 0,
            "udp_packets": 0,
            "icmp_packets": 0,
            "other_packets": 0,
            "dropped_packets": 0,
        }

    def register_callback(self, callback: Callable) -> None:
        """Register a callback function to receive parsed packets."""
        self._callbacks.append(callback)

    def _parse_packet(self, raw_pkt) -> Optional[PacketInfo]:
        """Extract structured info from a raw Scapy packet."""
        try:
            if not raw_pkt.haslayer(IP):
                return None

            ip_layer = raw_pkt[IP]
            src_ip = ip_layer.src
            dst_ip = ip_layer.dst
            ttl = ip_layer.ttl
            length = len(raw_pkt)
            protocol = "OTHER"
            src_port = 0
            dst_port = 0
            flags = ""
            payload_size = 0
            is_dns = False
            dns_query = ""

            if raw_pkt.haslayer(TCP):
                tcp = raw_pkt[TCP]
                src_port = tcp.sport
                dst_port = tcp.dport
                flags = str(tcp.flags)
                protocol = "TCP"
                self._stats["tcp_packets"] += 1
                if raw_pkt.haslayer(Raw):
                    payload_size = len(raw_pkt[Raw].load)

            elif raw_pkt.haslayer(UDP):
                udp = raw_pkt[UDP]
                src_port = udp.sport
                dst_port = udp.dport
                protocol = "UDP"
                self._stats["udp_packets"] += 1
                if raw_pkt.haslayer(DNS):
                    is_dns = True
                    dns_layer = raw_pkt[DNS]
                    if dns_layer.qr == 0 and dns_layer.qd:
                        dns_query = dns_layer.qd.qname.decode(errors="ignore")

            elif raw_pkt.haslayer(ICMP):
                protocol = "ICMP"
                self._stats["icmp_packets"] += 1
            else:
                self._stats["other_packets"] += 1

            pkt_info = PacketInfo(
                timestamp=time.time(),
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=src_port,
                dst_port=dst_port,
                protocol=protocol,
                length=length,
                flags=flags,
                ttl=ttl,
                payload_size=payload_size,
                is_dns=is_dns,
                dns_query=dns_query,
                raw_packet=raw_pkt,
            )

            return pkt_info

        except Exception as e:
            logger.debug(f"Packet parse error: {e}")
            self._stats["dropped_packets"] += 1
            return None

    def _process_packet(self, raw_pkt) -> None:
        """Process a single captured packet."""
        pkt_info = self._parse_packet(raw_pkt)
        if pkt_info is None:
            return

        self._buffer.append(pkt_info)
        self._stats["total_packets"] += 1
        self._packet_count += 1

        # Invoke registered callbacks
        for callback in self._callbacks:
            try:
                callback(pkt_info)
            except Exception as e:
                logger.error(f"Callback error: {e}")

    def start(self, count: int = 0, timeout: int = None) -> None:
        """Start packet capture (blocking)."""
        self._running = True
        self._start_time = time.time()
        timeout = timeout or (settings.capture_timeout if settings.capture_timeout > 0 else None)

        logger.info(
            f"Starting packet capture on {self.interface} "
            f"(filter: '{self.bpf_filter or 'none'}')"
        )

        try:
            sniff(
                iface=self.interface,
                filter=self.bpf_filter or None,
                prn=self._process_packet,
                count=count,
                timeout=timeout,
                store=False,
            )
        except PermissionError:
            logger.error("Permission denied. Run with sudo/root for packet capture.")
            raise
        except Exception as e:
            logger.error(f"Capture error: {e}")
            raise
        finally:
            self._running = False

    async def start_async(self, count: int = 0, timeout: int = None) -> None:
        """Start packet capture in an async context."""
        loop = asyncio.get_event_loop()
        await loop.run_in_executor(None, self.start, count, timeout)

    def stop(self) -> None:
        """Signal the capture to stop."""
        self._running = False
        logger.info(f"Capture stopped. Total packets: {self._stats['total_packets']}")

    @property
    def stats(self) -> dict:
        """Return capture statistics."""
        elapsed = time.time() - self._start_time if self._start_time else 0
        return {
            **self._stats,
            "elapsed_seconds": round(elapsed, 2),
            "packets_per_second": round(self._stats["total_packets"] / max(elapsed, 1), 2),
            "buffer_usage": f"{len(self._buffer)}/{self.buffer_size}",
        }

    def get_recent_packets(self, n: int = 100) -> list[PacketInfo]:
        """Get the N most recent packets from the buffer."""
        return list(self._buffer)[-n:]
