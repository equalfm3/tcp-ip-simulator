"""Simulated network with configurable delay, loss, and bandwidth.

Models a network link between two endpoints with propagation delay,
random packet loss, and bandwidth-limited queuing. Integrates with
the event loop and congestion control algorithms for end-to-end simulation.
"""

from __future__ import annotations

import argparse
import random
from dataclasses import dataclass, field
from typing import Optional

from src.congestion.cubic import CUBICController, simulate_cubic
from src.congestion.bbr import BBRController, simulate_bbr
from src.congestion.slow_start import MSS
from src.simulation.event_loop import EventLoop, EventType
from src.simulation.metrics import MetricsCollector


@dataclass
class LinkConfig:
    """Configuration for a simulated network link.

    Attributes:
        bandwidth_mbps: Link bandwidth in megabits per second.
        delay_ms: One-way propagation delay in milliseconds.
        loss_rate: Packet loss probability (0.0 to 1.0).
        queue_size: Maximum queue size in packets.
        jitter_ms: Random delay jitter in milliseconds.
    """

    bandwidth_mbps: float = 100.0
    delay_ms: float = 25.0
    loss_rate: float = 0.0
    queue_size: int = 100
    jitter_ms: float = 0.0


@dataclass
class PacketInfo:
    """Information about a packet traversing the network.

    Attributes:
        flow_id: Identifier of the flow this packet belongs to.
        seq_num: Sequence number.
        size_bytes: Packet size in bytes.
        send_time: Time the packet was sent.
        is_ack: Whether this is an ACK packet.
    """

    flow_id: str
    seq_num: int
    size_bytes: int
    send_time: float
    is_ack: bool = False


class NetworkLink:
    """A simulated network link with delay, loss, and bandwidth constraints.

    Packets are queued and transmitted at the configured bandwidth rate.
    Each packet experiences propagation delay plus optional jitter.
    Packets may be randomly dropped based on the loss rate.

    Attributes:
        config: Link configuration.
        queue: Current packet queue.
        bytes_transmitted: Total bytes successfully transmitted.
        packets_dropped: Total packets dropped.
    """

    def __init__(self, config: Optional[LinkConfig] = None) -> None:
        """Initialize the network link.

        Args:
            config: Link configuration. Uses defaults if None.
        """
        self.config = config or LinkConfig()
        self.queue: list[PacketInfo] = []
        self.bytes_transmitted: int = 0
        self.packets_dropped: int = 0
        self._busy_until: float = 0.0

    @property
    def bandwidth_bytes_per_sec(self) -> float:
        """Link bandwidth in bytes per second."""
        return self.config.bandwidth_mbps * 1e6 / 8.0

    @property
    def propagation_delay(self) -> float:
        """One-way propagation delay in seconds."""
        return self.config.delay_ms / 1000.0

    def transmit(
        self,
        packet: PacketInfo,
        current_time: float,
    ) -> Optional[float]:
        """Attempt to transmit a packet through the link.

        Args:
            packet: Packet to transmit.
            current_time: Current simulation time.

        Returns:
            Arrival time if the packet is transmitted, None if dropped.
        """
        # Random loss
        if random.random() < self.config.loss_rate:
            self.packets_dropped += 1
            return None

        # Queue overflow
        if len(self.queue) >= self.config.queue_size:
            self.packets_dropped += 1
            return None

        # Transmission delay (serialization)
        tx_delay = packet.size_bytes / self.bandwidth_bytes_per_sec

        # Queuing delay
        start_tx = max(current_time, self._busy_until)
        self._busy_until = start_tx + tx_delay

        # Propagation delay + jitter
        jitter = 0.0
        if self.config.jitter_ms > 0:
            jitter = random.uniform(0, self.config.jitter_ms / 1000.0)

        arrival_time = self._busy_until + self.propagation_delay + jitter
        self.bytes_transmitted += packet.size_bytes
        self.queue.append(packet)

        return arrival_time

    @property
    def utilization(self) -> float:
        """Link utilization as a fraction (0.0 to 1.0)."""
        if self._busy_until <= 0:
            return 0.0
        return min(1.0, self.bytes_transmitted / (
            self.bandwidth_bytes_per_sec * self._busy_until
        ))


def run_comparison(
    algorithms: list[str],
    bandwidth_mbps: float,
    rtt_ms: float,
    loss_rate: float,
    duration_s: float,
) -> MetricsCollector:
    """Run a comparison of congestion control algorithms.

    Args:
        algorithms: List of algorithm names ("cubic", "bbr").
        bandwidth_mbps: Link bandwidth in Mbps.
        rtt_ms: Round-trip time in ms.
        loss_rate: Packet loss probability.
        duration_s: Simulation duration in seconds.

    Returns:
        MetricsCollector with results for each algorithm.
    """
    collector = MetricsCollector()
    rtt = rtt_ms / 1000.0

    for algo_name in algorithms:
        flow_id = algo_name.upper()

        if algo_name == "cubic":
            ctrl = CUBICController()
        elif algo_name == "bbr":
            ctrl = BBRController()
        else:
            raise ValueError(f"Unknown algorithm: {algo_name}")

        t = 0.0
        while t < duration_s:
            segments = max(1, min(ctrl.cwnd // MSS, 200))  # Cap per-RTT packets
            delivered = 0
            lost = 0

            for _ in range(segments):
                collector.record_send(flow_id, MSS, t)
                if random.random() < loss_rate:
                    collector.record_loss(flow_id, MSS, t)
                    lost += 1
                else:
                    delivered += MSS

            if delivered > 0:
                collector.record_ack(flow_id, delivered, t + rtt)
                collector.record_rtt(flow_id, rtt, t)
                collector.record_cwnd(flow_id, ctrl.cwnd, t)

                if algo_name == "cubic":
                    if lost > 0:
                        ctrl.on_loss(t)
                    else:
                        ctrl.on_ack(delivered, t, rtt)
                elif algo_name == "bbr":
                    ctrl.on_ack(delivered, rtt, t)

            elif algo_name == "cubic":
                ctrl.on_loss(t)

            t += rtt

    return collector


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Network Simulation")
    parser.add_argument(
        "--algorithm", type=str, default="cubic,bbr",
        help="Comma-separated algorithms to compare",
    )
    parser.add_argument("--bandwidth", type=float, default=50.0, help="Bandwidth Mbps")
    parser.add_argument("--rtt", type=float, default=100.0, help="RTT in ms")
    parser.add_argument("--loss", type=float, default=0.02, help="Loss rate (0-1)")
    parser.add_argument("--duration", type=float, default=30.0, help="Duration seconds")
    args = parser.parse_args()

    algos = [a.strip() for a in args.algorithm.split(",")]
    print(f"Network Simulation: {args.bandwidth}Mbps, {args.rtt}ms RTT, "
          f"{args.loss*100}% loss")
    print(f"Algorithms: {', '.join(a.upper() for a in algos)}")
    print("=" * 60)

    collector = run_comparison(
        algos, args.bandwidth, args.rtt, args.loss, args.duration,
    )
    print(collector.summary())
