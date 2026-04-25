"""Throughput, RTT, loss rate, and fairness metrics collection.

Collects and computes network performance metrics during simulation,
including Jain's fairness index for comparing multiple flows.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class FlowMetrics:
    """Metrics for a single TCP flow.

    Attributes:
        flow_id: Unique identifier for this flow.
        bytes_sent: Total bytes sent.
        bytes_acked: Total bytes acknowledged.
        bytes_lost: Total bytes lost (inferred from retransmissions).
        packets_sent: Total packets sent.
        packets_lost: Total packets lost.
        rtt_samples: Collected RTT measurements.
        cwnd_samples: Congestion window over time.
        start_time: Flow start time.
        end_time: Flow end time.
    """

    flow_id: str = "default"
    bytes_sent: int = 0
    bytes_acked: int = 0
    bytes_lost: int = 0
    packets_sent: int = 0
    packets_lost: int = 0
    rtt_samples: list[tuple[float, float]] = field(default_factory=list)
    cwnd_samples: list[tuple[float, int]] = field(default_factory=list)
    start_time: float = 0.0
    end_time: float = 0.0

    @property
    def duration(self) -> float:
        """Flow duration in seconds."""
        return max(0.001, self.end_time - self.start_time)

    @property
    def throughput_bps(self) -> float:
        """Average throughput in bits per second."""
        return (self.bytes_acked * 8) / self.duration

    @property
    def throughput_mbps(self) -> float:
        """Average throughput in megabits per second."""
        return self.throughput_bps / 1e6

    @property
    def loss_rate(self) -> float:
        """Packet loss rate (0.0 to 1.0)."""
        if self.packets_sent == 0:
            return 0.0
        return self.packets_lost / self.packets_sent

    @property
    def avg_rtt(self) -> float:
        """Average RTT in seconds."""
        if not self.rtt_samples:
            return 0.0
        return sum(r for _, r in self.rtt_samples) / len(self.rtt_samples)

    @property
    def min_rtt(self) -> float:
        """Minimum observed RTT in seconds."""
        if not self.rtt_samples:
            return 0.0
        return min(r for _, r in self.rtt_samples)

    @property
    def max_rtt(self) -> float:
        """Maximum observed RTT in seconds."""
        if not self.rtt_samples:
            return 0.0
        return max(r for _, r in self.rtt_samples)

    @property
    def rtt_std(self) -> float:
        """RTT standard deviation in seconds."""
        if len(self.rtt_samples) < 2:
            return 0.0
        avg = self.avg_rtt
        variance = sum((r - avg) ** 2 for _, r in self.rtt_samples) / len(self.rtt_samples)
        return math.sqrt(variance)


class MetricsCollector:
    """Collects and aggregates metrics across multiple flows.

    Provides per-flow metrics and aggregate statistics including
    Jain's fairness index for bandwidth sharing evaluation.
    """

    def __init__(self) -> None:
        self._flows: dict[str, FlowMetrics] = {}

    def get_flow(self, flow_id: str) -> FlowMetrics:
        """Get or create metrics for a flow.

        Args:
            flow_id: Unique flow identifier.

        Returns:
            FlowMetrics instance for the flow.
        """
        if flow_id not in self._flows:
            self._flows[flow_id] = FlowMetrics(flow_id=flow_id)
        return self._flows[flow_id]

    def record_send(self, flow_id: str, num_bytes: int, time: float) -> None:
        """Record a packet send event.

        Args:
            flow_id: Flow identifier.
            num_bytes: Bytes sent.
            time: Simulation time.
        """
        flow = self.get_flow(flow_id)
        flow.bytes_sent += num_bytes
        flow.packets_sent += 1
        if flow.start_time == 0.0:
            flow.start_time = time
        flow.end_time = time

    def record_ack(self, flow_id: str, num_bytes: int, time: float) -> None:
        """Record an ACK event.

        Args:
            flow_id: Flow identifier.
            num_bytes: Bytes acknowledged.
            time: Simulation time.
        """
        flow = self.get_flow(flow_id)
        flow.bytes_acked += num_bytes
        flow.end_time = time

    def record_loss(self, flow_id: str, num_bytes: int, time: float) -> None:
        """Record a packet loss event.

        Args:
            flow_id: Flow identifier.
            num_bytes: Bytes lost.
            time: Simulation time.
        """
        flow = self.get_flow(flow_id)
        flow.bytes_lost += num_bytes
        flow.packets_lost += 1

    def record_rtt(self, flow_id: str, rtt: float, time: float) -> None:
        """Record an RTT measurement.

        Args:
            flow_id: Flow identifier.
            rtt: Round-trip time in seconds.
            time: Simulation time.
        """
        self.get_flow(flow_id).rtt_samples.append((time, rtt))

    def record_cwnd(self, flow_id: str, cwnd: int, time: float) -> None:
        """Record a congestion window sample.

        Args:
            flow_id: Flow identifier.
            cwnd: Congestion window in bytes.
            time: Simulation time.
        """
        self.get_flow(flow_id).cwnd_samples.append((time, cwnd))

    def jains_fairness(self) -> float:
        """Compute Jain's fairness index across all flows.

        J(x1,...,xn) = (sum(xi))^2 / (n * sum(xi^2))
        Returns 1.0 for perfect fairness, 1/n for maximum unfairness.

        Returns:
            Fairness index between 0 and 1.
        """
        throughputs = [f.throughput_bps for f in self._flows.values() if f.throughput_bps > 0]
        n = len(throughputs)
        if n == 0:
            return 1.0
        sum_x = sum(throughputs)
        sum_x2 = sum(x ** 2 for x in throughputs)
        if sum_x2 == 0:
            return 1.0
        return (sum_x ** 2) / (n * sum_x2)

    def summary(self) -> str:
        """Generate a human-readable summary of all flow metrics.

        Returns:
            Formatted summary string.
        """
        lines = ["=== Network Metrics Summary ==="]
        for fid, flow in sorted(self._flows.items()):
            lines.append(f"\nFlow: {fid}")
            lines.append(f"  Throughput:  {flow.throughput_mbps:.2f} Mbps")
            lines.append(f"  Loss rate:   {flow.loss_rate*100:.2f}%")
            lines.append(f"  Avg RTT:     {flow.avg_rtt*1000:.1f} ms")
            lines.append(f"  Min RTT:     {flow.min_rtt*1000:.1f} ms")
            lines.append(f"  Max RTT:     {flow.max_rtt*1000:.1f} ms")
            lines.append(f"  RTT stddev:  {flow.rtt_std*1000:.1f} ms")
            lines.append(f"  Bytes sent:  {flow.bytes_sent:,}")
            lines.append(f"  Bytes acked: {flow.bytes_acked:,}")
            lines.append(f"  Packets:     {flow.packets_sent} sent, {flow.packets_lost} lost")

        if len(self._flows) > 1:
            lines.append(f"\nJain's Fairness Index: {self.jains_fairness():.4f}")

        return "\n".join(lines)

    @property
    def flow_ids(self) -> list[str]:
        """List of tracked flow IDs."""
        return list(self._flows.keys())


if __name__ == "__main__":
    import random

    # Demo: simulate two competing flows and compute fairness
    collector = MetricsCollector()

    print("=== Metrics Collection Demo ===\n")
    print("Simulating two competing TCP flows...")

    for flow_id, base_rate in [("flow_A", 50.0), ("flow_B", 45.0)]:
        t = 0.0
        for i in range(200):
            t += 0.05  # 50ms intervals
            pkt_size = 1460
            collector.record_send(flow_id, pkt_size, t)

            if random.random() < 0.02:  # 2% loss
                collector.record_loss(flow_id, pkt_size, t)
            else:
                collector.record_ack(flow_id, pkt_size, t + 0.025)

            rtt = 0.050 + random.gauss(0, 0.005)
            collector.record_rtt(flow_id, max(0.01, rtt), t)
            collector.record_cwnd(flow_id, int(base_rate * 1460), t)

    print(collector.summary())
