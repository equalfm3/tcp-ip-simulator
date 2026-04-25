"""CUBIC congestion control with cubic window function.

Implements the CUBIC algorithm (RFC 8312) used by Linux since 2006.
The congestion window follows W(t) = C * (t - K)^3 + W_max, providing
RTT-fair bandwidth sharing and efficient capacity probing.
"""

from __future__ import annotations

import argparse
import math
from dataclasses import dataclass, field
from typing import Optional

from src.congestion.slow_start import (
    CongestionPhase,
    CongestionState,
    MSS,
    SlowStartController,
)


# CUBIC constants (RFC 8312)
C_CUBIC: float = 0.4       # Scaling constant
BETA_CUBIC: float = 0.7    # Multiplicative decrease factor


@dataclass
class CUBICState:
    """CUBIC-specific state beyond the base congestion state.

    Attributes:
        w_max: Window size at last loss event (bytes).
        k: Time period to reach w_max after loss (seconds).
        epoch_start: Time when the current CUBIC epoch began.
        origin_point: W_max used as the origin for the cubic function.
        tcp_cwnd: Estimated TCP Reno cwnd for Reno-friendly mode.
    """

    w_max: float = 0.0
    k: float = 0.0
    epoch_start: float = 0.0
    origin_point: float = 0.0
    tcp_cwnd: float = 0.0


class CUBICController:
    """CUBIC congestion control algorithm.

    Uses a cubic function of elapsed time since last loss to determine
    the congestion window. Falls back to TCP Reno behavior when CUBIC
    would be slower (Reno-friendly region).

    The cubic function: W(t) = C * (t - K)^3 + W_max
    where K = cbrt(W_max * beta / C) is the inflection time.
    """

    def __init__(self, mss: int = MSS) -> None:
        """Initialize CUBIC controller.

        Args:
            mss: Maximum segment size in bytes.
        """
        self._base = SlowStartController(mss)
        self._cubic = CUBICState()
        self._mss = mss
        self._history: list[tuple[float, float, str]] = []

    @property
    def cwnd(self) -> int:
        """Current congestion window in bytes."""
        return self._base.cwnd

    @property
    def phase(self) -> CongestionPhase:
        """Current congestion phase."""
        return self._base.phase

    def on_ack(self, bytes_acked: int, current_time: float, rtt: float) -> int:
        """Process an ACK and update the congestion window.

        During slow start, uses standard exponential growth. After slow
        start, applies the CUBIC window function with Reno-friendly fallback.

        Args:
            bytes_acked: Number of newly acknowledged bytes.
            current_time: Current simulation time in seconds.
            rtt: Current RTT estimate in seconds.

        Returns:
            Updated congestion window in bytes.
        """
        if self._base.phase == CongestionPhase.SLOW_START:
            self._base.on_ack(bytes_acked, current_time)
            self._record(current_time, "slow_start")
            return self.cwnd

        # CUBIC congestion avoidance
        if self._cubic.epoch_start == 0.0:
            self._cubic.epoch_start = current_time
            if self.cwnd < self._cubic.w_max:
                self._cubic.k = _cbrt(
                    (self._cubic.w_max - self.cwnd) / C_CUBIC,
                )
            else:
                self._cubic.k = 0.0
            self._cubic.origin_point = self._cubic.w_max
            self._cubic.tcp_cwnd = float(self.cwnd)

        t = current_time - self._cubic.epoch_start
        target = C_CUBIC * (t - self._cubic.k) ** 3 + self._cubic.origin_point

        # Reno-friendly region: linear increase of ~1 MSS per RTT
        if rtt > 0:
            self._cubic.tcp_cwnd += (
                3.0 * BETA_CUBIC / (2.0 - BETA_CUBIC)
                * (bytes_acked / self.cwnd)
                * self._mss
            )

        # Use the larger of CUBIC target and Reno-friendly estimate
        cubic_cwnd = max(target, self._cubic.tcp_cwnd)
        self._base.state.cwnd = max(self._mss, int(cubic_cwnd))
        self._record(current_time, "cubic_avoidance")
        return self.cwnd

    def on_loss(self, current_time: float) -> int:
        """Handle packet loss event.

        Saves W_max and reduces window by factor beta (0.7).

        Args:
            current_time: Current simulation time.

        Returns:
            Updated congestion window in bytes.
        """
        self._cubic.epoch_start = 0.0

        if self.cwnd < self._cubic.w_max:
            # Fast convergence: reduce W_max further
            self._cubic.w_max = self.cwnd * (2.0 - BETA_CUBIC) / 2.0
        else:
            self._cubic.w_max = float(self.cwnd)

        self._base.state.ssthresh = max(
            int(self.cwnd * BETA_CUBIC), 2 * self._mss,
        )
        self._base.state.cwnd = self._base.state.ssthresh
        self._base.state.phase = CongestionPhase.CONGESTION_AVOIDANCE
        self._record(current_time, "loss")
        return self.cwnd

    def on_timeout(self, current_time: float) -> int:
        """Handle retransmission timeout.

        Args:
            current_time: Current simulation time.

        Returns:
            Updated congestion window in bytes.
        """
        self._cubic.epoch_start = 0.0
        self._cubic.w_max = float(self.cwnd)
        self._base.on_timeout(current_time)
        self._record(current_time, "timeout")
        return self.cwnd

    def get_history(self) -> list[tuple[float, float, str]]:
        """Return (time, cwnd_in_segments, event) history."""
        return list(self._history)

    def _record(self, time: float, event: str) -> None:
        """Record a history entry."""
        self._history.append((time, self.cwnd / self._mss, event))


def _cbrt(x: float) -> float:
    """Compute cube root, handling negative values.

    Args:
        x: Input value.

    Returns:
        Cube root of x.
    """
    if x >= 0:
        return x ** (1.0 / 3.0)
    return -((-x) ** (1.0 / 3.0))


def simulate_cubic(
    bandwidth_mbps: float,
    rtt_ms: float,
    loss_rate: float,
    duration_s: float,
) -> list[tuple[float, float]]:
    """Simulate CUBIC congestion control over time.

    Args:
        bandwidth_mbps: Link bandwidth in Mbps.
        rtt_ms: Round-trip time in milliseconds.
        loss_rate: Packet loss probability (0.0 to 1.0).
        duration_s: Simulation duration in seconds.

    Returns:
        List of (time, cwnd_in_segments) data points.
    """
    import random

    ctrl = CUBICController()
    rtt = rtt_ms / 1000.0
    t = 0.0
    data_points: list[tuple[float, float]] = []

    while t < duration_s:
        # Simulate one RTT
        segments_sent = max(1, ctrl.cwnd // MSS)
        lost = False

        for _ in range(segments_sent):
            if random.random() < loss_rate:
                lost = True
                break

        if lost:
            ctrl.on_loss(t)
        else:
            ctrl.on_ack(segments_sent * MSS, t, rtt)

        data_points.append((t, ctrl.cwnd / MSS))
        t += rtt

    return data_points


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="CUBIC Congestion Control Simulation")
    parser.add_argument("--bandwidth", type=float, default=100.0, help="Bandwidth in Mbps")
    parser.add_argument("--rtt", type=float, default=50.0, help="RTT in ms")
    parser.add_argument("--loss", type=float, default=0.01, help="Loss rate (0-1)")
    parser.add_argument("--duration", type=float, default=60.0, help="Duration in seconds")
    args = parser.parse_args()

    print(f"CUBIC Simulation: {args.bandwidth}Mbps, {args.rtt}ms RTT, {args.loss*100}% loss")
    print("=" * 60)

    points = simulate_cubic(args.bandwidth, args.rtt, args.loss, args.duration)

    # Print summary statistics
    cwnds = [p[1] for p in points]
    print(f"Duration:    {args.duration}s ({len(points)} RTTs)")
    print(f"Avg cwnd:    {sum(cwnds)/len(cwnds):.1f} segments")
    print(f"Max cwnd:    {max(cwnds):.1f} segments")
    print(f"Min cwnd:    {min(cwnds):.1f} segments")

    # Print a few sample points
    step = max(1, len(points) // 10)
    print(f"\n{'Time (s)':>10s}  {'cwnd (seg)':>12s}")
    print("-" * 24)
    for i in range(0, len(points), step):
        t, cwnd = points[i]
        print(f"{t:>10.2f}  {cwnd:>12.1f}")
