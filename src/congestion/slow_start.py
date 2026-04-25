"""Slow start and congestion avoidance — shared base for congestion control.

Implements the classic TCP slow start (exponential growth) and congestion
avoidance (linear growth) phases. CUBIC and BBR build on this foundation.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Optional


MSS: int = 1460  # Maximum Segment Size (bytes)
INITIAL_CWND: int = MSS * 10  # RFC 6928: initial window of 10 segments
INITIAL_SSTHRESH: int = 2**30  # Effectively infinite until first loss


class CongestionPhase(Enum):
    """Current phase of congestion control."""

    SLOW_START = auto()
    CONGESTION_AVOIDANCE = auto()
    FAST_RECOVERY = auto()


@dataclass
class CongestionState:
    """Shared congestion control state.

    Attributes:
        cwnd: Congestion window in bytes.
        ssthresh: Slow start threshold in bytes.
        phase: Current congestion control phase.
        bytes_acked: Bytes acknowledged in current RTT (for linear increase).
        mss: Maximum segment size.
    """

    cwnd: int = INITIAL_CWND
    ssthresh: int = INITIAL_SSTHRESH
    phase: CongestionPhase = CongestionPhase.SLOW_START
    bytes_acked: int = 0
    mss: int = MSS

    @property
    def cwnd_segments(self) -> float:
        """Congestion window expressed in segments."""
        return self.cwnd / self.mss


class SlowStartController:
    """Classic TCP slow start and congestion avoidance.

    Slow start: cwnd doubles every RTT (increase by MSS per ACK).
    Congestion avoidance: cwnd increases by ~1 MSS per RTT (linear).

    On loss: ssthresh = cwnd / 2, cwnd = 1 MSS (Tahoe) or ssthresh (Reno).
    """

    def __init__(self, mss: int = MSS) -> None:
        """Initialize the controller.

        Args:
            mss: Maximum segment size in bytes.
        """
        self.state = CongestionState(
            cwnd=mss * 10,
            mss=mss,
        )
        self._history: list[tuple[float, int, str]] = []
        self._time: float = 0.0

    @property
    def cwnd(self) -> int:
        """Current congestion window in bytes."""
        return self.state.cwnd

    @property
    def phase(self) -> CongestionPhase:
        """Current congestion phase."""
        return self.state.phase

    def on_ack(self, bytes_acked: int, current_time: float = 0.0) -> int:
        """Process an ACK and update the congestion window.

        Args:
            bytes_acked: Number of newly acknowledged bytes.
            current_time: Current simulation time.

        Returns:
            Updated congestion window size.
        """
        self._time = current_time

        if self.state.phase == CongestionPhase.SLOW_START:
            # Exponential growth: increase cwnd by bytes_acked
            self.state.cwnd += min(bytes_acked, self.state.mss)
            if self.state.cwnd >= self.state.ssthresh:
                self.state.phase = CongestionPhase.CONGESTION_AVOIDANCE
                self._record("Transition to congestion avoidance")
        else:
            # Linear growth: increase cwnd by MSS * (bytes_acked / cwnd)
            increment = self.state.mss * bytes_acked // self.state.cwnd
            self.state.cwnd += max(1, increment)

        self._record(f"ACK +{bytes_acked}B")
        return self.state.cwnd

    def on_loss(self, current_time: float = 0.0) -> int:
        """Handle packet loss (triple duplicate ACK or timeout).

        Implements TCP Reno behavior: ssthresh = cwnd/2, cwnd = ssthresh.

        Args:
            current_time: Current simulation time.

        Returns:
            Updated congestion window size.
        """
        self._time = current_time
        self.state.ssthresh = max(self.state.cwnd // 2, 2 * self.state.mss)
        self.state.cwnd = self.state.ssthresh
        self.state.phase = CongestionPhase.CONGESTION_AVOIDANCE
        self._record("Loss detected")
        return self.state.cwnd

    def on_timeout(self, current_time: float = 0.0) -> int:
        """Handle retransmission timeout (more severe than triple dup-ACK).

        Resets cwnd to 1 MSS (TCP Tahoe behavior for timeouts).

        Args:
            current_time: Current simulation time.

        Returns:
            Updated congestion window size.
        """
        self._time = current_time
        self.state.ssthresh = max(self.state.cwnd // 2, 2 * self.state.mss)
        self.state.cwnd = self.state.mss
        self.state.phase = CongestionPhase.SLOW_START
        self._record("Timeout → slow start")
        return self.state.cwnd

    def get_history(self) -> list[tuple[float, int, str]]:
        """Return (time, cwnd, event) history."""
        return list(self._history)

    def _record(self, event: str) -> None:
        """Record a history entry."""
        self._history.append((self._time, self.state.cwnd, event))


if __name__ == "__main__":
    # Demo: slow start → congestion avoidance → loss → recovery
    ctrl = SlowStartController()
    print("=== Slow Start / Congestion Avoidance Demo ===")
    print(f"Initial cwnd: {ctrl.cwnd} bytes ({ctrl.state.cwnd_segments:.0f} segments)")
    print(f"ssthresh: {ctrl.state.ssthresh}")

    # Simulate ACKs during slow start
    t = 0.0
    for i in range(20):
        t += 0.05
        ctrl.on_ack(MSS, t)
        if i % 5 == 4:
            print(
                f"  t={t:.2f}s  cwnd={ctrl.cwnd:>8d} "
                f"({ctrl.state.cwnd_segments:>6.1f} seg)  "
                f"phase={ctrl.phase.name}"
            )

    # Simulate loss
    print(f"\n--- Loss at t={t:.2f}s ---")
    ctrl.on_loss(t)
    print(
        f"  cwnd={ctrl.cwnd} ({ctrl.state.cwnd_segments:.1f} seg)  "
        f"ssthresh={ctrl.state.ssthresh}  phase={ctrl.phase.name}"
    )

    # Recovery
    for i in range(10):
        t += 0.05
        ctrl.on_ack(MSS, t)
    print(
        f"\nAfter recovery: cwnd={ctrl.cwnd} "
        f"({ctrl.state.cwnd_segments:.1f} seg)  phase={ctrl.phase.name}"
    )
