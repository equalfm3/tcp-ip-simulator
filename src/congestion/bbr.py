"""BBR congestion control with bandwidth and RTT estimation.

Implements Google's BBR algorithm. Unlike loss-based algorithms, BBR
explicitly models the network by estimating bottleneck bandwidth and
minimum RTT, then paces sends to match the estimated capacity.
"""

from __future__ import annotations

import argparse
import random
from collections import deque
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Optional

from src.congestion.slow_start import MSS


class BBRPhase(Enum):
    """BBR operating phases."""
    STARTUP = auto()
    DRAIN = auto()
    PROBE_BW = auto()
    PROBE_RTT = auto()


STARTUP_GAIN: float = 2.89
DRAIN_GAIN: float = 1.0 / 2.89
PROBE_BW_GAINS: list[float] = [1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0]
PROBE_RTT_DURATION: float = 0.2
RTPROP_FILTER_LEN: float = 10.0
BTLBW_FILTER_LEN: int = 10


@dataclass
class BBRState:
    """BBR algorithm state."""
    btl_bw: float = 0.0
    rt_prop: float = float("inf")
    pacing_rate: float = 0.0
    cwnd: int = MSS * 10
    phase: BBRPhase = BBRPhase.STARTUP
    round_count: int = 0
    filled_pipe: bool = False
    probe_bw_cycle: int = 0


class BBRController:
    """BBR congestion control algorithm.

    Maintains windowed max-filter over delivery rate samples to estimate
    bottleneck bandwidth, and windowed min-filter over RTT samples.
    """

    def __init__(self, mss: int = MSS) -> None:
        """Initialize BBR controller."""
        self._mss = mss
        self._state = BBRState(cwnd=mss * 10)
        self._bw_samples: deque[tuple[int, float]] = deque(maxlen=BTLBW_FILTER_LEN)
        self._rtt_samples: deque[tuple[float, float]] = deque()
        self._last_bw: float = 0.0
        self._probe_rtt_start: float = 0.0
        self._history: list[tuple[float, float, str]] = []

    @property
    def cwnd(self) -> int:
        """Current congestion window in bytes."""
        return self._state.cwnd

    @property
    def pacing_rate(self) -> float:
        """Current pacing rate in bytes/sec."""
        return self._state.pacing_rate

    @property
    def phase(self) -> BBRPhase:
        """Current BBR phase."""
        return self._state.phase

    @property
    def btl_bw(self) -> float:
        """Estimated bottleneck bandwidth in bytes/sec."""
        return self._state.btl_bw

    @property
    def rt_prop(self) -> float:
        """Estimated minimum RTT in seconds."""
        return self._state.rt_prop

    def on_ack(self, bytes_delivered: int, rtt_sample: float, current_time: float) -> int:
        """Process an ACK with delivery rate and RTT information."""
        self._update_btl_bw(bytes_delivered, rtt_sample, current_time)
        self._update_rt_prop(rtt_sample, current_time)
        self._state.round_count += 1

        handler = _PHASE_HANDLERS.get(self._state.phase)
        if handler:
            handler(self, current_time)

        self._update_pacing_rate()
        self._update_cwnd()
        self._record(current_time)
        return self._state.cwnd

    def _update_btl_bw(
        self,
        bytes_delivered: int,
        rtt_sample: float,
        current_time: float,
    ) -> None:
        """Update bottleneck bandwidth estimate using windowed max-filter."""
        if rtt_sample > 0:
            delivery_rate = bytes_delivered / rtt_sample
            self._bw_samples.append((self._state.round_count, delivery_rate))
            self._state.btl_bw = max(
                (rate for _, rate in self._bw_samples), default=0.0,
            )

    def _update_rt_prop(self, rtt_sample: float, current_time: float) -> None:
        """Update minimum RTT estimate using windowed min-filter."""
        self._rtt_samples.append((current_time, rtt_sample))
        # Expire old samples
        cutoff = current_time - RTPROP_FILTER_LEN
        while self._rtt_samples and self._rtt_samples[0][0] < cutoff:
            self._rtt_samples.popleft()
        self._state.rt_prop = min(
            (rtt for _, rtt in self._rtt_samples), default=float("inf"),
        )

    def _update_pacing_rate(self) -> None:
        """Set pacing rate based on current phase gain and btl_bw."""
        gain = self._current_gain()
        self._state.pacing_rate = gain * self._state.btl_bw

    def _update_cwnd(self) -> None:
        """Set cwnd to match the BDP (btl_bw * rt_prop)."""
        if self._state.rt_prop < float("inf") and self._state.btl_bw > 0:
            bdp = self._state.btl_bw * self._state.rt_prop
            gain = self._current_gain()
            target = int(gain * bdp)
            self._state.cwnd = max(target, 4 * self._mss)
        else:
            self._state.cwnd = max(self._state.cwnd, 4 * self._mss)

    def _current_gain(self) -> float:
        """Get the pacing gain for the current phase."""
        if self._state.phase == BBRPhase.STARTUP:
            return STARTUP_GAIN
        if self._state.phase == BBRPhase.DRAIN:
            return DRAIN_GAIN
        if self._state.phase == BBRPhase.PROBE_BW:
            return PROBE_BW_GAINS[self._state.probe_bw_cycle]
        return 1.0  # PROBE_RTT

    def _record(self, time: float) -> None:
        """Record history entry."""
        self._history.append((
            time, self._state.cwnd / self._mss, self._state.phase.name,
        ))

    def get_history(self) -> list[tuple[float, float, str]]:
        """Return (time, cwnd_segments, phase) history."""
        return list(self._history)


# --- Phase handlers ---

def _handle_startup(ctrl: BBRController, current_time: float) -> None:
    """Startup phase: exponentially increase to fill the pipe."""
    if ctrl._state.round_count > 1:
        prev_bw = ctrl._last_bw
        if ctrl._state.btl_bw > 0 and prev_bw > 0:
            growth = ctrl._state.btl_bw / prev_bw
            if growth < 1.25:
                ctrl._state.filled_pipe = True
                ctrl._state.phase = BBRPhase.DRAIN
    ctrl._last_bw = ctrl._state.btl_bw


def _handle_drain(ctrl: BBRController, current_time: float) -> None:
    """Drain phase: reduce inflight to match BDP."""
    if ctrl._state.btl_bw > 0 and ctrl._state.rt_prop < float("inf"):
        bdp = ctrl._state.btl_bw * ctrl._state.rt_prop
        if ctrl._state.cwnd <= bdp * 1.1:
            ctrl._state.phase = BBRPhase.PROBE_BW
            ctrl._state.probe_bw_cycle = 0


def _handle_probe_bw(ctrl: BBRController, current_time: float) -> None:
    """ProbeBW phase: cycle through gains to track bandwidth changes."""
    ctrl._state.probe_bw_cycle = (
        (ctrl._state.probe_bw_cycle + 1) % len(PROBE_BW_GAINS)
    )
    # Periodically enter ProbeRTT
    if (ctrl._state.round_count % 100 == 0
            and ctrl._state.phase != BBRPhase.PROBE_RTT):
        ctrl._state.phase = BBRPhase.PROBE_RTT
        ctrl._probe_rtt_start = current_time


def _handle_probe_rtt(ctrl: BBRController, current_time: float) -> None:
    """ProbeRTT phase: reduce inflight to get fresh RTT measurement."""
    ctrl._state.cwnd = max(4 * ctrl._mss, ctrl._state.cwnd)
    if current_time - ctrl._probe_rtt_start >= PROBE_RTT_DURATION:
        ctrl._state.phase = BBRPhase.PROBE_BW
        ctrl._state.probe_bw_cycle = 0


_PHASE_HANDLERS = {
    BBRPhase.STARTUP: _handle_startup,
    BBRPhase.DRAIN: _handle_drain,
    BBRPhase.PROBE_BW: _handle_probe_bw,
    BBRPhase.PROBE_RTT: _handle_probe_rtt,
}


def simulate_bbr(
    bandwidth_mbps: float, rtt_ms: float, loss_rate: float, duration_s: float,
) -> list[tuple[float, float]]:
    """Simulate BBR congestion control over time."""
    ctrl = BBRController()
    rtt = rtt_ms / 1000.0
    bw_bytes = bandwidth_mbps * 1e6 / 8.0
    t = 0.0
    data_points: list[tuple[float, float]] = []

    while t < duration_s:
        segments = max(1, ctrl.cwnd // MSS)
        delivered = 0
        for _ in range(segments):
            if random.random() >= loss_rate:
                delivered += MSS

        if delivered > 0:
            # Simulate delivery rate based on actual bandwidth
            actual_rate = min(delivered / rtt, bw_bytes)
            effective_rtt = rtt + (delivered / bw_bytes if bw_bytes > 0 else 0)
            ctrl.on_ack(delivered, effective_rtt, t)

        data_points.append((t, ctrl.cwnd / MSS))
        t += rtt

    return data_points


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="BBR Congestion Control Simulation")
    parser.add_argument("--bandwidth", type=float, default=100.0, help="Bandwidth Mbps")
    parser.add_argument("--rtt", type=float, default=50.0, help="RTT in ms")
    parser.add_argument("--loss", type=float, default=0.01, help="Loss rate (0-1)")
    parser.add_argument("--duration", type=float, default=60.0, help="Duration seconds")
    args = parser.parse_args()

    print(f"BBR Simulation: {args.bandwidth}Mbps, {args.rtt}ms RTT, {args.loss*100}% loss")
    points = simulate_bbr(args.bandwidth, args.rtt, args.loss, args.duration)
    cwnds = [p[1] for p in points]
    print(f"Duration: {args.duration}s ({len(points)} RTTs)")
    print(f"Avg cwnd: {sum(cwnds)/len(cwnds):.1f} seg, Max: {max(cwnds):.1f}, Min: {min(cwnds):.1f}")
