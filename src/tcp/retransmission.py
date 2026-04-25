"""Retransmission timer with exponential backoff and Karn's algorithm.

Implements RTT estimation using EWMA (Jacobson/Karels algorithm) and
correctly handles retransmission ambiguity per Karn's algorithm: RTT
samples from retransmitted segments are not used to update the estimate.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional


# RFC 6298 constants
INITIAL_RTO: float = 1.0       # seconds
MIN_RTO: float = 0.2           # seconds
MAX_RTO: float = 60.0          # seconds
ALPHA: float = 0.125           # SRTT smoothing factor
BETA: float = 0.25             # RTTVAR smoothing factor
CLOCK_GRANULARITY: float = 0.01  # 10ms timer granularity


@dataclass
class RTTEstimator:
    """Estimates round-trip time using Jacobson/Karels EWMA algorithm.

    Attributes:
        srtt: Smoothed RTT estimate (seconds).
        rttvar: RTT variance estimate (seconds).
        rto: Current retransmission timeout (seconds).
        initialized: Whether the first RTT sample has been processed.
    """

    srtt: float = 0.0
    rttvar: float = 0.0
    rto: float = INITIAL_RTO
    initialized: bool = False

    def update(self, rtt_sample: float) -> float:
        """Update RTT estimate with a new sample.

        Uses the Jacobson/Karels algorithm from RFC 6298:
          RTTVAR = (1 - beta) * RTTVAR + beta * |SRTT - R|
          SRTT   = (1 - alpha) * SRTT + alpha * R
          RTO    = SRTT + max(G, 4 * RTTVAR)

        Args:
            rtt_sample: Measured round-trip time in seconds.

        Returns:
            Updated RTO value.
        """
        if not self.initialized:
            self.srtt = rtt_sample
            self.rttvar = rtt_sample / 2.0
            self.initialized = True
        else:
            self.rttvar = (1 - BETA) * self.rttvar + BETA * abs(self.srtt - rtt_sample)
            self.srtt = (1 - ALPHA) * self.srtt + ALPHA * rtt_sample

        self.rto = self.srtt + max(CLOCK_GRANULARITY, 4.0 * self.rttvar)
        self.rto = max(MIN_RTO, min(MAX_RTO, self.rto))
        return self.rto


@dataclass
class PendingSegment:
    """A segment awaiting acknowledgment.

    Attributes:
        seq_num: Starting sequence number of the segment.
        data_len: Number of data bytes (or 1 for SYN/FIN).
        send_time: Simulation time when the segment was sent.
        retransmit_count: Number of times this segment has been retransmitted.
        is_retransmit: Whether the current send is a retransmission.
    """

    seq_num: int
    data_len: int
    send_time: float
    retransmit_count: int = 0
    is_retransmit: bool = False


class RetransmissionManager:
    """Manages retransmission timers and pending segments.

    Implements Karn's algorithm: RTT samples from retransmitted segments
    are discarded because the sender cannot determine whether the ACK
    corresponds to the original or the retransmission.

    Attributes:
        rtt_estimator: RTT estimation state.
        pending: Map of sequence number to pending segment info.
        total_retransmissions: Count of retransmissions performed.
    """

    def __init__(self) -> None:
        self.rtt_estimator = RTTEstimator()
        self.pending: dict[int, PendingSegment] = {}
        self.total_retransmissions: int = 0

    @property
    def rto(self) -> float:
        """Current retransmission timeout in seconds."""
        return self.rtt_estimator.rto

    def on_send(self, seq_num: int, data_len: int, send_time: float) -> None:
        """Record that a segment has been sent.

        Args:
            seq_num: Starting sequence number.
            data_len: Bytes of data (or 1 for SYN/FIN).
            send_time: Current simulation time.
        """
        if seq_num not in self.pending:
            self.pending[seq_num] = PendingSegment(
                seq_num=seq_num, data_len=data_len, send_time=send_time,
            )
        else:
            # Retransmission
            entry = self.pending[seq_num]
            entry.retransmit_count += 1
            entry.send_time = send_time
            entry.is_retransmit = True
            self.total_retransmissions += 1

    def on_ack(self, ack_num: int, recv_time: float) -> list[PendingSegment]:
        """Process a cumulative ACK.

        Acknowledges all pending segments with seq_num < ack_num.
        Updates RTT estimate only for non-retransmitted segments (Karn's).

        Args:
            ack_num: Cumulative acknowledgment number.
            recv_time: Current simulation time.

        Returns:
            List of acknowledged PendingSegment entries.
        """
        acked: list[PendingSegment] = []
        to_remove: list[int] = []

        for seq, entry in self.pending.items():
            if seq + entry.data_len <= ack_num:
                to_remove.append(seq)
                acked.append(entry)

                # Karn's algorithm: only use RTT from non-retransmitted segments
                if not entry.is_retransmit:
                    rtt_sample = recv_time - entry.send_time
                    if rtt_sample > 0:
                        self.rtt_estimator.update(rtt_sample)

        for seq in to_remove:
            del self.pending[seq]

        return acked

    def get_expired(self, current_time: float) -> list[PendingSegment]:
        """Find segments whose retransmission timer has expired.

        Args:
            current_time: Current simulation time.

        Returns:
            List of segments that need retransmission.
        """
        expired: list[PendingSegment] = []
        for entry in self.pending.values():
            deadline = entry.send_time + self.rto * (2 ** entry.retransmit_count)
            if current_time >= deadline:
                expired.append(entry)
        return expired

    def backoff(self) -> float:
        """Apply exponential backoff to the RTO.

        Returns:
            New RTO value after backoff.
        """
        self.rtt_estimator.rto = min(
            MAX_RTO, self.rtt_estimator.rto * 2.0,
        )
        return self.rtt_estimator.rto


if __name__ == "__main__":
    # Demo: RTT estimation and retransmission
    mgr = RetransmissionManager()

    print("=== RTT Estimation (Jacobson/Karels) ===")
    samples = [0.050, 0.048, 0.055, 0.045, 0.060, 0.052]
    for rtt in samples:
        rto = mgr.rtt_estimator.update(rtt)
        print(
            f"  Sample={rtt*1000:.1f}ms  SRTT={mgr.rtt_estimator.srtt*1000:.1f}ms  "
            f"RTTVAR={mgr.rtt_estimator.rttvar*1000:.1f}ms  RTO={rto*1000:.1f}ms"
        )

    print("\n=== Retransmission Tracking ===")
    mgr2 = RetransmissionManager()
    mgr2.on_send(seq_num=1000, data_len=500, send_time=0.0)
    mgr2.on_send(seq_num=1500, data_len=500, send_time=0.01)
    print(f"Pending: {len(mgr2.pending)} segments, RTO={mgr2.rto*1000:.0f}ms")

    acked = mgr2.on_ack(ack_num=1500, recv_time=0.05)
    print(f"ACK 1500: acknowledged {len(acked)} segment(s)")
    print(f"Pending: {len(mgr2.pending)} segment(s)")

    # Simulate timeout and retransmission
    expired = mgr2.get_expired(current_time=2.0)
    print(f"Expired at t=2.0s: {len(expired)} segment(s)")
    if expired:
        mgr2.on_send(expired[0].seq_num, expired[0].data_len, 2.0)
        print(f"Retransmitted seq={expired[0].seq_num}, count={mgr2.pending[expired[0].seq_num].retransmit_count}")
