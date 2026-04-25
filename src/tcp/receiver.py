"""TCP receive buffer with reordering and cumulative ACK generation.

Manages the receiver side of a TCP connection: buffering out-of-order
segments, advancing the cumulative ACK, and tracking the receive window.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional


@dataclass
class BufferedSegment:
    """A segment held in the receive buffer.

    Attributes:
        seq_num: Starting sequence number of the data.
        data: Payload bytes.
    """

    seq_num: int
    data: bytes

    @property
    def end_seq(self) -> int:
        """Sequence number just past the last byte."""
        return self.seq_num + len(self.data)


class ReceiveBuffer:
    """TCP receive buffer with out-of-order segment handling.

    Implements the receiver side of TCP flow control. Segments arriving
    out of order are buffered until the gap is filled. The cumulative
    ACK advances only when contiguous data is available.

    Attributes:
        next_expected: Next sequence number the receiver expects (cumulative ACK).
        buffer_size: Maximum buffer capacity in bytes.
        delivered: Total bytes delivered to the application.
    """

    def __init__(self, buffer_size: int = 65535, initial_seq: int = 0) -> None:
        """Initialize the receive buffer.

        Args:
            buffer_size: Maximum receive buffer size in bytes.
            initial_seq: Initial expected sequence number.
        """
        self.next_expected: int = initial_seq
        self.buffer_size: int = buffer_size
        self._ooo_segments: list[BufferedSegment] = []
        self._reassembled: bytearray = bytearray()
        self.delivered: int = 0
        self._dup_ack_count: int = 0

    @property
    def window_size(self) -> int:
        """Available receive window (advertised to sender)."""
        buffered = sum(len(s.data) for s in self._ooo_segments) + len(self._reassembled)
        return max(0, self.buffer_size - buffered)

    @property
    def dup_ack_count(self) -> int:
        """Number of consecutive duplicate ACKs generated."""
        return self._dup_ack_count

    def receive(self, seq_num: int, data: bytes) -> int:
        """Process a received data segment.

        Buffers the data and advances the cumulative ACK if possible.
        Out-of-order segments are stored for later reassembly.

        Args:
            seq_num: Starting sequence number of the data.
            data: Payload bytes.

        Returns:
            The cumulative ACK number to send back.
        """
        if not data:
            return self.next_expected

        seg = BufferedSegment(seq_num=seq_num, data=data)

        # Drop if entirely before next_expected (duplicate)
        if seg.end_seq <= self.next_expected:
            self._dup_ack_count += 1
            return self.next_expected

        # Drop if beyond receive window
        if seq_num >= self.next_expected + self.buffer_size:
            return self.next_expected

        # Trim overlap with already-received data
        if seq_num < self.next_expected:
            trim = self.next_expected - seq_num
            seg = BufferedSegment(seq_num=self.next_expected, data=data[trim:])

        # Check if this is in-order
        if seg.seq_num == self.next_expected:
            self._dup_ack_count = 0
            self._reassembled.extend(seg.data)
            self.next_expected = seg.end_seq
            self._try_reassemble()
        else:
            # Out of order — buffer it
            self._dup_ack_count += 1
            self._insert_ooo(seg)

        return self.next_expected

    def read(self, max_bytes: Optional[int] = None) -> bytes:
        """Read reassembled data from the buffer (application read).

        Args:
            max_bytes: Maximum bytes to read. None reads all available.

        Returns:
            Reassembled data bytes.
        """
        if max_bytes is None:
            max_bytes = len(self._reassembled)
        data = bytes(self._reassembled[:max_bytes])
        self._reassembled = self._reassembled[max_bytes:]
        self.delivered += len(data)
        return data

    @property
    def available(self) -> int:
        """Number of reassembled bytes available to read."""
        return len(self._reassembled)

    def _insert_ooo(self, seg: BufferedSegment) -> None:
        """Insert a segment into the out-of-order buffer, maintaining order."""
        # Remove duplicates/overlaps
        merged: list[BufferedSegment] = []
        for existing in self._ooo_segments:
            if seg.end_seq <= existing.seq_num or seg.seq_num >= existing.end_seq:
                merged.append(existing)
            # else: overlap, drop the existing one in favor of new
        merged.append(seg)
        merged.sort(key=lambda s: s.seq_num)
        self._ooo_segments = merged

    def _try_reassemble(self) -> None:
        """Try to reassemble contiguous segments from the OOO buffer."""
        changed = True
        while changed:
            changed = False
            remaining: list[BufferedSegment] = []
            for seg in self._ooo_segments:
                if seg.seq_num <= self.next_expected:
                    if seg.end_seq > self.next_expected:
                        # Partial overlap — take the new part
                        offset = self.next_expected - seg.seq_num
                        self._reassembled.extend(seg.data[offset:])
                        self.next_expected = seg.end_seq
                        changed = True
                    # else: fully covered, drop
                else:
                    remaining.append(seg)
            self._ooo_segments = remaining


if __name__ == "__main__":
    # Demo: in-order and out-of-order reception
    buf = ReceiveBuffer(buffer_size=4096, initial_seq=0)

    print("=== In-Order Reception ===")
    ack = buf.receive(0, b"Hello")
    print(f"Recv seq=0 'Hello'  → ACK={ack}, available={buf.available}")

    ack = buf.receive(5, b" World")
    print(f"Recv seq=5 ' World' → ACK={ack}, available={buf.available}")

    data = buf.read()
    print(f"App read: {data!r}")

    print("\n=== Out-of-Order Reception ===")
    buf2 = ReceiveBuffer(buffer_size=4096, initial_seq=100)

    ack = buf2.receive(110, b"BBBBBBBBBB")  # 10 bytes at seq 110 (gap!)
    print(f"Recv seq=110 (OOO)  → ACK={ack} (still expects 100)")

    ack = buf2.receive(130, b"DDDDDDDDDD")  # Another gap
    print(f"Recv seq=130 (OOO)  → ACK={ack}")

    ack = buf2.receive(100, b"AAAAAAAAAA")  # Fill the first gap
    print(f"Recv seq=100 (fill)  → ACK={ack} (reassembled through 120)")

    ack = buf2.receive(120, b"CCCCCCCCCC")  # Fill second gap
    print(f"Recv seq=120 (fill)  → ACK={ack} (reassembled through 140)")

    data = buf2.read()
    print(f"App read: {len(data)} bytes, window={buf2.window_size}")
