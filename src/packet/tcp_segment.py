"""TCP segment construction and parsing.

Models TCP segments with flags (SYN, ACK, FIN, RST, PSH, URG),
sequence/acknowledgment numbers, window size, and options.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from enum import IntFlag
from typing import Optional

from src.packet.checksum import compute_checksum, tcp_pseudo_header_checksum


class TCPFlags(IntFlag):
    """TCP control flags."""

    FIN = 0x01
    SYN = 0x02
    RST = 0x04
    PSH = 0x08
    ACK = 0x10
    URG = 0x20


@dataclass
class TCPSegment:
    """TCP segment with header fields and payload.

    Attributes:
        src_port: Source port number (0-65535).
        dst_port: Destination port number (0-65535).
        seq_num: Sequence number.
        ack_num: Acknowledgment number.
        flags: TCP control flags (SYN, ACK, FIN, RST, PSH, URG).
        window_size: Receiver window size in bytes.
        payload: Segment data payload.
        urgent_pointer: Urgent data pointer (used with URG flag).
        options: Raw TCP options bytes.
        checksum: TCP checksum (computed on serialize).
    """

    src_port: int
    dst_port: int
    seq_num: int = 0
    ack_num: int = 0
    flags: int = 0
    window_size: int = 65535
    payload: bytes = b""
    urgent_pointer: int = 0
    options: bytes = b""
    checksum: int = 0

    @property
    def data_offset(self) -> int:
        """Header length in 32-bit words (minimum 5, increases with options)."""
        opt_len = len(self.options)
        # Pad options to 4-byte boundary
        padded = opt_len + ((4 - opt_len % 4) % 4) if opt_len else 0
        return 5 + padded // 4

    @property
    def header_length(self) -> int:
        """Header length in bytes."""
        return self.data_offset * 4

    @property
    def is_syn(self) -> bool:
        """Check if SYN flag is set."""
        return bool(self.flags & TCPFlags.SYN)

    @property
    def is_ack(self) -> bool:
        """Check if ACK flag is set."""
        return bool(self.flags & TCPFlags.ACK)

    @property
    def is_fin(self) -> bool:
        """Check if FIN flag is set."""
        return bool(self.flags & TCPFlags.FIN)

    @property
    def is_rst(self) -> bool:
        """Check if RST flag is set."""
        return bool(self.flags & TCPFlags.RST)

    def serialize(
        self,
        src_ip: str = "0.0.0.0",
        dst_ip: str = "0.0.0.0",
    ) -> bytes:
        """Serialize the TCP segment to bytes.

        Args:
            src_ip: Source IP for pseudo-header checksum.
            dst_ip: Destination IP for pseudo-header checksum.

        Returns:
            Raw bytes representing the TCP segment.
        """
        data_off_flags = (self.data_offset << 12) | (self.flags & 0x3F)
        opt_padded = self.options + b"\x00" * ((4 - len(self.options) % 4) % 4) if self.options else b""

        header = struct.pack(
            "!HHIIHHH",
            self.src_port,
            self.dst_port,
            self.seq_num & 0xFFFFFFFF,
            self.ack_num & 0xFFFFFFFF,
            data_off_flags,
            self.window_size,
            0,  # checksum placeholder
        )
        header += struct.pack("!H", self.urgent_pointer)
        header += opt_padded

        segment = header + self.payload
        tcp_len = len(segment)
        pseudo_sum = tcp_pseudo_header_checksum(src_ip, dst_ip, tcp_len)

        # Compute checksum over pseudo-header + segment
        raw_sum = pseudo_sum
        padded_seg = segment + (b"\x00" if len(segment) % 2 else b"")
        for i in range(0, len(padded_seg), 2):
            raw_sum += (padded_seg[i] << 8) | padded_seg[i + 1]
        while raw_sum >> 16:
            raw_sum = (raw_sum & 0xFFFF) + (raw_sum >> 16)
        self.checksum = (~raw_sum) & 0xFFFF

        # Insert checksum
        segment = segment[:16] + struct.pack("!H", self.checksum) + segment[18:]
        return segment

    @classmethod
    def parse(cls, data: bytes) -> TCPSegment:
        """Parse a TCP segment from raw bytes.

        Args:
            data: Raw bytes starting with the TCP header.

        Returns:
            Parsed TCPSegment instance.

        Raises:
            ValueError: If the data is too short for a TCP header.
        """
        if len(data) < 20:
            raise ValueError(f"TCP segment too short: {len(data)} bytes")

        (src_port, dst_port, seq_num, ack_num, data_off_flags,
         window_size, checksum, urgent_pointer) = struct.unpack(
            "!HHIIHHH H", data[:20],
        )

        data_offset = (data_off_flags >> 12) & 0x0F
        flags = data_off_flags & 0x3F
        header_len = data_offset * 4

        options = data[20:header_len] if header_len > 20 else b""
        payload = data[header_len:]

        return cls(
            src_port=src_port,
            dst_port=dst_port,
            seq_num=seq_num,
            ack_num=ack_num,
            flags=flags,
            window_size=window_size,
            payload=payload,
            urgent_pointer=urgent_pointer,
            options=options,
            checksum=checksum,
        )

    def flag_str(self) -> str:
        """Human-readable flag string like '[SYN, ACK]'."""
        names = []
        for f in TCPFlags:
            if self.flags & f:
                names.append(f.name)
        return f"[{', '.join(names)}]"

    def __repr__(self) -> str:
        return (
            f"TCPSegment({self.src_port}→{self.dst_port}, "
            f"seq={self.seq_num}, ack={self.ack_num}, "
            f"flags={self.flag_str()}, win={self.window_size}, "
            f"payload={len(self.payload)}B)"
        )


if __name__ == "__main__":
    # Demo: create a SYN segment, serialize, and parse
    syn = TCPSegment(
        src_port=49152,
        dst_port=80,
        seq_num=1000,
        flags=TCPFlags.SYN,
        window_size=65535,
    )
    raw = syn.serialize("192.168.1.1", "10.0.0.1")
    print(f"SYN segment: {syn}")
    print(f"Serialized:  {len(raw)} bytes")

    parsed = TCPSegment.parse(raw)
    print(f"Parsed:      {parsed}")

    # SYN+ACK
    syn_ack = TCPSegment(
        src_port=80,
        dst_port=49152,
        seq_num=5000,
        ack_num=1001,
        flags=TCPFlags.SYN | TCPFlags.ACK,
        window_size=32768,
    )
    print(f"\nSYN+ACK:     {syn_ack}")
    print(f"Flags:       {syn_ack.flag_str()}")
