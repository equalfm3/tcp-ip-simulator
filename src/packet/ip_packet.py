"""IP packet construction and parsing.

Models IPv4 packet headers with fields for version, header length, TTL,
protocol, source/destination addresses, and header checksum.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Optional

from src.packet.checksum import compute_checksum


@dataclass
class IPPacket:
    """IPv4 packet with header fields and payload.

    Attributes:
        src_ip: Source address as dotted-quad string.
        dst_ip: Destination address as dotted-quad string.
        protocol: Upper-layer protocol number (6 = TCP, 17 = UDP).
        payload: Raw payload bytes (e.g. a TCP segment).
        ttl: Time to live (hop limit).
        identification: Packet identification for fragmentation.
        dscp: Differentiated Services Code Point.
        flags: 3-bit flags field (DF, MF).
        fragment_offset: Fragment offset in 8-byte units.
        version: IP version (always 4).
        ihl: Internet Header Length in 32-bit words.
        checksum: Header checksum (computed on serialize).
    """

    src_ip: str
    dst_ip: str
    protocol: int = 6  # TCP
    payload: bytes = b""
    ttl: int = 64
    identification: int = 0
    dscp: int = 0
    flags: int = 0x02  # Don't Fragment
    fragment_offset: int = 0
    version: int = 4
    ihl: int = 5  # No options → 20 bytes
    checksum: int = 0

    @property
    def total_length(self) -> int:
        """Total packet length in bytes (header + payload)."""
        return self.ihl * 4 + len(self.payload)

    def serialize(self) -> bytes:
        """Serialize the IP packet to bytes.

        Returns:
            Raw bytes representing the full IP packet.
        """
        ver_ihl = (self.version << 4) | self.ihl
        dscp_ecn = self.dscp << 2
        flags_frag = (self.flags << 13) | self.fragment_offset

        header = struct.pack(
            "!BBHHHBBH4s4s",
            ver_ihl,
            dscp_ecn,
            self.total_length,
            self.identification,
            flags_frag,
            self.ttl,
            self.protocol,
            0,  # checksum placeholder
            _ip_to_bytes(self.src_ip),
            _ip_to_bytes(self.dst_ip),
        )
        self.checksum = compute_checksum(header)
        header = header[:10] + struct.pack("!H", self.checksum) + header[12:]
        return header + self.payload

    @classmethod
    def parse(cls, data: bytes) -> IPPacket:
        """Parse an IP packet from raw bytes.

        Args:
            data: Raw bytes starting with the IP header.

        Returns:
            Parsed IPPacket instance.

        Raises:
            ValueError: If the data is too short or the version is not 4.
        """
        if len(data) < 20:
            raise ValueError(f"IP packet too short: {len(data)} bytes")

        ver_ihl = data[0]
        version = ver_ihl >> 4
        ihl = ver_ihl & 0x0F

        if version != 4:
            raise ValueError(f"Unsupported IP version: {version}")

        (dscp_ecn, total_length, identification, flags_frag,
         ttl, protocol, checksum) = struct.unpack("!BHHHBBH", data[1:12])

        src_ip = _bytes_to_ip(data[12:16])
        dst_ip = _bytes_to_ip(data[16:20])

        header_len = ihl * 4
        payload = data[header_len:total_length]

        return cls(
            src_ip=src_ip,
            dst_ip=dst_ip,
            protocol=protocol,
            payload=payload,
            ttl=ttl,
            identification=identification,
            dscp=dscp_ecn >> 2,
            flags=(flags_frag >> 13) & 0x07,
            fragment_offset=flags_frag & 0x1FFF,
            version=version,
            ihl=ihl,
            checksum=checksum,
        )

    def __repr__(self) -> str:
        return (
            f"IPPacket(src={self.src_ip}, dst={self.dst_ip}, "
            f"proto={self.protocol}, ttl={self.ttl}, "
            f"len={self.total_length})"
        )


def _ip_to_bytes(ip_str: str) -> bytes:
    """Convert dotted-quad IP string to 4 bytes."""
    return bytes(int(x) for x in ip_str.split("."))


def _bytes_to_ip(data: bytes) -> str:
    """Convert 4 bytes to dotted-quad IP string."""
    return ".".join(str(b) for b in data[:4])


if __name__ == "__main__":
    # Demo: create, serialize, and parse an IP packet
    pkt = IPPacket(
        src_ip="192.168.1.100",
        dst_ip="10.0.0.1",
        payload=b"Hello from IP layer!",
        ttl=128,
    )
    raw = pkt.serialize()
    print(f"Original:   {pkt}")
    print(f"Serialized: {len(raw)} bytes, header checksum=0x{pkt.checksum:04X}")

    parsed = IPPacket.parse(raw)
    print(f"Parsed:     {parsed}")
    print(f"Payload:    {parsed.payload!r}")
