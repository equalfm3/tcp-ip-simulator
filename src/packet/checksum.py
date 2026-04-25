"""Internet checksum computation per RFC 1071.

Provides one's-complement checksum used by IP, TCP, UDP, and ICMP headers.
The algorithm sums 16-bit words, folds carries, and returns the complement.
"""

from __future__ import annotations

import struct


def compute_checksum(data: bytes) -> int:
    """Compute the Internet checksum over a byte buffer.

    Args:
        data: Raw bytes to checksum. If odd-length, a zero byte is appended
            for the final 16-bit word.

    Returns:
        16-bit one's-complement checksum.
    """
    if len(data) % 2 == 1:
        data += b"\x00"

    total = 0
    for i in range(0, len(data), 2):
        word = (data[i] << 8) | data[i + 1]
        total += word

    # Fold 32-bit sum into 16 bits
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)

    return (~total) & 0xFFFF


def verify_checksum(data: bytes) -> bool:
    """Verify that a buffer's checksum is correct.

    When the checksum field is included in the data, the result should be zero
    (or 0xFFFF in one's-complement arithmetic).

    Args:
        data: Raw bytes including the checksum field.

    Returns:
        True if the checksum verifies correctly.
    """
    result = compute_checksum(data)
    return result == 0 or result == 0xFFFF


def tcp_pseudo_header_checksum(
    src_ip: str,
    dst_ip: str,
    tcp_length: int,
) -> int:
    """Compute the pseudo-header contribution for TCP checksum.

    The TCP checksum covers a pseudo-header containing source/dest IP,
    protocol number (6 for TCP), and TCP segment length.

    Args:
        src_ip: Source IPv4 address as dotted-quad string.
        dst_ip: Destination IPv4 address as dotted-quad string.
        tcp_length: Total length of the TCP segment in bytes.

    Returns:
        Partial checksum sum (not complemented) for the pseudo-header.
    """
    src_parts = [int(x) for x in src_ip.split(".")]
    dst_parts = [int(x) for x in dst_ip.split(".")]

    pseudo = struct.pack(
        "!4s4sBBH",
        bytes(src_parts),
        bytes(dst_parts),
        0,       # reserved
        6,       # protocol = TCP
        tcp_length,
    )
    # Return raw sum (caller will add TCP data sum and complement)
    total = 0
    for i in range(0, len(pseudo), 2):
        word = (pseudo[i] << 8) | pseudo[i + 1]
        total += word
    return total


if __name__ == "__main__":
    # Demo: checksum a small payload
    payload = b"Hello, TCP/IP!"
    cksum = compute_checksum(payload)
    print(f"Payload: {payload!r}")
    print(f"Checksum: 0x{cksum:04X}")

    # Embed checksum and verify
    padded = payload + (b"\x00" if len(payload) % 2 else b"")
    with_cksum = padded + struct.pack("!H", cksum)
    print(f"Verify (with checksum appended): {verify_checksum(with_cksum)}")

    # Pseudo-header demo
    ph = tcp_pseudo_header_checksum("192.168.1.1", "10.0.0.1", 40)
    print(f"Pseudo-header partial sum: 0x{ph:04X}")
