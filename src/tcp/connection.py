"""TCP connection management: handshake, data transfer, and teardown.

Integrates the state machine, retransmission timer, and receive buffer
into a complete TCP connection.
"""

from __future__ import annotations

import argparse
import random
from dataclasses import dataclass
from typing import Optional

from src.packet.tcp_segment import TCPFlags, TCPSegment
from src.tcp.state_machine import TCPState, TCPStateMachine
from src.tcp.retransmission import RetransmissionManager
from src.tcp.receiver import ReceiveBuffer

MSS: int = 1460


@dataclass
class ConnectionConfig:
    """Configuration for a TCP connection."""
    local_ip: str = "192.168.1.1"
    remote_ip: str = "10.0.0.1"
    local_port: int = 49152
    remote_port: int = 80
    recv_buffer_size: int = 65535
    initial_seq: Optional[int] = None


class TCPConnection:
    """A TCP connection combining state machine, retransmission, and flow control."""

    def __init__(self, config: Optional[ConnectionConfig] = None) -> None:
        """Initialize a TCP connection."""
        self.config = config or ConnectionConfig()
        isn = self.config.initial_seq
        if isn is None:
            isn = random.randint(0, 2**31)

        self.state_machine = TCPStateMachine(
            local_port=self.config.local_port,
            remote_port=self.config.remote_port,
            initial_seq=isn,
        )
        self.retransmit = RetransmissionManager()
        self.recv_buffer = ReceiveBuffer(
            buffer_size=self.config.recv_buffer_size,
            initial_seq=0,
        )
        self.send_buffer: bytearray = bytearray()
        self.snd_una: int = isn
        self.snd_nxt: int = isn
        self.cwnd: int = MSS * 10  # Initial congestion window
        self._outgoing: list[TCPSegment] = []
        self._log: list[str] = []

    @property
    def state(self) -> TCPState:
        """Current TCP state."""
        return self.state_machine.state

    @property
    def bytes_in_flight(self) -> int:
        """Number of unacknowledged bytes currently in the network."""
        return self.snd_nxt - self.snd_una

    @property
    def effective_window(self) -> int:
        """Effective send window: min(cwnd, receiver window) - bytes in flight."""
        return max(0, min(self.cwnd, self.recv_buffer.buffer_size) - self.bytes_in_flight)

    def listen(self) -> None:
        """Enter LISTEN state (server side)."""
        result = self.state_machine.passive_open()
        self._log.append(result.description)

    def connect(self, current_time: float = 0.0) -> list[TCPSegment]:
        """Initiate three-way handshake (client side)."""
        result = self.state_machine.active_open()
        self._log.append(result.description)
        self.snd_nxt = self.state_machine.local_seq
        if result.response:
            self.retransmit.on_send(
                result.response.seq_num, 1, current_time,
            )
            self._outgoing.append(result.response)
        return self._flush_outgoing()

    def on_segment_received(self, segment: TCPSegment, current_time: float = 0.0) -> list[TCPSegment]:
        """Process a received segment and return response segments."""
        # Process ACK for retransmission tracking
        if segment.is_ack:
            acked = self.retransmit.on_ack(segment.ack_num, current_time)
            if acked:
                self.snd_una = segment.ack_num

        # Process data payload
        if segment.payload and self.state == TCPState.ESTABLISHED:
            ack_num = self.recv_buffer.receive(
                segment.seq_num, segment.payload,
            )
            self.state_machine.remote_seq = ack_num
            # Send ACK for data
            ack_seg = TCPSegment(
                src_port=self.config.local_port,
                dst_port=self.config.remote_port,
                seq_num=self.snd_nxt,
                ack_num=ack_num,
                flags=TCPFlags.ACK,
                window_size=self.recv_buffer.window_size,
            )
            self._outgoing.append(ack_seg)
            self._log.append(f"Recv data seq={segment.seq_num}, send ACK={ack_num}")
            return self._flush_outgoing()

        # State machine transition
        result = self.state_machine.on_segment(segment)
        self._log.append(result.description)

        if result.response:
            if result.response.is_syn or result.response.is_fin:
                self.retransmit.on_send(
                    result.response.seq_num, 1, current_time,
                )
            self.snd_nxt = self.state_machine.local_seq
            self._outgoing.append(result.response)

        # Update recv buffer initial seq after handshake
        if self.state == TCPState.ESTABLISHED and self.recv_buffer.next_expected == 0:
            self.recv_buffer.next_expected = self.state_machine.remote_seq

        return self._flush_outgoing()

    def send(self, data: bytes, current_time: float = 0.0) -> list[TCPSegment]:
        """Queue data for sending and generate segments."""
        self.send_buffer.extend(data)
        return self._send_pending(current_time)

    def close_connection(self, current_time: float = 0.0) -> list[TCPSegment]:
        """Initiate graceful connection close."""
        result = self.state_machine.close()
        self._log.append(result.description)
        if result.response:
            self.retransmit.on_send(
                result.response.seq_num, 1, current_time,
            )
            self.snd_nxt = self.state_machine.local_seq
            self._outgoing.append(result.response)
        return self._flush_outgoing()

    def _send_pending(self, current_time: float) -> list[TCPSegment]:
        """Send as much pending data as the window allows."""
        segments: list[TCPSegment] = []
        while self.send_buffer and self.effective_window > 0:
            send_size = min(MSS, len(self.send_buffer), self.effective_window)
            data = bytes(self.send_buffer[:send_size])
            self.send_buffer = self.send_buffer[send_size:]

            seg = TCPSegment(
                src_port=self.config.local_port,
                dst_port=self.config.remote_port,
                seq_num=self.snd_nxt,
                ack_num=self.state_machine.remote_seq,
                flags=TCPFlags.ACK | TCPFlags.PSH,
                window_size=self.recv_buffer.window_size,
                payload=data,
            )
            self.retransmit.on_send(self.snd_nxt, len(data), current_time)
            self.snd_nxt += len(data)
            segments.append(seg)
            self._log.append(f"Send data seq={seg.seq_num}, len={len(data)}")

        self._outgoing.extend(segments)
        return self._flush_outgoing()

    def _flush_outgoing(self) -> list[TCPSegment]:
        """Return and clear the outgoing segment queue."""
        out = list(self._outgoing)
        self._outgoing.clear()
        return out

    def get_log(self) -> list[str]:
        """Return the connection event log."""
        return list(self._log)


def _run_handshake_demo() -> None:
    """Demonstrate a three-way handshake between client and server."""
    print("=" * 60)
    print("TCP Three-Way Handshake Demo")
    print("=" * 60)

    server_cfg = ConnectionConfig(
        local_ip="10.0.0.1", remote_ip="192.168.1.1",
        local_port=80, remote_port=49152, initial_seq=5000,
    )
    client_cfg = ConnectionConfig(
        local_ip="192.168.1.1", remote_ip="10.0.0.1",
        local_port=49152, remote_port=80, initial_seq=1000,
    )
    server = TCPConnection(server_cfg)
    client = TCPConnection(client_cfg)

    server.listen()
    syns = client.connect(0.0)
    resp = server.on_segment_received(syns[0], 0.025)
    resp = client.on_segment_received(resp[0], 0.050)
    server.on_segment_received(resp[0], 0.075)
    print(f"Client: {client.state.name}, Server: {server.state.name}")
    print("Connection established!")


def _run_flow_control_demo() -> None:
    """Demonstrate sliding window flow control."""
    print("=" * 60)
    print("Sliding Window Flow Control Demo")
    print("=" * 60)

    server_cfg = ConnectionConfig(
        local_ip="10.0.0.1", remote_ip="192.168.1.1",
        local_port=80, remote_port=49152, initial_seq=5000,
        recv_buffer_size=16384,
    )
    client_cfg = ConnectionConfig(
        local_ip="192.168.1.1", remote_ip="10.0.0.1",
        local_port=49152, remote_port=80, initial_seq=1000,
    )
    server = TCPConnection(server_cfg)
    client = TCPConnection(client_cfg)

    server.listen()
    syns = client.connect(0.0)
    resp = server.on_segment_received(syns[0], 0.025)
    resp = client.on_segment_received(resp[0], 0.050)
    server.on_segment_received(resp[0], 0.075)

    segments = client.send(b"X" * 10000, 0.1)
    print(f"Sent {len(segments)} segment(s), {sum(len(s.payload) for s in segments)} bytes")
    print(f"Bytes in flight: {client.bytes_in_flight}, Window: {client.effective_window}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="TCP Connection Demo")
    parser.add_argument(
        "--scenario", choices=["handshake", "flow-control"],
        default="handshake", help="Demo scenario to run",
    )
    parser.add_argument("--receiver-window", type=int, default=65535)
    parser.add_argument("--sender-rate", type=int, default=10000)
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()

    if args.scenario == "handshake":
        _run_handshake_demo()
    elif args.scenario == "flow-control":
        _run_flow_control_demo()
