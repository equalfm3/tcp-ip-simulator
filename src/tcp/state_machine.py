"""Full TCP state machine with 11 states and all valid transitions.

Implements the TCP connection lifecycle from CLOSED through ESTABLISHED
to TIME_WAIT, following RFC 793 state transition rules.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum, auto
from typing import Callable, Optional

from src.packet.tcp_segment import TCPFlags, TCPSegment


class TCPState(Enum):
    """All 11 TCP connection states per RFC 793."""
    CLOSED = auto()
    LISTEN = auto()
    SYN_SENT = auto()
    SYN_RCVD = auto()
    ESTABLISHED = auto()
    FIN_WAIT_1 = auto()
    FIN_WAIT_2 = auto()
    CLOSING = auto()
    TIME_WAIT = auto()
    CLOSE_WAIT = auto()
    LAST_ACK = auto()


@dataclass
class TransitionResult:
    """Result of a state machine transition."""
    new_state: TCPState
    response: Optional[TCPSegment] = None
    description: str = ""


class TCPStateMachine:
    """TCP state machine managing connection lifecycle.

    Handles all valid state transitions triggered by received segments
    or application-level events (open, close, send).
    """

    def __init__(self, local_port: int = 0, remote_port: int = 0, initial_seq: int = 0) -> None:
        """Initialize the state machine in CLOSED state."""
        self.state = TCPState.CLOSED
        self.local_port = local_port
        self.remote_port = remote_port
        self.local_seq = initial_seq
        self.remote_seq = 0
        self._history: list[tuple[TCPState, TCPState, str]] = []

    def passive_open(self) -> TransitionResult:
        """Application calls listen (passive open)."""
        self._require_state(TCPState.CLOSED, "passive_open")
        return self._transition(TCPState.LISTEN, "Passive open → LISTEN")

    def active_open(self) -> TransitionResult:
        """Application initiates connection (active open), sends SYN."""
        self._require_state(TCPState.CLOSED, "active_open")
        syn = self._make_segment(TCPFlags.SYN)
        self.local_seq += 1
        return self._transition(TCPState.SYN_SENT, "Active open → SYN_SENT (send SYN)", syn)

    def close(self) -> TransitionResult:
        """Application requests connection close."""
        if self.state == TCPState.ESTABLISHED:
            fin = self._make_segment(TCPFlags.FIN | TCPFlags.ACK)
            self.local_seq += 1
            return self._transition(
                TCPState.FIN_WAIT_1, "Close → FIN_WAIT_1 (send FIN)", fin,
            )
        if self.state == TCPState.CLOSE_WAIT:
            fin = self._make_segment(TCPFlags.FIN | TCPFlags.ACK)
            self.local_seq += 1
            return self._transition(
                TCPState.LAST_ACK, "Close → LAST_ACK (send FIN)", fin,
            )
        if self.state == TCPState.LISTEN:
            return self._transition(TCPState.CLOSED, "Close → CLOSED")
        raise InvalidTransition(self.state, "close")

    def on_segment(self, segment: TCPSegment) -> TransitionResult:
        """Process a received TCP segment and perform state transition."""
        handler = _SEGMENT_HANDLERS.get(self.state)
        if handler is None:
            raise InvalidTransition(self.state, f"recv {_flag_str(segment.flags)}")
        return handler(self, segment)

    @property
    def history(self) -> list[tuple[TCPState, TCPState, str]]:
        """List of (old_state, new_state, description) transitions."""
        return list(self._history)

    def _transition(self, new_state: TCPState, description: str,
                    response: Optional[TCPSegment] = None) -> TransitionResult:
        old = self.state
        self.state = new_state
        self._history.append((old, new_state, description))
        return TransitionResult(new_state, response, description)

    def _require_state(self, expected: TCPState, action: str) -> None:
        if self.state != expected:
            raise InvalidTransition(self.state, action)

    def _make_segment(self, flags: int) -> TCPSegment:
        return TCPSegment(
            src_port=self.local_port, dst_port=self.remote_port,
            seq_num=self.local_seq, ack_num=self.remote_seq, flags=flags,
        )


# --- State-specific segment handlers ---

def _handle_listen(sm: TCPStateMachine, seg: TCPSegment) -> TransitionResult:
    if seg.flags & TCPFlags.SYN:
        sm.remote_seq = seg.seq_num + 1
        syn_ack = sm._make_segment(TCPFlags.SYN | TCPFlags.ACK)
        sm.local_seq += 1
        return sm._transition(TCPState.SYN_RCVD, "Recv SYN → SYN_RCVD", syn_ack)
    raise InvalidTransition(sm.state, f"recv {_flag_str(seg.flags)}")


def _handle_syn_sent(sm: TCPStateMachine, seg: TCPSegment) -> TransitionResult:
    if seg.flags & TCPFlags.SYN and seg.flags & TCPFlags.ACK:
        sm.remote_seq = seg.seq_num + 1
        ack = sm._make_segment(TCPFlags.ACK)
        return sm._transition(TCPState.ESTABLISHED, "Recv SYN+ACK → ESTABLISHED", ack)
    if seg.flags & TCPFlags.SYN:
        sm.remote_seq = seg.seq_num + 1
        syn_ack = sm._make_segment(TCPFlags.SYN | TCPFlags.ACK)
        return sm._transition(TCPState.SYN_RCVD, "Simultaneous open → SYN_RCVD", syn_ack)
    raise InvalidTransition(sm.state, f"recv {_flag_str(seg.flags)}")


def _handle_syn_rcvd(sm: TCPStateMachine, seg: TCPSegment) -> TransitionResult:
    if seg.flags & TCPFlags.ACK:
        return sm._transition(TCPState.ESTABLISHED, "Recv ACK → ESTABLISHED")
    if seg.flags & TCPFlags.RST:
        return sm._transition(TCPState.LISTEN, "Recv RST → LISTEN")
    raise InvalidTransition(sm.state, f"recv {_flag_str(seg.flags)}")


def _handle_established(sm: TCPStateMachine, seg: TCPSegment) -> TransitionResult:
    if seg.flags & TCPFlags.FIN:
        sm.remote_seq = seg.seq_num + 1
        ack = sm._make_segment(TCPFlags.ACK)
        return sm._transition(TCPState.CLOSE_WAIT, "Recv FIN → CLOSE_WAIT", ack)
    if seg.flags & TCPFlags.ACK:
        return TransitionResult(TCPState.ESTABLISHED, description="Recv ACK (data)")
    if seg.flags & TCPFlags.RST:
        return sm._transition(TCPState.CLOSED, "Recv RST → CLOSED")
    raise InvalidTransition(sm.state, f"recv {_flag_str(seg.flags)}")


def _handle_fin_wait_1(sm: TCPStateMachine, seg: TCPSegment) -> TransitionResult:
    if seg.flags & TCPFlags.FIN and seg.flags & TCPFlags.ACK:
        sm.remote_seq = seg.seq_num + 1
        ack = sm._make_segment(TCPFlags.ACK)
        return sm._transition(TCPState.TIME_WAIT, "Recv FIN+ACK → TIME_WAIT", ack)
    if seg.flags & TCPFlags.ACK:
        return sm._transition(TCPState.FIN_WAIT_2, "Recv ACK → FIN_WAIT_2")
    if seg.flags & TCPFlags.FIN:
        sm.remote_seq = seg.seq_num + 1
        ack = sm._make_segment(TCPFlags.ACK)
        return sm._transition(TCPState.CLOSING, "Simultaneous close → CLOSING", ack)
    raise InvalidTransition(sm.state, f"recv {_flag_str(seg.flags)}")


def _handle_fin_wait_2(sm: TCPStateMachine, seg: TCPSegment) -> TransitionResult:
    if seg.flags & TCPFlags.FIN:
        sm.remote_seq = seg.seq_num + 1
        ack = sm._make_segment(TCPFlags.ACK)
        return sm._transition(TCPState.TIME_WAIT, "Recv FIN → TIME_WAIT", ack)
    raise InvalidTransition(sm.state, f"recv {_flag_str(seg.flags)}")


def _handle_closing(sm: TCPStateMachine, seg: TCPSegment) -> TransitionResult:
    if seg.flags & TCPFlags.ACK:
        return sm._transition(TCPState.TIME_WAIT, "Recv ACK → TIME_WAIT")
    raise InvalidTransition(sm.state, f"recv {_flag_str(seg.flags)}")


def _handle_last_ack(sm: TCPStateMachine, seg: TCPSegment) -> TransitionResult:
    if seg.flags & TCPFlags.ACK:
        return sm._transition(TCPState.CLOSED, "Recv ACK → CLOSED")
    raise InvalidTransition(sm.state, f"recv {_flag_str(seg.flags)}")


_SEGMENT_HANDLERS: dict[TCPState, Callable[[TCPStateMachine, TCPSegment], TransitionResult]] = {
    TCPState.LISTEN: _handle_listen,
    TCPState.SYN_SENT: _handle_syn_sent,
    TCPState.SYN_RCVD: _handle_syn_rcvd,
    TCPState.ESTABLISHED: _handle_established,
    TCPState.FIN_WAIT_1: _handle_fin_wait_1,
    TCPState.FIN_WAIT_2: _handle_fin_wait_2,
    TCPState.CLOSING: _handle_closing,
    TCPState.LAST_ACK: _handle_last_ack,
}


class InvalidTransition(Exception):
    """Raised when a state transition is not valid."""

    def __init__(self, state: TCPState, action: str) -> None:
        super().__init__(f"Invalid transition: {action} in state {state.name}")
        self.state = state
        self.action = action


def _flag_str(flags: int) -> str:
    """Convert flags integer to readable string."""
    names = [f.name for f in TCPFlags if flags & f]
    return "+".join(names) if names else "none"


if __name__ == "__main__":
    # Demo: three-way handshake and teardown
    server = TCPStateMachine(local_port=80, remote_port=49152, initial_seq=5000)
    client = TCPStateMachine(local_port=49152, remote_port=80, initial_seq=1000)

    print("=== Three-Way Handshake ===")
    server.passive_open()
    result = client.active_open()
    result = server.on_segment(result.response)
    result = client.on_segment(result.response)
    server.on_segment(result.response)
    print(f"Client: {client.state.name}, Server: {server.state.name}")

    print("\n=== Connection Teardown ===")
    result = client.close()
    result = server.on_segment(result.response)
    result = server.close()
    result = client.on_segment(result.response)
    server.on_segment(result.response)
    print(f"Client: {client.state.name}, Server: {server.state.name}")

    print("\n=== Transition History (Client) ===")
    for old, new, desc in client.history:
        print(f"  {old.name:15s} → {new.name:15s}  {desc}")
