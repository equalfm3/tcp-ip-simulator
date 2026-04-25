"""Discrete event simulation engine.

Provides a priority-queue-based event loop where events are processed
in timestamp order. Each event can schedule future events, enabling
accurate simulation of packet transmission, propagation delay, and timers.
"""

from __future__ import annotations

import argparse
import heapq
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Any, Callable, Optional


class EventType(Enum):
    """Types of simulation events."""

    PACKET_SEND = auto()
    PACKET_ARRIVE = auto()
    PACKET_ACK = auto()
    TIMER_EXPIRE = auto()
    APP_SEND = auto()
    APP_RECV = auto()
    CONNECTION_OPEN = auto()
    CONNECTION_CLOSE = auto()


@dataclass(order=True)
class Event:
    """A timestamped simulation event.

    Events are ordered by time, with sequence number breaking ties.

    Attributes:
        time: Simulation time when the event occurs.
        seq: Sequence number for tie-breaking (FIFO order).
        event_type: Type of event.
        data: Arbitrary event payload.
        callback: Function to call when the event fires.
    """

    time: float
    seq: int = field(compare=True)
    event_type: EventType = field(compare=False)
    data: Any = field(compare=False, default=None)
    callback: Optional[Callable[["Event", "EventLoop"], None]] = field(
        compare=False, default=None,
    )


class EventLoop:
    """Discrete event simulation engine using a min-heap priority queue.

    Events are processed in chronological order. Handlers can schedule
    new events, enabling chain reactions (e.g., packet send → arrive → ACK).

    Attributes:
        current_time: Current simulation time.
        events_processed: Total number of events processed.
    """

    def __init__(self) -> None:
        self._queue: list[Event] = []
        self._seq_counter: int = 0
        self.current_time: float = 0.0
        self.events_processed: int = 0
        self._handlers: dict[EventType, list[Callable[[Event, "EventLoop"], None]]] = {}
        self._trace: list[tuple[float, EventType, Any]] = []
        self._tracing: bool = False

    def schedule(
        self,
        time: float,
        event_type: EventType,
        data: Any = None,
        callback: Optional[Callable[[Event, "EventLoop"], None]] = None,
    ) -> Event:
        """Schedule an event at a future time.

        Args:
            time: Simulation time for the event (must be >= current_time).
            event_type: Type of event.
            data: Arbitrary payload.
            callback: Optional per-event callback (overrides registered handlers).

        Returns:
            The scheduled Event object.

        Raises:
            ValueError: If time is in the past.
        """
        if time < self.current_time:
            raise ValueError(
                f"Cannot schedule event in the past: {time} < {self.current_time}",
            )
        event = Event(
            time=time,
            seq=self._seq_counter,
            event_type=event_type,
            data=data,
            callback=callback,
        )
        self._seq_counter += 1
        heapq.heappush(self._queue, event)
        return event

    def register_handler(
        self,
        event_type: EventType,
        handler: Callable[[Event, "EventLoop"], None],
    ) -> None:
        """Register a handler for an event type.

        Args:
            event_type: Type of event to handle.
            handler: Function called when the event fires.
        """
        self._handlers.setdefault(event_type, []).append(handler)

    def run(self, until: Optional[float] = None, max_events: int = 100_000) -> int:
        """Run the simulation until a time limit or event count.

        Args:
            until: Stop at this simulation time (None = run until empty).
            max_events: Maximum events to process (safety limit).

        Returns:
            Number of events processed in this run.
        """
        count = 0
        while self._queue and count < max_events:
            event = self._queue[0]
            if until is not None and event.time > until:
                break

            heapq.heappop(self._queue)
            self.current_time = event.time
            self.events_processed += 1
            count += 1

            if self._tracing:
                self._trace.append((event.time, event.event_type, event.data))

            # Fire per-event callback or registered handlers
            if event.callback:
                event.callback(event, self)
            elif event.event_type in self._handlers:
                for handler in self._handlers[event.event_type]:
                    handler(event, self)

        return count

    def enable_tracing(self, enabled: bool = True) -> None:
        """Enable or disable event tracing.

        Args:
            enabled: Whether to record events for later inspection.
        """
        self._tracing = enabled

    def get_trace(self) -> list[tuple[float, EventType, Any]]:
        """Return the event trace log."""
        return list(self._trace)

    @property
    def pending_count(self) -> int:
        """Number of events still in the queue."""
        return len(self._queue)

    def clear(self) -> None:
        """Clear all pending events and reset."""
        self._queue.clear()
        self._seq_counter = 0
        self.current_time = 0.0
        self.events_processed = 0
        self._trace.clear()


def _demo_bulk_transfer() -> None:
    """Simulate a simplified bulk data transfer with ACKs."""
    loop = EventLoop()
    loop.enable_tracing()

    rtt = 0.05  # 50ms
    segments_to_send = 20
    sent = {"count": 0, "acked": 0}

    def on_send(event: Event, el: EventLoop) -> None:
        """Handle packet send event."""
        seq = event.data
        sent["count"] += 1
        # Schedule arrival after half RTT
        el.schedule(
            el.current_time + rtt / 2,
            EventType.PACKET_ARRIVE,
            data=seq,
        )

    def on_arrive(event: Event, el: EventLoop) -> None:
        """Handle packet arrival, generate ACK."""
        seq = event.data
        el.schedule(
            el.current_time + rtt / 2,
            EventType.PACKET_ACK,
            data=seq + 1,
        )

    def on_ack(event: Event, el: EventLoop) -> None:
        """Handle ACK, send next segment."""
        sent["acked"] += 1
        next_seq = event.data
        if next_seq < segments_to_send:
            el.schedule(el.current_time, EventType.PACKET_SEND, data=next_seq)

    loop.register_handler(EventType.PACKET_SEND, on_send)
    loop.register_handler(EventType.PACKET_ARRIVE, on_arrive)
    loop.register_handler(EventType.PACKET_ACK, on_ack)

    # Start with initial window of 4 segments
    for i in range(4):
        loop.schedule(0.0, EventType.PACKET_SEND, data=i)

    processed = loop.run(until=5.0)

    print(f"Processed {processed} events in {loop.current_time:.3f}s")
    print(f"Sent: {sent['count']}, ACKed: {sent['acked']}")

    trace = loop.get_trace()
    print(f"\nFirst 10 events:")
    for t, etype, data in trace[:10]:
        print(f"  t={t:.4f}s  {etype.name:20s}  data={data}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Discrete Event Simulation Engine")
    parser.add_argument(
        "--scenario", choices=["bulk-transfer"],
        default="bulk-transfer", help="Demo scenario",
    )
    parser.add_argument("--trace", action="store_true", help="Enable event tracing")
    parser.add_argument("--duration", type=float, default=30.0, help="Duration (s)")
    args = parser.parse_args()

    print("=== Discrete Event Simulation Demo ===")
    _demo_bulk_transfer()
