# TCP/IP Simulator

A faithful simulation of the TCP/IP networking stack: packet parsing and construction, the full TCP state machine (three-way handshake through connection teardown), congestion control algorithms (CUBIC and BBR), and sliding-window flow control. Built in Python with event-driven simulation, allowing you to observe how packets traverse a network, how TCP recovers from loss, and how congestion control algorithms probe for bandwidth. Demonstrates the protocols that carry 90% of internet traffic and why getting congestion control right is the difference between a fast network and a collapsed one.

## Theory & Background

### The Problem TCP Solves

The internet is an unreliable network. Packets can be lost (router buffer overflow), reordered (different routing paths), duplicated (retransmission ambiguity), or corrupted (bit flips). The IP layer provides best-effort delivery — it will try to get your packet there, but makes no guarantees.

TCP (Transmission Control Protocol) builds a reliable, ordered byte stream on top of this unreliable substrate. It guarantees that data arrives completely, in order, and without corruption. It also provides **flow control** (don't overwhelm the receiver) and **congestion control** (don't overwhelm the network). These are fundamentally different problems: flow control is about the endpoint's capacity, congestion control is about the network's capacity.

### Packet Structure

Every TCP segment is encapsulated in an IP packet. The key fields that drive TCP's behavior are:

| Field | Size | Purpose |
|-------|------|---------|
| Source/Dest Port | 16 bits each | Identify the connection endpoints |
| Sequence Number | 32 bits | Position of this segment's data in the byte stream |
| Acknowledgment Number | 32 bits | Next byte the receiver expects |
| Flags (SYN, ACK, FIN, RST) | 6 bits | Control connection state transitions |
| Window Size | 16 bits | Receiver's available buffer space |
| Checksum | 16 bits | Error detection |

The **sequence number** is the core mechanism for ordering and reliability. Each byte in the stream has a unique sequence number. The receiver uses acknowledgments to tell the sender which bytes it has received:

```math
\text{ACK}(n) \implies \text{all bytes with sequence number} < n \text{ have been received}
```

This is **cumulative acknowledgment** — a single ACK covers all data up to that point. If the receiver gets bytes 0-999 and 2000-2999 but not 1000-1999, it can only ACK 1000 (the next expected byte), even though it has data beyond the gap.

### The TCP State Machine

A TCP connection goes through a well-defined sequence of states. The three-way handshake establishes the connection, data transfer occurs in the ESTABLISHED state, and a four-way handshake tears it down. Every state transition is triggered by either sending or receiving a specific segment.

```mermaid
stateDiagram-v2
    [*] --> CLOSED
    CLOSED --> LISTEN: passive open
    CLOSED --> SYN_SENT: active open (send SYN)

    LISTEN --> SYN_RCVD: recv SYN, send SYN+ACK
    SYN_SENT --> ESTABLISHED: recv SYN+ACK, send ACK
    SYN_RCVD --> ESTABLISHED: recv ACK

    ESTABLISHED --> FIN_WAIT_1: close (send FIN)
    ESTABLISHED --> CLOSE_WAIT: recv FIN, send ACK

    FIN_WAIT_1 --> FIN_WAIT_2: recv ACK
    FIN_WAIT_1 --> CLOSING: recv FIN, send ACK
    FIN_WAIT_1 --> TIME_WAIT: recv FIN+ACK, send ACK

    FIN_WAIT_2 --> TIME_WAIT: recv FIN, send ACK
    CLOSING --> TIME_WAIT: recv ACK
    CLOSE_WAIT --> LAST_ACK: close (send FIN)
    LAST_ACK --> CLOSED: recv ACK

    TIME_WAIT --> CLOSED: timeout (2 × MSL)

    note right of ESTABLISHED: Data transfer happens here
    note right of TIME_WAIT: Wait for stale packets to expire
```

The **three-way handshake** (SYN → SYN+ACK → ACK) serves two purposes: it synchronizes sequence numbers between both sides, and it verifies that both sides can send and receive. The **TIME_WAIT** state after closing exists to handle delayed packets from the old connection — without it, a new connection on the same port could receive stale data from the previous one.

### Sliding Window Flow Control

Flow control prevents a fast sender from overwhelming a slow receiver. The receiver advertises a **window size** $W$ — the number of bytes it can buffer. The sender must not have more than $W$ unacknowledged bytes in flight:

```math
\text{bytes\_in\_flight} = \text{SND.NXT} - \text{SND.UNA} \leq W
```

where $\text{SND.NXT}$ is the next sequence number to send and $\text{SND.UNA}$ is the oldest unacknowledged sequence number.

The window **slides** forward as acknowledgments arrive. When the receiver processes data and frees buffer space, it advertises a larger window. When its buffer fills up, it advertises a smaller window (potentially zero, which pauses the sender).

The **effective sending rate** is bounded by the window size and the round-trip time:

```math
\text{throughput} \leq \frac{W}{RTT}
```

This is the **bandwidth-delay product (BDP)** — the amount of data that can be "in the pipe" at any moment. For a 100 Mbps link with 50 ms RTT, the BDP is $100 \times 10^6 \times 0.05 / 8 = 625$ KB. If the window is smaller than the BDP, the link is underutilized.

### Congestion Control: CUBIC

Congestion control is TCP's mechanism for discovering the network's capacity without causing collapse. Unlike flow control (which is told the limit by the receiver), congestion control must **infer** the limit from indirect signals — primarily packet loss.

**CUBIC** (used by Linux since 2006) models the congestion window as a cubic function of time since the last loss event:

```math
W(t) = C \cdot (t - K)^3 + W_{\max}
```

where $W_{\max}$ is the window size when loss was last detected, $C = 0.4$ is a scaling constant, and $K$ is the time period to reach $W_{\max}$ again:

```math
K = \sqrt[3]{\frac{W_{\max} \cdot \beta}{C}}
```

where $\beta = 0.7$ is the multiplicative decrease factor (on loss, the window is reduced to $\beta \cdot W_{\max}$).

The cubic function has three phases:
1. **Concave growth** (below $W_{\max}$): Rapid increase to probe back toward the previous capacity
2. **Plateau** (near $W_{\max}$): Slow, cautious probing around the known capacity
3. **Convex growth** (above $W_{\max}$): Aggressive probing for additional capacity

This shape is ideal: it quickly recovers lost throughput, then carefully probes for more. The cubic function is independent of RTT, making CUBIC fair across connections with different round-trip times — a major advantage over the older TCP Reno algorithm where throughput scales as $\frac{1}{RTT}$.

### Congestion Control: BBR

**BBR** (Bottleneck Bandwidth and Round-trip propagation time), developed by Google, takes a fundamentally different approach. Instead of using loss as a congestion signal, BBR explicitly estimates two quantities:

```math
\text{BtlBw} = \max\left(\frac{\text{delivered}}{\Delta t}\right) \quad \text{(bottleneck bandwidth)}
```

```math
\text{RTprop} = \min(\text{RTT samples}) \quad \text{(minimum round-trip time)}
```

The optimal operating point is to send at rate $\text{BtlBw}$ with $\text{BtlBw} \times \text{RTprop}$ bytes in flight. BBR cycles through four phases to maintain accurate estimates:

1. **Startup**: Exponentially increase sending rate to discover BtlBw (like slow start)
2. **Drain**: Reduce rate to drain the queue built during startup
3. **ProbeBW**: Cycle between slightly above and below BtlBw to track changes
4. **ProbeRTT**: Periodically reduce inflight data to get a fresh RTprop measurement

BBR achieves 2-25x better throughput than CUBIC on lossy links because it doesn't interpret random loss as congestion. On a 1% loss link, CUBIC reduces its window dramatically, while BBR maintains full throughput as long as the bottleneck bandwidth hasn't changed.

```mermaid
sequenceDiagram
    participant S as Sender
    participant N as Network (bottleneck)
    participant R as Receiver

    Note over S,R: CUBIC: Loss-based congestion control
    S->>N: Send at window W
    N->>R: Deliver (some packets dropped)
    R->>S: ACK (cumulative)
    Note over S: Detect loss → W = β × W_max
    S->>N: Send at reduced window
    Note over S: Cubic growth: W(t) = C(t-K)³ + W_max

    Note over S,R: BBR: Model-based congestion control
    S->>N: Send at estimated BtlBw
    N->>R: Deliver
    R->>S: ACK with timing info
    Note over S: Update BtlBw = max(delivered/Δt)
    Note over S: Update RTprop = min(RTT)
    S->>N: Adjust rate to BtlBw × RTprop
```

### Simulation Timeline

```mermaid
gantt
    title TCP Connection Lifecycle
    dateFormat X
    axisFormat %s

    section Handshake
        SYN                    :0, 1
        SYN+ACK                :1, 2
        ACK                    :2, 3

    section Slow Start
        cwnd = 1 MSS           :3, 4
        cwnd = 2 MSS           :4, 5
        cwnd = 4 MSS           :5, 6
        cwnd = 8 MSS           :6, 7

    section Congestion Avoidance
        CUBIC growth           :7, 15
        Packet loss detected   :15, 16
        Window reduction       :16, 17
        Recovery + probe       :17, 25

    section Teardown
        FIN                    :25, 26
        FIN+ACK                :26, 27
        ACK                    :27, 28
        TIME_WAIT              :28, 32
```

### Tradeoffs and Alternatives

| Aspect | This Implementation | Alternative | Tradeoff |
|--------|-------------------|-------------|----------|
| **Congestion control** | CUBIC + BBR | TCP Reno, DCTCP, Copa | CUBIC is the Linux default and RTT-fair; BBR excels on lossy links; DCTCP is optimized for data centers with ECN support |
| **Loss detection** | Triple duplicate ACK + timeout | RACK (Recent ACK), QUIC | Triple dup-ACK is simple but slow for tail losses; RACK uses timing for faster detection; QUIC avoids retransmission ambiguity entirely |
| **Flow control** | Receiver window (rwnd) | Credit-based (ATM) | Window-based is simple and self-clocking; credit-based provides finer-grained control but adds protocol complexity |
| **Simulation model** | Discrete event simulation | Packet-level (ns-3), fluid model | Discrete event is accurate and debuggable; ns-3 is more realistic but heavyweight; fluid models are fast but lose packet-level detail |
| **ACK strategy** | Cumulative ACK | Selective ACK (SACK) | Cumulative is simple but causes head-of-line blocking on loss; SACK allows the sender to retransmit only missing segments, improving recovery by 20-40% |

### Key References

- Jacobson, "Congestion Avoidance and Control" (1988) — [ACM SIGCOMM](https://doi.org/10.1145/52324.52356)
- Ha, Rhee & Xu, "CUBIC: A New TCP-Friendly High-Speed TCP Variant" (2008) — [ACM OSR](https://doi.org/10.1145/1400097.1400105)
- Cardwell et al., "BBR: Congestion-Based Congestion Control" (2017) — [ACM Queue](https://queue.acm.org/detail.cfm?id=3022184)
- Stevens, "TCP/IP Illustrated, Volume 1" (2nd ed., 2011) — the definitive TCP reference
- Fall & Stevens, "TCP/IP Illustrated, Volume 2: The Implementation" (1995) — BSD TCP implementation walkthrough

## Real-World Applications

TCP/IP is the protocol that carries virtually all internet traffic. Understanding its internals — especially congestion control — is critical for anyone building networked systems, optimizing content delivery, or diagnosing performance problems. The difference between a well-tuned and poorly-tuned TCP stack can be 10x in throughput on real-world networks.

| Industry | Use Case | Impact |
|----------|----------|--------|
| **Network engineering** | Tuning TCP parameters (buffer sizes, congestion algorithm selection, initial window) for specific link characteristics in enterprise and ISP networks | Proper tuning can recover 30-50% of wasted bandwidth on high-latency or lossy links |
| **CDN optimization** | Content delivery networks (Cloudflare, Akamai) use custom congestion control (BBR variants) to maximize throughput to end users across diverse network conditions | BBR-based CDNs achieve 2-10x better throughput than CUBIC on intercontinental or mobile links with packet loss |
| **Cloud networking** | Data center TCP variants (DCTCP, TIMELY) optimized for the low-latency, high-bandwidth, shallow-buffer environment inside cloud data centers | Reduces tail latency by 50-90% for microservice communication by keeping switch buffer occupancy low |
| **IoT protocols** | Lightweight TCP alternatives (MQTT over TCP, CoAP over UDP) for constrained devices where full TCP is too heavy | Enables reliable communication on devices with kilobytes of RAM and intermittent connectivity |
| **Education** | Network simulation tools (ns-3, Mininet, this project) that let students observe packet-level behavior, congestion window dynamics, and protocol state machines | Transforms abstract protocol specifications into observable, debuggable behavior that students can experiment with |

## Project Structure

```
tcp-ip-simulator/
├── src/
│   ├── __init__.py
│   ├── packet/
│   │   ├── __init__.py
│   │   ├── ip_packet.py           # IP packet construction and parsing (header fields, checksum)
│   │   ├── tcp_segment.py         # TCP segment with flags, sequence numbers, and options
│   │   └── checksum.py            # Internet checksum computation (RFC 1071)
│   ├── tcp/
│   │   ├── __init__.py
│   │   ├── state_machine.py       # Full TCP state machine (11 states, all transitions)
│   │   ├── connection.py          # TCP connection management (handshake, data transfer, teardown)
│   │   ├── retransmission.py      # Retransmission timer with exponential backoff (Karn's algorithm)
│   │   └── receiver.py            # Receive buffer, reordering, and cumulative ACK generation
│   ├── congestion/
│   │   ├── __init__.py
│   │   ├── cubic.py               # CUBIC congestion control with cubic window function
│   │   ├── bbr.py                 # BBR congestion control with bandwidth and RTT estimation
│   │   └── slow_start.py          # Slow start and congestion avoidance (shared base)
│   └── simulation/
│       ├── __init__.py
│       ├── network.py             # Simulated network with configurable delay, loss, and bandwidth
│       ├── event_loop.py          # Discrete event simulation engine
│       └── metrics.py             # Throughput, RTT, loss rate, and fairness metrics collection
├── requirements.txt
├── .gitignore
└── README.md
```

## Quick Start

```bash
pip install -r requirements.txt

# Simulate a TCP three-way handshake and observe state transitions
python -m src.tcp.connection --scenario handshake --verbose

# Run a data transfer with CUBIC congestion control
python -m src.congestion.cubic --bandwidth 100 --rtt 50 --loss 0.01 --duration 60

# Compare CUBIC vs BBR on a lossy link
python -m src.simulation.network --algorithm cubic,bbr --bandwidth 50 --rtt 100 --loss 0.02

# Observe sliding window flow control with a slow receiver
python -m src.tcp.connection --scenario flow-control --receiver-window 16384 --sender-rate 10000

# Full simulation with packet-level trace
python -m src.simulation.event_loop --scenario bulk-transfer --trace --duration 30
```

## Implementation Details

### What makes this non-trivial

- **Faithful TCP state machine**: The implementation models all 11 TCP states and every valid transition, including edge cases like simultaneous open (both sides send SYN at the same time) and simultaneous close. Each state transition validates the received segment's flags and sequence numbers before proceeding, matching RFC 793 behavior.
- **Retransmission with Karn's algorithm**: The retransmission timer uses exponential weighted moving average (EWMA) for RTT estimation, but must not update the estimate from retransmitted segments (Karn's algorithm) because the sender can't tell if the ACK is for the original or the retransmission. The implementation correctly handles this ambiguity and uses exponential backoff on repeated timeouts.
- **CUBIC's cubic function**: The congestion window follows a true cubic curve parameterized by the time since last loss. The implementation computes the cube root for $K$ using Newton's method, handles the transition between concave and convex regions, and falls back to standard TCP behavior (Reno-friendly mode) when CUBIC would be slower than Reno.
- **BBR's bandwidth estimation**: BBR maintains a windowed max-filter over delivery rate samples to estimate bottleneck bandwidth. The implementation tracks per-packet delivery timestamps, computes instantaneous delivery rates, and uses a 10-RTT sliding window to filter out noise while remaining responsive to bandwidth changes.
- **Discrete event simulation**: The simulation engine uses a priority queue of timestamped events (packet sent, packet received, timer expired, ACK generated). Events are processed in timestamp order, and each event can schedule future events. This allows accurate simulation of arbitrary network topologies with configurable per-link delay, bandwidth, and loss rate.
