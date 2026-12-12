"""pcap reader and TCP stream reassembly (stdlib only).

Reads classic libpcap files (what `tcpdump -w` writes) for Ethernet, Linux cooked (SLL/SLL2),
raw IP and BSD loopback link types, IPv4 and IPv6, and rebuilds TCP conversations in order
despite retransmits, overlaps and reordering.
"""
from __future__ import annotations

import socket
import struct
from dataclasses import dataclass, field

LINK_NULL, LINK_ETHERNET, LINK_RAW, LINK_RAW2, LINK_SLL, LINK_SLL2 = 0, 1, 101, 12, 113, 276
FIN, SYN, RST, ACK = 0x01, 0x02, 0x04, 0x10
MASK = 0xFFFFFFFF


class PcapError(Exception):
    pass


@dataclass
class Packet:
    ts: float
    src: str
    dst: str
    sport: int
    dport: int
    seq: int
    ack: int
    flags: int
    payload: bytes


def read_pcap(path):
    """Yield (timestamp, link_type, frame bytes)."""
    with open(path, "rb") as f:
        head = f.read(24)
        if len(head) < 24:
            raise PcapError(f"{path}: too short to be a pcap")
        magic = head[:4]
        if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            end = "<"
        elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            end = ">"
        elif magic == b"\x0a\x0d\x0d\x0a":
            raise PcapError(f"{path} is pcapng; capture with tcpdump -w or convert: editcap -F pcap in out")
        else:
            raise PcapError(f"{path}: not a pcap file")
        nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
        link = struct.unpack(end + "I", head[20:24])[0] & 0x0FFFFFFF
        while True:
            h = f.read(16)
            if len(h) < 16:
                return                      # clean end, or a capture cut off mid-header
            sec, frac, caplen, _ = struct.unpack(end + "IIII", h)
            data = f.read(caplen)
            if len(data) < caplen:
                return                      # file still being written
            yield sec + frac / (1e9 if nano else 1e6), link, data


def _ip_str(raw):
    return socket.inet_ntop(socket.AF_INET6 if len(raw) == 16 else socket.AF_INET, raw)


def parse_frame(ts, link, data):
    """Return a Packet for TCP over IP, else None."""
    try:
        if link == LINK_ETHERNET:
            etype, off = struct.unpack("!H", data[12:14])[0], 14
            while etype in (0x8100, 0x88A8):          # VLAN tags
                etype, off = struct.unpack("!H", data[off + 2:off + 4])[0], off + 4
        elif link == LINK_SLL:
            etype, off = struct.unpack("!H", data[14:16])[0], 16
        elif link == LINK_SLL2:
            etype, off = struct.unpack("!H", data[0:2])[0], 20
        elif link == LINK_NULL:
            etype, off = (0x0800 if data[0] == 2 else 0x86DD), 4
        elif link in (LINK_RAW, LINK_RAW2):
            etype, off = (0x0800 if data[0] >> 4 == 4 else 0x86DD), 0
        else:
            return None
        if etype == 0x0800:
            ihl = (data[off] & 0x0F) * 4
            total = struct.unpack("!H", data[off + 2:off + 4])[0]
            if data[off + 9] != 6:
                return None
            fragoff = struct.unpack("!H", data[off + 6:off + 8])[0] & 0x1FFF
            if fragoff:
                return None
            src, dst = _ip_str(data[off + 12:off + 16]), _ip_str(data[off + 16:off + 20])
            tcp = off + ihl
            end = min(len(data), off + total) if total else len(data)   # strip ethernet padding
        elif etype == 0x86DD:
            nxt, plen = data[off + 6], struct.unpack("!H", data[off + 4:off + 6])[0]
            src, dst = _ip_str(data[off + 8:off + 24]), _ip_str(data[off + 24:off + 40])
            tcp = off + 40
            while nxt in (0, 43, 60):                 # hop-by-hop, routing, destination options
                nxt, ln = data[tcp], data[tcp + 1]
                tcp += (ln + 1) * 8
            if nxt != 6:
                return None
            end = min(len(data), off + 40 + plen)
        else:
            return None
        sport, dport, seq, ack = struct.unpack("!HHII", data[tcp:tcp + 12])
        doff = (data[tcp + 12] >> 4) * 4
        flags = data[tcp + 13]
        return Packet(ts, src, dst, sport, dport, seq, ack, flags, bytes(data[tcp + doff:end]))
    except (IndexError, struct.error):
        return None


@dataclass
class Message:
    direction: int          # 0 client->server, 1 server->client
    ts: float
    data: bytes


@dataclass
class Stream:
    client: tuple
    server: tuple
    start: float
    end: float
    messages: list = field(default_factory=list)
    closed: bool = False


class _Half:
    """One direction of a TCP connection: orders segments and drops duplicates."""
    def __init__(self):
        self.next = None            # next expected sequence number
        self.pending = {}           # seq -> bytes, out of order

    def feed(self, seq, data, syn):
        out = b""
        if syn:
            seq = (seq + 1) & 0xFFFFFFFF
            self.next = self.next if self.next is not None else seq
        if self.next is None:
            self.next = seq
        if not data:
            return out
        diff = (seq - self.next) & 0xFFFFFFFF
        if diff > 0x7FFFFFFF:                        # starts before what we already have
            skip = (self.next - seq) & 0xFFFFFFFF
            if skip >= len(data):
                return out                           # pure retransmission
            data, seq = data[skip:], self.next
            diff = 0
        if diff == 0:
            out, self.next = data, (self.next + len(data)) & MASK
            progressed = True
            while progressed and self.pending:       # drain what is now contiguous
                progressed = False
                for s in list(self.pending):
                    if ((self.next - s) & MASK) < 0x80000000:        # segment starts at/before next
                        chunk = self.pending.pop(s)
                        skip = (self.next - s) & MASK
                        if skip < len(chunk):
                            chunk = chunk[skip:]
                            out += chunk
                            self.next = (self.next + len(chunk)) & MASK
                        progressed = True
                        break
        elif diff < (1 << 24):                       # a gap: keep it until the hole is filled
            if len(self.pending.get(seq, b"")) < len(data):
                self.pending[seq] = data
        return out


class Reassembler:
    """Feed packets, collect finished Streams."""
    def __init__(self, service_ports=None, idle_timeout=120.0):
        self.service_ports = set(service_ports or [])
        self.idle = idle_timeout
        self.flows = {}
        self.done = []

    def _orient(self, p):
        """(client, server) endpoints for the first packet of a connection."""
        a, b = (p.src, p.sport), (p.dst, p.dport)
        if p.flags & SYN and not p.flags & ACK:
            return a, b
        if p.flags & SYN and p.flags & ACK:
            return b, a
        if p.dport in self.service_ports and p.sport not in self.service_ports:
            return a, b
        if p.sport in self.service_ports and p.dport not in self.service_ports:
            return b, a
        return (a, b) if p.dport < p.sport or p.sport > 32767 else (b, a)

    def add(self, p: Packet):
        key = frozenset([(p.src, p.sport), (p.dst, p.dport)])
        flow = self.flows.get(key)
        if flow is not None and p.flags & SYN and not p.flags & ACK and flow["stream"].closed:
            self._finish(key)                        # port reuse after a close
            flow = None
        if flow is None:
            if not p.payload and not p.flags & SYN:
                return                               # stray ACK/FIN of a connection we never saw
            c, s = self._orient(p)
            flow = {"stream": Stream(c, s, p.ts, p.ts), "halves": (_Half(), _Half())}
            self.flows[key] = flow
        st = flow["stream"]
        st.end = p.ts
        d = 0 if (p.src, p.sport) == st.client else 1
        data = flow["halves"][d].feed(p.seq, p.payload, bool(p.flags & SYN))
        if data:
            if st.messages and st.messages[-1].direction == d:
                st.messages[-1].data += data
            else:
                st.messages.append(Message(d, p.ts, data))
        if p.flags & (FIN | RST):
            st.closed = True
            if p.flags & RST:
                self._finish(key)

    def expire(self, now):
        for key in [k for k, f in self.flows.items() if now - f["stream"].end > self.idle]:
            self._finish(key)

    def _finish(self, key):
        flow = self.flows.pop(key)
        if flow["stream"].messages:
            self.done.append(flow["stream"])

    def finish(self):
        for key in list(self.flows):
            self._finish(key)
        out, self.done = self.done, []
        return sorted(out, key=lambda s: s.start)


def streams_from_pcap(path, service_ports=None, idle_timeout=120.0):
    r = Reassembler(service_ports, idle_timeout)
    for n, (ts, link, data) in enumerate(read_pcap(path)):
        p = parse_frame(ts, link, data)
        if p:
            r.add(p)
            if n % 2000 == 0:
                r.expire(ts)
    return r.finish()
