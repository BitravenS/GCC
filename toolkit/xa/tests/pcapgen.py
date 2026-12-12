"""Build synthetic pcaps (TCP conversations) for tests."""
import socket
import struct


def _ip(ip):
    return socket.inet_pton(socket.AF_INET6 if ":" in ip else socket.AF_INET, ip)


class Net:
    def __init__(self, link=1, vlan=False):
        self.frames, self.link, self.vlan = [], link, vlan

    def frame(self, ts, src, sport, dst, dport, seq, ack, flags, payload=b""):
        tcp = struct.pack("!HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, 5 << 4, flags, 65535, 0, 0)
        if ":" in src:
            ip = struct.pack("!IHBB", 6 << 28, len(tcp) + len(payload), 6, 64) + _ip(src) + _ip(dst)
            etype = 0x86DD
        else:
            ip = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(tcp) + len(payload), 0, 0, 64, 6, 0) + _ip(src) + _ip(dst)
            etype = 0x0800
        body = ip + tcp + payload
        if self.link == 1:
            eth = b"\0" * 12
            eth += (struct.pack("!HHH", 0x8100, 5, etype) if self.vlan else struct.pack("!H", etype))
            frame = eth + body
        elif self.link == 113:
            frame = struct.pack("!HHH", 0, 1, 6) + b"\0" * 8 + struct.pack("!H", etype) + body
        elif self.link == 101:
            frame = body
        else:
            raise ValueError(self.link)
        self.frames.append((ts, frame))

    def write(self, path):
        with open(path, "wb") as f:
            f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, self.link))
            for ts, fr in self.frames:
                f.write(struct.pack("<IIII", int(ts), int((ts % 1) * 1e6), len(fr), len(fr)) + fr)
        return path


class Conn:
    """One TCP connection; each call appends frames to `net`."""
    def __init__(self, net, t, client, cport, server, sport, cseq=1000, sseq=5000, handshake=True):
        self.n, self.t = net, t
        self.c, self.cp, self.s, self.sp = client, cport, server, sport
        self.cseq, self.sseq = cseq, sseq
        if handshake:
            self._f(0, 0x02)
            self.cseq += 1
            self._f(1, 0x12)
            self.sseq += 1
            self._f(0, 0x10)

    def _f(self, d, flags, payload=b"", seq=None):
        self.t += 0.001
        if d == 0:
            self.n.frame(self.t, self.c, self.cp, self.s, self.sp, self.cseq if seq is None else seq, self.sseq, flags, payload)
        else:
            self.n.frame(self.t, self.s, self.sp, self.c, self.cp, self.sseq if seq is None else seq, self.cseq, flags, payload)

    def send(self, d, data, mss=None):
        mss = mss or len(data) or 1
        for i in range(0, len(data), mss):
            self._f(d, 0x18, data[i:i + mss])
            if d == 0:
                self.cseq += len(data[i:i + mss])
            else:
                self.sseq += len(data[i:i + mss])

    def send_shuffled(self, d, chunks, order, dup=()):
        """Send chunks in `order`; chunks in `dup` are sent twice. Seq numbers follow the logical stream."""
        base = self.cseq if d == 0 else self.sseq
        offs, off = [], 0
        for c in chunks:
            offs.append(off)
            off += len(c)
        for i in order:
            for _ in range(2 if i in dup else 1):
                self._f(d, 0x18, chunks[i], seq=base + offs[i])
        if d == 0:
            self.cseq += off
        else:
            self.sseq += off

    def close(self):
        self._f(0, 0x11)
        self.cseq += 1
        self._f(1, 0x11)
        self.sseq += 1
        self._f(0, 0x10)
        return self.t


def http_get(path, host="svc", extra=""):
    return f"GET {path} HTTP/1.1\r\nHost: {host}\r\n{extra}\r\n".encode()


def http_resp(body: bytes, status="200 OK", extra=""):
    return f"HTTP/1.1 {status}\r\nContent-Length: {len(body)}\r\n{extra}\r\n".encode() + body
