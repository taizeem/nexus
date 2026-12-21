"""TLS ClientHello / ServerHello metadata. Nothing is decrypted."""
import struct

_VERSIONS = {0x0300: "SSL3.0", 0x0301: "TLS1.0", 0x0302: "TLS1.1", 0x0303: "TLS1.2", 0x0304: "TLS1.3"}


class _Reader:
    def __init__(self, data: bytes):
        self.data, self.pos = data, 0

    def take(self, n: int) -> bytes:
        if self.pos + n > len(self.data):
            raise ValueError("truncated")
        chunk = self.data[self.pos:self.pos + n]
        self.pos += n
        return chunk

    def num(self, n: int) -> int:
        return int.from_bytes(self.take(n), "big")

    def vector(self, size: int) -> bytes:
        return self.take(self.num(size))


def parse_tls(data: bytes) -> dict | None:
    """Parse a hello contained in the first TLS record; None if absent/incomplete."""
    if len(data) < 9 or data[0] != 22 or data[1] != 3:
        return None
    length = struct.unpack_from("!H", data, 3)[0]
    try:
        r = _Reader(data[5:5 + length])
        kind = r.num(1)
        if kind not in (1, 2):
            return None
        h = _Reader(r.vector(3))
        version = h.num(2)
        h.take(32)
        h.vector(1)  # session id
        meta = {"kind": "client_hello" if kind == 1 else "server_hello"}
        if kind == 1:
            meta["cipher_count"] = len(h.vector(2)) // 2
            h.vector(1)
        else:
            meta["cipher"] = f"0x{h.num(2):04x}"
            h.take(1)
        if h.pos < len(h.data):
            ext = _Reader(h.vector(2))
            while ext.pos < len(ext.data):
                etype, body = ext.num(2), _Reader(ext.vector(2))
                if etype == 0 and kind == 1:
                    names = _Reader(body.vector(2))
                    if names.num(1) == 0:
                        meta["sni"] = names.vector(2).decode("ascii", "replace")
                elif etype == 16:
                    protos, alpn = _Reader(body.vector(2)), []
                    while protos.pos < len(protos.data):
                        alpn.append(protos.vector(1).decode("ascii", "replace"))
                    meta["alpn"] = alpn
                elif etype == 43:
                    if kind == 1:
                        raw = body.vector(1)
                        offered = [v for (v,) in struct.iter_unpack("!H", raw[:len(raw) // 2 * 2])]
                        version = max((v for v in offered if v in _VERSIONS), default=version)
                    else:
                        version = body.num(2)
        meta["version"] = _VERSIONS.get(version, f"0x{version:04x}")
        return meta
    except (ValueError, struct.error):
        return None
