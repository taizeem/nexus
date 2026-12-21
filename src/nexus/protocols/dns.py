"""DNS message parsing with compression-loop protection."""
import struct

QTYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 10: "NULL", 12: "PTR", 15: "MX",
          16: "TXT", 28: "AAAA", 33: "SRV", 65: "HTTPS", 255: "ANY"}


class DNSError(ValueError):
    pass


def read_name(data: bytes, offset: int) -> tuple[str, int]:
    """Return (name, offset after the name). Pointers must go strictly backwards."""
    labels, end, total, limit = [], None, 0, offset
    while True:
        if offset >= len(data):
            raise DNSError("name exceeds message")
        n = data[offset]
        if n & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                raise DNSError("truncated pointer")
            target = ((n & 0x3F) << 8) | data[offset + 1]
            if target >= limit:
                raise DNSError("forward or looping pointer")
            end = end if end is not None else offset + 2
            offset = limit = target
            continue
        if n & 0xC0:
            raise DNSError("reserved label type")
        offset += 1
        if n == 0:
            break
        total += n + 1
        if total > 255 or offset + n > len(data):
            raise DNSError("label or name too long")
        labels.append(data[offset:offset + n].decode("ascii", "backslashreplace"))
        offset += n
    return ".".join(labels), end if end is not None else offset


def parse_dns(data: bytes) -> dict:
    if len(data) < 12:
        raise DNSError("truncated header")
    ident, flags, qd, an, _, _ = struct.unpack_from("!HHHHHH", data)
    if qd > 32:
        raise DNSError("implausible question count")
    offset, questions = 12, []
    for _ in range(qd):
        name, offset = read_name(data, offset)
        if offset + 4 > len(data):
            raise DNSError("truncated question")
        qtype = struct.unpack_from("!H", data, offset)[0]
        offset += 4
        questions.append({"name": name.lower(), "type": QTYPES.get(qtype, str(qtype))})
    return {"id": ident, "response": bool(flags & 0x8000), "rcode": flags & 0x0F,
            "questions": questions, "answers": an}
