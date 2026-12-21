"""HTTP/1.x metadata. Bodies, cookies and credentials are never retained."""

_METHODS = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"OPTIONS ", b"PATCH ", b"CONNECT ")
_HEADERS = {"host", "user-agent", "content-type", "content-length", "server"}
_MAX_HEAD = 8192


def parse_http(data: bytes) -> dict | None:
    is_response = data.startswith(b"HTTP/1.")
    complete_line = b"\r\n" in data[:_MAX_HEAD]
    if not complete_line or (not is_response and not data.startswith(_METHODS)):
        return None
    lines = data[:_MAX_HEAD].split(b"\r\n\r\n", 1)[0].decode("latin-1").split("\r\n")
    parts = lines[0].split(" ", 2)
    if len(parts) < 2:
        return None
    if is_response:
        if not parts[1].isdigit():
            return None
        meta = {"kind": "response", "status": int(parts[1])}
    else:
        # The query string can carry tokens, so only the path is kept.
        meta = {"kind": "request", "method": parts[0], "path": parts[1].split("?", 1)[0][:512]}
    for line in lines[1:]:
        key, sep, value = line.partition(":")
        if sep and key.lower() in _HEADERS:
            meta[key.lower().replace("-", "_")] = value.strip()[:256]
    return meta
