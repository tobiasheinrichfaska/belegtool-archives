import tarfile, io
def _oct(v, n):
    return ("%0*o" % (n - 1, v)).encode() + b"\0"
def hdr(name, size=0, typeflag=b"0", linkname=b"", mode=0o644, extra_raw=None):
    h = bytearray(512)
    nb = name if isinstance(name, bytes) else name.encode("utf-8", "surrogateescape")
    h[0:len(nb[:100])] = nb[:100]
    h[100:108] = _oct(mode, 8); h[108:116] = _oct(0, 8); h[116:124] = _oct(0, 8)
    h[124:136] = _oct(size, 12) if isinstance(size, int) else size
    h[136:148] = _oct(0, 12)
    h[156:157] = typeflag
    h[157:157 + len(linkname)] = linkname
    h[257:263] = b"ustar\0"; h[263:265] = b"00"
    h[148:156] = b" " * 8
    chk = sum(h)
    h[148:156] = ("%06o\0 " % chk).encode()
    if extra_raw:
        for off, val in extra_raw.items():
            h[off:off + len(val)] = val
    return bytes(h)
def pad(data):
    return data + b"\0" * ((512 - len(data) % 512) % 512)
def pax(records):
    body = b""
    for k, v in records:
        rec = k + b"=" + v + b"\n"
        ln = len(rec) + 1
        while True:
            cand = str(ln).encode() + b" " + rec
            if len(cand) == ln:
                break
            ln = len(cand)
        body += cand
    return body
def pax_entry(records, next_name, next_size_field, data=b"", typeflag=b"0", linkname=b""):
    px = pax(records)
    out = hdr("PaxHeader/x", len(px), b"x") + pad(px)
    out += hdr(next_name, next_size_field, typeflag, linkname) + pad(data)
    return out
END = b"\0" * 1024
