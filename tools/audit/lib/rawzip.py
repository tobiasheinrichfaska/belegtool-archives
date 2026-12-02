import struct, zlib
def deflate_raw(data):
    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    return c.compress(data) + c.flush()

def lfh(name, method, flags, crc, csize, usize, extra=b""):
    nb = name.encode("utf-8")
    return struct.pack("<4s5H3L2H", b"PK\x03\x04", 20, flags, method, 0, 0x21,
                       crc, csize, usize, len(nb), len(extra)) + nb + extra

def cdh(name, method, flags, crc, csize, usize, offset, extra=b""):
    nb = name.encode("utf-8")
    return struct.pack("<4s6H3L3H2HLL", b"PK\x01\x02", 0x031E, 20, flags, method, 0, 0x21,
                       crc, csize, usize, len(nb), len(extra), 0, 0, 0, 0o100644 << 16, offset) + nb + extra

def eocd(n, cd_size, cd_off):
    return struct.pack("<4s4H2LH", b"PK\x05\x06", 0, 0, n, n, cd_size, cd_off, 0)

def build(central_list, locals_bytes, cd_offset=None):
    """central_list: list of cdh(...) bytes; locals_bytes: bytes of local records."""
    cd = b"".join(central_list)
    off = len(locals_bytes) if cd_offset is None else cd_offset
    return locals_bytes + cd + eocd(len(central_list), len(cd), off)
