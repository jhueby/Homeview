"""A small reader for MaxMind-format (.mmdb) location databases, standard library only.

Homeview uses DB-IP's free City Lite database (CC BY 4.0, https://db-ip.com) to place the addresses that hit the
edge firewall on the Attack map tab. Only IPv4 lookups are needed. The file (~125 MB) is memory-mapped.
Format reference: https://maxmind.github.io/MaxMind-DB/
"""
from __future__ import annotations

import ipaddress
import mmap
import re
import struct

MARKER = b"\xab\xcd\xefMaxMind.com"


class GeoDB:
    def __init__(self, path: str):
        with open(path, "rb") as f:        # mapped, not read: only the pages a lookup touches use memory
            self.buf = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        at = self.buf.rfind(MARKER)
        if at < 0:
            raise ValueError("not an mmdb file (no metadata marker)")
        self.meta, _ = self._decode(at + len(MARKER), at + len(MARKER))
        self.nodes = self.meta["node_count"]
        self.bits = self.meta["record_size"]
        if self.bits not in (24, 28, 32):
            raise ValueError(f"unsupported record size {self.bits}")
        self.node_bytes = self.bits * 2 // 8
        self.data_start = self.nodes * self.node_bytes + 16
        self.v4_start = 0
        if self.meta["ip_version"] == 6:            # IPv4 lives under ::/96
            node = 0
            for _ in range(96):
                if node >= self.nodes:
                    break
                node = self._record(node, 0)
            self.v4_start = node

    @property
    def built(self) -> int:
        return int(self.meta.get("build_epoch", 0))

    # ------------------------------------------------------------------ search tree
    def _record(self, node: int, bit: int) -> int:
        b, o = self.buf, node * self.node_bytes
        if self.bits == 24:
            o += 3 * bit
            return (b[o] << 16) | (b[o + 1] << 8) | b[o + 2]
        if self.bits == 28:
            if bit == 0:
                return ((b[o + 3] & 0xF0) << 20) | (b[o] << 16) | (b[o + 1] << 8) | b[o + 2]
            return ((b[o + 3] & 0x0F) << 24) | (b[o + 4] << 16) | (b[o + 5] << 8) | b[o + 6]
        o += 4 * bit
        return struct.unpack_from(">I", b, o)[0]

    def lookup(self, ip: str):
        """The database record for an IPv4 address, or None."""
        try:
            n = int(ipaddress.IPv4Address(ip))
        except ValueError:
            return None
        node = self.v4_start
        for i in range(31, -1, -1):
            if node >= self.nodes:
                break
            node = self._record(node, (n >> i) & 1)
        if node <= self.nodes:                      # == nodes: no data; < nodes: ran out of bits
            return None
        value, _ = self._decode(node - self.nodes - 16 + self.data_start, self.data_start)
        return value

    # ------------------------------------------------------------------ data section
    def _decode(self, o: int, base: int):
        """Decode one value at offset o. Pointers are relative to base. Returns (value, next offset)."""
        b = self.buf
        ctrl = b[o]
        o += 1
        kind = ctrl >> 5
        if kind == 1:                               # pointer
            size = (ctrl >> 3) & 3
            if size == 0:
                p = ((ctrl & 7) << 8) | b[o]
            elif size == 1:
                p = 2048 + (((ctrl & 7) << 16) | (b[o] << 8) | b[o + 1])
            elif size == 2:
                p = 526336 + (((ctrl & 7) << 24) | (b[o] << 16) | (b[o + 1] << 8) | b[o + 2])
            else:
                p = struct.unpack_from(">I", b, o)[0]
            value, _ = self._decode(base + p, base)
            return value, o + size + 1
        if kind == 0:                               # extended type
            kind = 7 + b[o]
            o += 1
        size = ctrl & 0x1F
        if size == 29:
            size = 29 + b[o]
            o += 1
        elif size == 30:
            size = 285 + ((b[o] << 8) | b[o + 1])
            o += 2
        elif size == 31:
            size = 65821 + ((b[o] << 16) | (b[o + 1] << 8) | b[o + 2])
            o += 3
        if kind == 2:                               # utf-8 string
            return b[o:o + size].decode("utf-8", "replace"), o + size
        if kind == 3:                               # double
            return struct.unpack_from(">d", b, o)[0], o + 8
        if kind == 4:                               # bytes
            return b[o:o + size], o + size
        if kind in (5, 6, 9, 10):                   # unsigned ints
            return int.from_bytes(b[o:o + size], "big"), o + size
        if kind == 7:                               # map
            out = {}
            for _ in range(size):
                k, o = self._decode(o, base)
                out[k], o = self._decode(o, base)
            return out, o
        if kind == 8:                               # int32
            return int.from_bytes(b[o:o + size], "big", signed=True) if size else 0, o + size
        if kind == 11:                              # array
            arr = []
            for _ in range(size):
                v, o = self._decode(o, base)
                arr.append(v)
            return arr, o
        if kind == 14:                              # boolean: the size is the value
            return bool(size), o
        if kind == 15:                              # float
            return struct.unpack_from(">f", b, o)[0], o + 4
        raise ValueError(f"unknown mmdb type {kind}")


def place(rec) -> dict | None:
    """The parts of a city record the map uses: where, and what to call it."""
    if not isinstance(rec, dict):
        return None
    loc = rec.get("location") or {}
    lat, lon = loc.get("latitude"), loc.get("longitude")
    if not isinstance(lat, (int, float)) or not isinstance(lon, (int, float)):
        return None
    country = rec.get("country") or {}
    names = lambda d: ((d or {}).get("names") or {}).get("en", "")  # noqa: E731
    return {"lat": round(float(lat), 2), "lon": round(float(lon), 2), "cc": country.get("iso_code", ""),
            "country": names(country), "city": re.sub(r"\s*\(.*\)$", "", names(rec.get("city")))}
