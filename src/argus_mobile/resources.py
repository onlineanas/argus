"""Look up app names and icons: the parts of resources.arsc and PNG that needs, and nothing else."""

from __future__ import annotations

import struct
import zlib

from .axml import AxmlError, string_pool

_POOL, _TABLE, _PACKAGE, _TYPE = 0x0001, 0x0002, 0x0200, 0x0201
_REFERENCE, _STRING = 0x01, 0x03
_COMPLEX, _COMPACT = 0x0001, 0x0008
_NO_ENTRY, _NO_ENTRY16 = 0xFFFFFFFF, 0xFFFF
ANY_DENSITY = 0xFFFE  # used for icons drawn as XML


class Resources:
    """Values from a resource table, found by id."""

    def __init__(self, data: bytes):
        self.data = data
        self.strings: list[str] = []
        self.packages: dict[int, int] = {}  # package -> chunk offset
        self.types: dict[tuple[int, int], list[int]] = {}  # (package, type) -> chunk offsets
        try:
            kind, header, _size = struct.unpack_from("<HHI", data, 0)
            if kind != _TABLE:
                raise AxmlError("not a resource table")
            self._chunks(header, len(data), None)
        except (struct.error, IndexError) as exc:
            raise AxmlError("truncated resource table") from exc

    def _chunks(self, pos: int, end: int, package: int | None) -> None:
        while pos + 8 <= end:
            kind, header, size = struct.unpack_from("<HHI", self.data, pos)
            if size < 8:
                return
            if kind == _POOL and package is None and not self.strings:
                self.strings = string_pool(self.data, pos)
            elif kind == _PACKAGE and package is None:
                found = struct.unpack_from("<I", self.data, pos + 8)[0]
                self.packages[found] = pos
                self._chunks(pos + header, min(pos + size, end), found)
            elif kind == _TYPE and package is not None:
                self.types.setdefault((package, self.data[pos + 8]), []).append(pos)
            pos += size

    def _entry(self, chunk: int, index: int) -> int | None:
        """Where the entry starts, or None when this configuration does not have it."""
        data = self.data
        header = struct.unpack_from("<H", data, chunk + 2)[0]
        flags, count, start = data[chunk + 9], *struct.unpack_from("<II", data, chunk + 12)
        table = chunk + header
        if flags & 0x01:  # sparse: sorted (index, offset / 4) pairs
            for i in range(count):
                found, offset = struct.unpack_from("<HH", data, table + 4 * i)
                if found == index:
                    return chunk + start + 4 * offset
            return None
        if index >= count:
            return None
        if flags & 0x02:  # 16-bit offsets
            offset = struct.unpack_from("<H", data, table + 2 * index)[0]
            return None if offset == _NO_ENTRY16 else chunk + start + 4 * offset
        offset = struct.unpack_from("<I", data, table + 4 * index)[0]
        return None if offset == _NO_ENTRY else chunk + start + offset

    def values(self, res_id: int, seen: set[int] | None = None) -> list[tuple[str, int, str]]:
        """(language, density, text) of every configuration that has this resource.

        Each id is followed once, so a hostile table cannot send this in circles.
        """
        out: list[tuple[str, int, str]] = []
        seen = set() if seen is None else seen
        if res_id in seen or len(seen) > 50:
            return out
        seen.add(res_id)
        for chunk in self.types.get((res_id >> 24, res_id >> 16 & 0xFF), []):
            try:
                at = self._entry(chunk, res_id & 0xFFFF)
                if at is None:
                    continue
                size, flags = struct.unpack_from("<HH", self.data, at)
                if flags & _COMPACT:
                    kind, value = flags >> 8, struct.unpack_from("<I", self.data, at + 4)[0]
                elif flags & _COMPLEX:
                    continue
                else:
                    kind, value = struct.unpack_from("<BI", self.data, at + size + 3)
                config = chunk + 20
                language = self.data[config + 8 : config + 10].strip(b"\0").decode("ascii", "replace")
                density = struct.unpack_from("<H", self.data, config + 14)[0]
            except (struct.error, IndexError):
                continue
            if kind == _STRING and value < len(self.strings):
                out.append((language, density, self.strings[value]))
            elif kind == _REFERENCE:
                out += self.values(value, seen)
        return out

    def text(self, res_id: int) -> str:
        """The value for no particular language, or English, or whatever there is."""
        found = self.values(res_id)
        ranked = sorted(found, key=lambda v: {"": 0, "en": 1}.get(v[0], 2))
        return ranked[0][2] if ranked else ""

    def names(self) -> dict[int, str]:
        """Resource id to name, such as 'string/app_name'."""
        out: dict[int, str] = {}
        for (package, kind), chunks in self.types.items():
            base = self.packages[package]
            try:
                types, keys = (string_pool(self.data, base + struct.unpack_from("<I", self.data, base + at)[0])
                               for at in (268, 276))
            except (struct.error, AxmlError):
                continue
            label = types[kind - 1] if 0 < kind <= len(types) else str(kind)
            for chunk in chunks:
                sparse, count = self.data[chunk + 9] & 0x01, struct.unpack_from("<I", self.data, chunk + 12)[0]
                table = chunk + struct.unpack_from("<H", self.data, chunk + 2)[0]
                for i in range(min(count, 0x10000)):
                    try:
                        index = struct.unpack_from("<H", self.data, table + 4 * i)[0] if sparse else i
                        ident = package << 24 | kind << 16 | index
                        if ident in out or (at := self._entry(chunk, index)) is None:
                            continue
                        size, flags = struct.unpack_from("<HH", self.data, at)
                        key = size if flags & _COMPACT else struct.unpack_from("<I", self.data, at + 4)[0]
                    except (struct.error, IndexError):
                        break
                    if key < len(keys):
                        out[ident] = f"{label}/{keys[key]}"
        return out

    def images(self, res_id: int) -> list[str]:
        """Files for an icon, sharpest first."""
        found = {name: 0 if density == ANY_DENSITY else density for _lang, density, name in self.values(res_id)}
        return sorted(found, key=lambda name: -found[name])


def standard_png(data: bytes, limit: int = 16 << 20) -> bytes:
    """Turn the PNG variant Xcode writes (raw deflate, BGRA) into one that browsers show.

    PNG filters work on each colour channel separately, so red and blue can be swapped without undoing them.
    """
    if data[:8] != b"\x89PNG\r\n\x1a\n" or data[12:16] != b"CgBI":
        return data
    pos, head, body = 8, b"", b""
    while pos + 8 <= len(data):
        size, kind = struct.unpack_from(">I4s", data, pos)
        chunk = data[pos + 8 : pos + 8 + size]
        if kind == b"IHDR":
            head = chunk
        elif kind == b"IDAT":
            body += chunk
        pos += 12 + size
    width, height, depth, colour, _c, _f, interlace = struct.unpack(">IIBBBBB", head)
    if (depth, colour, interlace) != (8, 6, 0):
        raise ValueError("unsupported PNG variant")
    line = 4 * width + 1
    if line * height > limit:
        raise ValueError("icon is too large")
    raw = bytearray(zlib.decompressobj(-15).decompress(body, line * height))
    if len(raw) != line * height:
        raise ValueError("icon is damaged")
    for y in range(height):
        start = y * line + 1
        red, blue = raw[start + 2 : start + line - 1 : 4], raw[start : start + line - 1 : 4]
        raw[start : start + line - 1 : 4], raw[start + 2 : start + line - 1 : 4] = red, blue

    def part(kind: bytes, content: bytes) -> bytes:
        return struct.pack(">I", len(content)) + kind + content + struct.pack(">I", zlib.crc32(kind + content))

    return data[:8] + part(b"IHDR", head) + part(b"IDAT", zlib.compress(bytes(raw))) + part(b"IEND", b"")
