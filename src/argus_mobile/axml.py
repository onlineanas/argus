"""Read Android binary XML (AndroidManifest.xml and res/xml) without any Android tooling."""

from __future__ import annotations

import struct
from xml.etree import ElementTree as ET

ANDROID = "{http://schemas.android.com/apk/res/android}"

_POOL, _XML, _START_NS, _END_NS, _START, _END, _CDATA, _RESMAP = (
    0x0001, 0x0003, 0x0100, 0x0101, 0x0102, 0x0103, 0x0104, 0x0180,
)
# Attribute names are looked up by resource id first: obfuscators blank the string but cannot change the id.
_RES_NAMES = {
    0x01010001: "label", 0x01010002: "icon", 0x01010003: "name", 0x01010006: "permission", 0x01010007: "readPermission",
    0x01010008: "writePermission", 0x01010009: "protectionLevel", 0x0101000F: "debuggable",
    0x01010010: "exported", 0x01010018: "authorities", 0x0101001B: "grantUriPermissions",
    0x01010027: "scheme", 0x01010028: "host", 0x01010202: "targetActivity", 0x0101020C: "minSdkVersion",
    0x0101021B: "versionCode", 0x0101021C: "versionName", 0x01010270: "targetSdkVersion",
    0x01010272: "testOnly", 0x01010280: "allowBackup", 0x010104EC: "usesCleartextTraffic",
    0x01010527: "networkSecurityConfig",
}


class AxmlError(ValueError):
    pass


def is_axml(data: bytes) -> bool:
    return data[:4] == b"\x03\x00\x08\x00"


def _length(data: bytes, pos: int, wide: bool) -> tuple[int, int]:
    if wide:
        value = struct.unpack_from("<H", data, pos)[0]
        if value & 0x8000:
            return ((value & 0x7FFF) << 16) | struct.unpack_from("<H", data, pos + 2)[0], pos + 4
        return value, pos + 2
    value = data[pos]
    if value & 0x80:
        return ((value & 0x7F) << 8) | data[pos + 1], pos + 2
    return value, pos + 1


def string_pool(data: bytes, base: int) -> list[str]:
    _t, _h, size, count, _styles, flags, start, _s = struct.unpack_from("<HHIIIIII", data, base)
    if count > size // 4:
        raise AxmlError("string pool count is larger than the pool")
    utf8, out = bool(flags & 0x100), []
    for i in range(count):
        try:
            pos = base + start + struct.unpack_from("<I", data, base + 28 + 4 * i)[0]
            if utf8:
                _chars, pos = _length(data, pos, False)
                length, pos = _length(data, pos, False)
                out.append(data[pos : pos + length].decode("utf-8", "replace"))
            else:
                length, pos = _length(data, pos, True)
                out.append(data[pos : pos + 2 * length].decode("utf-16-le", "replace"))
        except (struct.error, IndexError):
            out.append("")
    return out


def _value(kind: int, data: int, raw: int, strings: list[str]) -> str:
    if kind == 0x03:
        return strings[data] if data < len(strings) else ""
    if raw != 0xFFFFFFFF and raw < len(strings):
        return strings[raw]
    if kind == 0x12:
        return "true" if data else "false"
    if kind in (0x01, 0x02):
        return f"@0x{data:08x}"
    if kind == 0x11:
        return f"0x{data:x}"
    if kind == 0x10:
        return str(struct.unpack("<i", struct.pack("<I", data))[0])
    return str(data)


def parse(data: bytes) -> ET.Element:
    """Parse binary or plain-text XML into an ElementTree element."""
    if not is_axml(data):
        if data.lstrip()[:1] == b"<":
            if b"<!DOCTYPE" in data or b"<!ENTITY" in data:
                raise AxmlError("XML with a DTD is refused")
            try:
                return ET.fromstring(data)
            except ET.ParseError as exc:
                raise AxmlError(str(exc)) from exc
        raise AxmlError("not Android binary XML")
    strings: list[str] = []
    res_ids: tuple[int, ...] = ()
    root: ET.Element | None = None
    stack: list[ET.Element] = []

    def text(index: int) -> str:
        return strings[index] if index < len(strings) else ""

    pos = 8
    try:
        while pos + 8 <= len(data):
            kind, header, size = struct.unpack_from("<HHI", data, pos)
            if size < 8:
                raise AxmlError("bad chunk size")
            if kind == _POOL and not strings:
                strings = string_pool(data, pos)
            elif kind == _RESMAP:
                res_ids = struct.unpack_from(f"<{(size - header) // 4}I", data, pos + header)
            elif kind == _START:
                ext = pos + header
                _ns, name, attr_start, attr_size, count = struct.unpack_from("<IIHHH", data, ext)
                element = ET.Element(text(name) or "unknown")
                for i in range(count):
                    at = ext + attr_start + i * attr_size
                    ns, key, raw, _sz, _zero, typ, value = struct.unpack_from("<IIIHBBI", data, at)
                    res_id = res_ids[key] if key < len(res_ids) else 0
                    label = _RES_NAMES.get(res_id) or text(key).split(":")[-1] or f"res_{res_id:08x}"
                    if res_id or (ns != 0xFFFFFFFF and text(ns).endswith("/res/android")):
                        label = ANDROID + label
                    element.set(label, _value(typ, value, raw, strings))
                if stack:
                    stack[-1].append(element)
                elif root is None:
                    root = element
                stack.append(element)
            elif kind == _END and stack:
                stack.pop()
            elif kind == _CDATA and stack:
                stack[-1].text = (stack[-1].text or "") + text(struct.unpack_from("<I", data, pos + header)[0])
            pos += size
    except struct.error as exc:
        raise AxmlError("truncated binary XML") from exc
    if root is None:
        raise AxmlError("no elements found")
    return root
