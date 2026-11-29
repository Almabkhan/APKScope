from __future__ import annotations

import struct
import xml.etree.ElementTree as ET

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"


class BinaryXmlError(ValueError):
    pass


def _u16(data: bytes, offset: int) -> int:
    if offset + 2 > len(data):
        raise BinaryXmlError("truncated binary XML")
    return struct.unpack_from("<H", data, offset)[0]


def _u32(data: bytes, offset: int) -> int:
    if offset + 4 > len(data):
        raise BinaryXmlError("truncated binary XML")
    return struct.unpack_from("<I", data, offset)[0]


def _string_pool(data: bytes, start: int, size: int) -> list[str]:
    if _u16(data, start) != 0x0001:
        raise BinaryXmlError("missing Android string pool")
    header_size = _u16(data, start + 2)
    count = _u32(data, start + 8)
    flags = _u32(data, start + 16)
    strings_offset = _u32(data, start + 20)
    offsets_start = start + header_size
    strings_start = start + strings_offset
    utf8 = bool(flags & 0x100)
    values: list[str] = []
    for index in range(count):
        item_offset = _u32(data, offsets_start + index * 4)
        pos = strings_start + item_offset
        if utf8:
            length, pos = _read_len8(data, pos)
            byte_len, pos = _read_len8(data, pos)
            raw = data[pos:pos + byte_len]
            values.append(raw.decode("utf-8", errors="replace")[:length])
        else:
            length, pos = _read_len16(data, pos)
            raw = data[pos:pos + length * 2]
            values.append(raw.decode("utf-16le", errors="replace"))
    return values


def _read_len8(data: bytes, pos: int) -> tuple[int, int]:
    first = data[pos]
    if first & 0x80:
        return ((first & 0x7F) << 7) | data[pos + 1], pos + 2
    return first, pos + 1


def _read_len16(data: bytes, pos: int) -> tuple[int, int]:
    first = _u16(data, pos)
    if first & 0x8000:
        return ((first & 0x7FFF) << 15) | _u16(data, pos + 2), pos + 4
    return first, pos + 2


def parse(data: bytes) -> ET.Element:
    """Parse the common Android ResXMLTree binary format into an ElementTree."""
    if len(data) < 8 or _u16(data, 0) != 0x0003:
        raise BinaryXmlError("not an Android binary XML document")
    strings: list[str] = []
    pos = 8
    root: ET.Element | None = None
    stack: list[ET.Element] = []
    while pos + 8 <= len(data):
        chunk_type = _u16(data, pos)
        header_size = _u16(data, pos + 2)
        chunk_size = _u32(data, pos + 4)
        if chunk_size < 8 or pos + chunk_size > len(data):
            raise BinaryXmlError("invalid binary XML chunk size")
        if chunk_type == 0x0001:
            strings = _string_pool(data, pos, chunk_size)
        elif chunk_type == 0x0102:
            base = pos + header_size
            name_index = _u32(data, base + 4)
            attr_start = _u16(data, base + 8)
            attr_size = _u16(data, base + 10)
            attr_count = _u16(data, base + 12)
            tag = strings[name_index] if name_index < len(strings) else "unknown"
            element = ET.Element(tag)
            attrs_base = pos + attr_start
            for index in range(attr_count):
                attr = attrs_base + index * attr_size
                ns_index = _u32(data, attr)
                name_index = _u32(data, attr + 4)
                raw_index = _u32(data, attr + 8)
                value_type = data[attr + 15]
                value_data = _u32(data, attr + 16)
                name = strings[name_index] if name_index < len(strings) else f"attr_{name_index}"
                if raw_index != 0xFFFFFFFF and raw_index < len(strings):
                    value = strings[raw_index]
                elif value_type == 0x03 and value_data < len(strings):
                    value = strings[value_data]
                elif value_type == 0x12:
                    value = "true" if value_data else "false"
                elif value_type == 0x10:
                    value = str(value_data)
                else:
                    value = str(value_data)
                key = f"{ANDROID_NS}{name}" if ns_index != 0xFFFFFFFF else name
                element.set(key, value)
            if stack:
                stack[-1].append(element)
            else:
                root = element
            stack.append(element)
        elif chunk_type == 0x0103 and stack:
            stack.pop()
        pos += chunk_size
    if root is None:
        raise BinaryXmlError("binary XML has no root element")
    return root
