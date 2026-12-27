import struct
import zlib


def filler(length, seed):
    line = f"a line of {seed}, which nothing detects. ".encode()
    return (line * (length // len(line) + 1))[:length]


def seven_zip_number(value):
    return b"\xff" + struct.pack("<Q", value)


def seven_zip_archive(content):
    name = "file.bin\0".encode("utf-16-le")
    packed = b"\x06\x00\x01\x09" + seven_zip_number(len(content)) + b"\0"
    copied = b"\x07\x0b\x01\x00\x01\x01\x00\x0c" + seven_zip_number(len(content)) + b"\0"
    checked = b"\x08\x0a\x01" + struct.pack("<I", zlib.crc32(content)) + b"\0"
    files = b"\x05\x01\x11" + bytes([1 + len(name)]) + b"\0" + name + b"\0"
    header = b"\x01\x04" + packed + copied + checked + b"\0" + files + b"\0"
    place = struct.pack("<QQI", len(content), len(header), zlib.crc32(header))
    return b"7z\xbc\xaf\x27\x1c\x00\x04" + struct.pack("<I", zlib.crc32(place)) + place + content + header


def rar4_block(kind, flags, fields, data=b""):
    header = struct.pack("<BHH", kind, flags, 7 + len(fields)) + fields
    return struct.pack("<H", zlib.crc32(header) & 0xFFFF) + header + data


def rar4_archive(content, ended=True):
    name = b"file.bin"
    file = struct.pack(
        "<IIBIIBBHI", len(content), len(content), 2, zlib.crc32(content), 0x5A8E3100, 29, 0x30, len(name), 0x20
    )
    end = rar4_block(0x7B, 0x4000, b"") if ended else b""
    return b"Rar!\x1a\x07\x00" + rar4_block(0x73, 0, bytes(6)) + rar4_block(0x74, 0x8000, file + name, content) + end


def rar5_number(value):
    encoded = bytearray()
    while value > 0x7F:
        encoded.append(value & 0x7F | 0x80)
        value >>= 7
    return bytes([*encoded, value])


def rar5_block(contents):
    sized = rar5_number(len(contents)) + contents
    return struct.pack("<I", zlib.crc32(sized)) + sized


def rar5_archive(content, ended=True):
    size = rar5_number(len(content))
    file = b"\2\2" + size + b"\4" + size + b"\x20" + struct.pack("<I", zlib.crc32(content)) + b"\0\0\x08file.bin"
    end = rar5_block(b"\5\0\0") if ended else b""
    return b"Rar!\x1a\x07\x01\x00" + rar5_block(b"\1\0\0") + rar5_block(file) + content + end


def pdf_document():
    objects = [b"<< /Type /Catalog /Pages 2 0 R >>", b"<< /Type /Pages /Kids [] /Count 0 >>"]
    document, places = b"%PDF-1.4\n", []
    for number, contents in enumerate(objects, 1):
        places.append(len(document))
        document += b"%d 0 obj\n%s\nendobj\n" % (number, contents)
    table = b"xref\n0 3\n0000000000 65535 f \n" + b"".join(b"%010d 00000 n \n" % place for place in places)
    last_lines = b"trailer\n<< /Size 3 /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % len(document)
    return document + table + last_lines


def rtf_document():
    return b"{\\rtf1\\ansi A brace \\} and {\\b bold} words, and {\\*\\data\\bin3 }}}}}"


def flash_file(compressed=False):
    movie = b"\0\0\x0c\x01\0" + struct.pack("<H", 9 << 6 | 3) + b"\xff\xff\xff" + b"\0\0"
    header = struct.pack("<3sBI", b"CWS" if compressed else b"FWS", 6, 8 + len(movie))
    return header + (zlib.compress(movie) if compressed else movie)
