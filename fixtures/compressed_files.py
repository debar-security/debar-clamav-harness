import binascii
import struct

XZ_MARK = b"\xfd7zXZ\x00"
CHECKED_BY_CRC32 = b"\x00\x01"
XZ_FOOTER_MARK = b"YZ"
XZ_ALIGNMENT = 4
LZMA2_FILTER = 0x21
X86_FILTER = 0x04
A_64_KIB_DICTIONARY = 8
A_1_GIB_DICTIONARY = 36
A_1_5_GIB_DICTIONARY = 37
STORED_AFTER_A_RESET, STORED = 1, 2
END_OF_BLOCK = b"\x00"
A_CHUNK_OF_NO_KIND = b"\x03"
XZ_PIECE_THE_REFERENCE_READS_AT_ONCE = 262_144
SHORTER_THAN_THE_SIGNATURE = 9


def crc32(content):
    return struct.pack("<I", binascii.crc32(content))


def aligned(content):
    return content + bytes(-len(content) % XZ_ALIGNMENT)


def number(value):
    written = bytearray()
    while value >= 0x80:
        written.append(value & 0x7F | 0x80)
        value >>= 7
    return bytes(written) + bytes([value])


def stored_chunks(content, longest=SHORTER_THAN_THE_SIGNATURE):
    chunks = [content[at : at + longest] for at in range(0, len(content), longest)]
    return b"".join(
        bytes([STORED if at else STORED_AFTER_A_RESET]) + struct.pack(">H", len(chunk) - 1) + chunk
        for at, chunk in enumerate(chunks)
    )


def block_header(dictionary=A_64_KIB_DICTIONARY, filtered_by=()):
    filters = b"".join(bytes([kind, 0]) for kind in filtered_by) + bytes([LZMA2_FILTER, 1, dictionary])
    header = aligned(bytes([0, len(filtered_by)]) + filters)
    header = bytes([len(header) // XZ_ALIGNMENT]) + header[1:]
    return header + crc32(header)


def xz_stream(*contents, check=crc32, data=None, header=None):
    stream = XZ_MARK + CHECKED_BY_CRC32 + crc32(CHECKED_BY_CRC32)
    records = b""
    for content in contents:
        beginning = header or block_header()
        packed = (stored_chunks(content) if data is None else data) + END_OF_BLOCK
        stream += beginning + aligned(packed) + check(content)
        records += number(len(beginning) + len(packed) + XZ_ALIGNMENT) + number(len(content))
    index = aligned(b"\x00" + number(len(contents)) + records)
    index += crc32(index)
    ending = struct.pack("<I", len(index) // XZ_ALIGNMENT - 1) + CHECKED_BY_CRC32
    return stream + index + crc32(ending) + ending + XZ_FOOTER_MARK


def xz_stream_as_long_as(length, beginning, filler):
    kept = 0
    for step in (1 << 16, 1 << 12, 1 << 8, 1 << 4, 1):
        while len(xz_stream(beginning + filler(kept + step))) <= length:
            kept += step
    content = beginning + filler(kept)
    stream = xz_stream(content)
    if len(stream) != length:
        raise ValueError(f"no stream is {length} bytes long")
    return content, stream


def up_to_where_the_reference_stops(streams):
    return streams + bytes(-len(streams) % XZ_PIECE_THE_REFERENCE_READS_AT_ONCE)
