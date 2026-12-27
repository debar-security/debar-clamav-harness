import lzma
import struct

from active_mime_files import zlib_stream

HEADER = struct.Struct("<3sBI")
FRAME_SIZE_RATE_AND_COUNT = b"\x28\x00\x00\x00\x00\x18\x01\x00"
END_TAG, BACKGROUND_COLOUR_TAG, SPRITE_TAG, BINARY_DATA_TAG = 0, 9, 39, 87
LONGEST_SHORT_TAG = 0x3E
LZMA_PROPERTIES_BYTES, LZMA_HEADER_BYTES = 5, 13
VERSION = 13


def tag(kind, contents=b"", length=None):
    length = len(contents) if length is None else length
    if length > LONGEST_SHORT_TAG or kind == BINARY_DATA_TAG:
        return struct.pack("<HI", kind << 6 | 0x3F, length) + contents
    return struct.pack("<H", kind << 6 | length) + contents


def binary_data(carried, number=1, length=None):
    return tag(BINARY_DATA_TAG, struct.pack("<HI", number, 0) + carried, length)


def sprite(*tags, number=9):
    return tag(SPRITE_TAG, struct.pack("<HH", number, 1) + b"".join(tags) + tag(END_TAG))


def background():
    return tag(BACKGROUND_COLOUR_TAG, b"\xff\xff\xff")


def packed_by_lzma(movie):
    packed = lzma.compress(movie, format=lzma.FORMAT_ALONE)
    properties, data = packed[:LZMA_PROPERTIES_BYTES], packed[LZMA_HEADER_BYTES:]
    return struct.pack("<I", len(data)) + properties + data


def stored(movie):
    return movie


FORMS = {"FWS": stored, "CWS": zlib_stream, "ZWS": packed_by_lzma}


def flash_file(*tags, form="FWS", ended=True):
    movie = FRAME_SIZE_RATE_AND_COUNT + b"".join(tags) + (tag(END_TAG) if ended else b"")
    return HEADER.pack(form.encode(), VERSION, HEADER.size + len(movie)) + FORMS[form](movie)
