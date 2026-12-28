import struct
import zlib

STORED = 0
DEFLATED = 8
SIZES_FOLLOW_THE_DATA = 8


def code(value, count):
    return f"{value:0{count}b}"


def literal(byte):
    return code(0x30 + byte, 8) if byte < 144 else code(0x190 + byte - 144, 9)


def deflated(contents):
    last_block_with_fixed_codes, end_of_block = "110", code(0, 7)
    bits = last_block_with_fixed_codes + "".join(map(literal, contents)) + end_of_block
    bits += "0" * (-len(bits) % 8)
    return bytes(int(bits[at : at + 8][::-1], 2) for at in range(0, len(bits), 8))


def filler(length, seed):
    line = f"a line of {seed}, which nothing detects. ".encode()
    return (line * (length // len(line) + 1))[:length]


class Member:
    def __init__(self, name, contents, method=DEFLATED, flags=SIZES_FOLLOW_THE_DATA, data=None):
        self.name, self.contents, self.method, self.flags = name.encode(), contents, method, flags
        if data is None:
            data = deflated(contents) if method == DEFLATED else contents
        self.data = data
        self.told = (zlib.crc32(contents), len(self.data), len(contents))

    def record(self):
        follow = self.flags & SIZES_FOLLOW_THE_DATA
        told = (0, 0, 0) if follow else self.told
        header = struct.pack(
            "<4sHHHHHIIIHH", b"PK\x03\x04", 20, self.flags, self.method, 0, 0x21, *told, len(self.name), 0
        )
        descriptor = struct.pack("<4sIII", b"PK\x07\x08", *self.told) if follow else b""
        return header + self.name + self.data + descriptor

    def listing(self, offset):
        return (
            struct.pack(
                "<4sHHHHHHIIIHHHHHII", b"PK\x01\x02", 20, 20, self.flags, self.method, 0, 0x21,
                *self.told, len(self.name), 0, 0, 0, 0, 0, offset,
            )
            + self.name
        )


def end_record(entries, length, starts_at):
    return struct.pack("<4sHHHHIIH", b"PK\x05\x06", 0, 0, entries, entries, length, starts_at, 0)


def archive(*members, before=b""):
    records, directory = before, b""
    for member in members:
        directory += member.listing(len(records))
        records += member.record()
    return records + directory + end_record(len(members), len(directory), len(records))
