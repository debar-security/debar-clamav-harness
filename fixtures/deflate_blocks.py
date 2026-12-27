"""Deflate data and quiet text for the fixtures, written bit by bit so that they are the same wherever they are built.
It shares no code with Debar."""
import struct
import zlib

GENERIC = bytes.fromhex("b41a8bd6cd21b40fba5c00cd21b415cd21c3")


def code(value, count):
    return f"{value:0{count}b}"


def number(value, count):
    return code(value, count)[::-1]


def literal(byte):
    return code(0x30 + byte, 8) if byte < 144 else code(0x190 + byte - 144, 9)


def fixed_block(text, last):
    return number(last, 1) + number(1, 2) + "".join(map(literal, text)) + code(0, 7)


def deflated(*blocks):
    bits = "".join(blocks)
    bits += "0" * (-len(bits) % 8)
    return bytes(int(bits[at : at + 8][::-1], 2) for at in range(0, len(bits), 8))


def filler(length, seed):
    line = f"a line of {seed}, which nothing detects. ".encode()
    return (line * (length // len(line) + 1))[:length]


def detected(seed):
    return filler(600, seed) + GENERIC + filler(200, f"what follows in {seed}")


def stored_block(text, last):
    return "".join(number(byte, 8) for byte in struct.pack("<BHH", last, len(text), len(text) ^ 0xFFFF) + text)


def zlib_stream(text, *blocks):
    return b"\x78\x01" + deflated(*blocks) + struct.pack(">I", zlib.adler32(text))
