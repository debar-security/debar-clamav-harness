"""MSZIP cabinets with damaged folder data, written bit by bit so that they are the same wherever they are built.
It shares no code with Debar."""
import random
import struct

from deflate_blocks import GENERIC, code, deflated, literal, number

FRAME_BYTES = 32768
FRAMES = 6
STRETCH_BYTES = 4096
BYTES_BEFORE_THE_DEFLATE_DATA = 10
LAST_BLOCK_BIT = 1
LENGTH_BASES = (3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258)
LENGTH_EXTRA_BITS = (0,) * 8 + tuple(bits for bits in range(1, 6) for _ in range(4)) + (0,)
DISTANCE_BASES = (1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577)
DISTANCE_EXTRA_BITS = (0,) * 4 + tuple(bits for bits in range(1, 14) for _ in range(2))


def extra(value, count):
    return number(value, count) if count else ""


def length_code(length):
    index = max(index for index, base in enumerate(LENGTH_BASES) if base <= length)
    symbol = 257 + index
    huffman = code(symbol - 256, 7) if symbol < 280 else code(0xC0 + symbol - 280, 8)
    return huffman + extra(length - LENGTH_BASES[index], LENGTH_EXTRA_BITS[index])


def distance_code(distance):
    index = max(index for index, base in enumerate(DISTANCE_BASES) if base <= distance)
    return code(index, 5) + extra(distance - DISTANCE_BASES[index], DISTANCE_EXTRA_BITS[index])


def matched_block(text):
    bits = [number(1, 1) + number(1, 2)]
    seen = {}
    at = 0
    while at < len(text):
        key = text[at : at + 4]
        earlier = seen.get(key)
        seen[key] = at
        length = 0
        if earlier is not None and len(key) == 4:
            while at + length < len(text) and length < LENGTH_BASES[-1] and text[earlier + length] == text[at + length]:
                length += 1
        if length >= 4:
            bits.append(length_code(length) + distance_code(at - earlier))
            at += length
        else:
            bits.append(literal(text[at]))
            at += 1
    return "".join(bits) + code(0, 7)


def words(length, seed):
    generator = random.Random(f"damaged cabinet {seed}")
    vocabulary = b"scan sector cabinet installer folder frame table entry record value the of and a is to".split()
    written = bytearray()
    while len(written) < length:
        written += generator.choice(vocabulary)
        written += b" " if generator.random() < 0.8 else b" %d\r\n" % generator.randrange(100000)
    return bytes(written[:length])


def cabinet_of(files, block_of):
    contents = b"".join(content for _, content in files)
    frames = [contents[at : at + FRAME_BYTES] for at in range(0, len(contents), FRAME_BYTES)]
    blocks = [(b"CK" + block_of(frame), len(frame)) for frame in frames]
    entries = b""
    offset = 0
    for name, content in files:
        entries += struct.pack("<IIHHHH", len(content), offset, 0, 0x21, 0, 0x20) + name + b"\x00"
        offset += len(content)
    first_block = 44 + len(entries)
    data = b""
    headers = []
    for block, unpacked in blocks:
        headers.append(first_block + len(data))
        data += struct.pack("<IHH", 0, len(block), unpacked) + block
    header = b"MSCF" + struct.pack("<IIIIIBBHHHHH", 0, first_block + len(data), 0, 44, 0, 3, 1, 1, len(files), 0, 0, 0)
    folder = struct.pack("<IHH", first_block, len(blocks), 1)
    return header + folder + entries + data, headers


def stored(frame):
    return struct.pack("<BHH", LAST_BLOCK_BIT, len(frame), len(frame) ^ 0xFFFF) + frame


def cabinet():
    last = words(1500, "last file") + GENERIC + words(1182, "after the signature")
    files = [(b"first.txt", words(FRAME_BYTES * FRAMES - len(last), "first file")), (b"last.bin", last)]
    return cabinet_of(files, lambda frame: deflated(matched_block(frame)))


def overwritten(data, at, length):
    data[at : at + length] = b"\x55" * length


def not_the_last(data, header):
    data[header + BYTES_BEFORE_THE_DEFLATE_DATA] &= ~LAST_BLOCK_BIT


def exchanged(data, first, second):
    data[first : first + STRETCH_BYTES], data[second : second + STRETCH_BYTES] = (
        data[second : second + STRETCH_BYTES],
        data[first : first + STRETCH_BYTES],
    )


def damaged_cabinets():
    sound, headers = cabinet()

    def damaged(*damages):
        data = bytearray(sound)
        for damage, *where in damages:
            damage(data, *where)
        return bytes(data)

    return {
        "mszip-damaged-first-block.cab": damaged((overwritten, headers[0] + 2008, 16)),
        "mszip-damaged-middle-block.cab": damaged((overwritten, headers[2] + 6008, 4)),
        "mszip-damaged-in-several-blocks.cab": damaged(
            (overwritten, headers[0] + 48, 4), (overwritten, headers[2] + 2008, 16), (not_the_last, headers[3])
        ),
        "mszip-block-decoded-over-the-next.cab": damaged((not_the_last, headers[1])),
        "mszip-exchanged-stretches.cab": damaged((exchanged, 19712, 52480)),
    }
