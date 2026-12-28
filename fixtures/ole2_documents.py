import struct
import zlib

HEADER_BYTES = 512
MINI_SECTOR_BYTES = 64
MINI_STREAM_CUTOFF = 4096
LARGE_SECTOR_BYTES = 4096
ZLIB_HEADER = b"\x78\x9c"
LONGEST_STORED_BLOCK = 0xFFFF
FAT_SECTOR, END_OF_CHAIN, FREE = 0xFFFFFFFD, 0xFFFFFFFE, 0xFFFFFFFF
STORAGE, STREAM, ROOT = 1, 2, 5
UNUSED_ENTRY = bytes(68) + b"\xff" * 12 + bytes(48)
POWERPOINT_SLIDES = 0x03E8
POWERPOINT_STORAGE = 0x1011
WORKBOOK_BEGINNING, WORKBOOK_END = 0x0809, 0x000A
HANGUL_HEADER_BYTES = 256
HANGUL_STORED_BLOCK = 3
HANGUL_COMPRESSED, HANGUL_PASSWORD, HANGUL_DISTRIBUTION_COPY = 1, 2, 4
HANGUL_KEY_SEED = 0x12345678
CIPHER_BLOCK_BYTES = 16
CIPHER_ROUNDS = 10


class Stream:
    def __init__(self, name, contents, last_sector_first=False, exchanged_with_the_next=None):
        self.name, self.contents, self.kind, self.children = name, contents, STREAM, ()
        self.last_sector_first, self.exchanged_with_the_next = last_sector_first, exchanged_with_the_next


class Storage:
    def __init__(self, name, *children, kind=STORAGE):
        self.name, self.contents, self.kind, self.children = name, b"", kind, children
        self.last_sector_first, self.exchanged_with_the_next = False, None


class Sectors:
    def __init__(self, bytes_each):
        self.bytes_each, self.next, self.content = bytes_each, [], b""

    def chained(self, content, last_sector_first=False, exchanged_with_the_next=None):
        if not content:
            return END_OF_CHAIN
        first = len(self.next)
        count = -(-len(content) // self.bytes_each)
        content = content.ljust(count * self.bytes_each, b"\x00")
        if last_sector_first:
            self.next += [END_OF_CHAIN, *range(first, first + count - 1)]
            starts = reversed(range(0, len(content), self.bytes_each))
            self.content += b"".join(content[at : at + self.bytes_each] for at in starts)
            return first + count - 1
        if exchanged_with_the_next is not None:
            return self.chained_with_two_exchanged(content, exchanged_with_the_next)
        self.next += [*range(first + 1, first + count), END_OF_CHAIN]
        self.content += content
        return first

    def chained_with_two_exchanged(self, content, at):
        first = len(self.next)
        places = list(range(len(content) // self.bytes_each))
        places[at], places[at + 1] = places[at + 1], places[at]
        sectors = [content[place * self.bytes_each : (place + 1) * self.bytes_each] for place in places]
        links = [END_OF_CHAIN] * len(places)
        for here, after in zip(places, places[1:]):
            links[here] = first + after
        self.next += links
        self.content += b"".join(sectors)
        return first + places[0]

    def table(self, sector_bytes):
        entries = struct.pack(f"<{len(self.next)}I", *self.next)
        return entries.ljust(-(-len(entries) // sector_bytes) * sector_bytes, b"\xff")


def directory_entry(node, right, child, start, size):
    name = node.name.encode("utf-16-le") + b"\x00\x00"
    return (
        name.ljust(64, b"\x00")
        + struct.pack("<HBB", len(name), node.kind, 1)
        + struct.pack("<III", FREE, right, child)
        + bytes(36)
        + struct.pack("<IQ", start, size)
    )


def in_directory_order(root):
    nodes, right, child = [root], {}, {}
    for parent, node in enumerate(nodes):
        siblings = range(len(nodes), len(nodes) + len(node.children))
        nodes += node.children
        if siblings:
            child[parent] = siblings[0]
        right.update(zip(siblings, siblings[1:]))
    return nodes, right, child


def ole2_document(*children, sector_bytes=512, linked_to_nothing=(), short_streams_at_sector=None):
    nodes, right, child = in_directory_order(Storage("Root Entry", *children, kind=ROOT))
    nodes += linked_to_nothing
    sectors, mini_sectors = Sectors(sector_bytes), Sectors(MINI_SECTOR_BYTES)
    starts = [0] * len(nodes)
    sizes = [len(node.contents) for node in nodes]
    streams = [index for index, node in enumerate(nodes) if node.kind == STREAM]
    for index in streams:
        if sizes[index] < MINI_STREAM_CUTOFF:
            starts[index] = mini_sectors.chained(
                nodes[index].contents, nodes[index].last_sector_first, nodes[index].exchanged_with_the_next
            )
    if short_streams_at_sector is not None:
        sectors.chained(bytes(sector_bytes * short_streams_at_sector))
        starts[0] = sectors.chained(mini_sectors.content)
    for index in streams:
        if sizes[index] >= MINI_STREAM_CUTOFF:
            starts[index] = sectors.chained(
                nodes[index].contents, nodes[index].last_sector_first, nodes[index].exchanged_with_the_next
            )
    if short_streams_at_sector is None:
        starts[0] = sectors.chained(mini_sectors.content)
    sizes[0] = len(mini_sectors.content)
    directory = b"".join(
        directory_entry(node, right.get(index, FREE), child.get(index, FREE), starts[index], sizes[index])
        for index, node in enumerate(nodes)
    )
    directory += UNUSED_ENTRY * (-len(directory) % sector_bytes // len(UNUSED_ENTRY))
    first_directory_sector = sectors.chained(directory)
    mini_table = mini_sectors.table(sector_bytes)
    first_mini_table_sector = sectors.chained(mini_table)
    table_sectors = 1
    while (len(sectors.next) + table_sectors) * 4 > table_sectors * sector_bytes:
        table_sectors += 1
    first_table_sector = len(sectors.next)
    sectors.next += [FAT_SECTOR] * table_sectors
    large = sector_bytes == LARGE_SECTOR_BYTES
    header = (
        bytes.fromhex("d0cf11e0a1b11ae1")
        + bytes(16)
        + struct.pack("<HHHHH", 0x3E, 4 if large else 3, 0xFFFE, 12 if large else 9, 6)
        + bytes(6)
        + struct.pack(
            "<IIIIIIIII",
            len(directory) // sector_bytes if large else 0,
            table_sectors,
            first_directory_sector,
            0,
            MINI_STREAM_CUTOFF,
            first_mini_table_sector,
            len(mini_table) // sector_bytes,
            END_OF_CHAIN,
            0,
        )
        + struct.pack(f"<{table_sectors}I", *range(first_table_sector, first_table_sector + table_sectors))
    )
    header = header.ljust(HEADER_BYTES, b"\xff").ljust(sector_bytes, b"\x00")
    return header + sectors.content + sectors.table(sector_bytes)


def filler(length, seed):
    line = f"filler {seed} for an OLE2 document, ".encode()
    return (line * (length // len(line) + 1))[:length]


def document_with_a_signature_across_two_sectors(signature, seed, length=5000):
    before = 512 - len(signature) // 2
    contents = filler(before, seed) + signature + filler(length - before, f"after {seed}")
    return ole2_document(Stream("Contents", contents, last_sector_first=True))


def deflated(contents, block_bytes=LONGEST_STORED_BLOCK):
    blocks = b""
    for at in range(0, max(len(contents), 1), block_bytes):
        block = contents[at : at + block_bytes]
        is_last = at + block_bytes >= len(contents)
        blocks += struct.pack("<BHH", is_last, len(block), len(block) ^ 0xFFFF) + block
    return blocks


def compressed(contents):
    checksum = struct.pack(">I", zlib.adler32(contents))
    return struct.pack("<I", len(contents)) + ZLIB_HEADER + deflated(contents) + checksum


def package(label, contents, declared=None):
    path = b"C:\\temp\\" + label + b"\x00"
    return (
        b"\x02\x00"
        + label
        + b"\x00C:\\files\\"
        + label
        + b"\x00\x00\x00\x03\x00"
        + struct.pack("<I", len(path))
        + path
        + struct.pack("<I", len(contents) if declared is None else declared)
        + contents
    )


def native_stream(native, declared=None):
    size = len(native) if declared is None else declared
    return Stream("\x01Ole10Native", struct.pack("<I", size) + native)


def powerpoint_record(kind, contents, instance=0):
    return struct.pack("<HHI", instance << 4, kind, len(contents)) + contents


def powerpoint_stream(*storages):
    slides = powerpoint_record(POWERPOINT_SLIDES, filler(4200, "slides"))
    return Stream("PowerPoint Document", slides + b"".join(storages))


def compressed_storage(contents):
    return powerpoint_record(POWERPOINT_STORAGE, compressed(contents), instance=1)


def workbook_record(kind, contents):
    return struct.pack("<HH", kind, len(contents)) + contents


def workbook_stream(*records):
    beginning = workbook_record(WORKBOOK_BEGINNING, bytes.fromhex("0006050000000000") + bytes(8))
    return Stream("Workbook", beginning + b"".join(records) + workbook_record(WORKBOOK_END, b""))


def hangul_header(flags):
    header = b"HWP Document File".ljust(32, b"\x00") + struct.pack("<II", 0x05010000, flags)
    return Stream("FileHeader", header.ljust(HANGUL_HEADER_BYTES, b"\x00"))


def hangul_deflated(contents):
    return deflated(contents, HANGUL_STORED_BLOCK)


def hangul_compressed(contents):
    return hangul_deflated(contents) + struct.pack("<II", zlib.crc32(contents), len(contents))


def doubled(value):
    return value << 1 ^ (0x11B if value & 0x80 else 0)


def cipher_substitutions():
    substitutions = [0] * 256
    value = inverse = 1
    while not substitutions[1]:
        value ^= doubled(value)
        for bits in (1, 2, 4):
            inverse ^= inverse << bits & 0xFF
        inverse ^= 0x09 if inverse & 0x80 else 0
        mixed = inverse
        for bits in (1, 2, 3, 4):
            mixed ^= (inverse << bits | inverse >> 8 - bits) & 0xFF
        substitutions[value] = mixed ^ 0x63
    substitutions[0] = 0x63
    return substitutions


def enciphered(contents, key):
    substitutions = cipher_substitutions()
    words = [key[at : at + 4] for at in range(0, len(key), 4)]
    constant = 1
    while len(words) < 4 * (CIPHER_ROUNDS + 1):
        word = words[-1]
        if len(words) % 4 == 0:
            word = [substitutions[value] for value in (*word[1:], word[0])]
            word[0] ^= constant
            constant = doubled(constant)
        words.append(bytes(one ^ other for one, other in zip(words[-4], word)))
    keys = [b"".join(words[at : at + 4]) for at in range(0, len(words), 4)]
    result = b""
    for at in range(0, len(contents), CIPHER_BLOCK_BYTES):
        state = [one ^ other for one, other in zip(contents[at : at + CIPHER_BLOCK_BYTES], keys[0])]
        for number, round_key in enumerate(keys[1:], 1):
            state = [substitutions[state[index * 5 % 16]] for index in range(16)]
            if number < CIPHER_ROUNDS:
                state = [
                    value
                    for column in range(0, 16, 4)
                    for value in mixed_column(state[column : column + 4])
                ]
            state = [one ^ other for one, other in zip(state, round_key)]
        result += bytes(state)
    return result


def mixed_column(column):
    every = column[0] ^ column[1] ^ column[2] ^ column[3]
    following = (*column[1:], column[0])
    return [value ^ every ^ doubled(value ^ after) for value, after in zip(column, following)]


def hangul_key_record(key, seed=HANGUL_KEY_SEED):
    key_at = 4 + (seed & 0xF)
    record = bytearray((struct.pack("<I", seed).ljust(key_at, b"\x00") + key).ljust(256, b"\x00"))
    state = seed
    masked = 0
    while masked < len(record):
        state = (state * 214013 + 2531011) & 0xFFFFFFFF
        value = state >> 16 & 0xFF
        state = (state * 214013 + 2531011) & 0xFFFFFFFF
        for at in range(masked, min(masked + (state >> 16 & 0xF) + 1, len(record))):
            if at >= 4:
                record[at] ^= value
        masked += (state >> 16 & 0xF) + 1
    return b"\x1c\x00\x00\x10" + record


def hangul_enciphered(contents, key):
    whole = contents.ljust(-(-len(contents) // CIPHER_BLOCK_BYTES) * CIPHER_BLOCK_BYTES, b"\x00")
    return hangul_key_record(key) + enciphered(whole, key)
