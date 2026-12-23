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


class Stream:
    def __init__(self, name, contents, last_sector_first=False):
        self.name, self.contents, self.kind, self.children = name, contents, STREAM, ()
        self.last_sector_first = last_sector_first


class Storage:
    def __init__(self, name, *children, kind=STORAGE):
        self.name, self.contents, self.kind, self.children = name, b"", kind, children


class Sectors:
    def __init__(self, bytes_each):
        self.bytes_each, self.next, self.content = bytes_each, [], b""

    def chained(self, content, last_sector_first=False):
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
        self.next += [*range(first + 1, first + count), END_OF_CHAIN]
        self.content += content
        return first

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


def ole2_document(*children, sector_bytes=512, linked_to_nothing=()):
    nodes, right, child = in_directory_order(Storage("Root Entry", *children, kind=ROOT))
    nodes += linked_to_nothing
    sectors, mini_sectors = Sectors(sector_bytes), Sectors(MINI_SECTOR_BYTES)
    starts = [0] * len(nodes)
    sizes = [len(node.contents) for node in nodes]
    for index, node in enumerate(nodes):
        if node.kind == STREAM:
            holding = mini_sectors if sizes[index] < MINI_STREAM_CUTOFF else sectors
            starts[index] = holding.chained(node.contents, node.last_sector_first)
    starts[0], sizes[0] = sectors.chained(mini_sectors.content), len(mini_sectors.content)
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


def compressed(contents):
    blocks = b""
    for at in range(0, max(len(contents), 1), LONGEST_STORED_BLOCK):
        block = contents[at : at + LONGEST_STORED_BLOCK]
        is_last = at + LONGEST_STORED_BLOCK >= len(contents)
        blocks += struct.pack("<BHH", is_last, len(block), len(block) ^ 0xFFFF) + block
    return struct.pack("<I", len(contents)) + ZLIB_HEADER + blocks + struct.pack(">I", zlib.adler32(contents))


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
