import binascii
import hashlib
import struct

SECTOR = 2048
FIRST_DESCRIPTOR = 16
DIRECTORY = 2
GOES_ON = 0x80
JOLIET = b"%/E"
UDF_PARTITION = 257
UDF_ANCHOR = 256
UDF_SEQUENCE = 32
UDF_INTEGRITY = 48
FILE_ENTRY, EXTENDED_FILE_ENTRY = 261, 266
STAMP = struct.pack("<HhBBBBBBBB", 0x1000, 2026, 1, 1, 0, 0, 0, 0, 0, 0)


def filler(length, seed):
    written = b""
    while len(written) < length:
        written += hashlib.sha256(f"{seed} {len(written)}".encode()).hexdigest().encode() + b"\n"
    return written[:length]


def both(value):
    return struct.pack("<I", value) + struct.pack(">I", value)


def both_short(value):
    return struct.pack("<H", value) + struct.pack(">H", value)


class Disc:
    def __init__(self):
        self.sectors = bytearray()

    def put(self, sector, content):
        end = (sector + -(-len(content) // SECTOR)) * SECTOR
        self.sectors.extend(bytes(max(0, end - len(self.sectors))))
        self.sectors[sector * SECTOR : sector * SECTOR + len(content)] = content

    def add(self, content):
        sector = len(self.sectors) // SECTOR
        self.put(sector, content)
        return sector


def directory_record(name, sector, length, flags):
    record = both(sector) + both(length) + bytes([126, 1, 1, 0, 0, 0, 0, flags, 0, 0]) + both_short(1)
    record = bytes(1) + record + bytes([len(name)]) + name
    record += bytes(len(record) % 2 ^ 1)
    return bytes([len(record) + 1]) + record


def directory(sector, records):
    own = [directory_record(name, sector, SECTOR, DIRECTORY) for name in (b"\0", b"\1")]
    return b"".join(own + records)


def volume_descriptor(kind, root_sector, table_sectors, sectors, escape=b""):
    space = "\0 ".encode("latin-1") if escape else b" "

    def text(length):
        return (space * length)[:length]

    descriptor = bytes([kind]) + b"CD001\1\0" + text(32) + text(32) + bytes(8) + both(sectors)
    descriptor += escape.ljust(32, b"\0") + both_short(1) + both_short(1) + both_short(SECTOR) + both(10)
    descriptor += struct.pack("<II", table_sectors[0], 0) + struct.pack(">II", table_sectors[1], 0)
    descriptor += directory_record(b"\0", root_sector, SECTOR, DIRECTORY) + text(128 * 4 + 37 * 3)
    dates = b"0" * 16 + b"\0"
    return descriptor + dates * 4 + b"\1\0"


def path_table(root_sector, order):
    return b"\1\0" + struct.pack(order + "IH", root_sector, 1) + b"\0\0"


def iso_9660_image(files, joliet=(), boot_image=None, free_descriptors=0):
    disc = Disc()
    trees = [(1, b"", files)] + ([(2, JOLIET, joliet)] if joliet else [])
    boot_descriptor = FIRST_DESCRIPTOR + len(trees)
    terminator = FIRST_DESCRIPTOR + len(trees) + (boot_image is not None)
    disc.put(terminator + free_descriptors, bytes(SECTOR))
    disc.put(terminator, b"\xffCD001\1")
    if boot_image is not None:
        catalog = disc.add(bytes(SECTOR))
        disc.put(boot_descriptor, b"\0CD001\1" + b"EL TORITO SPECIFICATION".ljust(64, b"\0") + struct.pack("<I", catalog))
    placed = {}
    roots = [disc.add(bytes(SECTOR)) for _ in trees]
    tables = [[disc.add(path_table(root, order)) for order in "<>"] for root in roots]
    for number, (kind, escape, listed) in enumerate(trees):
        records = []
        for name, extents in sorted(listed):
            for nth, extent in enumerate(extents, 1):
                if isinstance(extent, bytes):
                    if extent not in placed:
                        placed[extent] = (disc.add(extent), len(extent))
                    extent = placed[extent]
                stored = name.encode("utf-16-be") if escape else name.encode()
                records.append(directory_record(stored, *extent, GOES_ON if nth < len(extents) else 0))
        disc.put(roots[number], directory(roots[number], records))
    if boot_image is not None:
        lies_at = disc.add(boot_image)
        entry = b"\x88\0\0\0\0\0" + struct.pack("<HI", -(-len(boot_image) // 512), lies_at)
        validation = b"\1\0\0\0" + bytes(24) + b"\0\0\x55\xaa"
        total = sum(struct.unpack("<16H", validation)) & 0xFFFF
        validation = validation[:28] + struct.pack("<H", -total & 0xFFFF) + validation[30:]
        disc.put(catalog, validation + entry)
    sectors = len(disc.sectors) // SECTOR
    for number, (kind, escape, _) in enumerate(trees):
        disc.put(FIRST_DESCRIPTOR + number, volume_descriptor(kind, roots[number], tables[number], sectors, escape))
    return disc


def tagged(identifier, content, location):
    head = struct.pack("<HHBBHHHI", identifier, 2, 0, 0, 1, binascii.crc_hqx(content, 0), len(content), location)
    return head[:4] + bytes([sum(head) & 0xFF]) + head[5:] + content


def entity(name):
    return (b"\0" + name).ljust(24, b"\0") + b"\2\1" + bytes(6)


def counted_text(text, length):
    return (b"\x08" + text).ljust(length - 1, b"\0") + bytes([len(text) + 1])


CHARACTERS = b"\0" + b"OSTA Compressed Unicode".ljust(63, b"\0")


def long_place(length, block):
    return struct.pack("<IIH", length, block, 0) + bytes(6)


class UdfFile:
    def __init__(self, name, *extents, extended=False, last_extent_first=False):
        self.name, self.extents, self.extended, self.last_extent_first = name, extents, extended, last_extent_first


class UdfVolume:
    def __init__(self, disc, first_structure):
        self.disc = disc
        for number, name in enumerate((b"BEA01", b"NSR02", b"TEA01")):
            disc.put(first_structure + number, b"\0" + name + b"\1")
        disc.put(UDF_PARTITION - 1, bytes(SECTOR))

    def add(self, content):
        return self.disc.add(content) - UDF_PARTITION

    def entry(self, block, kind, places, extended, links=1):
        size = sum(length for length, _ in places)
        content = struct.pack("<IHHHBB", 0, 4, 0, 1, 0, kind) + bytes(6) + bytes(2) + bytes(8)
        content += struct.pack("<IHBBI", 0x14A5, links, 0, 0, 0) + struct.pack("<Q", size)
        if extended:
            content += struct.pack("<Q", size)
        content += struct.pack("<Q", sum(-(-length // SECTOR) for length, _ in places))
        content += STAMP * (4 if extended else 3) + struct.pack("<I", 1) + bytes(4 if extended else 0)
        content += bytes(16) + bytes(16 if extended else 0) + entity(b"*harness") + bytes(8)
        described = b"".join(struct.pack("<II", *place) for place in places)
        content += struct.pack("<II", 0, len(described)) + described
        identifier = EXTENDED_FILE_ENTRY if extended else FILE_ENTRY
        self.disc.put(UDF_PARTITION + block, tagged(identifier, content, block))

    def identifier(self, name, entry, flags, block):
        stored = b"\x08" + name if name else b""
        content = struct.pack("<HBB", 1, flags, len(stored)) + long_place(SECTOR, entry) + bytes(2) + stored
        content += bytes(-(16 + len(content)) % 4)
        return tagged(257, content, block)

    def places_of(self, file):
        as_added = reversed(file.extents) if file.last_extent_first else file.extents
        places = [
            (len(extent), self.add(extent)) if isinstance(extent, bytes) else (extent[1], extent[0] - UDF_PARTITION)
            for extent in as_added
        ]
        return places[::-1] if file.last_extent_first else places

    def put_directory(self, own, parent, members):
        listing = self.add(bytes(SECTOR))
        entries = [self.add(bytes(SECTOR)) for _ in members]
        identifiers = self.identifier(b"", parent, 0x0A, listing)
        for member, entry in zip(members, entries):
            flags = DIRECTORY if isinstance(member, tuple) else 0
            name = member[0] if isinstance(member, tuple) else member.name
            identifiers += self.identifier(name.encode(), entry, flags, listing)
        self.disc.put(UDF_PARTITION + listing, identifiers)
        self.entry(own, 4, [(len(identifiers), listing)], False)
        for member, entry in zip(members, entries):
            if isinstance(member, tuple):
                self.put_directory(entry, own, member[1])
            else:
                self.entry(entry, 5, self.places_of(member), member.extended)

    def finished(self, members):
        file_set = self.add(bytes(SECTOR))
        self.disc.put(UDF_PARTITION + file_set + 1, tagged(8, bytes(496), file_set + 1))
        root = self.add(bytes(SECTOR))
        content = STAMP + struct.pack("<HHIIII", 3, 3, 1, 1, 0, 0) + CHARACTERS + counted_text(b"HARNESS", 128)
        content += CHARACTERS + counted_text(b"HARNESS", 32) + bytes(64) + long_place(SECTOR, root)
        content += entity(b"*OSTA UDF Compliant")
        self.disc.put(UDF_PARTITION + file_set, tagged(256, content.ljust(496, b"\0"), file_set))
        self.put_directory(root, root, members)
        blocks = len(self.disc.sectors) // SECTOR - UDF_PARTITION
        primary = struct.pack("<II", 1, 0) + counted_text(b"HARNESS", 32) + struct.pack("<HHHHII", 1, 1, 2, 2, 1, 1)
        primary += counted_text(b"HARNESS", 128) + CHARACTERS * 2 + bytes(16) + entity(b"*harness") + STAMP + entity(b"*harness")
        logical = struct.pack("<I", 3) + CHARACTERS + counted_text(b"HARNESS", 128) + struct.pack("<I", SECTOR)
        logical += entity(b"*OSTA UDF Compliant") + long_place(2 * SECTOR, file_set) + struct.pack("<II", 6, 1)
        logical += entity(b"*harness") + bytes(128) + struct.pack("<II", 2 * SECTOR, UDF_INTEGRITY) + b"\1\6\1\0\0\0"
        partition = struct.pack("<IHH", 4, 1, 0) + entity(b"+NSR02") + bytes(128)
        partition += struct.pack("<III", 1, UDF_PARTITION, blocks) + entity(b"*harness")
        sequence = [
            (1, primary.ljust(496, b"\0")),
            (4, (struct.pack("<I", 2) + entity(b"*UDF LV Info")).ljust(496, b"\0")),
            (6, logical),
            (5, partition.ljust(496, b"\0")),
            (7, struct.pack("<II", 5, 0).ljust(496, b"\0")),
            (8, bytes(496)),
        ]
        for number, (identifier, content) in enumerate(sequence):
            sector = UDF_SEQUENCE + number
            self.disc.put(sector, tagged(identifier, content, sector))
        integrity = STAMP + struct.pack("<I", 1) + bytes(40) + struct.pack("<IIII", 1, 46, 0, blocks)
        integrity += entity(b"*harness") + struct.pack("<IIHHH", 1, 1, 0x102, 0x102, 0x102)
        self.disc.put(UDF_INTEGRITY, tagged(9, integrity, UDF_INTEGRITY))
        self.disc.put(UDF_INTEGRITY + 1, tagged(8, bytes(496), UDF_INTEGRITY + 1))
        places = (struct.pack("<II", 16 * SECTOR, UDF_SEQUENCE) * 2).ljust(496, b"\0")
        for sector in UDF_ANCHOR, len(self.disc.sectors) // SECTOR:
            self.disc.put(sector, tagged(2, places, sector))
        return bytes(self.disc.sectors)


def udf_image(*members):
    return UdfVolume(Disc(), FIRST_DESCRIPTOR).finished(members)
