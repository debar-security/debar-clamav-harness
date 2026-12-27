import io
import itertools
import struct
import zipfile
import zlib

PACKAGE_MARK, SETUP_STREAM_MARK, CABINET_MARK = b"InstallShield\x00", b"ISSetupStream\x00", b"ISc("
PACKAGE_HEADER_BYTES, NAME_BYTES, SCRAMBLED_AT_ONCE = 46, 260, 1024
SCRAMBLED_WITH = bytes([0xEC, 0xCA, 0x79, 0xF8])
PACKED_FILE, STORED_FILE = 6, 0
OLDER, NEWER = 0x01000004, 0x01006000
COMMON_HEADER_BYTES, CHUNK_BYTES = 20, 10240
HEADERS_END_AT, TABLES_BYTES = 512, 0x30
OLDER_RECORD_BYTES, NEWER_RECORD_BYTES = 0x3A, 0x57
SPLIT, SCRAMBLED, COMPRESSED, DELETED = 1, 2, 4, 8
SCRAMBLE_REPEATS_AFTER, NO_PLACE = 0x47, 0x7FFFFFFF
IN_CHUNKS, AS_ONE_STREAM, AS_IT_IS = "in chunks", "as one stream", "as it is"
SECTIONS_AT, ADDRESSES_A_SECTION = 0x200, 0x1000
OPTIONAL_HEADER_BYTES, DIRECTORIES = 224, 16


def words(*numbers):
    return struct.pack(f"<{len(numbers)}I", *numbers)


def turned_left(byte, bits):
    return (byte << bits | byte >> 8 - bits) & 0xFF


def raw_stream(content, ends=True):
    packing = zlib.compressobj(9, zlib.DEFLATED, -15)
    return packing.compress(content) + packing.flush(zlib.Z_FINISH if ends else zlib.Z_SYNC_FLUSH)


def scrambled_by_name(name, content):
    key = bytes(letter ^ other for letter, other in zip(name, itertools.cycle(SCRAMBLED_WITH)))
    return bytes(turned_left(byte ^ key[at % SCRAMBLED_AT_ONCE % len(key)], 4) for at, byte in enumerate(content))


def packed_file(name, content, stored=None, declared=None):
    data = scrambled_by_name(name, zlib.compress(content) if stored is None else stored)
    return in_a_package(name, data, PACKED_FILE, declared)


def stored_file(name, content):
    return in_a_package(name, content, STORED_FILE, None)


def in_a_package(name, data, how, declared):
    length = len(data) if declared is None else declared
    return name.ljust(NAME_BYTES, b"\x00") + struct.pack("<IIQII7I", how, 0, length, 0, 1, *bytes(7)) + data


def package(*files, counted=None):
    count = len(files) if counted is None else counted
    return (PACKAGE_MARK + words(count)).ljust(PACKAGE_HEADER_BYTES, b"\x00") + b"".join(files)


def setup_stream(*files):
    written = (SETUP_STREAM_MARK + struct.pack("<HB", len(files), 3)).ljust(PACKAGE_HEADER_BYTES, b"\x00")
    for name, content in files:
        wide, data = name.decode().encode("utf-16-le"), scrambled_by_name(name, zlib.compress(content))
        written += struct.pack("<IIHIQH", len(wide), PACKED_FILE, 0, len(data), 0, 1) + wide + data
    return written


def record(name, content, path=b"Disk1\\setup", version=b"1.0.0.0"):
    return b"".join(told + b"\x00" for told in (name, path, version, str(len(content)).encode())) + content


def scrambled_by_place(content):
    turns = itertools.cycle(range(SCRAMBLE_REPEATS_AFTER))
    return bytes(turned_left(byte + turn & 0xFF, 2) ^ 0xD5 for byte, turn in zip(content, turns))


class CabinetFile:
    def __init__(self, name, content, packed=IN_CHUNKS, scrambled=False, deleted=False, listed=True, linked_to=None):
        self.name, self.expanded, self.listed, self.linked_to = name, len(content), listed, linked_to
        self.flags = (packed != AS_IT_IS) * COMPRESSED | scrambled * SCRAMBLED | deleted * DELETED
        self.data = content
        if packed == IN_CHUNKS:
            pieces = [raw_stream(content[at : at + CHUNK_BYTES]) for at in range(0, len(content), CHUNK_BYTES)]
            self.data = b"".join(struct.pack("<H", len(piece)) + piece for piece in pieces)
        elif packed == AS_ONE_STREAM:
            self.data = raw_stream(content, ends=False)
        if scrambled:
            self.data = scrambled_by_place(self.data)


class CabinetSet:
    def __init__(self, *files, version=OLDER, bytes_a_volume=1 << 30, data_at=HEADERS_END_AT):
        self.version, self.bytes_a_volume, self.data_at = version, bytes_a_volume, data_at
        self.is_older = version == OLDER
        self.placed, start = [], 0
        for file in files:
            if file.linked_to is None:
                self.placed.append((file, start))
                start += len(file.data)
            else:
                self.placed.append((file, self.placed[file.linked_to][1]))
        self.data = b"".join(file.data for file in files if file.linked_to is None)
        self.listed = [(file, start) for file, start in self.placed if file.listed]

    def header(self):
        return self.common_header(HEADERS_END_AT, TABLES_BYTES).ljust(HEADERS_END_AT, b"\x00") + self.tables()

    def volumes(self):
        starts = range(0, max(len(self.data), 1), self.bytes_a_volume)
        return [self.volume_header(at).ljust(self.data_at, b"\x00") + self.data[at : at + self.bytes_a_volume] for at in starts]

    def records(self):
        volumes = [record(b"data%d.cab" % number, volume) for number, volume in enumerate(self.volumes(), 1)]
        return record(b"data1.hdr", self.header()) + b"".join(volumes)

    def common_header(self, tables_at, tables_bytes):
        return CABINET_MARK + words(self.version, 0, tables_at, tables_bytes)

    def volume_header(self, start):
        end = start + self.bytes_a_volume
        here = [place for place, (file, at) in enumerate(self.listed) if at < end and at + len(file.data) > start] or [0]
        first, last = here[0], here[-1]
        pieces = [self.piece(first, start, end) if self.listed[first][1] < start else (0, 0, 0)]
        last_file, last_at = self.listed[last]
        is_cut = last_at + len(last_file.data) > end
        pieces.append(self.piece(last, start, end) if is_cut else (0 if self.is_older else NO_PLACE, 0, 0))
        numbers = [number for piece in pieces for number in piece]
        if self.is_older:
            return self.common_header(0, 0) + words(self.data_at, 0, first, last, *numbers)
        return self.common_header(0, 0) + struct.pack("<QII6Q", self.data_at, first, last, *numbers)

    def piece(self, place, start, end):
        file, at = self.listed[place]
        begins = max(at, start)
        length = min(at + len(file.data), end) - begins
        return self.data_at + begins - start, file.expanded if file.flags & COMPRESSED else length, length

    def tables(self):
        pointers = 4 * len(self.listed) * self.is_older
        record_bytes = OLDER_RECORD_BYTES if self.is_older else NEWER_RECORD_BYTES
        names_at = pointers + record_bytes * len(self.listed)
        table, names = words(*[pointers + place * record_bytes for place in range(pointers // 4)]), b""
        for file, start in self.listed:
            written = self.older_record if self.is_older else self.newer_record
            table += written(file, start, names_at + len(names)).ljust(record_bytes, b"\x00")
            names += file.name + b"\x00"
        table += names
        told = bytearray(TABLES_BYTES)
        struct.pack_into("<I", told, 0x0C, TABLES_BYTES)
        struct.pack_into("<II", told, 0x14, len(table), len(table))
        struct.pack_into("<I", told, 0x28, len(self.listed))
        return bytes(told) + table

    def flags_and_place(self, file, start):
        volume, at = divmod(start, self.bytes_a_volume)
        return file.flags | (at + len(file.data) > self.bytes_a_volume) * SPLIT, volume + 1, self.data_at + at

    def older_record(self, file, start, name_at):
        flags, _, at = self.flags_and_place(file, start)
        return struct.pack("<IIHII", name_at, 0, flags, file.expanded, len(file.data)).ljust(0x26, b"\x00") + words(at)

    def newer_record(self, file, start, name_at):
        flags, volume, at = self.flags_and_place(file, start)
        written = struct.pack("<HQQQ", flags, file.expanded, len(file.data), at).ljust(58, b"\x00") + words(name_at)
        linked = b"" if file.linked_to is None else words(file.linked_to)
        return (written.ljust(76, b"\x00") + linked).ljust(84, b"\x00") + bytes([file.linked_to is not None]) + struct.pack("<H", volume)


def one_cabinet(*files, version=OLDER):
    data_at = len(CabinetSet(*files, version=version).header())
    whole = CabinetSet(*files, version=version, data_at=data_at)
    [volume], header = whole.volumes(), whole.header()
    return volume[:12] + header[12:20] + volume[20:HEADERS_END_AT] + header[HEADERS_END_AT:] + volume[data_at:]


def program(behind=b"", section=b"\xc3"):
    sections, section_bytes = 2, -(-len(section) // SECTIONS_AT) * SECTIONS_AT
    headers = b"MZ".ljust(0x3C, b"\x00") + words(0x40) + b"PE\x00\x00"
    headers += struct.pack("<HHIIIHH", 0x14C, sections, 0, 0, 0, OPTIONAL_HEADER_BYTES, 0x102)
    headers += struct.pack("<HBBIIIIII", 0x10B, 6, 0, sections * section_bytes, 0, 0, *[ADDRESSES_A_SECTION] * 3)
    headers += words(0x400000, ADDRESSES_A_SECTION, SECTIONS_AT) + struct.pack("<6H", 4, 0, 0, 0, 4, 0)
    headers += words(0, (sections + 1) * ADDRESSES_A_SECTION, SECTIONS_AT, 0) + struct.pack("<HH", 2, 0)
    headers += words(0x100000, 0x1000, 0x100000, 0x1000, 0, DIRECTORIES) + bytes(8 * DIRECTORIES)
    for number in range(sections):
        address, at = (number + 1) * ADDRESSES_A_SECTION, SECTIONS_AT + number * section_bytes
        headers += b".text%d\x00\x00" % number + words(section_bytes, address, section_bytes, at, 0, 0, 0, 0x60000020)
    return headers.ljust(SECTIONS_AT, b"\x00") + section.ljust(section_bytes, b"\x90") * sections + behind


def text_of(length, about):
    lines = (f"{number}: a line of {about}, " for number in itertools.count())
    return b"".join(line.encode() for line in itertools.islice(lines, length // 8 + 1))[:length]


def archive(name, content):
    written = io.BytesIO()
    with zipfile.ZipFile(written, "w") as made:
        made.writestr(zipfile.ZipInfo(name, (2026, 1, 1, 0, 0, 0)), content)
    return written.getvalue()
