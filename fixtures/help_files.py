import struct

from lzx_blocks import FRAME_BYTES, LzxWriter

HEADER_BYTES = 96
SIZE_SECTION_BYTES = 24
DIRECTORY_HEADER_BYTES = 84
NOTHING = 0xFFFFFFFF
LISTING_HEADER_BYTES, INDEX_HEADER_BYTES = 20, 8
LISTING_CHUNK, INDEX_CHUNK = b"PMGL", b"PMGI"
ENTRY_COUNT_BYTES = 2
QUICK_REFERENCE_DENSITY = 2
ENTRIES_FOR_A_QUICK_REFERENCE = 1 + (1 << QUICK_REFERENCE_DENSITY)
LONGEST_NUMBER_BYTES = 9
STORED, COMPRESSED = 0, 1
FORMAT_IDENTIFIERS = bytes.fromhex("10fd017caa7bd0119e0c00a0c922e6ec11fd017caa7bd0119e0c00a0c922e6ec")
FREE_PASCAL_IDENTIFIERS = FORMAT_IDENTIFIERS[:16] * 2
DIRECTORY_IDENTIFIER = bytes.fromhex("6a92025d2e21d0119df900a0c922e6ec")
STORAGE = b"::DataSpace/Storage/MSCompressed/"
TRANSFORM = b"{7FC28940-9D31-11D0-9B27-00A0C91E9C7C}"
CONTENT = STORAGE + b"Content"
TABLE = STORAGE + b"Transform/" + TRANSFORM + b"/InstanceData/ResetTable"


def page(about, length):
    lines, held, number = [], 0, 0
    while held < length:
        lines.append(f"<p>Line {number} about {about}, in words of its own.</p>\r\n".encode())
        held += len(lines[-1])
        number += 1
    return b"".join(lines)[:length]


def encoded(number):
    groups = [number & 0x7F]
    while number := number >> 7:
        groups.append(number & 0x7F | 0x80)
    return bytes(reversed(groups))


def in_nine_bytes(number):
    return bytes(0x80 | number >> 7 * place & 0x7F for place in reversed(range(LONGEST_NUMBER_BYTES)))


def listed(name, section, offset, length, encoded_length=encoded):
    return encoded(len(name)) + name + encoded(section) + encoded(offset) + encoded_length(length)


def quick_references(entries):
    places = [sum(map(len, entries[:number])) for number in range(0, len(entries), ENTRIES_FOR_A_QUICK_REFERENCE)]
    return b"".join(struct.pack("<H", place) for place in reversed(places[1:]))


def filled(marks, entries, chunk_bytes, unused_space=None):
    body = marks + b"".join(entries)
    room = chunk_bytes - ENTRY_COUNT_BYTES - len(body)
    if unused_space is None:
        held = bytes(room)
    else:
        references = quick_references(entries)
        held = unused_space.ljust(room - len(references), b"\x00") + references
        assert len(held) == room
    return body + held + struct.pack("<H", len(entries))


def in_chunks(entries, room):
    chunks, held = [[]], 0
    for name, entry in entries:
        if chunks[-1] and held + len(entry) > room:
            chunks.append([])
            held = 0
        chunks[-1].append((name, entry))
        held += len(entry)
    return chunks


def directory(entries, chunk_bytes, unused_space, chunks_beside, chunks_it_does_not_hold, by_free_pascal):
    entries = sorted(entries, key=lambda entry: entry[0].lower())
    listing = in_chunks(
        [(entry[0], listed(*entry)) for entry in entries], chunk_bytes - LISTING_HEADER_BYTES - ENTRY_COUNT_BYTES
    )
    chunks = []
    for number, chunk in enumerate(listing):
        held = sum(len(entry) for _, entry in chunk)
        before = number - 1 if number else NOTHING
        after = number + 1 if number + 1 < len(listing) else NOTHING
        marks = LISTING_CHUNK + struct.pack("<IIII", chunk_bytes - LISTING_HEADER_BYTES - held, 0, before, after)
        chunks.append(filled(marks, [entry for _, entry in chunk], chunk_bytes, unused_space.get(marks[:4])))
    level = [(chunk[0][0], number) for number, chunk in enumerate(listing)]
    depth = 1
    while len(level) > 1:
        pointers = [(name, encoded(len(name)) + name + encoded(number)) for name, number in level]
        level = []
        for chunk in in_chunks(pointers, chunk_bytes - INDEX_HEADER_BYTES - ENTRY_COUNT_BYTES):
            level.append((chunk[0][0], len(chunks)))
            held = sum(len(entry) for _, entry in chunk)
            marks = INDEX_CHUNK + struct.pack("<I", chunk_bytes - INDEX_HEADER_BYTES - held)
            chunks.append(filled(marks, [entry for _, entry in chunk], chunk_bytes, unused_space.get(marks[:4])))
        depth += 1
    root = len(chunks) - 1 if depth > 1 else NOTHING
    chunks += chunks_beside
    declared = len(chunks) + chunks_it_does_not_hold
    first = 1 if by_free_pascal and len(listing) > 1 else 0
    header = (
        b"ITSP"
        + struct.pack(
            "<11I", 1, DIRECTORY_HEADER_BYTES, 10, chunk_bytes, QUICK_REFERENCE_DENSITY, depth, root, first, len(listing) - 1, NOTHING, declared
        )
        + struct.pack("<I", 0x409)
        + DIRECTORY_IDENTIFIER
        + struct.pack("<4I", DIRECTORY_HEADER_BYTES, NOTHING, NOTHING, NOTHING)
    )
    return header + b"".join(chunks)


def name_list():
    names = b"".join(
        struct.pack("<H", len(name)) + name.encode("utf-16-le") + b"\x00\x00" for name in ("Uncompressed", "MSCompressed")
    )
    return struct.pack("<HH", len(names) // 2 + 2, 2) + names


class HelpFile:
    def __init__(self, chunk_bytes=4096, window_bits=16, frames_an_interval=2, only_the_first_interval_translates=False, by_free_pascal=False, **lzx):
        self.stored, self.compressed, self.section = [], [], b""
        self.chunk_bytes, self.frames_an_interval = chunk_bytes, frames_an_interval
        self.window_bits, self.writer = window_bits, LzxWriter(window_bits, **lzx)
        self.past_the_end = b""
        self.by_free_pascal = by_free_pascal
        self.unused_space, self.chunks_beside = {}, []
        self.directory_after_the_content, self.chunks_it_does_not_hold = False, 0
        self.only_the_first_interval_translates = only_the_first_interval_translates

    def store(self, name, content):
        self.stored.append((name, content))
        return self

    def compress(self, name, content, encoded_length=encoded):
        if name is not None:
            self.compressed.append((name, COMPRESSED, len(self.section), len(content), encoded_length))
        self.section += content
        return self

    def intervals(self):
        content, table = b"", []
        interval_bytes = self.frames_an_interval * FRAME_BYTES
        section = self.section + self.past_the_end
        section += bytes(-len(section) % FRAME_BYTES)
        for start in range(0, len(section), interval_bytes):
            interval, frame_ends = self.writer.interval(
                section[start : start + interval_bytes], translates=not (start and self.only_the_first_interval_translates)
            )
            table += [len(content), *(len(content) + end for end in frame_ends[:-1])]
            content += interval
        return content, table

    def written(self, change_content=None, change_table=None, declared=None):
        content, table = self.intervals()
        if self.by_free_pascal:
            table.append(len(content))
        if change_table:
            content, table = change_table(content, table)
        if change_content:
            content = change_content(content)
        declared = len(self.section) if declared is None else declared
        entries, body = list(self.compressed), b""
        system = [
            (b"::DataSpace/NameList", name_list()),
            (STORAGE + b"ControlData", struct.pack("<I4s5I", 6, b"LZXC", 2, self.frames_an_interval, 1 << self.window_bits - 15, 1, 0)),
            (STORAGE + b"SpanInfo", struct.pack("<Q", declared)),
            (STORAGE + b"Transform/List", TRANSFORM.decode().encode("utf-16-le")[:38]),
            (
                TABLE,
                struct.pack("<4I3Q", 2, len(table), 8, 40, declared, len(content), FRAME_BYTES)
                + struct.pack(f"<{len(table)}Q", *table),
            ),
            (CONTENT, content),
        ]
        if not self.section:
            system = []
        for name, part in system:
            entries.append((name, STORED, len(body), len(part)))
            body += part
        for name, part in self.stored:
            if name is not None:
                entries.append((name, STORED, len(body), len(part)))
            body += part
        entries.append((b"/", STORED, 0, 0))
        listing = directory(
            entries, self.chunk_bytes, self.unused_space, self.chunks_beside, self.chunks_it_does_not_hold, self.by_free_pascal
        )
        parts_at = HEADER_BYTES + SIZE_SECTION_BYTES
        if self.directory_after_the_content:
            parts, content_at, directory_at = body + listing, parts_at, parts_at + len(body)
        else:
            parts, content_at, directory_at = listing + body, parts_at + len(listing), parts_at
        whole = parts_at + len(parts)
        listing_bytes = len(listing) + self.chunks_it_does_not_hold * self.chunk_bytes
        header = (
            b"ITSF"
            + struct.pack("<5I", 3, HEADER_BYTES, 1, 0, 0x409)
            + (FREE_PASCAL_IDENTIFIERS if self.by_free_pascal else FORMAT_IDENTIFIERS)
            + struct.pack("<5Q", HEADER_BYTES, SIZE_SECTION_BYTES, directory_at, listing_bytes, content_at)
        )
        return header + struct.pack("<IIQII", 0x01FE, 0, whole, 0, 0) + parts
