import ctypes
import hashlib
import itertools
import os
import resource
import struct
import sys
import tempfile
import zlib

NOT_SUCH_A_FILE = 3
STOPPED_BY_A_LIMIT = 4
MOST_MEMORY = 6 << 30
MOST_DICTIONARY = 1 << 30
MOST_FILES = 100000
MOST_INSTALLERS_IN_A_PROGRAM = 100
OUTPUT_PIECE = 1 << 16
MOST_GIVEN_AT_ONCE = 1 << 30
MARK = b"\xef\xbe\xad\xdeNullsoftInst"
MARK_AT = 4
FIRST_HEADER = struct.Struct("<I16sII")
WRITTEN_AS_AN_UNINSTALLER, HAS_NO_CHECKSUM = 1, 4
CHECKSUM_LENGTH = 4
WORD = struct.Struct("<I")
IS_COMPRESSED = 1 << 31
SHORTEST_HEADER = 4 + 8 * 8
ENTRY = struct.Struct("<7I")
EXTRACT_A_FILE = 20
CHANGE = struct.Struct("<II")


class Damaged(Exception):
    pass


class ReadAnotherWay(Exception):
    pass


class TooLarge(Exception):
    pass


class ZlibStream(ctypes.Structure):
    _fields_ = [
        ("next_in", ctypes.c_void_p),
        ("avail_in", ctypes.c_uint),
        ("total_in", ctypes.c_ulong),
        ("next_out", ctypes.c_void_p),
        ("avail_out", ctypes.c_uint),
        ("total_out", ctypes.c_ulong),
        ("message", ctypes.c_char_p),
        ("state", ctypes.c_void_p),
        ("allocate", ctypes.c_void_p),
        ("release", ctypes.c_void_p),
        ("opaque", ctypes.c_void_p),
        ("data_type", ctypes.c_int),
        ("check", ctypes.c_ulong),
        ("reserved", ctypes.c_ulong),
    ]


class Bzip2Stream(ctypes.Structure):
    _fields_ = [
        ("next_in", ctypes.c_void_p),
        ("avail_in", ctypes.c_uint),
        ("total_in", ctypes.c_uint * 2),
        ("next_out", ctypes.c_void_p),
        ("avail_out", ctypes.c_uint),
        ("total_out", ctypes.c_uint * 2),
        ("state", ctypes.c_void_p),
        ("allocate", ctypes.c_void_p),
        ("release", ctypes.c_void_p),
        ("opaque", ctypes.c_void_p),
    ]


class LzmaStream(ctypes.Structure):
    _fields_ = [
        ("next_in", ctypes.c_void_p),
        ("avail_in", ctypes.c_size_t),
        ("total_in", ctypes.c_uint64),
        ("next_out", ctypes.c_void_p),
        ("avail_out", ctypes.c_size_t),
        ("total_out", ctypes.c_uint64),
        ("allocator", ctypes.c_void_p),
        ("internal", ctypes.c_void_p),
        ("reserved_pointers", ctypes.c_void_p * 4),
        ("reserved_numbers", ctypes.c_uint64 * 2),
        ("reserved_sizes", ctypes.c_size_t * 2),
        ("reserved_choices", ctypes.c_int * 2),
    ]


class LzmaFilter(ctypes.Structure):
    _fields_ = [("name", ctypes.c_uint64), ("options", ctypes.c_void_p)]


class Lzma:
    library = None
    PROPERTIES = 5
    LZMA1 = 0x4000000000000001
    X86 = 0x04
    NO_FILTER = (1 << 64) - 1
    RUN = 0
    OK, ENDED, MEMORY_REFUSED, NO_PROGRESS = 0, 1, {5, 6}, 10
    MOST_PROPERTIES = 9 * 5 * 5

    def decoded(self, content, start, end):
        yield from self.filtered(content, start, end, False)

    def filtered(self, content, start, end, by_x86):
        stream_start = start + self.PROPERTIES
        if stream_start >= end or content[start] >= self.MOST_PROPERTIES or content[stream_start]:
            raise Damaged
        if WORD.unpack_from(content, start + 1)[0] > MOST_DICTIONARY:
            raise Damaged
        library = self.loaded()
        lzma1 = LzmaFilter(self.LZMA1, None)
        properties = content[start:stream_start]
        if library.lzma_properties_decode(ctypes.byref(lzma1), None, properties, self.PROPERTIES) != 0:
            raise Damaged
        chain = [LzmaFilter(self.X86, None)] * by_x86 + [lzma1, LzmaFilter(self.NO_FILTER, None)]
        stream = LzmaStream()
        try:
            if library.lzma_raw_decoder(ctypes.byref(stream), (LzmaFilter * len(chain))(*chain)) != 0:
                raise MemoryError
            yield from self.each_piece(stream, content, stream_start, end)
        finally:
            library.lzma_end(ctypes.byref(stream))
            self.libc.free(ctypes.c_void_p(lzma1.options))

    def each_piece(self, stream, content, at, end):
        address = ctypes.cast(content, ctypes.c_void_p).value
        room = ctypes.create_string_buffer(OUTPUT_PIECE)
        while True:
            stream.next_in, stream.avail_in = address + at, end - at
            stream.next_out, stream.avail_out = ctypes.addressof(room), OUTPUT_PIECE
            status = self.library.lzma_code(ctypes.byref(stream), self.RUN)
            if status in self.MEMORY_REFUSED:
                raise MemoryError
            taken, made = end - at - stream.avail_in, OUTPUT_PIECE - stream.avail_out
            at += taken
            yield ctypes.string_at(room, made)
            if status == self.ENDED:
                return
            if status not in (self.OK, self.NO_PROGRESS) or taken == made == 0:
                raise Damaged

    def loaded(self):
        if Lzma.library is None:
            Lzma.libc = ctypes.CDLL("libc.so.6")
            Lzma.library = ctypes.CDLL("liblzma.so.5")
            Lzma.library.lzma_properties_decode.argtypes = [
                ctypes.c_void_p,
                ctypes.c_void_p,
                ctypes.c_char_p,
                ctypes.c_size_t,
            ]
        return Lzma.library


class LzmaBehindAFilterByte(Lzma):
    def decoded(self, content, start, end):
        if start >= end or content[start] > 1:
            raise Damaged
        yield from self.filtered(content, start + 1, end, bool(content[start]))


REVERSED_BITS = bytes(int(f"{byte:08b}"[::-1], 2) for byte in range(256))


def bzip2_checksum(content):
    return int(f"{zlib.crc32(content.translate(REVERSED_BITS)):032b}"[::-1], 2)


class Bzip2:
    library = None
    STREAM_START = b"BZh9"
    BLOCK_MARK = b"1AY&SY"
    END_MARK = b"\x17rE8P\x90"
    BLOCK, END = 0x31, 0x17
    NOT_RANDOMISED = 1
    LIKELY_LENGTH = 1 << 16
    LONGEST_BLOCK = 2_400_000
    ENDED = 4
    WRONG_CHECKSUM = -4

    def decoded(self, content, start, end):
        bit, last = start * 8, end * 8
        while True:
            if bit + 8 > last:
                raise Damaged
            head = self.bits(content, bit, bit + 8)
            if head == self.END:
                return
            if head != self.BLOCK:
                raise Damaged
            block, bit = self.block(content, bit + 8, last)
            yield block

    def bits(self, content, start, end):
        whole = int.from_bytes(content[start // 8 : -(-end // 8)], "big")
        return whole >> (-end % 8) & ((1 << (end - start)) - 1)

    def block(self, content, start, last):
        for length in (self.LIKELY_LENGTH, self.LONGEST_BLOCK):
            end = min(last, start + length * 8)
            coded = self.bits(content, start, end)
            status, block, taken = self.as_a_stream(coded, end - start, bytes(4))
            if status == self.WRONG_CHECKSUM and block:
                break
            if end == last:
                raise Damaged
        else:
            raise Damaged
        checksum = bzip2_checksum(block).to_bytes(4, "big")
        before = 8 * (len(self.STREAM_START) + len(self.BLOCK_MARK) + len(checksum)) + self.NOT_RANDOMISED
        for ends_at in range(max(taken * 8 - before - 7, 1), taken * 8 - before + 1):
            shorter = coded >> (end - start - ends_at)
            closed = shorter << 80 | int.from_bytes(self.END_MARK + checksum, "big")
            if self.as_a_stream(closed, ends_at + 80, checksum)[:2] == (self.ENDED, block):
                return block, start + ends_at
        raise Damaged

    def as_a_stream(self, coded, length, checksum):
        start = self.STREAM_START + self.BLOCK_MARK + checksum
        padding = -(length + self.NOT_RANDOMISED) % 8
        written = start + (coded << padding).to_bytes((length + self.NOT_RANDOMISED + padding) // 8, "big")
        library = self.loaded()
        stream = Bzip2Stream()
        if library.BZ2_bzDecompressInit(ctypes.byref(stream), 0, 0) != 0:
            raise MemoryError
        piece = ctypes.create_string_buffer(OUTPUT_PIECE)
        address = ctypes.cast(written, ctypes.c_void_p).value
        stream.next_in, stream.avail_in = address, len(written)
        block = []
        try:
            while True:
                stream.next_out, stream.avail_out = ctypes.addressof(piece), OUTPUT_PIECE
                status = library.BZ2_bzDecompress(ctypes.byref(stream))
                made = OUTPUT_PIECE - stream.avail_out
                block.append(ctypes.string_at(piece, made))
                if status == -3:
                    raise MemoryError
                if status != 0 or made == 0:
                    return status, b"".join(block), len(written) - stream.avail_in
        finally:
            library.BZ2_bzDecompressEnd(ctypes.byref(stream))

    def loaded(self):
        if Bzip2.library is None:
            Bzip2.library = ctypes.CDLL("libbz2.so.1.0")
        return Bzip2.library


class Deflate:
    library = None
    WINDOW = 1 << 15
    TO_THE_NEXT_BLOCK = 5
    ENDED, MEMORY_REFUSED = 1, -4
    AT_A_BLOCKS_END, UNUSED_BITS = 128, 7
    STORED = 0

    def __init__(self, states_complements):
        self.states_complements = states_complements

    def decoded(self, content, start, end):
        self.has_met_a_complement = False
        try:
            yield from self.each_block(content, start, end)
        except Damaged:
            if self.has_met_a_complement and not self.states_complements:
                raise ReadAnotherWay from None
            raise

    def each_block(self, content, start, end):
        library = self.loaded()
        stream = ZlibStream()
        if library.inflateInit2_(ctypes.byref(stream), -zlib.MAX_WBITS, b"1", ctypes.sizeof(stream)) != 0:
            raise MemoryError
        window, bit, begins_anew, is_last = b"", start * 8, True, False
        try:
            while not is_last:
                if bit + 3 > end * 8:
                    raise Damaged
                head = int.from_bytes(content[bit // 8 : bit // 8 + 2], "little") >> bit % 8
                is_last = head & 1
                if head >> 1 & 3 == self.STORED:
                    at, length = self.stored(content, -(-(bit + 3) // 8), end)
                    piece = content[at : min(end, at + length)]
                    yield piece
                    if len(piece) < length:
                        raise Damaged
                    window = (window + piece[-self.WINDOW :])[-self.WINDOW :]
                    bit, begins_anew = (at + length) * 8, True
                    continue
                if begins_anew:
                    self.begin_at(stream, content, bit, window)
                    at, begins_anew = -(-bit // 8), False
                for piece, taken in self.coded(stream, content, at, end):
                    at += taken
                    window = (window + piece)[-self.WINDOW :]
                    yield piece
                bit = at * 8 - (stream.data_type & self.UNUSED_BITS)
        finally:
            library.inflateEnd(ctypes.byref(stream))

    def begin_at(self, stream, content, bit, window):
        self.library.inflateReset(ctypes.byref(stream))
        if window:
            self.library.inflateSetDictionary(ctypes.byref(stream), window, len(window))
        if bit % 8:
            self.library.inflatePrime(ctypes.byref(stream), 8 - bit % 8, content[bit // 8] >> bit % 8)

    def coded(self, stream, content, at, end):
        address = ctypes.cast(content, ctypes.c_void_p).value
        room = ctypes.create_string_buffer(OUTPUT_PIECE)
        while True:
            given = min(end - at, MOST_GIVEN_AT_ONCE)
            stream.next_in, stream.avail_in = address + at, given
            stream.next_out, stream.avail_out = ctypes.addressof(room), OUTPUT_PIECE
            status = self.library.inflate(ctypes.byref(stream), self.TO_THE_NEXT_BLOCK)
            taken, made = given - stream.avail_in, OUTPUT_PIECE - stream.avail_out
            at += taken
            yield ctypes.string_at(room, made), taken
            if status == self.MEMORY_REFUSED:
                raise MemoryError
            if status == self.ENDED or (status == 0 and stream.data_type & self.AT_A_BLOCKS_END):
                return
            if status != 0 or taken == made == 0:
                raise Damaged

    def stored(self, content, at, end):
        head = 4 if self.states_complements else 2
        length = int.from_bytes(content[at : at + 2], "little")
        has_its_complement = at + 4 <= end and length ^ 0xFFFF == int.from_bytes(content[at + 2 : at + 4], "little")
        if at + head > end:
            raise Damaged
        if self.states_complements and not has_its_complement:
            raise ReadAnotherWay
        self.has_met_a_complement |= has_its_complement
        return at + head, length

    def loaded(self):
        if Deflate.library is None:
            Deflate.library = ctypes.CDLL("libz.so.1")
        return Deflate.library


class NoCodec:
    def decoded(self, _content, _start, _end):
        raise ReadAnotherWay


CODECS = (Lzma(), LzmaBehindAFilterByte(), Bzip2(), Deflate(True), Deflate(False))


def is_whole(codec, content, start, end):
    try:
        for _ in codec.decoded(content, start, end):
            pass
    except (Damaged, ReadAnotherWay):
        return False
    return True


def begins_with(codec, content, start, end, length):
    begun = bytearray()
    try:
        for piece in codec.decoded(content, start, end):
            begun += piece
            if len(begun) >= length:
                break
    except (Damaged, ReadAnotherWay):
        pass
    return bytes(begun[:length])


class Files:
    def __init__(self, directory, largest, not_sure):
        self.root = self.directory = directory
        self.left, self.not_sure = largest, not_sure
        self.kept, self.number = set(), 0

    def put_under(self, name):
        self.directory = os.path.join(self.root, name)
        os.makedirs(self.directory, exist_ok=True)

    def refuse(self, reason):
        self.not_sure.write(f"{self.number}\t{reason}\n")

    def take(self, length):
        self.left -= length
        if self.left < 0:
            raise TooLarge

    def keep(self, pieces):
        self.number += 1
        if self.number > MOST_FILES:
            raise TooLarge
        path = f"{self.directory}/{self.number}"
        digest, length, is_credited = hashlib.sha256(), 0, True
        with open(path, "xb") as file:
            try:
                for piece in pieces:
                    length += len(piece)
                    self.take(len(piece))
                    digest.update(piece)
                    file.write(piece)
            except Damaged:
                self.refuse("damaged-stream")
            except ReadAnotherWay:
                is_credited = False
        if not is_credited or length == 0 or digest.digest() in self.kept:
            os.unlink(path)
            self.left += length
        else:
            self.kept.add(digest.digest())


class Installer:
    def __init__(self, content, start, files):
        self.content, self.files = content, files
        self.flags, _, self.header_length, stated = FIRST_HEADER.unpack_from(content, start)
        self.data = start + FIRST_HEADER.size
        checksum_length = 0 if self.flags & HAS_NO_CHECKSUM else CHECKSUM_LENGTH
        self.end = min(len(content), start + stated - checksum_length)

    def readings(self):
        found = list(self.each_reading())
        return [reading for reading in found if reading.header_is_exact] or [
            reading for reading in found if reading.script.entries
        ]

    def each_reading(self):
        if self.header_length < SHORTEST_HEADER or self.data + WORD.size > len(self.content):
            return
        word = WORD.unpack_from(self.content, self.data)[0]
        block, length = self.data + WORD.size, word & ~IS_COMPRESSED
        end = min(block + length, len(self.content))
        if self.header_length <= word <= len(self.content) - block:
            header = self.content[block : block + self.header_length]
            for codec in self.codecs_of_compressed_files(header, word):
                yield BlockByBlock(self, codec, header, word)
        for codec in CODECS:
            if word & IS_COMPRESSED:
                header = begins_with(codec, self.content, block, end, self.header_length + 1)
                if len(header) >= self.header_length:
                    yield BlockByBlock(self, codec, header[: self.header_length], len(header))
            whole = WORD.size + self.header_length
            begun = begins_with(codec, self.content, self.data, len(self.content), whole)
            if len(begun) == whole and WORD.unpack_from(begun)[0] >= self.header_length:
                yield AsOneStream(self, codec, begun[WORD.size :], WORD.unpack_from(begun)[0])

    def codecs_of_compressed_files(self, header, stated_header_length):
        with BlockByBlock(self, NoCodec(), header, stated_header_length) as reading:
            for place in reading.places():
                try:
                    is_compressed, start, end = reading.block(place)
                except Damaged:
                    continue
                if is_compressed and end <= len(self.content):
                    return [codec for codec in CODECS if is_whole(codec, self.content, start, end)] or [NoCodec()]
        return [NoCodec()]


class Script:
    BLOCKS, ENTRIES = 8, 2
    PAIRS = (struct.Struct("<II"), struct.Struct("<QI"))

    def __init__(self, header):
        self.entries = next(filter(None, (self.listed(header, pair) for pair in self.PAIRS)), [])

    def listed(self, header, pair):
        table_end = WORD.size + self.BLOCKS * pair.size
        if len(header) < table_end:
            return []
        offset, count = pair.unpack_from(header, WORD.size + self.ENTRIES * pair.size)
        if offset < table_end or offset + count * ENTRY.size > len(header):
            return []
        return [ENTRY.unpack_from(header, offset + entry * ENTRY.size) for entry in range(count)]

    def places_of_files(self):
        return [entry[3] for entry in self.entries if entry[0] == EXTRACT_A_FILE]

    def places_and_lengths_of_changes(self):
        return dict.fromkeys(entry[2:4] for entry in self.entries if entry[0] != EXTRACT_A_FILE and entry[3])


class Reading:
    def __init__(self, installer, codec, header, stated_header_length):
        self.installer, self.content, self.codec = installer, installer.content, codec
        self.header, self.script = header, Script(header)
        self.header_is_exact = stated_header_length == len(header)

    def places_one_after_another(self):
        place = 0
        while place is not None and self.is_inside(place):
            yield place
            place = self.behind(place)

    def places(self):
        return dict.fromkeys(itertools.chain(self.places_one_after_another(), self.script.places_of_files()))

    def begins_with(self, place, length):
        begun = bytearray()
        try:
            for piece in self.file(place):
                begun += piece
                if len(begun) >= length:
                    break
        except (Damaged, ReadAnotherWay):
            pass
        return bytes(begun[:length])


class BlockByBlock(Reading):
    def __enter__(self):
        word = WORD.unpack_from(self.content, self.installer.data)[0]
        self.first_file = self.installer.data + WORD.size + (word & ~IS_COMPRESSED)
        return self

    def __exit__(self, *_):
        pass

    def is_inside(self, place):
        return self.first_file + place < self.installer.end

    def block(self, place):
        at = self.first_file + place
        if at + WORD.size > len(self.content):
            raise Damaged
        word = WORD.unpack_from(self.content, at)[0]
        return bool(word & IS_COMPRESSED), at + WORD.size, at + WORD.size + (word & ~IS_COMPRESSED)

    def behind(self, place):
        try:
            _, _, end = self.block(place)
        except Damaged:
            return None
        return end - self.first_file if end <= len(self.content) else None

    def file(self, place):
        is_compressed, start, end = self.block(place)
        held_end = min(end, len(self.content))
        if is_compressed:
            yield from self.codec.decoded(self.content, start, held_end)
            return
        for at in range(start, held_end, OUTPUT_PIECE):
            yield self.content[at : min(held_end, at + OUTPUT_PIECE)]
        if held_end < end:
            raise Damaged


class AsOneStream(Reading):
    def __enter__(self):
        self.unpacked = tempfile.TemporaryFile(dir=self.installer.files.directory)
        self.length = 0
        try:
            for piece in self.codec.decoded(self.content, self.installer.data, len(self.content)):
                self.length += len(piece)
                if self.length > self.installer.files.left:
                    raise TooLarge
                self.unpacked.write(piece)
        except Damaged:
            self.installer.files.refuse("damaged-stream")
        except BaseException:
            self.unpacked.close()
            raise
        self.unpacked.flush()
        self.first_file = WORD.size + WORD.unpack(self.at(0, WORD.size))[0]
        return self

    def __exit__(self, *_):
        self.unpacked.close()

    def at(self, place, length):
        return os.pread(self.unpacked.fileno(), length, place)

    def is_inside(self, place):
        return self.first_file + place + WORD.size <= self.length

    def bounds(self, place):
        if not self.is_inside(place):
            raise Damaged
        start = self.first_file + place + WORD.size
        return start, start + WORD.unpack(self.at(start - WORD.size, WORD.size))[0]

    def behind(self, place):
        _, end = self.bounds(place)
        return end - self.first_file if end <= self.length else None

    def file(self, place):
        start, end = self.bounds(place)
        for at in range(start, min(end, self.length), OUTPUT_PIECE):
            yield self.at(at, min(end - at, OUTPUT_PIECE))
        if end > self.length:
            raise Damaged


def each_open(readings):
    for reading in readings:
        try:
            with reading:
                yield reading
        except ReadAnotherWay:
            continue


def keep_each_file(content, files):
    installer = Installer(content, 0, files)
    readings = installer.readings()
    if not readings:
        files.refuse("no-header")
    for reading in each_open(readings):
        files.keep([reading.header])
        for place in reading.places():
            files.keep(reading.file(place))


def changed(program, changes):
    program, at = bytearray(program), 0
    while True:
        size, *_ = WORD.unpack_from(changes, at)
        if size == 0:
            return bytes(program)
        size, offset = CHANGE.unpack_from(changes, at)
        at += CHANGE.size + size
        if at > len(changes) or offset + size > len(program):
            raise Damaged
        program[offset : offset + size] = changes[at - size : at]


def uninstallers_of(reading, program):
    for place, length in reading.script.places_and_lengths_of_changes():
        try:
            behind = reading.behind(place)
        except Damaged:
            continue
        if behind is None or not is_an_uninstallers_data(reading.begins_with(behind, FIRST_HEADER.size)):
            continue
        if length > reading.installer.files.left:
            raise TooLarge
        changes = reading.begins_with(place, length + 1)
        if len(changes) != length:
            continue
        try:
            yield itertools.chain([changed(program, changes)], reading.file(behind))
        except (Damaged, struct.error):
            reading.installer.files.refuse("damaged-list-of-changes")


def is_an_uninstallers_data(begun):
    return len(begun) == FIRST_HEADER.size and has_the_mark_at(begun, 0) and begun[0] & WRITTEN_AS_AN_UNINSTALLER


def has_the_mark_at(content, start):
    return content.startswith(MARK, start + MARK_AT) and len(content) >= start + FIRST_HEADER.size


def is_a_program(begun):
    return begun.startswith(b"MZ")


def starts_of_installers(program):
    found = 0
    at = program.find(MARK, MARK_AT + 1)
    while at >= 0:
        found += 1
        if found > MOST_INSTALLERS_IN_A_PROGRAM:
            raise TooLarge
        if has_the_mark_at(program, at - MARK_AT):
            yield at - MARK_AT
        at = program.find(MARK, at + 1)


def keep_each_installer(content, files):
    for start in starts_of_installers(content):
        files.keep([content[start:]])


def keep_each_uninstaller(content, files):
    for start in starts_of_installers(content):
        files.put_under(hashlib.sha256(memoryview(content)[start:]).hexdigest())
        for reading in each_open(Installer(content, start, files).readings()):
            for uninstaller in uninstallers_of(reading, content[:start]):
                files.keep(uninstaller)


def extract(is_such_a_file, keep_what_it_holds):
    source, directory, largest = sys.argv[1], sys.argv[2], int(sys.argv[3])
    with open(source, "rb") as file:
        if not is_such_a_file(file.read(FIRST_HEADER.size)):
            return NOT_SUCH_A_FILE
        file.seek(0)
        content = file.read(min(os.fstat(file.fileno()).st_size, largest + 1))
    if len(content) > largest:
        return STOPPED_BY_A_LIMIT
    resource.setrlimit(resource.RLIMIT_AS, (MOST_MEMORY, MOST_MEMORY))
    with open(directory + ".failed", "w", encoding="ascii") as not_sure:
        try:
            keep_what_it_holds(content, Files(directory, largest, not_sure))
        except (MemoryError, TooLarge):
            return STOPPED_BY_A_LIMIT
    return 0
