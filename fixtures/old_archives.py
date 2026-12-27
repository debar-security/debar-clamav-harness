import bz2
import lzma
import struct
import zlib

SHORTEST_REPEAT = 3
FIRST_REPEAT_COMMAND = 256
STORED = 0


class Bits:
    def __init__(self):
        self.digits = []

    def put(self, value, count):
        if count:
            self.digits.append(format(value, f"0{count}b"))

    def finished(self):
        digits = "".join(self.digits)
        digits += "0" * (-len(digits) % 8)
        return int("1" + digits, 2).to_bytes(len(digits) // 8 + 1, "big")[1:]


def with_repeats(content, window, longest):
    last_seen = {}
    steps = []
    at = 0
    while at < len(content):
        start = content[at : at + SHORTEST_REPEAT]
        earlier = last_seen.get(start) if len(start) == SHORTEST_REPEAT else None
        length = 1
        if earlier is not None and at - earlier <= window:
            while length < longest and at + length < len(content) and content[earlier + length] == content[at + length]:
                length += 1
            steps.append((length, at - earlier))
        else:
            steps.append(content[at])
        for passed in range(at, at + length):
            last_seen[content[passed : passed + SHORTEST_REPEAT]] = passed
        at += length
    return steps


def even_lengths(symbols):
    used = sorted(set(symbols))
    if len(used) < 2:
        return dict.fromkeys(used, 0)
    longest = (len(used) - 1).bit_length()
    shorter = (1 << longest) - len(used)
    return {symbol: longest - (number < shorter) for number, symbol in enumerate(used)}


def codes_of(lengths):
    codes = {}
    code = previous = 0
    for symbol, length in sorted(lengths.items(), key=lambda item: (item[1], item[0])):
        code <<= length - previous
        previous = length
        codes[symbol] = (code, length)
        code += 1
    return codes


def put_short_table(bits, lengths, count_bits, skips_after_the_third):
    if len(lengths) < 2:
        bits.put(0, count_bits)
        bits.put(next(iter(lengths), 0), count_bits)
        return codes_of(lengths)
    count = max(max(lengths) + 1, SHORTEST_REPEAT)
    bits.put(count, count_bits)
    at = 0
    while at < count:
        length = lengths.get(at, 0)
        if length < 7:
            bits.put(length, 3)
        else:
            bits.put((1 << (length - 3)) - 2, length - 3)
        at += 1
        if skips_after_the_third and at == 3:
            skipped = 0
            while skipped < 3 and at < count and at not in lengths:
                skipped += 1
                at += 1
            bits.put(skipped, 2)
    return codes_of(lengths)


def put_command_table(bits, lengths):
    if len(lengths) < 2:
        only = next(iter(lengths))
        put_short_table(bits, {0: 0}, 5, True)
        bits.put(0, 9)
        bits.put(only, 9)
        return {only: (0, 0)}
    entries = []
    unused = 0
    for symbol in range(max(lengths) + 1):
        if symbol not in lengths:
            unused += 1
            continue
        while unused:
            if unused >= 20:
                entries.append((2, unused - 20, 9))
                unused = 0
            elif unused >= 3:
                run = min(unused, 18)
                entries.append((1, run - 3, 4))
                unused -= run
            else:
                entries.append((0, 0, 0))
                unused -= 1
        entries.append((lengths[symbol] + 2, 0, 0))
    codes = put_short_table(bits, even_lengths(entry[0] for entry in entries), 5, True)
    bits.put(max(lengths) + 1, 9)
    for symbol, more, more_bits in entries:
        bits.put(*codes[symbol])
        bits.put(more, more_bits)
    return codes_of(lengths)


def usual_length(length):
    return FIRST_REPEAT_COMMAND + length - SHORTEST_REPEAT, 0, 0


def usual_distance(distance):
    before = distance - 1
    width = before.bit_length()
    return (before, 0, 0) if width < 2 else (width, before - (1 << (width - 1)), width - 1)


def lhark_length(length):
    more = length - SHORTEST_REPEAT
    if more < 8:
        return FIRST_REPEAT_COMMAND + more, 0, 0
    width = more.bit_length() - 3
    return 256 + 4 * width + (more >> width), more & ((1 << width) - 1), width


def lhark_distance(distance):
    before = distance - 1
    if before < 4:
        return before, 0, 0
    width = before.bit_length() - 2
    return 2 * width + (before >> width), before & ((1 << width) - 1), width


def lzh_coded(content, count_bits, window, longest=256, length_of=usual_length, distance_of=usual_distance, steps=None):
    steps = steps or with_repeats(content, window, longest)
    commands = [
        ((step, 0, 0), None) if isinstance(step, int) else (length_of(step[0]), distance_of(step[1])) for step in steps
    ]
    bits = Bits()
    bits.put(len(commands), 16)
    command_codes = put_command_table(bits, even_lengths(command[0] for command, _ in commands))
    places = even_lengths(place[0] for _, place in commands if place)
    place_codes = put_short_table(bits, places, count_bits, False)
    for command, place in commands:
        bits.put(*command_codes[command[0]])
        bits.put(*command[1:])
        if place:
            bits.put(*place_codes[place[0]])
            bits.put(*place[1:])
    return bits.finished()


def lhark_coded(content):
    return lzh_coded(content, 6, 65536, length_of=lhark_length, distance_of=lhark_distance)


def put_growing(bits, value, narrowest, widest):
    width = narrowest
    while width < widest and value >= 1 << width:
        bits.put(1, 1)
        value -= 1 << width
        width += 1
    if width < widest:
        bits.put(0, 1)
    bits.put(value, width)


def arj_fastest_coded(content):
    bits = Bits()
    for step in with_repeats(content, 15000, 200):
        if isinstance(step, int):
            put_growing(bits, 0, 0, 7)
            bits.put(step, 8)
        else:
            put_growing(bits, step[0] - SHORTEST_REPEAT + 1, 0, 7)
            put_growing(bits, step[1] - 1, 9, 13)
    return bits.finished()


class AdaptiveCode:
    def __init__(self, symbols):
        self.weights = [1] * symbols
        self.holds = [("symbol", symbol) for symbol in range(symbols)]
        self.place_of_symbol = list(range(symbols))
        self.place_above = {}
        for pair in range(0, 2 * symbols - 2, 2):
            self.place_above[pair] = len(self.weights)
            self.weights.append(self.weights[pair] + self.weights[pair + 1])
            self.holds.append(("pair", pair))
        self.root = len(self.weights) - 1

    def above(self, place):
        return self.place_above[place & ~1]

    def moved(self, place):
        kind, which = self.holds[place]
        (self.place_of_symbol if kind == "symbol" else self.place_above)[which] = place

    def path_to(self, symbol):
        path = []
        place = self.place_of_symbol[symbol]
        while place != self.root:
            path.append(place & 1)
            place = self.above(place)
        path.reverse()
        return path

    def count(self, symbol):
        place = self.place_of_symbol[symbol]
        while place != self.root:
            last = place
            while self.weights[last + 1] == self.weights[place]:
                last += 1
            if last != place:
                self.holds[place], self.holds[last] = self.holds[last], self.holds[place]
                self.moved(place)
                self.moved(last)
            self.weights[last] += 1
            place = self.above(last)
        self.weights[place] += 1


def adaptively_coded(content, symbols):
    bits = Bits()
    code = AdaptiveCode(symbols)
    for byte in content:
        for digit in code.path_to(byte):
            bits.put(digit, 1)
        code.count(byte)
    return bits.finished()


def lh1_coded(content):
    return adaptively_coded(content, 314)


def lh2_coded(content):
    return adaptively_coded(content, 286)


def lh3_coded(content):
    lengths = even_lengths(content)
    codes = codes_of(lengths)
    bits = Bits()
    bits.put(len(content), 16)
    for symbol in range(286):
        if symbol in lengths:
            bits.put(1, 1)
            bits.put(lengths[symbol] - 1, 4)
        else:
            bits.put(0, 1)
    bits.put(0, 1)
    for byte in content:
        bits.put(*codes[byte])
    return bits.finished()


def lzs_coded(content):
    bits = Bits()
    for byte in content:
        bits.put(1, 1)
        bits.put(byte, 8)
    return bits.finished()


def lz5_coded(content):
    return b"".join(b"\xff" + content[at : at + 8] for at in range(0, len(content), 8))


RECENT_BYTES_AT_FIRST = [*range(0x20, 0x80), *range(0x20), *range(0xA0, 0xE0), *range(0x80, 0xA0), *range(0xE0, 0x100)]
PM2_LITERALS = [(0, 3), (8, 3), (16, 4), (32, 5), (64, 5), (96, 5), (128, 6), (192, 6)]
PM1_LITERALS = {(0, 4): "000", (16, 4): "001", (32, 5): "01", (64, 6): "10", (128, 6): "110", (192, 6): "111"}
PM1_CODE_OF_THESE = 2
MOST_BYTES_BEFORE_A_NEW_PM2_TABLE = 1024
LONGEST_PM1_RUN = 216


def recency_places(content, classes):
    recent = list(RECENT_BYTES_AT_FIRST)
    for byte in content:
        place = recent.index(byte)
        recent.insert(0, recent.pop(place))
        first, width = next((first, width) for first, width in classes if first <= place < first + (1 << width))
        yield (first, width), place - first


def pm2_coded(content):
    assert len(content) < MOST_BYTES_BEFORE_A_NEW_PM2_TABLE
    bits = Bits()
    bits.put(0, 1)
    bits.put(len(PM2_LITERALS), 5)
    bits.put(3, 3)
    bits.put(1, 3)
    for _ in PM2_LITERALS:
        bits.put(1, 1)
    for literal_class, more in recency_places(content, PM2_LITERALS):
        bits.put(PM2_LITERALS.index(literal_class), 3)
        bits.put(more, literal_class[1])
    return bits.finished()


def pm1_coded(content):
    assert len(content) == LONGEST_PM1_RUN
    bits = Bits()
    bits.put(PM1_CODE_OF_THESE, 5)
    bits.put(1, 1)
    bits.put(0b11, 2)
    bits.put(0b111, 3)
    bits.put(0b1111, 4)
    bits.put(127, 7)
    for literal_class, more in recency_places(content, PM1_LITERALS):
        code = PM1_LITERALS[literal_class]
        bits.put(int(code, 2), len(code))
        bits.put(more, literal_class[1])
    return bits.finished()


ARJ_MARK = b"\x60\xea"
ARJ_END = ARJ_MARK + b"\0\0"
ARJ_HUFFMAN, ARJ_FASTEST = 1, 4


def arj_coded(content):
    return lzh_coded(content, 5, 26000)


def arj_header(fields, name, comment, extended):
    header = bytes([len(fields) + 1]) + fields + name + b"\0" + comment + b"\0"
    header = ARJ_MARK + struct.pack("<H", len(header)) + header + struct.pack("<I", zlib.crc32(header))
    for more in extended:
        header += struct.pack("<H", len(more)) + more + struct.pack("<I", zlib.crc32(more))
    return header + b"\0\0"


def arj_archive(*files, comment=b"", extended=()):
    fields = struct.pack("<7B4I3H", 11, 1, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0)
    return arj_header(fields, b"archive.arj", comment, extended) + b"".join(files) + ARJ_END


def arj_file(name, content, method=STORED, packed=None, size=None, crc=None, flags=0, comment=b"", extended=()):
    if packed is None:
        packed = {ARJ_HUFFMAN: arj_coded, ARJ_FASTEST: arj_fastest_coded}.get(method, bytes)(content)
    size = len(content) if size is None else size
    crc = zlib.crc32(content) if crc is None else crc
    fields = struct.pack("<7B4I3H", 11, 1, 0, flags, method, 0, 0, 0, len(packed), size, crc, 0, 0, 0)
    return arj_header(fields, name, comment, extended) + packed


LHA_CODERS = {
    b"-lh0-": bytes,
    b"-lh1-": lh1_coded,
    b"-lh2-": lh2_coded,
    b"-lh3-": lh3_coded,
    b"-lh4-": lambda content: lzh_coded(content, 4, 4096),
    b"-lh5-": lambda content: lzh_coded(content, 4, 8192),
    b"-lh6-": lambda content: lzh_coded(content, 5, 32768),
    b"-lh7-": lambda content: lzh_coded(content, 5, 65536),
    b"-lhx-": lambda content: lzh_coded(content, 5, 524288),
    b"-lzs-": lzs_coded,
    b"-lz5-": lz5_coded,
    b"-pm1-": pm1_coded,
    b"-pm2-": pm2_coded,
    b"-lhd-": bytes,
}
LHA_HEADER_CHECK, LHA_NAME, LHA_FOLDER, LHA_COMMENT = 0x00, 0x01, 0x02, 0x3F
LHARK_SYSTEM = b" "


def crc16(content):
    register = 0
    for byte in content:
        register ^= byte
        for _ in range(8):
            register = register >> 1 ^ (0xA001 if register & 1 else 0)
    return register


def lha_extensions(extensions, width):
    sizes = [len(contents) + 1 + width for _, contents in extensions] + [0]
    chain = sizes[0].to_bytes(width, "little")
    for (kind, contents), following in zip(extensions, sizes[1:]):
        chain += bytes([kind]) + contents + following.to_bytes(width, "little")
    return chain


def lha_file(
    name, content, method=b"-lh0-", level=0, packed=None, crc=None, extensions=(), area=b"", system=b"M", with_check=False
):
    packed = LHA_CODERS[method](content) if packed is None else packed
    crc = struct.pack("<H", crc16(content) if crc is None else crc)
    extensions = list(extensions)
    if level >= 2:
        extensions.insert(0, (LHA_NAME, name))
    if with_check:
        extensions.insert(0, (LHA_HEADER_CHECK, b"\0\0"))
    chain = lha_extensions(extensions, 4 if level == 3 else 2)
    packed_size = len(packed) + (len(chain) - 2 if level == 1 else 0)
    fixed = method + struct.pack("<IIIBB", packed_size, len(content), 0, 0x20, level)
    if level < 2:
        summed = fixed + bytes([len(name)]) + name + crc
        summed += system + area + chain[:2] if level == 1 else area
        header = bytes([len(summed), sum(summed) & 0xFF]) + summed
        chain_at = len(header) - 2
        header += chain[2:] if level == 1 else b""
    elif level == 2:
        chain_at = len(fixed) + 5
        rest = fixed + crc + system + chain
        rest += b"\0" * ((len(rest) + 2) % 256 == 0)
        header = struct.pack("<H", len(rest) + 2) + rest
    else:
        chain_at = len(fixed) + 9
        header = b"\4\0" + fixed + crc + system + struct.pack("<I", 28 + len(chain)) + chain
    if with_check:
        at = chain_at + (4 if level == 3 else 2) + 1
        header = header[:at] + struct.pack("<H", crc16(header)) + header[at + 2 :]
    return header + packed


def lha_archive(*files):
    return b"".join(files) + b"\0"


def with_its_last_byte_left_out(coder, contents):
    for content in contents:
        packed = coder(content)
        if packed[-1] == 0:
            return content, packed[:-1]
    raise ValueError("no content whose packed form ends in a byte of zeros")


EGG_ARCHIVE, EGG_FILE, EGG_BLOCK, EGG_END = 0x41474745, 0x0A8590E3, 0x02B50C13, 0x08E28222
EGG_NAME, EGG_COMMENT, EGG_SOLID = 0x0A8591AC, 0x04C63672, 0x24E5A060
EGG_DEFLATE, EGG_BZIP2, EGG_AZO, EGG_LZMA = 1, 2, 3, 4
EGG_LZMA_HEAD = b"\x04\x41\x05\x00"


def deflated(content):
    packer = zlib.compressobj(9, zlib.DEFLATED, -15)
    return packer.compress(content) + packer.flush()


def egg_lzma(content):
    alone = lzma.compress(content, lzma.FORMAT_ALONE)
    return EGG_LZMA_HEAD + alone[:5] + alone[13:]


EGG_CODERS = {STORED: bytes, EGG_DEFLATE: deflated, EGG_BZIP2: bz2.compress, EGG_LZMA: egg_lzma}


def egg_field(mark, contents, flags=0):
    return struct.pack("<IBH", mark, flags, len(contents)) + contents


def egg_end():
    return struct.pack("<I", EGG_END)


def egg_block(content, method=STORED, crc=None, packed=None):
    packed = EGG_CODERS[method](content) if packed is None else packed
    crc = zlib.crc32(content) if crc is None else crc
    return struct.pack("<IBBIII", EGG_BLOCK, method, 0, len(content), len(packed), crc) + egg_end() + packed


def egg_file(name, size, *blocks, comment=None):
    fields = egg_field(EGG_NAME, name)
    if comment is not None:
        fields += egg_field(EGG_COMMENT, comment)
    return struct.pack("<IIQ", EGG_FILE, 1, size) + fields + egg_end() + b"".join(blocks)


def egg_file_of(name, content, method=STORED, crc=None, comment=None):
    return egg_file(name, len(content), egg_block(content, method, crc), comment=comment)


def egg_archive(*records, solid=False):
    head = struct.pack("<IHII", EGG_ARCHIVE, 0x100, 1, 0)
    return head + (egg_field(EGG_SOLID, b"") if solid else b"") + egg_end() + b"".join(records) + egg_end()


ALZ_HEAD = b"ALZ\1" + bytes(4)
ALZ_FILE = b"BLZ\1"
ALZ_END = b"CLZ\1" + bytes(8) + b"CLZ\2"
ALZ_BZIP2, ALZ_DEFLATE = 1, 2
ALZ_SIZE_WIDTH_AT = 11
ALZ_BLOCKS_START, ALZ_BLOCKS_END = b"DLZ\1", b"DLZ\2"
BZIP2_END_OF_STREAM = format(0x177245385090, "048b")
BITS_BEFORE_THE_ORIGIN_OF_A_BZIP2_BLOCK = 32 + 48 + 32 + 1


def alz_bzip2(content):
    digits = "".join(format(byte, "08b") for byte in bz2.compress(content))
    block = digits[BITS_BEFORE_THE_ORIGIN_OF_A_BZIP2_BLOCK : digits.rindex(BZIP2_END_OF_STREAM)]
    bits = Bits()
    bits.digits = [*(format(byte, "08b") for byte in ALZ_BLOCKS_START), block]
    bits.digits += [format(byte, "08b") for byte in ALZ_BLOCKS_END]
    return bits.finished()


ALZ_CODERS = {STORED: bytes, ALZ_BZIP2: alz_bzip2, ALZ_DEFLATE: deflated}


def alz_file(name, content, method=STORED, packed=None, crc=None, size_bytes=4):
    packed = ALZ_CODERS[method](content) if packed is None else packed
    crc = zlib.crc32(content) if crc is None else crc
    head = struct.pack("<HBIBBBBI", len(name), 0x20, 0, size_bytes << 4, 0, method, 0, crc)
    sizes = len(packed).to_bytes(size_bytes, "little") + len(content).to_bytes(size_bytes, "little")
    return ALZ_FILE + head + sizes + name + packed


def alz_archive(*files):
    return ALZ_HEAD + b"".join(files) + ALZ_END
