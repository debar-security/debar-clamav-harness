import struct

VERBATIM, ALIGNED, UNCOMPRESSED = 1, 2, 3
FRAME_BYTES = 32768
FIRST_REPEATED_OFFSETS = (1, 1, 1)
LITERALS = 256
SHORTEST_MATCH, LONGEST_MATCH = 2, 257
LENGTHS_IN_THE_MAIN_TREE = 7
LENGTH_SYMBOLS = 249
OFFSET_SLOTS = {15: 30, 16: 32, 17: 34, 18: 36, 19: 38, 20: 42, 21: 50}
EXTRA_BITS = [0, 0] + [min(slot // 2 - 1, 17) for slot in range(2, 50)]
SLOT_STARTS = [sum(1 << bits for bits in EXTRA_BITS[:slot]) for slot in range(50)]
CALL = 0xE8
LAST_BYTES_NEVER_TRANSLATED = 10


class Bits:
    def __init__(self):
        self.words, self.value, self.count = [], 0, 0

    def add(self, value, count):
        self.value = self.value << count | value
        self.count += count
        while self.count >= 16:
            self.count -= 16
            self.words.append(struct.pack("<H", self.value >> self.count))
            self.value &= (1 << self.count) - 1

    def add_code(self, code, symbol):
        self.add(*code[symbol])

    def fill_the_word(self):
        if self.count:
            self.add(0, 16 - self.count)

    def add_bytes(self, content):
        self.words.append(content)

    def written(self):
        return b"".join(self.words)


def code_lengths(symbols, every_symbol):
    used = sorted(set(symbols))
    for spare in range(every_symbol):
        if len(used) >= 2:
            break
        if spare not in used:
            used.append(spare)
    shorter = (len(used)).bit_length() - 1
    longer_codes = 2 * (len(used) - (1 << shorter))
    lengths = [0] * every_symbol
    for place, symbol in enumerate(sorted(used)):
        lengths[symbol] = shorter + (place < longer_codes)
    return lengths


def code_of(lengths):
    code, following = {}, 0
    longest = max(lengths)
    for length in range(1, longest + 1):
        for symbol, its_length in enumerate(lengths):
            if its_length == length:
                code[symbol] = (following, length)
                following += 1
        following <<= 1
    return code


def add_lengths(bits, lengths, before):
    changes = [(was - now) % 17 for was, now in zip(before, lengths)]
    pre_lengths = code_lengths(changes, 20)
    for length in pre_lengths:
        bits.add(length, 4)
    pre_code = code_of(pre_lengths)
    for change in changes:
        bits.add_code(pre_code, change)


def slot_of(place):
    return max(slot for slot in range(len(SLOT_STARTS)) if SLOT_STARTS[slot] <= place)


class LzxWriter:
    def __init__(self, window_bits, kind=VERBATIM, translation_size=None):
        self.window_bits, self.kind, self.translation_size = window_bits, kind, translation_size
        self.main_symbols = LITERALS + 8 * OFFSET_SLOTS[window_bits]

    def interval(self, content, translates=True):
        self.bits = Bits()
        self.main_lengths, self.length_lengths = [0] * self.main_symbols, [0] * LENGTH_SYMBOLS
        self.repeated = list(FIRST_REPEATED_OFFSETS)
        if self.translation_size is None or not translates:
            self.bits.add(0, 1)
        else:
            self.bits.add(1, 1)
            self.bits.add(self.translation_size >> 16, 16)
            self.bits.add(self.translation_size & 0xFFFF, 16)
            content = with_calls_translated(content, self.translation_size)
        frames = []
        for start in range(0, len(content), FRAME_BYTES):
            frame = content[start : start + FRAME_BYTES]
            if self.kind == UNCOMPRESSED:
                self.add_uncompressed_block(frame)
            else:
                self.add_block(content, start, start + len(frame))
            self.bits.fill_the_word()
            frames.append(sum(map(len, self.bits.words)))
        return self.bits.written(), frames

    def add_uncompressed_block(self, frame):
        self.bits.add(UNCOMPRESSED, 3)
        self.bits.add(len(frame), 24)
        self.bits.add(0, 16 - self.bits.count)
        self.bits.add_bytes(struct.pack("<3I", *self.repeated) + frame + bytes(len(frame) % 2))

    def add_block(self, content, start, end):
        tokens = [self.token(*match) if isinstance(match, tuple) else match for match in matches(content, start, end, self.window_bits)]
        self.bits.add(self.kind, 3)
        self.bits.add(end - start, 24)
        aligned = None
        if self.kind == ALIGNED:
            lengths = code_lengths([place & 7 for _, _, _, extra, place in filter(is_a_match, tokens) if extra >= 3], 8)
            for length in lengths:
                self.bits.add(length, 3)
            aligned = code_of(lengths)
        main = code_lengths([token[0] if is_a_match(token) else token for token in tokens], self.main_symbols)
        add_lengths(self.bits, main[:LITERALS], self.main_lengths[:LITERALS])
        add_lengths(self.bits, main[LITERALS:], self.main_lengths[LITERALS:])
        lengths = code_lengths([token[1] for token in filter(is_a_match, tokens) if token[1] is not None], LENGTH_SYMBOLS)
        add_lengths(self.bits, lengths, self.length_lengths)
        self.main_lengths, self.length_lengths = main, lengths
        main_code, length_code = code_of(main), code_of(lengths)
        for token in tokens:
            if not is_a_match(token):
                self.bits.add_code(main_code, token)
                continue
            symbol, length_symbol, slot, extra, place = token
            self.bits.add_code(main_code, symbol)
            if length_symbol is not None:
                self.bits.add_code(length_code, length_symbol)
            if aligned and extra >= 3:
                self.bits.add(place >> 3, extra - 3)
                self.bits.add_code(aligned, place & 7)
            elif extra:
                self.bits.add(place, extra)

    def token(self, back, length):
        if back in self.repeated:
            slot = self.repeated.index(back)
            self.repeated[0], self.repeated[slot] = back, self.repeated[0]
            extra = place = 0
        else:
            self.repeated = [back, *self.repeated[:2]]
            slot = slot_of(back + 2)
            extra, place = EXTRA_BITS[slot], back + 2 - SLOT_STARTS[slot]
        in_the_main_tree = min(length - SHORTEST_MATCH, LENGTHS_IN_THE_MAIN_TREE)
        beyond = length - SHORTEST_MATCH - LENGTHS_IN_THE_MAIN_TREE if in_the_main_tree == LENGTHS_IN_THE_MAIN_TREE else None
        return LITERALS + 8 * slot + in_the_main_tree, beyond, slot, extra, place


def is_a_match(token):
    return isinstance(token, tuple)


def matches(content, start, end, window_bits):
    seen = {}
    for at in range(start):
        seen[content[at : at + 4]] = at
    at = start
    while at < end:
        earlier = seen.get(content[at : at + 4])
        length = 0
        if earlier is not None and at - earlier <= (1 << window_bits) - 3:
            while length < LONGEST_MATCH and at + length < end and content[at + length] == content[earlier + length]:
                length += 1
        if length >= 4:
            yield at - earlier, length
        else:
            length = 1
            yield content[at]
        for passed in range(at, at + length):
            seen[content[passed : passed + 4]] = passed
        at += length


def with_calls_translated(content, translation_size):
    translated = bytearray(content)
    for start in range(0, len(content), FRAME_BYTES):
        end = min(start + FRAME_BYTES, len(content))
        at = start
        while at < end - LAST_BYTES_NEVER_TRANSLATED:
            if translated[at] != CALL:
                at += 1
                continue
            relative = struct.unpack_from("<i", translated, at + 1)[0]
            if -at <= relative < translation_size - at:
                struct.pack_into("<i", translated, at + 1, relative + at)
            elif translation_size - at <= relative < translation_size:
                struct.pack_into("<i", translated, at + 1, relative - translation_size)
            at += 5
    return bytes(translated)
