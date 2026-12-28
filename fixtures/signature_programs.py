"""Writes small signature programs (.cbc) that ask one question of the scanner and report a name when
the answer is the one expected. It shares no code with Debar."""

INTEGER = 32
POINTER_TO_BYTES = 65
FIRST_TYPE_OF_ITS_OWN = 69
MOST_BYTES_OF_A_NAME = 64
BLOCK_BYTES = 32
MOST_LINE = 65536
KIND_STARTED_BY_A_TRIGGER = 256
BYTE_ARRAY = 4
FUNCTION = 1
ADD, AND, WIDEN, BRANCH, JUMP, RETURN, EQUAL, CALL_THE_SCANNER = 1, 11, 16, 17, 18, 19, 21, 33
COPY, LOAD = 34, 39
REPORT = ("setvirusname", 5)
READ, SEEK = ("read", 2), ("seek", 4)
WORD_BYTES = 4
NULL = "a null pointer"
OF_THE_FRAME = "a variable of the running function"

CALLS = {
    "test1": (1, "iii"), "test2": (19, "ii"),
    "trace_directory": (9, "ipi"), "trace_scope": (10, "ipi"), "trace_source": (11, "ipi"),
    "trace_op": (12, "ipi"), "trace_value": (13, "ipi"), "trace_ptr": (14, "ipi"),
}
COMPUTATIONS = {
    "fill_buffer": (21, "ipiiii"), "ilog2": (46, "iii"), "ipow": (47, "iiii"), "iexp": (48, "iiii"),
    "isin": (49, "iiii"), "icos": (50, "iiii"), "memstr": (51, "ipipi"), "hex2ui": (52, "iii"), "atoi": (53, "ipi"),
    "entropy_buffer": (56, "ipi"), "version_compare": (75, "ipipi"), "check_platform": (76, "iiii"),
}


class InABlock:
    """A pointer `at` bytes into a block of 32 bytes, the last of the program's globals when it is the last one asked with."""

    def __init__(self, at=0, content=b"A" * BLOCK_BYTES):
        self.at = at
        self.content = content.ljust(BLOCK_BYTES, b"\0")


class Variable:
    """A variable of 32 bytes of the running function that several questions may share."""


class Word:
    """The number that stands `at` bytes into the record a program is at."""

    def __init__(self, at):
        self.at = at


class Text:
    """A pointer to the bytes that stand `at` bytes into the record a program is at."""

    def __init__(self, at):
        self.at = at


class PointerFrom:
    """The pointer an earlier question of the same program, counted from 0, was answered with."""

    def __init__(self, question):
        self.question = question


def number(value):
    digits = []
    while value:
        digits.append(chr(0x60 + (value & 15)))
        value >>= 4
    return chr(0x60 + len(digits)) + "".join(digits)


def fixed(value, digits):
    return "".join(chr(0x60 + (value >> 4 * place & 15)) for place in range(digits))


def constant_number(value):
    text = number(value)
    return chr(ord(text[0]) - 0x20) + text[1:]


def text(value):
    held = value.encode() + b"\0"
    return "|" + number(len(held)) + "".join(fixed(byte, 2) for byte in held)


def constant(value, bits=INTEGER):
    return constant_number(value & (1 << bits) - 1) + fixed(bits // 8, 1)


def global_value(index):
    return constant_number(index) + fixed(0, 1)


def ends(operation, *fields):
    return "T" + fixed(operation, 2) + "".join(fields)


class Program:
    def __init__(self, calls, block_bytes=BLOCK_BYTES):
        self.calls = calls
        self.block_bytes = block_bytes
        self.blocks_held = {}
        self.shapes = sorted({shape for _, shape in calls.values()} | {"ipi"})
        self.values = []
        self.instructions = []
        self.globals = [(0, [])]

    def value(self, kind, of_the_frame=False):
        self.values.append((kind, of_the_frame))
        return len(self.values) - 1

    def held(self, content, kind):
        self.globals.append((kind, content))
        return len(self.globals) - 1

    def pointer_to(self, place, at=0):
        return global_value(self.held([at, place], POINTER_TO_BYTES))

    def type_of(self, letter):
        return {"i": INTEGER, "p": POINTER_TO_BYTES}[letter]

    def shape_type(self, shape):
        return FIRST_TYPE_OF_ITS_OWN + 2 + self.shapes.index(shape)

    def argument(self, given):
        if given == NULL:
            pointer = self.value(POINTER_TO_BYTES)
            self.instructions.append(number(64) + number(0) + fixed(COPY, 2) + constant(0, 64) + number(pointer))
            return number(pointer)
        if given == OF_THE_FRAME:
            return number(self.value(FIRST_TYPE_OF_ITS_OWN, of_the_frame=True))
        if isinstance(given, InABlock):
            if given not in self.blocks_held:
                self.blocks_held[given] = self.pointer_to(len(self.globals) + 1, given.at)
                self.held(list(given.content), FIRST_TYPE_OF_ITS_OWN)
            return self.blocks_held[given]
        if isinstance(given, Variable):
            if given not in self.blocks_held:
                self.blocks_held[given] = self.argument(OF_THE_FRAME)
            return self.blocks_held[given]
        if isinstance(given, bytes):
            assert len(given) <= BLOCK_BYTES
            return self.pointer_to(self.held(list(given.ljust(BLOCK_BYTES, b"\0")), FIRST_TYPE_OF_ITS_OWN))
        return constant(given)

    def into(self, result, kind, operation, *operands):
        return number(kind) + number(result) + fixed(operation, 2) + "".join(operands)

    def made(self, kind, operation, *operands):
        result = self.value(kind)
        return result, self.into(result, kind, operation, *operands)

    def equal(self, left, right, bits=INTEGER):
        return self.made(1, EQUAL, number(bits), left, right)

    def set_to(self, result, value):
        return self.into(0, INTEGER, COPY, value, number(result))

    def call(self, called, arguments):
        place, shape = self.calls[called]
        result = self.value(self.type_of(shape[0]))
        instruction = (number(self.type_of(shape[0])) + number(result) + fixed(CALL_THE_SCANNER, 2)
                       + fixed(len(arguments), 1) + number(place) + "".join(arguments))
        return result, instruction


def asking(name, question, answer, trigger, calls, *and_then):
    """A program that reports `name` when `question`, a call's name and its arguments, is given `answer`;
    when `answer` is None, whenever the run goes past the call. Every question and
    answer that follows has to hold too."""
    return asking_in_turn(name, [(*asked, held) for asked, held in ((question, answer), *and_then)], trigger, calls)


def name_of(program, name):
    return program.pointer_to(program.held(list(name.encode().ljust(MOST_BYTES_OF_A_NAME, b"\0")), FIRST_TYPE_OF_ITS_OWN + 1))


def reporting(program, named, name):
    _, reported = program.call(REPORT[0], [named, constant(len(name))])
    return [reported, returning()]


def returning():
    return ends(RETURN, number(INTEGER), constant(0))


def answering_records(names, question, record_bytes, answer_at, records, first_at, trigger, calls):
    """A program that asks `question` once for each of the `records` records of `record_bytes` bytes that end the
    file from `first_at` on. An argument is a Word or a Text of the record or a number; the answer expected is the
    word `answer_at` bytes into it. It reports the first of `names` when every answer is the one expected and there
    are as many records as told, and the second otherwise."""
    called, *given = question
    program = Program({called: calls[called], **{call: (place, shape) for (call, place), shape in (
        (REPORT, "ipi"), (READ, "ipi"), (SEEK, "iii"))}}, record_bytes)
    held, differs = [(name_of(program, name), name) for name in names]
    record = program.held([0] * record_bytes, FIRST_TYPE_OF_ITS_OWN)
    all_held, asked = program.value(INTEGER), program.value(INTEGER)
    word = lambda at: program.made(INTEGER, LOAD, program.pointer_to(record, at))

    def still_holding(right):
        wide, widened = program.made(INTEGER, WIDEN, number(right))
        return [widened, program.into(all_held, INTEGER, AND, number(all_held), number(wide))]

    _, sought = program.call(SEEK[0], [constant(first_at), constant(0)])
    begins = [program.set_to(all_held, constant(1)), program.set_to(asked, constant(0)), sought, ends(JUMP, number(1))]
    length, read = program.call(READ[0], [program.pointer_to(record), constant(record_bytes)])
    whole, compared = program.equal(number(length), constant(record_bytes))
    next_one = [read, compared, ends(BRANCH, number(whole), number(2), number(3))]
    asks, arguments = [], []
    for argument in given:
        if isinstance(argument, Word):
            value, loaded = word(argument.at)
            asks.append(loaded)
            arguments.append(number(value))
        else:
            arguments.append(program.pointer_to(record, argument.at) if isinstance(argument, Text) else constant(argument))
    expected, loaded = word(answer_at)
    answer, call = program.call(called, arguments)
    right, compared = program.equal(number(answer), number(expected))
    asks += [loaded, call, compared, *still_holding(right),
             program.into(asked, INTEGER, ADD, number(asked), constant(1)), ends(JUMP, number(1))]
    every_one, counted = program.equal(number(asked), constant(records))
    counts = [counted, *still_holding(every_one)]
    holds, decided = program.equal(number(all_held), constant(1))
    counts += [decided, ends(BRANCH, number(holds), number(4), number(5))]
    return written(program, [begins, next_one, asks, counts, reporting(program, *held), reporting(program, *differs)], trigger)


def asking_in_turn(name, questions, trigger, calls):
    """A program that reports `name` when each of `questions`, a call's name, its arguments and its
    answer, is answered so, one after the other. An answer of None is taken whatever it is."""
    assert len(name) < MOST_BYTES_OF_A_NAME
    program = Program({called: calls[called] for called, *_ in questions} | {REPORT[0]: (REPORT[1], "ipi")})
    named = name_of(program, name)
    blocks, results = [], []
    for called, *given, answer in questions:
        program.instructions = []
        arguments = [number(results[argument.question]) if isinstance(argument, PointerFrom)
                     else program.argument(argument) for argument in given]
        result, call = program.call(called, arguments)
        results.append(result)
        bits = 64 if calls[called][1][0] == "p" else INTEGER
        right, compared = program.equal(number(result), number(result) if answer is None else constant(answer, bits), bits)
        blocks.append([*program.instructions, call, compared,
                       ends(BRANCH, number(right), number(len(blocks) + 1), number(len(questions) + 1))])
    return written(program, [*blocks, reporting(program, named, name), [returning()]], trigger)


def written(program, blocks, trigger):
    types = [fixed(BYTE_ARRAY, 1) + number(length) + number(8) for length in (program.block_bytes, MOST_BYTES_OF_A_NAME)]
    for shape in program.shapes:
        types.append(fixed(FUNCTION, 1) + number(len(shape)) + "".join(number(program.type_of(letter)) for letter in shape))
    used = sorted((place, program.shape_type(shape), called) for called, (place, shape) in program.calls.items())
    header = ("ClamBC" + number(7) + number(0) + text("debar") + number(0) + number(KIND_STARTED_BY_A_TRIGGER)
              + number(0) * 3 + text("by hand") + number(5 + len(types)) + number(1) + number(0x53E5493E9F3D1C30)
              + fixed(42, 2) + f":{MOST_LINE}")
    lines = [
        header, trigger, "T" + fixed(FIRST_TYPE_OF_ITS_OWN, 2) + "".join(types),
        "E" + number(used[-1][0]) + number(len(used)) + "".join(
            number(place) + number(shape) + text(called) for place, shape, called in used),
        "G" + number(0) + number(len(program.globals)) + "".join(
            number(kind) + ("".join(map(constant_number, content)) + "`" if kind else "@`")
            for kind, content in program.globals),
        "A" + fixed(0, 1) + number(INTEGER) + "L" + number(len(program.values)) + "".join(
            number(kind) + fixed(of_the_frame, 1) for kind, of_the_frame in program.values)
        + "F" + number(sum(map(len, blocks))) + number(len(blocks)),
    ]
    lines += ["B" + "".join(block) + ("E" if block is blocks[-1] else "") for block in blocks]
    return "\n".join([*lines, "S"]) + "\n"
