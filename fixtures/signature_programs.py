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
BRANCH, RETURN, EQUAL, CALL_THE_SCANNER = 17, 19, 21, 33
COPY = 34
REPORT = ("setvirusname", 5)
NULL = "a null pointer"
OF_THE_FRAME = "a variable of the running function"

CALLS = {
    "test1": (1, "iii"), "test2": (19, "ii"),
    "trace_directory": (9, "ipi"), "trace_scope": (10, "ipi"), "trace_source": (11, "ipi"),
    "trace_op": (12, "ipi"), "trace_value": (13, "ipi"), "trace_ptr": (14, "ipi"),
}


class InABlock:
    """A pointer `at` bytes into a block of 32 bytes that ends the program's globals."""

    def __init__(self, at=0):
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
    def __init__(self, calls):
        self.calls = calls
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
            place = len(self.globals) + 1
            pointer = self.pointer_to(place, given.at)
            self.held(list(b"A" * BLOCK_BYTES), FIRST_TYPE_OF_ITS_OWN)
            return pointer
        if isinstance(given, bytes):
            assert len(given) <= BLOCK_BYTES
            return self.pointer_to(self.held(list(given.ljust(BLOCK_BYTES, b"\0")), FIRST_TYPE_OF_ITS_OWN))
        return constant(given)

    def call(self, called, arguments):
        place, shape = self.calls[called]
        result = self.value(self.type_of(shape[0]))
        instruction = (number(self.type_of(shape[0])) + number(result) + fixed(CALL_THE_SCANNER, 2)
                       + fixed(len(arguments), 1) + number(place) + "".join(arguments))
        return result, instruction


def asking(name, question, answer, trigger, calls):
    """A program that reports `name` when `question`, a call's name and its arguments, is given `answer`;
    when `answer` is None, whenever the run goes past the call."""
    assert len(name) < MOST_BYTES_OF_A_NAME
    called, *given = question
    program = Program({called: calls[called], REPORT[0]: (REPORT[1], "ipi")})
    name_at = program.held(list(name.encode().ljust(MOST_BYTES_OF_A_NAME, b"\0")), FIRST_TYPE_OF_ITS_OWN + 1)
    named = program.pointer_to(name_at)
    result, asked = program.call(called, [program.argument(argument) for argument in given])
    bits = 64 if calls[called][1][0] == "p" else INTEGER
    right = program.value(1)
    program.instructions += [
        asked,
        number(1) + number(right) + fixed(EQUAL, 2) + number(bits) + number(result)
        + (number(result) if answer is None else constant(answer, bits)),
        ends(BRANCH, number(right), number(1), number(2)),
    ]
    _, reported = program.call(REPORT[0], [named, constant(len(name))])
    returned = ends(RETURN, number(INTEGER), constant(0))
    return written(program, [program.instructions, [reported, returned], [returned]], trigger)


def asking_in_turn(name, questions, trigger, calls):
    """A program that reports `name` when each of `questions`, a call's name, its arguments and its
    answer, is answered so, one after the other. An answer of None is taken whatever it is."""
    assert len(name) < MOST_BYTES_OF_A_NAME
    program = Program({**{called: calls[called] for called, *_ in questions}, REPORT[0]: (REPORT[1], "ipi")})
    named = program.pointer_to(
        program.held(list(name.encode().ljust(MOST_BYTES_OF_A_NAME, b"\0")), FIRST_TYPE_OF_ITS_OWN + 1))
    blocks, results = [], []
    for called, *given, answer in questions:
        program.instructions = []
        arguments = [number(results[argument.question]) if isinstance(argument, PointerFrom)
                     else program.argument(argument) for argument in given]
        result, asked = program.call(called, arguments)
        results.append(result)
        right = program.value(1)
        bits = 64 if calls[called][1][0] == "p" else INTEGER
        blocks.append([
            *program.instructions, asked,
            number(1) + number(right) + fixed(EQUAL, 2) + number(bits) + number(result)
            + (number(result) if answer is None else constant(answer, bits)),
            ends(BRANCH, number(right), number(len(blocks) + 1), number(len(questions) + 1)),
        ])
    _, reported = program.call(REPORT[0], [named, constant(len(name))])
    returned = ends(RETURN, number(INTEGER), constant(0))
    return written(program, [*blocks, [reported, returned], [returned]], trigger)


def written(program, blocks, trigger):
    types = [fixed(BYTE_ARRAY, 1) + number(length) + number(8) for length in (BLOCK_BYTES, MOST_BYTES_OF_A_NAME)]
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
