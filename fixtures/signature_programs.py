"""Writes small signature programs (.cbc) that ask questions of the scanner and report a name when
the answers are the ones expected. It shares no code with Debar."""

INTEGER = 32
POINTER_TO_BYTES = 65
FIRST_TYPE_OF_ITS_OWN = 69
MOST_BYTES_OF_A_NAME = 64
BLOCK_BYTES = 32
MOST_LINE = 65536
KIND_STARTED_BY_A_TRIGGER = 256
KIND_AT_THE_POINTS_OF_A_PDF = 258
BYTE_ARRAY = 4
FUNCTION = 1
UNSIGNED_DIVIDE, BRANCH, RETURN, EQUAL, CALL_THE_SCANNER = 4, 17, 19, 21, 33
AND = 11
COPY, LOAD = 34, 39
STOP = 0xCEA5E
BEFORE_THE_OBJECTS, OBJECTS_FOUND, AFTER_EACH_OBJECT, AT_THE_END = 4, 1, 2, 3
REPORT = ("setvirusname", 5)
NULL = "a null pointer"
OF_THE_FRAME = "a variable of the running function"

CALLS = {
    "test1": (1, "iii"), "test2": (19, "ii"),
    "trace_directory": (9, "ipi"), "trace_scope": (10, "ipi"), "trace_source": (11, "ipi"),
    "trace_op": (12, "ipi"), "trace_value": (13, "ipi"), "trace_ptr": (14, "ipi"),
}
PDF_CALLS = {
    "write": (3, "ipi"), "setvirusname": (5, "ipi"), "file_find": (16, "ipi"), "file_byteat": (17, "ii"),
    "pdf_get_obj_num": (77, "i"), "pdf_get_flags": (78, "i"), "pdf_set_flags": (79, "ii"), "pdf_lookupobj": (80, "ii"),
    "pdf_getobjsize": (81, "ii"), "pdf_getobj": (82, "pii"), "pdf_getobjid": (83, "ii"), "pdf_getobjflags": (84, "ii"),
    "pdf_setobjflags": (85, "iii"), "pdf_get_offset": (86, "ii"), "pdf_get_phase": (87, "i"),
    "pdf_get_dumpedobjid": (88, "i"),
}
NO_BYTES = "no bytes are answered"


class InABlock:
    """A pointer `at` bytes into a block of 32 bytes that ends the program's globals."""

    def __init__(self, at=0):
        self.at = at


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


def at_a_point(name, trigger, point, steps=(), returns=0, fails=False):
    """A program that at `point` of a PDF takes `steps`, each a call of the scanner with the answer it
    must be given, or None for any, then reports `name`, unless it is None, when every answer agrees.
    The answer of `pdf_getobj` is its first four bytes as a number, or `NO_BYTES`. A program that
    `fails` divides by nothing after its steps."""
    called = {step[0][0] for step in steps} | {"pdf_get_phase"} | ({REPORT[0]} if name else set())
    program = Program({call: PDF_CALLS[call] for call in called})
    instructions = program.instructions

    def held(content):
        assert len(content) <= MOST_BYTES_OF_A_NAME
        place = program.held(list(content.ljust(MOST_BYTES_OF_A_NAME, b"\0")), FIRST_TYPE_OF_ITS_OWN + 1)
        return program.pointer_to(place)

    def asked(call, *given):
        result, instruction = program.call(call, [held(one) if isinstance(one, bytes) else constant(one) for one in given])
        instructions.append(instruction)
        return result

    def operation(bits, code, *fields):
        result = program.value(bits)
        instructions.append(number(bits) + number(result) + fixed(code, 2) + "".join(fields))
        return result

    def equals(value, bits, other):
        return operation(1, EQUAL, number(bits), number(value), other)

    agreements = [equals(asked("pdf_get_phase"), INTEGER, constant(point))]
    guard, instructions = instructions, []
    program.instructions = instructions
    for (call, *given), answer in steps:
        result = asked(call, *given)
        if answer is None:
            continue
        if answer == NO_BYTES:
            agreements.append(equals(result, POINTER_TO_BYTES, global_value(0)))
        elif call == "pdf_getobj":
            word = operation(INTEGER, LOAD, number(result))
            agreements.append(equals(word, INTEGER, constant(int.from_bytes(answer, "little"))))
        else:
            agreements.append(equals(result, INTEGER, constant(answer)))
    if fails:
        operation(INTEGER, UNSIGNED_DIVIDE, constant(1), constant(0))
    answers = agreements[1:]
    right = None
    for agrees in answers:
        right = agrees if right is None else operation(1, AND, number(right), number(agrees))
    report = []
    if name:
        assert len(name) < MOST_BYTES_OF_A_NAME
        instructions, taken = report, instructions
        asked(REPORT[0], name.encode(), len(name))
        instructions = taken
    returned = ends(RETURN, number(INTEGER), constant(returns))
    not_there = ends(RETURN, number(INTEGER), constant(0))
    guarded = agreements[0]
    if right is None:
        blocks = [[*guard, ends(BRANCH, number(guarded), number(1), number(2))],
                  [*instructions, *report, returned], [not_there]]
    else:
        blocks = [[*guard, ends(BRANCH, number(guarded), number(1), number(3))],
                  [*instructions, ends(BRANCH, number(right), number(2), number(3))],
                  [*report, returned], [not_there]]
    return written(program, blocks, trigger, KIND_AT_THE_POINTS_OF_A_PDF)


def written(program, blocks, trigger, kind=KIND_STARTED_BY_A_TRIGGER):
    types = [fixed(BYTE_ARRAY, 1) + number(length) + number(8) for length in (BLOCK_BYTES, MOST_BYTES_OF_A_NAME)]
    for shape in program.shapes:
        types.append(fixed(FUNCTION, 1) + number(len(shape)) + "".join(number(program.type_of(letter)) for letter in shape))
    used = sorted((place, program.shape_type(shape), called) for called, (place, shape) in program.calls.items())
    header = ("ClamBC" + number(7) + number(0) + text("debar") + number(0) + number(kind)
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
