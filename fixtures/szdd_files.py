import struct

MARK = b"SZDD\x88\xf0\x27\x33"
COMMON_METHOD, EARLY_METHOD = b"A", b"B"
HISTORY_BYTES = 4096
SHORTEST_COPY, LONGEST_COPY, LONGEST_COPY_COMPRESS_EXE_WRITES = 3, 18, 16
CONTENT_STARTS_AT = {COMMON_METHOD: HISTORY_BYTES - 16, EARLY_METHOD: HISTORY_BYTES - 18}


class Copy:
    def __init__(self, back, length):
        self.back, self.length = back, length


def szdd_header(declared, letter=b"\x00", method=COMMON_METHOD):
    return MARK + method + letter + struct.pack("<I", declared)


def packed(*steps, method=COMMON_METHOD):
    groups, tokens, flags = [], [], 0
    produced = CONTENT_STARTS_AT[method]
    for step in steps:
        for token in [step] if isinstance(step, Copy) else step:
            if isinstance(token, Copy):
                place = (produced - token.back) % HISTORY_BYTES
                tokens.append(bytes([place & 0xFF, place >> 4 & 0xF0 | token.length - SHORTEST_COPY]))
                produced += token.length
            else:
                flags |= 1 << len(tokens)
                tokens.append(bytes([token]))
                produced += 1
            if len(tokens) == 8:
                groups.append(bytes([flags]) + b"".join(tokens))
                tokens, flags = [], 0
    if tokens:
        groups.append(bytes([flags]) + b"".join(tokens))
    return b"".join(groups)


def shortened(content, longest=LONGEST_COPY_COMPRESS_EXE_WRITES):
    steps, seen, at = [], {}, 0
    while at < len(content):
        start = content[at : at + SHORTEST_COPY]
        earlier = seen.get(start, -HISTORY_BYTES)
        length = 0
        if at - earlier < HISTORY_BYTES - LONGEST_COPY:
            while length < longest and at + length < len(content) and content[at + length] == content[earlier + length]:
                length += 1
        if length >= SHORTEST_COPY:
            steps.append(Copy(at - earlier, length))
        else:
            length = 1
            steps.append(content[at : at + 1])
        for passed in range(at, at + length):
            seen[content[passed : passed + SHORTEST_COPY]] = passed
        at += length
    return steps


def szdd_file(content, letter=b"\x00", method=COMMON_METHOD, declared=None):
    header = szdd_header(len(content) if declared is None else declared, letter, method)
    return header + packed(*shortened(content), method=method)


def program_text(length, about):
    lines, held, number = [], 0, 0
    while held < length:
        lines.append(f"{number}: a line of {about}, as programs hold them\r\n".encode())
        held += len(lines[-1])
        number += 1
    return b"".join(lines)[:length]
