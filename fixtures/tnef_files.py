import base64
import binascii
import io
import struct
import zipfile

SIGNATURE, KEY = 0x223E9F78, 0x0101
OF_THE_MESSAGE, OF_AN_ATTACHMENT = 1, 2
VERSION, CODE_PAGE = 0x00089006, 0x00069007
SUBJECT, MESSAGE_CLASS, BODY = 0x00018004, 0x00078008, 0x0002800C
MESSAGE_PROPERTIES, RECIPIENTS, ATTACHMENT_PROPERTIES = 0x00069003, 0x00069004, 0x00069005
RENDERING, TITLE, DATA = 0x00069002, 0x00018010, 0x0006800F
NUMBER, OBJECT, TEXT, WIDE_TEXT, BINARY = 0x0003, 0x000D, 0x001E, 0x001F, 0x0102
SEVERAL_VALUES = 0x1000
BODY_PROPERTY, HTML_PROPERTY, RICH_TEXT_PROPERTY = 0x1000, 0x1013, 0x1009
RECIPIENT_NAME, ATTACHED_OBJECT, FIRST_NAMED = 0x3001, 0x3701, 0x8000
SET_OF_NAMES = bytes.fromhex("2903020000000000c000000000000046")
AN_EMBEDDED_MESSAGE = bytes.fromhex("0703020000000000c000000000000046")
AN_EMBEDDED_STORAGE = bytes.fromhex("0b00000000000000c000000000000046")
IN_MAC_BINARY, MAC_BINARY_BLOCK_BYTES = 0x00000001, 128
PACKED, STORED = b"LZFu", b"MELA"
STARTING_HISTORY = (
    b"{\\rtf1\\ansi\\mac\\deff0\\deftab720{\\fonttbl;}{\\f0\\fnil \\froman \\fswiss "
    b"\\fmodern \\fscript \\fdecor MS Sans SerifSymbolArialTimes New RomanCourier"
    b"{\\colortbl\\red0\\green0\\blue0\r\n\\par \\pard\\plain\\f0\\fs20\\b\\i\\u\\tab\\tx"
)
HISTORY_BYTES, SHORTEST_COPY, LONGEST_COPY = 4096, 2, 17
STEPS_IN_A_GROUP = 8
BYTES_AFTER_THE_STATED_LENGTH = 12


def attribute(level, tag, value, checksum=None, length=None):
    stated = len(value) if length is None else length
    total = sum(value) % 65536 if checksum is None else checksum
    return struct.pack("<BII", level, tag, stated) + value + struct.pack("<H", total)


def tnef_file(*attributes):
    return struct.pack("<IH", SIGNATURE, KEY) + b"".join(attributes)


def of_the_message(tag, value, **settings):
    return attribute(OF_THE_MESSAGE, tag, value, **settings)


def of_an_attachment(tag, value, **settings):
    return attribute(OF_AN_ATTACHMENT, tag, value, **settings)


def opening():
    return of_the_message(VERSION, struct.pack("<I", 0x00010000)) + of_the_message(
        CODE_PAGE, struct.pack("<II", 1252, 0)
    )


def rendering(flags=0):
    return of_an_attachment(RENDERING, struct.pack("<HIHHI", 1, 0xFFFFFFFF, 32, 32, flags))


def attached(name, content, flags=0):
    titled = b"" if name is None else of_an_attachment(TITLE, name + b"\x00")
    return rendering(flags) + titled + of_an_attachment(DATA, content)


def mac_binary(name, data, resources, checksum=None, of_the_first_version=False):
    header = bytearray(MAC_BINARY_BLOCK_BYTES)
    struct.pack_into(">B63s8s", header, 1, len(name), name, b"TEXTttxt")
    struct.pack_into(">II", header, 83, len(data), len(resources))
    if not of_the_first_version:
        struct.pack_into(">4s", header, 102, b"mBIN")
        struct.pack_into(">BB", header, 122, 130, 129)
        total = binascii.crc_hqx(bytes(header[:124]), 0) if checksum is None else checksum
        struct.pack_into(">H", header, 124, total)
    return bytes(header) + filled_to_a_block(data) + filled_to_a_block(resources)


def filled_to_a_block(fork):
    return fork + bytes(-len(fork) % MAC_BINARY_BLOCK_BYTES)


def filled_to_four(value):
    return value + bytes(-len(value) % 4)


def measured(value):
    return struct.pack("<I", len(value)) + filled_to_four(value)


def listed(properties):
    return struct.pack("<I", len(properties)) + b"".join(properties)


def number_property(number, value):
    return struct.pack("<HHI", NUMBER, number, value)


def property_of(kind, number, *values, name=None):
    named = b""
    if isinstance(name, str):
        named = SET_OF_NAMES + struct.pack("<I", 1) + measured((name + "\x00").encode("utf-16-le"))
    elif name is not None:
        named = SET_OF_NAMES + struct.pack("<II", 0, name)
    return struct.pack("<HH", kind, number) + named + listed([measured(value) for value in values])


def message_properties(*properties):
    return of_the_message(MESSAGE_PROPERTIES, listed(properties))


def attachment_properties(*properties):
    return of_an_attachment(ATTACHMENT_PROPERTIES, listed(properties))


def recipients(*rows):
    return of_the_message(RECIPIENTS, listed([listed(row) for row in rows]))


def rich_text(way, held, length, checksum):
    stated = len(held) + BYTES_AFTER_THE_STATED_LENGTH
    return struct.pack("<II", stated, length) + way + struct.pack("<I", checksum) + held


def stored_rich_text(text):
    return rich_text(STORED, text, len(text), 0)


def checksum_of(held):
    return binascii.crc32(held, 0xFFFFFFFF) ^ 0xFFFFFFFF


def packed_rich_text(text):
    held = grouped(steps_that_write(text))
    return rich_text(PACKED, held, len(text), checksum_of(held))


def steps_that_write(text):
    written = STARTING_HISTORY + text
    latest = {}
    for place in range(len(STARTING_HISTORY) - LONGEST_COPY):
        latest[written[place : place + SHORTEST_COPY + 1]] = place
    at = len(STARTING_HISTORY)
    while at < len(written):
        beginning = written[at : at + SHORTEST_COPY + 1]
        earlier = latest.get(beginning, at - HISTORY_BYTES)
        length = 0
        if at - earlier < HISTORY_BYTES - LONGEST_COPY:
            while length < min(LONGEST_COPY, len(written) - at) and written[earlier + length] == written[at + length]:
                length += 1
        if length > SHORTEST_COPY:
            yield 1, copy_from(earlier, length)
        else:
            length = 1
            yield 0, written[at : at + 1]
        for place in range(at, at + length):
            latest[written[place : place + SHORTEST_COPY + 1]] = place
        at += length
    yield 1, copy_from(at, SHORTEST_COPY)


def copy_from(place, length):
    return struct.pack(">H", place % HISTORY_BYTES << 4 | length - SHORTEST_COPY)


def grouped(steps):
    steps = list(steps)
    held = b""
    for start in range(0, len(steps), STEPS_IN_A_GROUP):
        group = steps[start : start + STEPS_IN_A_GROUP]
        held += bytes([sum(copies << place for place, (copies, _) in enumerate(group))])
        held += b"".join(token for _, token in group)
    return held


def message_text(length, about):
    lines, held, number = [], 0, 0
    while held < length:
        lines.append(f"{number}: a line of {about}, as a letter holds them\r\n".encode())
        held += len(lines[-1])
        number += 1
    return b"".join(lines)[:length]


def archive(name, content):
    written = io.BytesIO()
    with zipfile.ZipFile(written, "w") as members:
        members.writestr(zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0)), content)
    return written.getvalue()


def letter(name, content, kind="application/octet-stream"):
    return (
        b"From: writer@example.com\r\nTo: reader@example.com\r\nSubject: A file\r\nMIME-Version: 1.0\r\n"
        b'Content-Type: multipart/mixed; boundary="parted"\r\n\r\n'
        b"--parted\r\nContent-Type: text/plain\r\n\r\nThe file is attached.\r\n"
        b"--parted\r\nContent-Type: " + f'{kind}; name="{name}"'.encode() + b"\r\n"
        b"Content-Transfer-Encoding: base64\r\n"
        b"Content-Disposition: attachment; filename=" + f'"{name}"'.encode() + b"\r\n\r\n"
        + base64.encodebytes(content).replace(b"\n", b"\r\n")
        + b"--parted--\r\n"
    )
