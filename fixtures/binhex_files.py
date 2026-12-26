import base64
import binascii
import io
import itertools
import struct
import zipfile

NOTICE = b"(This file must be converted with BinHex 4.0)"
CHARACTERS = b"!\"#$%&'()*+,-012345689@ABCDEFGHIJKLMNPQRSTUVXYZ[`abcdefhijklmpqr"
CHARACTERS_OF_BASE64 = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
IN_BINHEX = bytes.maketrans(CHARACTERS_OF_BASE64, CHARACTERS)
REPEAT, LONGEST_RUN, SHORTEST_RUN_WORTH_REPEATING = 0x90, 255, 4
LINE_LENGTH = 64
FILE_TYPE, CREATOR, FINDER_FLAGS = b"TEXT", b"ttxt", 0


def checked(section, damage=0):
    return section + struct.pack(">H", binascii.crc_hqx(section, 0) ^ damage)


def header(data, resources, name=b"a file", damage=0):
    fields = struct.pack(">B4s4sHII", 0, FILE_TYPE, CREATOR, FINDER_FLAGS, data, resources)
    return checked(bytes([len(name)]) + name + fields, damage)


def forks(data, resources=b"", name=b"a file", behind=b"", header_damage=0, data_damage=0):
    start = header(len(data), len(resources), name, header_damage)
    return start + checked(data, data_damage) + checked(resources) + behind


def with_runs(content, shortened=True):
    written = bytearray()
    for byte, same in itertools.groupby(content):
        left = len(list(same))
        while left:
            run = min(left, LONGEST_RUN)
            repeated = shortened and run >= SHORTEST_RUN_WORTH_REPEATING
            literal = bytes([byte, 0]) if byte == REPEAT else bytes([byte])
            written += literal if repeated else literal * run
            if repeated:
                written += bytes([REPEAT, run])
            left -= run
    return bytes(written)


def in_characters(content):
    return base64.b64encode(content).rstrip(b"=").translate(IN_BINHEX)


def in_lines(text, line_end=b"\n"):
    return line_end.join(text[at : at + LINE_LENGTH] for at in range(0, len(text), LINE_LENGTH))


def stream(content, line_end=b"\n", shortened=True):
    return in_lines(b":" + in_characters(with_runs(content, shortened)) + b":", line_end)


def binhex_file(*parts, line_end=b"\n"):
    return NOTICE + line_end + b"".join(line_end + part + line_end for part in parts)


def text_of(length, about):
    lines, held = [], 0
    for number in itertools.count():
        if held >= length:
            return b"".join(lines)[:length]
        lines.append(f"{number}: a line of {about}, as a file for the Macintosh holds it\r".encode())
        held += len(lines[-1])


def archive(name, content):
    written = io.BytesIO()
    with zipfile.ZipFile(written, "w") as members:
        members.writestr(zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0)), content)
    return written.getvalue()
