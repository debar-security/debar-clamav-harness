import bz2
import collections
import hashlib
import lzma
import struct
import zlib

MARK = b"\xef\xbe\xad\xdeNullsoftInst"
FIRST_HEADER_LENGTH = 28
WRITTEN_AS_AN_UNINSTALLER = 1
HAS_NO_CHECKSUM = 4
IS_COMPRESSED = 1 << 31
SECTOR = 512
RETURN, EXTRACT_A_FILE, WRITE_AN_UNINSTALLER = 1, 20, 62
ANSI_SECTION_NAME_LENGTH = 1024
WORDS_BEHIND_THE_TABLE = 40
ENGLISH = 1033
TIME = (0x7A3B4000, 0x01D90000)
MEBIBYTE = 1 << 20
LONGEST_BZIP2_BLOCK = 890_000
BZIP2_BLOCK_STARTS_AT = 8 * (4 + 6 + 4) + 1
BZIP2_END = 0x177245385090
X86_CODE = 0x60000020


def filler(length, seed):
    written = b""
    while len(written) < length:
        written += hashlib.sha256(f"{seed} {len(written)}".encode()).hexdigest().encode() + b"\n"
    return written[:length]


def noise(length, seed):
    written = b""
    while len(written) < length:
        written += hashlib.sha256(f"{seed} {len(written)}".encode()).digest()
    return written[:length]


def program(bits=32, length=4 * SECTOR, holding=b""):
    code_length = length - SECTOR
    is_long = bits == 64
    machine, magic, optional_length = (0x8664, 0x20B, 240) if is_long else (0x14C, 0x10B, 224)
    characteristics = 0x22 if is_long else 0x102
    header = b"MZ".ljust(60, b"\0") + struct.pack("<I", 64)
    header += b"PE\0\0" + struct.pack("<HHIIIHH", machine, 1, 0, 0, 0, optional_length, characteristics)
    optional = struct.pack("<HBBIIIII", magic, 6, 0, code_length, 0, 0, 0x1000, 0x1000)
    if not is_long:
        optional += struct.pack("<I", 0x1000 + code_length)
    optional += struct.pack("<Q" if is_long else "<I", 0x400000)
    optional += struct.pack("<IIHHHHHHIIIIHH", 0x1000, SECTOR, 4, 0, 6, 0, 4, 0, 0, 0x3000, SECTOR, 0, 2, 0)
    header += optional.ljust(optional_length, b"\0")
    header += struct.pack("<8sIIIIIIHHI", b".text", code_length, 0x1000, code_length, SECTOR, 0, 0, 0, 0, X86_CODE)
    code = b"\x31\xc0\xc3" + filler(200, "the program ahead of an installer") + holding
    return header.ljust(SECTOR, b"\0") + code.ljust(code_length, b"\0")


def deflate(content):
    compressor = zlib.compressobj(9, zlib.DEFLATED, -zlib.MAX_WBITS)
    return compressor.compress(content) + compressor.flush()


def deflate_storing(stored, with_its_complement):
    def packed(content):
        at = content.find(stored)
        if at < 0:
            return deflate(content)
        compressor = zlib.compressobj(9, zlib.DEFLATED, -zlib.MAX_WBITS)
        before = compressor.compress(content[:at]) + compressor.flush(zlib.Z_SYNC_FLUSH)
        length = struct.pack("<H", len(stored))
        complement = struct.pack("<H", len(stored) ^ 0xFFFF) if with_its_complement else b""
        return before.removesuffix(b"\0\0\xff\xff") + length + complement + stored + deflate(content[at + len(stored) :])

    return packed


def bits_of(content):
    return f"{int.from_bytes(content, 'big'):0{len(content) * 8}b}"


def bzip2(content):
    written = ""
    for at in range(0, len(content), LONGEST_BZIP2_BLOCK):
        bits = bits_of(bz2.compress(content[at : at + LONGEST_BZIP2_BLOCK]))
        ends_at = bits.rindex(f"{BZIP2_END:048b}")
        written += f"{ord('1'):08b}" + bits[BZIP2_BLOCK_STARTS_AT:ends_at]
    written += f"{0x17:08b}"
    written += "0" * (-len(written) % 8)
    return int(written, 2).to_bytes(len(written) // 8, "big")


def lzma_of(dictionary=8 * MEBIBYTE, filter_byte=None):
    lzma1 = {"id": lzma.FILTER_LZMA1, "dict_size": dictionary, "lc": 3, "lp": 0, "pb": 2}
    chain = [{"id": lzma.FILTER_X86}, lzma1] if filter_byte else [lzma1]
    start = b"" if filter_byte is None else bytes([filter_byte])
    start += b"\x5d" + struct.pack("<I", dictionary)
    return lambda content: start + lzma.compress(content, format=lzma.FORMAT_RAW, filters=chain)


File = collections.namedtuple("File", "content named_within", defaults=((),))
Uninstaller = collections.namedtuple("Uninstaller", "changes data")


def script(entries, names, bits=32):
    pair = "<QI" if bits == 64 else "<II"
    section = struct.pack("<6I", 0, 0, 1, 0, len(entries), 1) + bytes(ANSI_SECTION_NAME_LENGTH)
    lines = b"".join(struct.pack("<7I", *entry) for entry in (*entries, (RETURN,) + (0,) * 6))
    language = struct.pack("<HI", ENGLISH, 0) + bytes(4 * 8)
    blocks = ((b"", 0), (section, 1), (lines, len(entries) + 1), (names, len(names)), (language, 1), (b"", 0), (b"", 0))
    place = 4 + 8 * struct.calcsize(pair) + 4 * WORDS_BEHIND_THE_TABLE
    table = b""
    for content, count in blocks:
        table += struct.pack(pair, place, count)
        place += len(content)
    table += struct.pack(pair, 0, 0)
    return struct.pack("<I", 0) + table + bytes(4 * WORDS_BEHIND_THE_TABLE) + b"".join(content for content, _ in blocks)


def block(content, pack):
    packed = pack(content) if pack else content
    if len(packed) < len(content):
        return struct.pack("<I", len(packed) | IS_COMPRESSED) + packed
    return struct.pack("<I", len(content)) + content


def installer(files, pack=None, as_one=False, bits=32, ahead=b"", flags=0, uninstaller=None, stored=(), text=b"", left_out_of_the_length=0):
    def written(content, is_stored=False):
        return block(content, None if as_one or is_stored else pack)

    data, entries, names = b"", [], b"\0" + text
    for number, file in enumerate(files):
        for within in (0, *file.named_within):
            entries.append((EXTRACT_A_FILE, 0, len(names), len(data) + within, *TIME, 0))
            names += b"file%d-%d.bin\0" % (number, within)
        data += written(file.content, number in stored)
    if uninstaller:
        entries.append((WRITE_AN_UNINSTALLER, len(names), len(data), len(uninstaller.changes), 0, 0, 0))
        names += b"uninstall.exe\0"
        data += written(uninstaller.changes) + written(uninstaller.data)
    header = script(entries, names, bits)
    data = written(header) + data
    if as_one:
        data = pack(data)
    checksum_length = 0 if flags & HAS_NO_CHECKSUM else 4
    stated = FIRST_HEADER_LENGTH + len(data) + checksum_length - left_out_of_the_length
    start = struct.pack("<I16sII", flags, MARK, len(header), stated)
    whole = ahead + start + data
    if checksum_length:
        whole += struct.pack("<I", zlib.crc32(whole[SECTOR:]))
    return whole


def changes(*made):
    return b"".join(struct.pack("<II", len(content), place) + content for place, content in made) + bytes(4)
