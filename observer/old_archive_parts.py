import struct
import subprocess
import sys

NOT_SUCH_AN_ARCHIVE = 3
STOPPED_BY_A_LIMIT = 4
MOST_PARTS = 100000


class NotSureOfThePart(Exception):
    pass


class TooLarge(Exception):
    pass


class Parts:
    def __init__(self, directory, not_sure, largest):
        self.directory, self.not_sure, self.bytes_left = directory, not_sure, largest
        self.told = 0

    def next_number(self):
        self.told += 1
        if self.told > MOST_PARTS:
            raise TooLarge
        return self.told

    def spend(self, size):
        self.bytes_left -= size
        if self.bytes_left < 0:
            raise TooLarge

    def keep(self, kind, content):
        if not content:
            return
        with open(f"{self.directory}/{self.next_number()}-{kind}", "xb") as file:
            file.write(content)

    def refuse(self, kind, reason):
        self.not_sure.write(f"{self.next_number()}-{kind}\t{reason}\n")

    def first_that_holds(self, contents, holds):
        for read in contents:
            try:
                content = read()
            except NotSureOfThePart:
                continue
            self.spend(len(content))
            if holds(content):
                return content
        raise NotSureOfThePart("fails-its-check")

    def unpacked_by(self, command, archive, size):
        if size > self.bytes_left:
            raise TooLarge
        path = f"{self.directory}.one-file"
        with open(path, "wb") as file:
            file.write(archive)
        with subprocess.Popen(
            [*command, path], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL
        ) as unpacker:
            content = unpacker.stdout.read(size + 1)
            if len(content) > size:
                unpacker.kill()
        if unpacker.returncode != 0 or len(content) != size:
            raise NotSureOfThePart("damaged-data")
        return content


def lha_archive_of(method, packed, size, crc):
    name = b"file"
    header = method + struct.pack("<IIIBBB", len(packed), size, 0, 0, 0, len(name)) + name + struct.pack("<H", crc)
    return bytes([len(header), sum(header) & 0xFF]) + header + packed + b"\0"


def unpacked_whole(decoder, packed, size):
    try:
        content = decoder.decompress(packed, size + 1)
    except Exception as error:
        raise NotSureOfThePart("damaged-data") from error
    if len(content) != size:
        raise NotSureOfThePart("damaged-data")
    return content


def extract(marks_such_an_archive, read_parts):
    source, directory, largest = sys.argv[1], sys.argv[2], int(sys.argv[3])
    with open(source, "rb") as file:
        content = file.read(largest + 1)
    if not marks_such_an_archive(content):
        return NOT_SUCH_AN_ARCHIVE
    if len(content) > largest:
        return STOPPED_BY_A_LIMIT
    with open(directory + ".failed", "w", encoding="ascii") as not_sure:
        try:
            read_parts(content, Parts(directory, not_sure, largest))
        except (MemoryError, TooLarge):
            return STOPPED_BY_A_LIMIT
    return 0
