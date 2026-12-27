import io
import struct
import zipfile
import zlib

OLDER_PACKAGE, SYMBIAN_9_PACKAGE = 0x10000419, 0x10201A7A
FIRST_VERSION, LATER_VERSION = 100, 200
HEADER_BYTES = {FIRST_VERSION: 68, LATER_VERSION: 100}
NOT_PACKED = 0x0008
FILE, FILE_FOR_EACH_LANGUAGE, OPTIONS, CONDITION, OTHER_CONDITION, OTHERWISE, END_OF_CONDITION = range(7)
STANDARD, SHOWN_AS_TEXT, PACKAGE_IN_A_PACKAGE = 0, 1, 6
SOURCE, TARGET = "C:\\build\\application.app", "!:\\system\\apps\\application\\application.app"
NAMED_TYPE = b"application/x-example"
BYTES_AFTER_OPTIONS, BYTES_OF_A_CAPABILITY = 16, 8
CONTENTS, CONTROLLER_CHECKSUM, DATA_CHECKSUM, PACKED, DATA, ARRAY, DATA_UNIT, FILE_DATA = 12, 34, 35, 3, 30, 2, 31, 32
LONG_LENGTH = 1 << 31


def words(*values):
    return struct.pack(f"<{len(values)}I", *values)


def halves(*values):
    return struct.pack(f"<{len(values)}H", *values)


def wide(text):
    return text.encode("utf-16-le")


class Later:
    def __init__(self, starts_at):
        self.starts_at = starts_at
        self.held = b""

    def put(self, content):
        place = self.starts_at + len(self.held)
        self.held += content
        return place

    def named(self, content):
        return words(len(content), self.put(content))


class OlderPackage:
    def __init__(self, records, version=LATER_VERSION, languages=1, packed=True, capabilities=b"", certificates=b"", declares=None):
        self.records = records
        self.version = version
        self.languages = languages
        self.packed = packed and version == LATER_VERSION
        self.capabilities = capabilities
        self.certificates = certificates
        self.declares = len(records) if declares is None else declares

    def written(self):
        records_at = HEADER_BYTES[self.version] + 2 * self.languages
        length = len(self.records_written(Later(0)))
        later = Later(records_at + length)
        records = self.records_written(later)
        name = wide("An example")
        places = [later.put(name) for _ in range(self.languages)]
        names_at = later.put(words(*[len(name)] * self.languages, *places))
        capabilities_at = later.put(self.capabilities)
        certificates_at = later.put(self.certificates) if self.certificates else 0
        header = words(0x10001234, 0x1000006D, OLDER_PACKAGE, 0x12345678)
        header += halves(0, self.languages, self.declares, 0, 0, 0, 0, len(self.capabilities) // BYTES_OF_A_CAPABILITY)
        header += words(self.version) + halves(0 if self.packed else NOT_PACKED, 0, 1, 0)
        header += words(0, HEADER_BYTES[self.version], records_at, 0, certificates_at, names_at, 0, capabilities_at)
        header = header.ljust(HEADER_BYTES[self.version], b"\x00")[: HEADER_BYTES[self.version]]
        return header + halves(*range(1, self.languages + 1)) + records + later.held

    def records_written(self, later):
        return b"".join(write(self, later) for write in self.records)

    def stored(self, content):
        return zlib.compress(content) if self.packed and content else content


def file(*contents, kind=FILE, what=STANDARD, declared=None, stored=None):
    def write(package, later):
        record = words(kind, what, 0) + later.named(wide(SOURCE)) + later.named(wide(TARGET))
        held = [package.stored(content) if stored is None else stored for content in contents]
        record += words(*map(len, held)) + words(*map(later.put, held))
        if package.version == FIRST_VERSION:
            return record
        lengths = map(len, contents) if declared is None else declared
        return record + words(*lengths) + later.named(NAMED_TYPE)

    return write


def file_for_each_language(*contents):
    return file(*contents, kind=FILE_FOR_EACH_LANGUAGE)


def options(count):
    def write(package, later):
        record = words(OPTIONS, count)
        for number in range(count):
            name = wide(f"option {number}")
            record += words(*[len(name)] * package.languages, *[later.put(name) for _ in range(package.languages)])
        return record + bytes(BYTES_AFTER_OPTIONS)

    return write


def condition(content, kind=CONDITION):
    return lambda package, later: words(kind, len(content)) + content


def bare(kind):
    return lambda package, later: words(kind)


def older_package(*records, **told):
    return OlderPackage(records, **told).written()


def value(content, long_length=False):
    length = words(len(content) | LONG_LENGTH, len(content) >> 31) if long_length else words(len(content))
    return length + content + bytes(-len(content) % 4)


def field(kind, content, long_length=False):
    return words(kind) + value(content, long_length)


def packed_field(content, packed=True, declared=None, stored=None):
    held = stored if stored is not None else zlib.compress(content) if packed else content
    length = len(content) if declared is None else declared
    return field(PACKED, words(int(packed)) + struct.pack("<Q", length) + held)


def array(kind, elements):
    return field(ARRAY, words(kind) + b"".join(map(value, elements)))


def symbian_9_package(controller, *units, **told):
    return symbian_9_package_of_fields(controller, *[[packed_field(content, told.get("packed", True)) for content in unit] for unit in units], **told)


def symbian_9_package_of_fields(controller, *units, packed=True, long_length=False, older_mark=False, behind=b""):
    files = [array(FILE_DATA, unit) for unit in units]
    contents = field(CONTROLLER_CHECKSUM, b"\x12\x34") + field(DATA_CHECKSUM, b"\x56\x78")
    contents += packed_field(controller, packed) + field(DATA, array(DATA_UNIT, files))
    marks = words(SYMBIAN_9_PACKAGE, 0, OLDER_PACKAGE if older_mark else 0xE0001234, 0x9ABCDEF0)
    return marks + field(CONTENTS, contents, long_length) + behind


def text_of(length, about):
    lines, held, number = [], 0, 0
    while held < length:
        lines.append(f"{number}: a line of {about}, as a package for a telephone holds it\n".encode())
        held += len(lines[-1])
        number += 1
    return b"".join(lines)[:length]


def archive(name, content):
    written = io.BytesIO()
    with zipfile.ZipFile(written, "w") as members:
        members.writestr(zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0)), content)
    return written.getvalue()
