import struct
import uuid
import zlib

SECTION_FILE_TYPE = uuid.UUID("7b5c52e4-d88c-4da7-aeb1-5378d02996d3").bytes_le
REVISION_STORE_FORMAT = uuid.UUID("109add3f-911b-49f5-a5d0-1791edc8aed8").bytes_le
PACKAGE_FORMAT = uuid.UUID("638de92f-a6d4-4bc1-9a36-b3fc2511a5b7").bytes_le
FILE_DATA_HEADER = uuid.UUID("bde316e7-2665-4511-a4c4-8d4d0b7a9eac").bytes_le
FILE_DATA_FOOTER = uuid.UUID("71fba722-0f79-4a0b-bb13-899256426b24").bytes_le

HEADER_BYTES = 1024
EXPECTED_LENGTH_AT = 196
FILE_DATA_FIELDS_BYTES = 36

FRAGMENT_MAGIC, FRAGMENT_FOOTER = 0xA4567AB1F5F7F4C4, 0x8BC215C38233BA4B
NO_CHUNK = struct.pack("<QI", 0xFFFFFFFFFFFFFFFF, 0)
NO_SHORT_CHUNK = struct.pack("<II", 0xFFFFFFFF, 0)
SECTION_CODE_VERSION = 0x2A

NO_REFERENCE, DATA_REFERENCE, LIST_REFERENCE = 0, 1, 2
SPACE_MANIFEST_ROOT = 0x004
SPACE_MANIFEST_LIST = 0x008
SPACE_MANIFEST_LIST_START = 0x00C
REVISION_MANIFEST_LIST = 0x010
REVISION_MANIFEST_LIST_START = 0x014
REVISION_MANIFEST_START = 0x01E
REVISION_MANIFEST_END = 0x01C
GLOBAL_IDS_START, GLOBAL_ID, GLOBAL_IDS_END = 0x022, 0x024, 0x028
ROOT_OBJECT = 0x05A
FILE_DATA_DECLARATION = 0x072
ENCRYPTION_KEY = 0x07C
FILE_DATA_STORE_LIST = 0x090
FILE_DATA_STORE_OBJECT = 0x094
OBJECT_DECLARATION = 0x0A4
OBJECT_GROUP_LIST = 0x0B0
OBJECT_GROUP_START, OBJECT_GROUP_END = 0x0B4, 0x0B8

SECTION_NODE = 0x00060007
PAGE_SERIES_NODE = 0x00060008
PAGE_NODE = 0x0006000B
OUTLINE_NODE = 0x0006000C
OUTLINE_ELEMENT_NODE = 0x0006000D
IMAGE_NODE = 0x00060011
EMBEDDED_FILE_NODE = 0x00060035
PAGE_MANIFEST_NODE = 0x00060037
PAGE_METADATA = 0x00020030
SECTION_METADATA = 0x00020031
EMBEDDED_FILE_CONTAINER = 0x00080036
PICTURE_CONTAINER = 0x00080039
AUTHOR_CONTAINER = 0x00120001

ENTITY = 0x1C001C30
CREATED = 0x18001C65
LAST_MODIFIED = 0x14001D7A
CHILD_NODES = 0x24001C20
CONTENT_NODES = 0x24001C1F
PAGE_SPACES = 0x2C001D63
CHILD_LEVEL = 0x0C001C03
INDENTS = 0x1C001C12
OUTLINE_ELEMENT_CREATED = 0x14001D09
FIRST_AUTHOR, LAST_AUTHOR, AUTHOR_NAME = 0x20001D78, 0x20001D79, 0x1C001D75
FILE_CONTAINER, FILE_NAME, FILE_EXTENSION = 0x20001D9B, 0x1C001D9C, 0x1C003424
PICTURE = 0x20001C3F
PAGE_TITLE = 0x1C001CF3
HELD_VALUE, HELD_SETS, HELD_SET = 0x1C003001, 0x40003002, 0x44003003
VALUE_OF_NO_DEFINED_TYPE = 0x7C003004
SCHEMA_IN_USE, SCHEMA_TO_READ = 0x14001D82, 0x1400348B
FILE_IDENTITY, ANCESTOR_IDENTITY = 0x1C001D94, 0x1C001D95
CODE_VERSION, NAME_CHECKSUM = 0x14001D99, 0x14001D93

FIXED_WIDTHS = {1: 0, 2: 0, 3: 1, 4: 2, 5: 4, 6: 8, 12: 0}
SIZED_BYTES, ONE_OBJECT, SEVERAL_OBJECTS, SEVERAL_SPACES, SEVERAL_CONTEXTS, SEVERAL_SETS, NESTED_SET = 7, 8, 9, 11, 13, 16, 17
NO_DEFINED_TYPE = 31


def named_guid(name):
    return uuid.uuid5(uuid.NAMESPACE_URL, f"debar-clamav-harness/onenote/{name}")


def utf16(text):
    return (text + "\0").encode("utf-16-le")


class Identity:
    def __init__(self, name, number=1):
        self.guid, self.number = named_guid(name).bytes_le, number

    def fixed(self):
        return self.guid + struct.pack("<I", self.number)

    def packed(self):
        number = self.number
        if number < 1 << 5:
            return struct.pack("<B", number << 3 | 0x04) + self.guid
        if number < 1 << 10:
            return struct.pack("<H", number << 6 | 0x20) + self.guid
        if number < 1 << 17:
            return struct.pack("<I", number << 7 | 0x40)[:3] + self.guid
        return struct.pack("<BI", 0x80, number) + self.guid


class Known(Identity):
    def __init__(self, guid, number):
        self.guid, self.number = uuid.UUID(guid).bytes_le, number


NOBODY = b"\x00"


class Nobody:
    def packed(self):
        return NOBODY


def set_of_properties(properties):
    written = [struct.pack("<H", len(properties))]
    written += [struct.pack("<I", name) for name, _ in properties]
    for name, value in properties:
        shape = name >> 26 & 0x1F
        if shape in FIXED_WIDTHS:
            written.append(value.to_bytes(FIXED_WIDTHS[shape], "little"))
        elif shape in (SIZED_BYTES, NO_DEFINED_TYPE):
            written.append(struct.pack("<I", len(value)) + value)
        elif shape in (SEVERAL_OBJECTS, SEVERAL_SPACES, SEVERAL_CONTEXTS):
            written.append(struct.pack("<I", len(value)))
        elif shape == NESTED_SET:
            written.append(set_of_properties(value))
        elif shape == SEVERAL_SETS:
            written.append(struct.pack("<I", len(value)))
            if value:
                written.append(struct.pack("<I", NESTED_SET << 26))
            written += [set_of_properties(one) for one in value]
    return b"".join(written)


class Object:
    def __init__(self, identity, kind, properties, file=None, after_properties=b"", is_missing_its_file=False):
        self.identity, self.kind, self.properties = identity, kind, properties
        self.file, self.after_properties = file, after_properties
        self.is_missing_its_file = is_missing_its_file

    def references(self):
        objects, spaces = [], []
        for name, value in self.properties:
            shape = name >> 26 & 0x1F
            if shape == ONE_OBJECT:
                objects.append(value)
            elif shape == SEVERAL_OBJECTS:
                objects += value
            elif shape == SEVERAL_SPACES:
                spaces += value
        return objects, spaces

    def property_set(self, compact):
        objects, spaces = self.references()
        written = [struct.pack("<I", len(objects) | (0 if spaces else 1 << 31))]
        written += [struct.pack("<I", compact(number, one)) for number, one in enumerate(objects)]
        if spaces:
            written.append(struct.pack("<I", len(spaces)))
            written += [struct.pack("<I", compact(number, one)) for number, one in enumerate(spaces)]
        content = b"".join(written) + set_of_properties(self.properties)
        return content + bytes(-len(content) % 8)


class Space:
    def __init__(self, name, objects, content=None, metadata=None, encryption_key=None):
        self.name, self.objects, self.content, self.metadata = name, objects, content, metadata
        self.encryption_key = encryption_key
        self.cell = (Identity("the default context"), Identity(f"space {name}", 40))


def attached_file(name, content, after_properties=b""):
    container = Identity(f"file container {name}", 7)
    return [
        Object(
            Identity(f"attached file {name}", 70),
            EMBEDDED_FILE_NODE,
            [(LAST_MODIFIED, 1), (FILE_CONTAINER, container), (FILE_NAME, utf16(f"{name}.bin"))],
            after_properties=after_properties,
        ),
        Object(container, EMBEDDED_FILE_CONTAINER, [(FILE_EXTENSION, utf16("bin"))], file=content),
    ]


def picture(name, content):
    container = Identity(f"picture container {name}", 9)
    return [
        Object(Identity(f"picture {name}", 90), IMAGE_NODE, [(LAST_MODIFIED, 1), (PICTURE, container)]),
        Object(container, PICTURE_CONTAINER, [(FILE_EXTENSION, utf16("png"))], file=content),
    ]


def object_with_values(name, *properties):
    return Object(Identity(f"values {name}", 8), PAGE_METADATA, list(properties))


def paragraph(name, holding, below=()):
    author = Identity("the author", 200000)
    return Object(
        Identity(f"paragraph {name}", 3),
        OUTLINE_ELEMENT_NODE,
        [
            (OUTLINE_ELEMENT_CREATED, 1),
            (LAST_MODIFIED, 1),
            (CHILD_NODES, [one.identity for one in below]),
            (CHILD_LEVEL, 1),
            (CONTENT_NODES, [one.identity for one in holding]),
            (FIRST_AUTHOR, author),
            (LAST_AUTHOR, author),
        ],
    )


def page(name, paragraphs, objects, on_the_page=()):
    manifest, metadata, body, outline = (
        Identity(f"{part} of page {name}", number)
        for part, number in (("the manifest", 1), ("the metadata", 2), ("the body", 40), ("the outline", 2000))
    )
    outline_object = Object(
        outline,
        OUTLINE_NODE,
        [
            (LAST_MODIFIED, 1),
            (CHILD_NODES, [one.identity for one in paragraphs]),
            (CHILD_LEVEL, 1),
            (INDENTS, struct.pack("<If", 1, 36.0)),
        ],
    )
    held = [
        Object(manifest, PAGE_MANIFEST_NODE, [(CONTENT_NODES, [body])]),
        Object(
            metadata,
            PAGE_METADATA,
            [(ENTITY, named_guid(f"page {name}").bytes_le), (PAGE_TITLE, utf16(f"Page {name}")), (CREATED, 1)],
        ),
        Object(
            body,
            PAGE_NODE,
            [(LAST_MODIFIED, 1), (CHILD_NODES, [outline] + [one.identity for one in on_the_page])],
        ),
        outline_object,
        *paragraphs,
        Object(Identity("the author", 200000), AUTHOR_CONTAINER, [(AUTHOR_NAME, utf16("A. Writer"))]),
        *objects,
    ]
    return Space(name, held, manifest, metadata)


def page_with(name, files):
    objects = [part for number, file in enumerate(files) for part in attached_file(f"{name}-{number}", file)]
    return page(name, [paragraph(f"of {name}", objects[::2])], objects)


def section_space(pages):
    section, metadata, series = Identity("the section", 5), Identity("the section's metadata", 6), Identity("a series", 7)
    objects = [
        Object(
            section,
            SECTION_NODE,
            [(ENTITY, named_guid("section entity").bytes_le), (CHILD_NODES, [series]), (CREATED, 1)],
        ),
        Object(metadata, SECTION_METADATA, [(SCHEMA_IN_USE, 42), (SCHEMA_TO_READ, 42)]),
        Object(
            series,
            PAGE_SERIES_NODE,
            [(ENTITY, named_guid("series entity").bytes_le), (PAGE_SPACES, [one.cell for one in pages])],
        ),
    ]
    return Space("section", objects, section, metadata)


def compact_number(value):
    if value == 0:
        return b"\x00"
    for width in range(1, 8):
        if value < 1 << 7 * width:
            return ((value << 1 | 1) << width - 1).to_bytes(width, "little")
    return b"\x80" + struct.pack("<Q", value)


def serial(number):
    return b"\x80" + named_guid("serial numbers").bytes_le + struct.pack("<Q", number)


def opening(kind, compound, length, always_long=False):
    if kind < 1 << 6 and length < 1 << 7 and not always_long:
        return struct.pack("<H", compound << 2 | kind << 3 | length << 9)
    if length < 0x7FFF:
        return struct.pack("<I", 2 | compound << 2 | kind << 3 | length << 17)
    return struct.pack("<I", 2 | compound << 2 | kind << 3 | 0x7FFF << 17) + compact_number(length)


def closing(kind):
    return bytes([kind << 2 | 1]) if kind < 1 << 6 else struct.pack("<H", kind << 2 | 3)


def simple(kind, *parts):
    body = b"".join(parts)
    return opening(kind, 0, len(body)) + body


def compound(kind, *children):
    return opening(kind, 1, 0) + b"".join(children) + closing(kind)


STORAGE_INDEX, STORAGE_MANIFEST, CELL_MANIFEST, REVISION_MANIFEST, OBJECT_GROUP, PIECE_OF_AN_ELEMENT, FILE_BLOB = 1, 2, 3, 4, 5, 6, 10
STATIC_KIND, OBJECT_CONTENT, FILE_CONTENT = 4, 1, 2


def element(identity, number, kind, *children):
    head = identity.packed() + serial(number) + compact_number(kind)
    return opening(0x01, 1, len(head)) + head + b"".join(children) + closing(0x01)


def blob_element(identity, number, content):
    return element(identity, number, FILE_BLOB, simple(0x02, compact_number(len(content)), content))


def pieces_of(name, number, content, *lengths):
    start, pieces = 0, []
    whole = Identity(f"the whole of {name}")
    for at, length in enumerate(lengths):
        head = whole.packed() + b"".join(map(compact_number, (len(content), start, length)))
        piece = Identity(f"piece {at} of {name}")
        pieces.append(element(piece, number + at, PIECE_OF_AN_ELEMENT, simple(0x6A, head, content[start : start + length])))
        start += length
    return pieces


def counted(identities):
    return compact_number(len(identities)) + b"".join(identities)


def cell_id(cell):
    return cell[0].packed() + cell[1].packed()


def object_group(space, blob_of, with_change_frequencies=False):
    declared, held = [], []
    for one in space.objects:
        name = one.identity.packed()
        objects, spaces = one.references()
        content = one.property_set(lambda number, _: number + 1 << 8) + one.after_properties
        declared.append(simple(0x18, name, *map(compact_number, (STATIC_KIND, 4, 0, 0))))
        held.append(simple(0x16, counted([]), counted([]), compact_number(4), struct.pack("<I", one.kind)))
        declared.append(
            simple(0x18, name, *map(compact_number, (OBJECT_CONTENT, len(content), len(objects), len(spaces))))
        )
        held.append(
            simple(
                0x16,
                counted([other.packed() for other in objects]),
                counted([cell_id(other) for other in spaces]),
                compact_number(len(content)),
                content,
            )
        )
        if one.file is not None:
            blob = blob_of(one).packed()
            declared.append(simple(0x05, name, blob, *map(compact_number, (FILE_CONTENT, 0, 0))))
            held.append(simple(0x1C, counted([]), counted([]), blob))
    frequencies = compound(0x79, *[simple(0x78, compact_number(1)) for _ in declared]) if with_change_frequencies else b""
    return compound(0x1D, *declared) + frequencies + compound(0x1E, *held)


CELL_SCHEMA = uuid.UUID("1f937cb4-b26f-445f-b9f8-17e20160e461").bytes_le
HEADER_ROOT = Known("1a5a319c-c26b-41aa-b9c5-9bd8c44e07d4", 1)
SECTION_ROOT = Known("84defab9-aaa3-4a0d-a3a8-520c77ac7073", 2)
ROOT_ROLES = "4a3717f8-1c14-49e7-9526-81d942de1741"


def packaged(elements, after, index_identity):
    start = index_identity.packed() + CELL_SCHEMA
    return b"".join(
        [
            SECTION_FILE_TYPE,
            named_guid("this section").bytes_le,
            named_guid("this section").bytes_le,
            PACKAGE_FORMAT,
            bytes(4),
            opening(0x7A, 1, len(start), always_long=True),
            start,
            opening(0x15, 1, 1),
            bytes(1),
            *elements,
            closing(0x15),
            closing(0x7A),
            after,
        ]
    )


def with_two_identities(section):
    return section[:32] + named_guid("another section").bytes_le + section[48:]


def section_saved_online(pages, first_elements=(), names_its_index=True, more_elements=(), earlier=(), after=b"", with_change_frequencies=False):
    section = section_space(pages)
    header = Space(
        "header",
        [
            Object(
                Identity("the header"),
                AUTHOR_CONTAINER,
                [
                    (FILE_IDENTITY, named_guid("this section").bytes_le),
                    (ANCESTOR_IDENTITY, bytes(16)),
                    (CODE_VERSION, SECTION_CODE_VERSION),
                    (NAME_CHECKSUM, zlib.crc32(utf16("a section.one"))),
                ],
            )
        ],
    )
    elements, mappings, number = [], [], 1
    manifest = Identity("the storage manifest")
    mappings.append(simple(0x11, manifest.packed(), serial(1)))
    for space, is_current in [(space, True) for space in (header, section, *pages)] + [(one, False) for one in earlier]:
        cell_manifest, revision, revision_manifest, group = (
            Identity(f"{part} of {space.name}, current {is_current}", 11)
            for part in ("cell manifest", "revision", "revision manifest", "object group")
        )

        def blob_of(one, space=space):
            return Identity(f"blob of {space.name} {space.objects.index(one)}", 1000)

        for one in space.objects:
            if one.file is not None and not one.is_missing_its_file:
                number += 1
                elements.append(blob_element(blob_of(one), number, one.file))
        roots = [
            simple(0x0A, Known(ROOT_ROLES, role).packed(), root.packed())
            for role, root in ((1, space.content), (2, space.metadata), (3, space.encryption_key))
            if root is not None
        ]
        elements += [
            element(group, number + 1, OBJECT_GROUP, object_group(space, blob_of, with_change_frequencies)),
            element(
                revision_manifest,
                number + 2,
                REVISION_MANIFEST,
                simple(0x1A, revision.packed(), NOBODY),
                *roots,
                simple(0x19, group.packed()),
            ),
        ]
        mappings.append(simple(0x0D, revision.packed(), revision_manifest.packed(), serial(number + 2)))
        if is_current:
            elements.append(element(cell_manifest, number + 3, CELL_MANIFEST, simple(0x0B, revision.packed())))
            mappings.append(simple(0x0E, cell_id(space.cell), cell_manifest.packed(), serial(number + 3)))
        number += 3
    index_identity = Identity("the storage index") if names_its_index else Nobody()
    storage_manifest = element(
        manifest,
        1,
        STORAGE_MANIFEST,
        simple(0x0C, CELL_SCHEMA),
        simple(0x07, HEADER_ROOT.packed(), cell_id(header.cell)),
        simple(0x07, SECTION_ROOT.packed(), cell_id(section.cell)),
    )
    index = element(index_identity, number + 1, STORAGE_INDEX, *mappings)
    return packaged([*first_elements, index, storage_manifest, *elements, *more_elements], after, index_identity)


def file_data_object(content, declared=None, footer=FILE_DATA_FOOTER):
    fields = FILE_DATA_HEADER + struct.pack("<QIQ", len(content) if declared is None else declared, 0, 0)
    return fields + content + bytes(-(len(fields) + len(content)) % 8) + footer


def file_node(kind, base=NO_REFERENCE, chunk=None, body=b""):
    reference, formats = b"", 0
    if chunk is not None:
        start, length = chunk
        if start % 8 == 0 and length % 8 == 0 and start // 8 < 1 << 16 and length // 8 < 1 << 8:
            reference, formats = struct.pack("<HB", start // 8, length // 8), 2 << 23 | 2 << 25
        elif start < 1 << 32 and length < 1 << 32:
            reference, formats = struct.pack("<II", start, length), 1 << 23
        else:
            reference, formats = struct.pack("<QQ", start, length), 1 << 25
    size = 4 + len(reference) + len(body)
    return struct.pack("<I", kind | size << 10 | formats | base << 27 | 1 << 31) + reference + body


class RevisionStore:
    def __init__(self, start=b""):
        self.start = start
        self.content = bytearray(start or bytes(HEADER_BYTES))
        self.nodes_in = {}

    def place(self, chunk):
        self.content += bytes(-len(self.content) % 8)
        start = len(self.content)
        self.content += chunk
        return start, len(chunk)

    def place_list(self, nodes, room=0):
        number = 0x10 + len(self.nodes_in)
        self.nodes_in[number] = len(nodes)
        body = b"".join(nodes)
        body += bytes(room + -(16 + len(body) + room + 20) % 8)
        return self.place(
            struct.pack("<QII", FRAGMENT_MAGIC, number, 0) + body + NO_CHUNK + struct.pack("<Q", FRAGMENT_FOOTER)
        )

    def closed(self, root, trailing=b""):
        entries = b"".join(struct.pack("<II", *one) for one in self.nodes_in.items())
        sentinel = struct.pack("<II", 1, zlib.crc32(entries))
        log = self.place(entries + sentinel + NO_CHUNK)
        length = len(self.content)
        this_file = named_guid("this section").bytes_le
        header = b"".join(
            [
                SECTION_FILE_TYPE,
                this_file,
                bytes(16),
                REVISION_STORE_FORMAT,
                struct.pack("<4I", *[SECTION_CODE_VERSION] * 4),
                bytes(8),
                NO_SHORT_CHUNK,
                struct.pack("<II", 1, 0),
                bytes(8),
                NO_SHORT_CHUNK,
                struct.pack("<IBBBB", 0, 0, 0, 0, 0),
                bytes(16),
                struct.pack("<I", zlib.crc32(utf16("a section.one"))),
                NO_CHUNK,
                struct.pack("<QI", *log),
                struct.pack("<QI", *root),
                NO_CHUNK,
                struct.pack("<QQ", length, 0),
                named_guid("this version").bytes_le,
                struct.pack("<Q", 1),
                bytes(16),
                struct.pack("<I", 0),
                bytes(12),
                NO_CHUNK,
                struct.pack("<4I", *[0x4000] * 4),
            ]
        )
        if self.start:
            written = [(0, 16), (48, 64), (96, 100), (148, 204)]
        else:
            written = [(0, len(header))]
        for first, end in written:
            self.content[first:end] = header[first:end]
        return bytes(self.content) + trailing


def file_identity(number):
    return named_guid(f"file data {number}")


def objects_of_the_section(store, names, beside):
    guids = [named_guid(f"object {number}") for number in range(len(names) + 1)]
    nodes = [
        file_node(OBJECT_GROUP_START, body=Identity("the object group").fixed()),
        file_node(GLOBAL_IDS_START),
        *[
            file_node(GLOBAL_ID, body=struct.pack("<I", index) + guid.bytes_le) for index, guid in enumerate(guids)
        ],
        file_node(GLOBAL_IDS_END),
    ]
    for number, _ in enumerate(names, 1):
        container = Identity(f"container {number}")
        node = Object(
            None, EMBEDDED_FILE_NODE, [(LAST_MODIFIED, 1), (FILE_CONTAINER, container), (FILE_NAME, utf16("a.bin"))]
        )
        properties = node.property_set(lambda _, __, number=number: number << 8 | 2)
        nodes.append(
            file_node(
                OBJECT_DECLARATION,
                DATA_REFERENCE,
                store.place(properties),
                struct.pack("<IIBB", number << 8 | 1, EMBEDDED_FILE_NODE, 1, 1),
            )
        )
        reference = f"<ifndf>{{{str(file_identity(number)).upper()}}}"
        nodes.append(
            file_node(
                FILE_DATA_DECLARATION,
                body=struct.pack("<IIB", number << 8 | 2, EMBEDDED_FILE_CONTAINER, 1)
                + struct.pack("<I", len(reference))
                + reference.encode("utf-16-le")
                + struct.pack("<I", 4)
                + ".bin".encode("utf-16-le"),
            )
        )
    root = Object(None, SECTION_METADATA, [(SCHEMA_IN_USE, 42), (SCHEMA_TO_READ, 42)])
    nodes.append(
        file_node(
            OBJECT_DECLARATION,
            DATA_REFERENCE,
            store.place(root.property_set(None)),
            struct.pack("<IIBB", 1, SECTION_METADATA, 0, 1),
        )
    )
    for number, one in enumerate(beside, 2):
        chunk = store.place(one.property_set(None) + one.after_properties)
        body = struct.pack("<IIBB", number, one.kind, 0, 1)
        nodes.append(file_node(OBJECT_DECLARATION, DATA_REFERENCE, chunk, body))
    nodes.append(file_node(OBJECT_GROUP_END))
    return store.place_list(nodes)


def section_on_a_disk(files, unnamed=(), encrypted=False, after=b"", beside=(), start=b""):
    store = RevisionStore(start)
    references = []
    for number, file in enumerate(files, 1):
        chunk = store.place(file if isinstance(file, FileData) else file_data_object(file))
        references.append(
            file_node(FILE_DATA_STORE_OBJECT, DATA_REFERENCE, chunk, file_identity(number).bytes_le)
        )
    for file in unnamed:
        store.place(file_data_object(file))
    group = objects_of_the_section(store, files, beside)
    space, revision = Identity("the object space"), Identity("the revision")
    nothing_before = bytes(20)
    revision_nodes = [
        file_node(REVISION_MANIFEST_LIST_START, body=space.fixed() + bytes(4)),
        file_node(
            REVISION_MANIFEST_START, body=revision.fixed() + nothing_before + struct.pack("<IH", 1, 0)
        ),
    ]
    if encrypted:
        revision_nodes.append(
            file_node(ENCRYPTION_KEY, DATA_REFERENCE, store.place(b"\x00" * 8 + bytes(range(64)) + b"\x00" * 8))
        )
    revision_nodes += [
        file_node(OBJECT_GROUP_LIST, LIST_REFERENCE, group, Identity("the object group").fixed()),
        file_node(ROOT_OBJECT, body=Known(str(named_guid("object 0")), 1).fixed() + struct.pack("<I", 2)),
        file_node(REVISION_MANIFEST_END),
    ]
    revisions = store.place_list(revision_nodes, room=48)
    manifest = store.place_list(
        [
            file_node(SPACE_MANIFEST_LIST_START, body=space.fixed()),
            file_node(REVISION_MANIFEST_LIST, LIST_REFERENCE, revisions),
        ]
    )
    root_nodes = [
        file_node(SPACE_MANIFEST_ROOT, body=space.fixed()),
        file_node(SPACE_MANIFEST_LIST, LIST_REFERENCE, manifest, space.fixed()),
    ]
    if references:
        root_nodes.append(file_node(FILE_DATA_STORE_LIST, LIST_REFERENCE, store.place_list(references)))
    return store.closed(store.place_list(root_nodes, room=64), after)


def section_of_both_forms(pages, files):
    room = Identity("room for the other form's header")
    room.guid = room.guid[:1] + struct.pack("<I", 1) + room.guid[5:]
    opening_element = blob_element(room, 1, bytes(HEADER_BYTES))
    package = section_saved_online(pages, first_elements=[opening_element], names_its_index=False)
    return section_on_a_disk(files, start=package)


class FileData(bytes):
    pass


def notes(length, about):
    lines, held, number = [], 0, 0
    while held < length:
        lines.append(f"{number}: a note about {about}, as people keep them\r\n".encode())
        held += len(lines[-1])
        number += 1
    return b"".join(lines)[:length]
