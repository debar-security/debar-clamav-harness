import hashlib
import zlib

PADDING = bytes.fromhex("28bf4e5e4e758a4164004e56fffa01082e2e00b6d0683e802f0ca9fe6453697a")
DOCUMENT_ID = b"debar-fixture-id"
OWNER_PASSWORD = b"owner"
PERMISSIONS = -4
FILE_KEY_OF_256_BITS = b"the file key of 256 bits is this"
INITIAL_VECTOR = b"initial vector!!"
USER_SALTS = b"uservalduserkeys"
OWNER_SALTS = b"ownrvaldownrkeys"
BYTES_THE_END_IS_SEARCHED_IN = 2048
HEADER = b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n"


def doubled(byte):
    return (byte << 1 ^ (0x1B if byte & 0x80 else 0)) & 0xFF


def substitution_box():
    powers, logarithms, power = [], {}, 1
    for exponent in range(255):
        powers.append(power)
        logarithms[power] = exponent
        power ^= doubled(power)
    box = []
    for byte in range(256):
        inverse = powers[-logarithms[byte] % 255] if byte else 0
        substituted = 0x63
        for turn in range(5):
            substituted ^= (inverse << turn | inverse >> 8 - turn) & 0xFF
        box.append(substituted)
    return box


SUBSTITUTIONS = substitution_box()


def round_keys(key):
    words = [list(key[start:start + 4]) for start in range(0, len(key), 4)]
    key_words, round_constant = len(words), 1
    for index in range(key_words, 4 * (key_words + 7)):
        word = words[-1]
        if index % key_words == 0:
            word = [SUBSTITUTIONS[byte] for byte in word[1:] + word[:1]]
            word[0] ^= round_constant
            round_constant = doubled(round_constant)
        elif key_words == 8 and index % key_words == 4:
            word = [SUBSTITUTIONS[byte] for byte in word]
        words.append([new ^ old for new, old in zip(word, words[-key_words])])
    return [sum(words[start:start + 4], []) for start in range(0, len(words), 4)]


def encrypted_block(keys, block):
    state = [byte ^ key for byte, key in zip(block, keys[0])]
    for number, round_key in enumerate(keys[1:], 1):
        state = [SUBSTITUTIONS[state[(index + 4 * (index % 4)) % 16]] for index in range(16)]
        if number < len(keys) - 1:
            mixed = []
            for start in range(0, 16, 4):
                column = state[start:start + 4]
                total = column[0] ^ column[1] ^ column[2] ^ column[3]
                mixed += [column[row] ^ total ^ doubled(column[row] ^ column[(row + 1) % 4]) for row in range(4)]
            state = mixed
        state = [byte ^ key for byte, key in zip(state, round_key)]
    return bytes(state)


def aes_cbc(key, vector, blocks):
    keys, chained, output = round_keys(key), vector, bytearray()
    for start in range(0, len(blocks), 16):
        chained = encrypted_block(keys, bytes(a ^ b for a, b in zip(blocks[start:start + 16], chained)))
        output += chained
    return bytes(output)


def aes_padded(key, plain):
    pad = 16 - len(plain) % 16
    return INITIAL_VECTOR + aes_cbc(key, INITIAL_VECTOR, plain + bytes([pad]) * pad)


def rc4(key, content):
    state, other = list(range(256)), 0
    for index in range(256):
        other = (other + state[index] + key[index % len(key)]) % 256
        state[index], state[other] = state[other], state[index]
    index, other, output = 0, 0, bytearray()
    for byte in content:
        index = (index + 1) % 256
        other = (other + state[index]) % 256
        state[index], state[other] = state[other], state[index]
        output.append(byte ^ state[(state[index] + state[other]) % 256])
    return bytes(output)


def rc4_in_twenty_turns(key, content):
    for turn in range(20):
        content = rc4(bytes(byte ^ turn for byte in key), content)
    return content


def md5(content):
    return hashlib.md5(content).digest()


def hashed_again(digest, key_bytes):
    for _ in range(50):
        digest = md5(digest[:key_bytes])
    return digest


def padded(password):
    return (password + PADDING)[:32]


def handler_of_md5_keys(revision, user_password):
    key_bytes = 5 if revision == 2 else 16
    owner_digest = md5(padded(OWNER_PASSWORD))
    if revision > 2:
        owner_digest = hashed_again(owner_digest, key_bytes)
    owner_cipher = rc4 if revision == 2 else rc4_in_twenty_turns
    owner = owner_cipher(owner_digest[:key_bytes], padded(user_password))
    digest = md5(padded(user_password) + owner + PERMISSIONS.to_bytes(4, "little", signed=True) + DOCUMENT_ID)
    if revision > 2:
        digest = hashed_again(digest, key_bytes)
    key = digest[:key_bytes]
    if revision == 2:
        user = rc4(key, PADDING)
    else:
        user = rc4_in_twenty_turns(key, md5(PADDING + DOCUMENT_ID)) + bytes(16)
    version = {
        2: "/V 1",
        3: "/V 2 /Length 128",
        4: "/V 4 /Length 128 /CF << /StdCF << /AuthEvent /DocOpen /CFM /AESV2 /Length 16 >> >>"
           " /StmF /StdCF /StrF /StdCF",
    }[revision]
    dictionary = (f"<< /Filter /Standard {version} /R {revision} /O <{owner.hex()}> /U <{user.hex()}>"
                  f" /P {PERMISSIONS} >>")
    return key, dictionary


def hash_of_revision_6(password, salt, user):
    digest = hashlib.sha256(password + salt + user).digest()
    turns = 0
    while True:
        blocks = aes_cbc(digest[:16], digest[16:32], (password + digest + user) * 64)
        digest = (hashlib.sha256, hashlib.sha384, hashlib.sha512)[sum(blocks[:16]) % 3](blocks).digest()
        turns += 1
        if turns >= 64 and blocks[-1] <= turns - 32:
            return digest[:32]


def hash_of_revision_5(password, salt, user):
    return hashlib.sha256(password + salt + user).digest()


def handler_of_a_256_bit_key(revision, user_password):
    password_hash = hash_of_revision_5 if revision == 5 else hash_of_revision_6
    key = FILE_KEY_OF_256_BITS
    user = password_hash(user_password, USER_SALTS[:8], b"") + USER_SALTS
    user_key = aes_cbc(password_hash(user_password, USER_SALTS[8:], b""), bytes(16), key)
    owner = password_hash(OWNER_PASSWORD, OWNER_SALTS[:8], user) + OWNER_SALTS
    owner_key = aes_cbc(password_hash(OWNER_PASSWORD, OWNER_SALTS[8:], user), bytes(16), key)
    permissions = PERMISSIONS.to_bytes(4, "little", signed=True) + b"\xff\xff\xff\xffTadbperm"
    dictionary = (f"<< /Filter /Standard /V 5 /R {revision} /Length 256"
                  " /CF << /StdCF << /AuthEvent /DocOpen /CFM /AESV3 /Length 32 >> >> /StmF /StdCF /StrF /StdCF"
                  f" /O <{owner.hex()}> /OE <{owner_key.hex()}> /U <{user.hex()}> /UE <{user_key.hex()}>"
                  f" /P {PERMISSIONS} /Perms <{encrypted_block(round_keys(key), permissions).hex()}> >>")
    return key, dictionary


def security_handler(revision, user_password):
    build = handler_of_md5_keys if revision < 5 else handler_of_a_256_bit_key
    return build(revision, user_password)


def enciphered(revision, file_key, number, plain):
    if revision >= 5:
        return aes_padded(file_key, plain)
    salt = b"sAlT" if revision == 4 else b""
    object_key = md5(file_key + number.to_bytes(3, "little") + bytes(2) + salt)[:min(len(file_key) + 5, 16)]
    return aes_padded(object_key, plain) if revision == 4 else rc4(object_key, plain)


def numbered(number, body):
    return f"{number} 0 obj\n".encode() + body + b"\nendobj\n"


def pdf_with_a_stream_that_names_its_crypt_filter(revision, filters, written_by, content):
    file_key, encryption = security_handler(revision, b"")
    encryption = encryption.replace("/CF << ", "/CF << /Fast << /AuthEvent /DocOpen /CFM /V2 /Length 16 >> ")
    data = written_by(file_key, 4, content)
    stream = f"<< {filters} /Length {len(data)} >>\nstream\n".encode() + data + b"\nendstream"
    return document_of(numbered_objects(stream, encryption))


def enciphered_by_rc4(file_key, number, plain):
    return rc4(md5(file_key + number.to_bytes(3, "little") + bytes(2))[:16], plain)


def objects_of_a_document(revision, user_password, content):
    file_key, encryption = security_handler(revision, user_password)
    data = enciphered(revision, file_key, 4, zlib.compress(content, 9))
    stream = f"<< /Filter /FlateDecode /Length {len(data)} >>\nstream\n".encode() + data + b"\nendstream"
    return numbered_objects(stream, encryption)


def numbered_objects(stream, encryption):
    bodies = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>",
        stream,
        encryption.encode(),
    ]
    return [numbered(number, body) for number, body in enumerate(bodies, 1)]


def positions(start, objects):
    found = []
    for written in objects:
        found.append(start)
        start += len(written)
    return found


def cross_references(first_number, offsets):
    lead = b"0000000000 65535 f \n" if first_number == 0 else b""
    entries = b"".join(f"{offset:010} 00000 n \n".encode() for offset in offsets)
    return f"xref\n{first_number} {len(offsets) + (first_number == 0)}\n".encode() + lead + entries


def named_by_a_trailer():
    return f"/Root 1 0 R /Encrypt 5 0 R /ID [<{DOCUMENT_ID.hex()}> <{DOCUMENT_ID.hex()}>]"


def encrypted_pdf(revision, content, user_password=b""):
    return document_of(objects_of_a_document(revision, user_password, content))


def document_of(objects):
    offsets = positions(len(HEADER), objects)
    body = HEADER + b"".join(objects)
    trailer = f"trailer\n<< /Size 6 {named_by_a_trailer()} >>\nstartxref\n{len(body)}\n%%EOF\n".encode()
    return body + cross_references(0, offsets) + trailer


def linearized_encrypted_pdf(revision, content, last_trailer_names_the_encryption=False):
    objects = objects_of_a_document(revision, b"", content)
    named_last = " /Encrypt 5 0 R" if last_trailer_names_the_encryption else ""
    gap = b"%" + b" " * BYTES_THE_END_IS_SEARCHED_IN + b"\n"

    def laid_out(length, hint_offset, first_table, main_table, offsets):
        dictionary = numbered(6, (f"<< /Linearized 1 /L {length:10} /H [{hint_offset:10} {len(objects[0]):10}]"
                                  f" /O 3 /E {main_table:10} /N 1 /T {main_table:10} >>").encode())
        first_end = (cross_references(6, [len(HEADER)])
                     + (f"trailer\n<< /Size 7 /Prev {main_table:10} {named_by_a_trailer()} >>\n"
                        "startxref\n0\n%%EOF\n").encode())
        start = HEADER + dictionary + first_end
        body = start + b"".join(objects) + gap
        end = (cross_references(0, offsets)
               + f"trailer\n<< /Size 6{named_last} >>\nstartxref\n{first_table}\n%%EOF\n".encode())
        first_table_at = len(HEADER) + len(dictionary)
        return body + end, len(start), first_table_at, len(body), positions(len(start), objects)

    draft, *places = laid_out(0, 0, 0, 0, [0] * len(objects))
    sized, *places = laid_out(len(draft), *places)
    document, *_ = laid_out(len(sized), *places)
    return document
