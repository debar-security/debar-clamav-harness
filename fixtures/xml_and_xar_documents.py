import base64
import bz2
import codecs
import hashlib
import lzma
import struct
import zlib

XAR_MAGIC = 0x78617221
STYLES = {
    None: "application/octet-stream",
    "gzip": "application/x-gzip",
    "lzma": "application/x-lzma",
    "bzip2": "application/x-bzip2",
}
WORD = ("Word.Document", "w:wordDocument", 'xmlns:w="http://schemas.microsoft.com/office/word/2003/wordml"', "w:")
EXCEL = ("Excel.Sheet", "Workbook", 'xmlns="urn:schemas-microsoft-com:office:spreadsheet"', "")


def filler(length, seed):
    written = b""
    while len(written) < length:
        written += hashlib.sha256(f"{seed} {len(written)}".encode()).hexdigest().encode() + b"\n"
    return written[:length]


def lines(content):
    return base64.encodebytes(content)


def office_document(flavour, plain=(), in_cdata=(), drawings=()):
    program, root, namespace, prefix = flavour
    written = f'<?xml version="1.0"?>\n<?mso-application progid="{program}"?>\n<{root} {namespace}>\n'.encode()
    for number, body in enumerate(plain):
        written += f'<{prefix}binData {prefix}name="p{number}">'.encode() + lines(body) + f"</{prefix}binData>\n".encode()
    for body in in_cdata:
        written += f"<{prefix}binData><![CDATA[".encode() + lines(body) + f"]]></{prefix}binData>\n".encode()
    for body in drawings:
        value = lines(body).replace(b"\n", b"&#xA;")
        written += b'<o:p xmlns:o="urn:schemas-microsoft-com:office:office" o:gfxdata="' + value + b'"/>\n'
    return written + f"</{root}>\n".encode()


def raw_deflate(content):
    compressor = zlib.compressobj(wbits=-zlib.MAX_WBITS)
    return compressor.compress(content) + compressor.flush()


def hwpml(body):
    return (
        codecs.BOM_UTF8
        + b'<?xml version="1.0"?>\n<HWPML Version="2.8"><TAIL><BINDATASTORAGE>'
        b'<BINDATA Encoding="Base64" Compress="true">'
        + lines(raw_deflate(body))
        + b"</BINDATA></BINDATASTORAGE></TAIL></HWPML>\n"
    )


def xdp(documents, pictures=()):
    written = b'<?xml version="1.0"?>\n<xdp:xdp xmlns:xdp="http://ns.adobe.com/xdp/">\n'
    for body in documents:
        written += b'<pdf xmlns="http://ns.adobe.com/xdp/pdf/"><document><chunk>' + lines(body)
        written += b"</chunk></document></pdf>\n"
    for body in pictures:
        written += b'<template xmlns="http://www.xfa.org/schema/xfa-template/3.0/"><subform><field><value>'
        written += b'<image contentType="image/png">' + lines(body) + b"</image></value></field></subform></template>\n"
    return written + b"</xdp:xdp>\n"


def packed(content, how):
    if how == "gzip":
        return zlib.compress(content)
    if how == "lzma":
        return lzma.compress(content, format=lzma.FORMAT_ALONE)
    if how == "bzip2":
        return bz2.compress(content)
    return content


def data(offset, stored, content, how):
    return (
        f"<data><length>{len(stored)}</length><offset>{offset}</offset><size>{len(content)}</size>"
        f'<encoding style="{STYLES[how]}"/></data>'
    )


def file(name, inner):
    return f"<file><name>{name}</name><type>file</type>{inner}</file>"


def table(files):
    return f'<?xml version="1.0" encoding="UTF-8"?>\n<xar><toc>{files}</toc></xar>\n'.encode()


def xar(plain_table, heap):
    compressed = zlib.compress(plain_table)
    header = struct.pack(">IHHQQI", XAR_MAGIC, 28, 1, len(compressed), len(plain_table), 1)
    return header + compressed + heap


def xar_of_members(members, incomplete_before=(), unlisted=b""):
    files, heap = "", b""
    for number, (content, how) in enumerate(members + list(incomplete_before), 1):
        if number == len(members) + 1:
            files += file("incomplete", "<data><length>5</length></data>")
        stored = packed(content, how)
        files += file(f"member{number}", data(len(heap), stored, content, how))
        heap += stored
    return xar(table(files), heap + unlisted), table(files)
