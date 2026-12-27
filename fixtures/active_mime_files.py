import base64
import struct
import zlib

from zip_archives import deflated

MARK = b"ActiveMime"
VERSION, KEYS, CLOSING = 0xF001, 0xF00D, 0xF00B
EXCEL_MACROS, WORD_MACROS, POWERPOINT_MACROS = 0xF006, 0xF007, 0xF008
BYTES_UP_TO_THE_DATA = 4
BEFORE_THE_DATA = b"\x00\x26\x00\x00"
DEVELOPER_SPACE = b'xmlns:w="http://schemas.microsoft.com/office/word/2003/wordml"'
SHEET_SPACE = b'xmlns="urn:schemas-microsoft-com:office:spreadsheet"'


def record(kind, contents, length=None):
    return struct.pack("<HHI", 0, kind, len(contents) if length is None else length) + contents


def macros(packed, signature=b"", kind=WORD_MACROS, length=None):
    placed = struct.pack("<4I", BYTES_UP_TO_THE_DATA, 4, len(signature), 0)
    return record(kind, placed + signature + BEFORE_THE_DATA + packed, length)


def zlib_stream(content):
    return b"\x78\x01" + deflated(content) + struct.pack(">I", zlib.adler32(content))


def packed_macros(document, **told):
    return macros(zlib_stream(document), **told)


def active_mime_file(*records, closed=True):
    closing = record(CLOSING, b"\x12\x34\x56\x78") if closed else b""
    return MARK + record(VERSION, b"\xff" * 4) + b"".join(records) + closing


def base64_lines(content):
    return base64.encodebytes(content)


def word_document(attached, name=b"editdata.mso"):
    return (
        b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<?mso-application progid="Word.Document"?>\n'
        b"<w:wordDocument " + DEVELOPER_SPACE + b' w:macrosPresent="yes"><w:docSuppData><w:binData w:name="'
        + name + b'">\n' + base64_lines(attached) + b"</w:binData></w:docSuppData><w:body><w:p/></w:body></w:wordDocument>\n"
    )


def page_archive(attached, kind=b"application/x-mso", name=b"editdata.mso"):
    return (
        b'MIME-Version: 1.0\r\nContent-Type: multipart/related; boundary="----=_NextPart_01"\r\n\r\n'
        b"------=_NextPart_01\r\nContent-Location: file:///C:/page/page.htm\r\nContent-Type: text/html\r\n\r\n"
        b"<html><body>a page with nothing in it</body></html>\r\n\r\n"
        b"------=_NextPart_01\r\nContent-Location: file:///C:/page/" + name + b"\r\nContent-Transfer-Encoding: base64\r\n"
        b"Content-Type: " + kind + b"\r\n\r\n" + base64_lines(attached).replace(b"\n", b"\r\n")
        + b"\r\n------=_NextPart_01--\r\n"
    )


def mail_message(attached, name=b"editdata.mso", kind=b"application/x-mso"):
    return (
        b"From: sender@example.com\r\nTo: receiver@example.com\r\nSubject: a message with a file\r\n"
        b"Date: Fri, 25 Dec 2026 10:00:00 +0000\r\nMIME-Version: 1.0\r\n"
        b'Content-Type: multipart/mixed; boundary="----=_NextPart_02"\r\n\r\n'
        b"------=_NextPart_02\r\nContent-Type: text/plain\r\n\r\nThe file is attached.\r\n\r\n"
        b"------=_NextPart_02\r\nContent-Type: " + kind + b'; name="' + name + b'"\r\nContent-Transfer-Encoding: base64\r\n'
        b'Content-Disposition: attachment; filename="' + name + b'"\r\n\r\n' + base64_lines(attached).replace(b"\n", b"\r\n")
        + b"\r\n------=_NextPart_02--\r\n"
    )
