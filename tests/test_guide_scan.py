import hashlib
import json
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
WORKER = ROOT / "src-tauri" / "src" / "guide_scan.py"
SHEET_NS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
REL_NS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
PACKAGE_REL_NS = "http://schemas.openxmlformats.org/package/2006/relationships"


def make_xlsx(path, rows, protected=False):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("[Content_Types].xml", '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                         '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
                         '<Default Extension="xml" ContentType="application/xml"/>'
                         '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
                         '</Types>')
        archive.writestr("_rels/.rels", f'<Relationships xmlns="{PACKAGE_REL_NS}">'
                         '<Relationship Id="root" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
                         '</Relationships>')
        archive.writestr("xl/workbook.xml", f'<workbook xmlns="{SHEET_NS}" xmlns:r="{REL_NS}">'
                         '<sheets><sheet name="示例名单" sheetId="7" r:id="sheetData"/></sheets></workbook>')
        archive.writestr("xl/_rels/workbook.xml.rels", f'<Relationships xmlns="{PACKAGE_REL_NS}">'
                         f'<Relationship Id="sheetData" Type="{REL_NS}/worksheet" Target="worksheets/data.xml"/>'
                         f'<Relationship Id="strings" Type="{REL_NS}/sharedStrings" Target="sharedStrings.xml"/>'
                         '</Relationships>')
        archive.writestr("xl/sharedStrings.xml", f'<sst xmlns="{SHEET_NS}" count="2" uniqueCount="2">'
                         '<si><t>普通字段</t></si><si><r><t>南京</t></r><r><t>展览</t></r></si></sst>')
        protection = '<sheetProtection sheet="1" password="ABCD"/>' if protected else ''
        archive.writestr("xl/worksheets/data.xml", f'<worksheet xmlns="{SHEET_NS}"><sheetData>{rows}</sheetData>{protection}</worksheet>')


def make_cfb_encryption_container(path):
    free, end, fat_marker = 0xFFFFFFFF, 0xFFFFFFFE, 0xFFFFFFFD
    header = bytearray(512)
    header[:8] = bytes.fromhex("D0CF11E0A1B11AE1")
    struct.pack_into("<HHHHH", header, 24, 0x3E, 3, 0xFFFE, 9, 6)
    struct.pack_into("<IIIIIIIII", header, 40, 0, 1, 0, 0, 4096, end, 0, end, 0)
    struct.pack_into("<109I", header, 76, 17, *([free] * 108))

    def entry(name, kind, child=free, sibling=free, sector=end, size=0):
        record = bytearray(128)
        encoded = (name + "\0").encode("utf-16-le")
        record[:len(encoded)] = encoded
        struct.pack_into("<HBBIII", record, 64, len(encoded), kind, 1, free, sibling, child)
        struct.pack_into("<IQ", record, 116, sector, size)
        return record

    directory = entry("Root Entry", 5, child=1)
    directory += entry("EncryptionInfo", 2, sibling=2, sector=1, size=4096)
    directory += entry("EncryptedPackage", 2, sector=9, size=4096)
    directory += bytes(128)
    encryption_info = struct.pack("<HHI", 4, 4, 0x40) + b'<encryption xmlns="http://schemas.microsoft.com/office/2006/encryption"/>'
    encrypted_package = struct.pack("<Q", 32) + bytes(range(32))
    fat = [free] * 128
    fat[0] = end
    for first in (1, 9):
        for sector in range(first, first + 7):
            fat[sector] = sector + 1
        fat[first + 7] = end
    fat[17] = fat_marker
    path.write_bytes(header + directory + encryption_info.ljust(4096, b"\0")
                     + encrypted_package.ljust(4096, b"\0") + struct.pack("<128I", *fat))


def make_encrypted_zip(path):
    make_xlsx(path, '<row r="1"><c r="A1" t="inlineStr"><is><t>Public sample</t></is></c></row>')
    with zipfile.ZipFile(path) as archive:
        entries = [(item.filename.encode("utf-8"), archive.read(item)) for item in archive.infolist()]
    table = [zipfile._gen_crc(value) for value in range(256)]
    keys = []

    def update(value):
        keys[0] = (keys[0] >> 8) ^ table[(keys[0] ^ value) & 255]
        keys[1] = ((keys[1] + (keys[0] & 255)) * 134775813 + 1) & 0xFFFFFFFF
        keys[2] = (keys[2] >> 8) ^ table[(keys[2] ^ (keys[1] >> 24)) & 255]

    local = bytearray()
    central = bytearray()
    for name, content in entries:
        checksum = zipfile.crc32(content) & 0xFFFFFFFF
        keys[:] = [0x12345678, 0x23456789, 0x34567890]
        for value in b"fixture-password":
            update(value)
        encrypted = bytearray()
        for value in bytes(11) + bytes([checksum >> 24]) + content:
            key = keys[2] | 2
            encrypted.append(value ^ (((key * (key ^ 1)) >> 8) & 255))
            update(value)
        offset = len(local)
        local += struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, 1, 0, 0, 0, checksum,
                             len(encrypted), len(content), len(name), 0) + name + encrypted
        central += struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, 20, 20, 1, 0, 0, 0, checksum,
                               len(encrypted), len(content), len(name), 0, 0, 0, 0, 0, offset) + name
    trailer = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, len(entries), len(entries), len(central), len(local), 0)
    path.write_bytes(local + central + trailer)
    with zipfile.ZipFile(path) as archive:
        for name, content in entries:
            if archive.read(name.decode(), pwd=b"fixture-password") != content:
                raise AssertionError("The encrypted fixture failed its known-password round trip.")

def make_biff8(path, protected=False, filepass=False):
    def record(kind, payload=b""):
        return struct.pack("<HH", kind, len(payload)) + payload

    def bof(kind):
        return record(0x0809, struct.pack("<HHHHII", 0x0600, kind, 0x0DBB, 0x07CC, 0x41, 0x06))

    strings = ("left-public", "标记", "right-public")
    shared = struct.pack("<II", len(strings), len(strings))
    for value in strings:
        shared += struct.pack("<HB", len(value), 1) + value.encode("utf-16-le")
    prefix = bof(5) + record(0x0042, struct.pack("<H", 1200))
    prefix += record(0x00E0, bytes(20)) + record(0x00FC, shared)
    if filepass:
        prefix += record(0x002F, struct.pack("<HHH", 0, 0x1234, 0x5678))
    name = "传统样表"
    bounds = struct.pack("<IBBBB", 0, 0, 0, len(name), 1) + name.encode("utf-16-le")
    bounds = bytearray(bounds)
    struct.pack_into("<I", bounds, 0, len(prefix) + 4 + len(bounds) + 4)
    worksheet = bof(0x10) + record(0x0200, struct.pack("<IIHHH", 0, 2, 0, 3, 0))
    if protected:
        worksheet += record(0x0012, struct.pack("<H", 1))
    for column in range(len(strings)):
        worksheet += record(0x00FD, struct.pack("<HHHI", 1, column, 0, column))
    path.write_bytes(prefix + record(0x0085, bounds) + record(0x000A) + worksheet + record(0x000A))


class GuideScanTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)

    def write(self, name, text, encoding="utf-8"):
        path = self.directory / name
        path.write_bytes(text.encode(encoding))
        return path

    def scan(self, path, keywords, **options):
        before = hashlib.sha256(path.read_bytes()).digest() if path.is_file() else None
        command = [sys.executable, "-I", "-B", "-X", "utf8", str(WORKER)]
        wheels = sorted((ROOT / "src-tauri" / "vendor").glob("xlrd*.whl"))
        if wheels:
            command.append(str(wheels[-1]))
        request = dict(path=str(path), keywords=keywords, caseSensitive=False, maxMatches=100)
        request.update(options)
        reply = subprocess.run(command, input=json.dumps(request).encode("utf-8"),
                               capture_output=True, timeout=20, check=False)
        self.assertEqual(reply.returncode, 0, reply.stderr.decode("utf-8", "replace"))
        result = json.loads(reply.stdout)
        self.assertIn(result["status"], ("complete", "partial", "encrypted", "unsupported", "error"))
        self.assertIsInstance(result["matches"], list)
        self.assertIsInstance(result["notes"], list)
        self.assertIsInstance(result["truncated"], bool)
        if before is not None:
            self.assertEqual(hashlib.sha256(path.read_bytes()).digest(), before)
        return result

    def test_utf8_and_gbk_csv_preserve_chinese_and_cell_location(self):
        for encoding in ("utf-8-sig", "gbk"):
            with self.subTest(encoding=encoding):
                path = self.write("示例 " + encoding + ".csv", "姓名,城市,备注\n林舟,合肥,展览\n周禾,南京,Marker\n", encoding)
                result = self.scan(path, ["合肥", "marker"])
                self.assertEqual(result["status"], "complete", result)
                found = {item["keyword"]: item for item in result["matches"]}
                self.assertIn("CSV!B2", found["合肥"]["location"])
                self.assertIn("合肥", found["合肥"]["context"])
                self.assertIn("CSV!C3", found["marker"]["location"])
                self.assertGreaterEqual(result["scannedCells"], 9)
                self.assertEqual(result["scannedRows"], 3)

    def test_utf16_text_and_case_sensitive_search(self):
        path = self.write("样本.txt", "第一行\r\n杭州展览 Marker\r\n末尾\r\n", "utf-16")
        result = self.scan(path, ["杭州", "marker"])
        self.assertEqual(result["status"], "complete", result)
        self.assertEqual({item["keyword"] for item in result["matches"]}, {"杭州", "marker"})
        self.assertTrue(all(item["location"] == "Line 2" for item in result["matches"]))
        sensitive = self.scan(path, ["marker"], caseSensitive=True)
        self.assertEqual((sensitive["status"], sensitive["matches"]), ("complete", []))

    def test_multiline_csv_reports_record_and_physical_lines(self):
        path = self.write("multiline.csv", '姓名,备注\r\n林舟,"上半行\r\n跨行标记"\r\n')
        result = self.scan(path, ["跨行标记"])
        self.assertEqual(result["status"], "complete", result)
        match, = result["matches"]
        self.assertEqual(match["location"], "CSV!B2 (line 2-3)")

    def test_xlsx_rich_shared_strings_inline_strings_and_sheet_protection(self):
        path = self.directory / "示例表.xlsx"
        rows = '<row r="2"><c r="B2" t="s"><v>1</v></c></row>'
        rows += '<row r="4"><c r="C4" t="inlineStr"><is><r><t>中文</t></r><r><t> &amp; 内联 Marker</t></r></is></c></row>'
        make_xlsx(path, rows, protected=True)
        result = self.scan(path, ["南京展览", "中文 & 内联", "marker"])
        self.assertEqual(result["status"], "complete", result)
        self.assertTrue(result["worksheetProtected"])
        found = {item["keyword"]: item for item in result["matches"]}
        self.assertEqual(found["南京展览"]["location"], "示例名单!B2")
        self.assertEqual(found["中文 & 内联"]["location"], "示例名单!C4")
        self.assertEqual(found["marker"]["location"], "示例名单!C4")
        self.assertEqual(result["scannedCells"], 2)

    def test_known_password_zip_fixture_is_reported_encrypted(self):
        path = self.directory / "encrypted.xlsx"
        make_encrypted_zip(path)
        result = self.scan(path, ["anything"])
        self.assertEqual(result["status"], "encrypted", result)
        self.assertEqual(result["matches"], [])
        self.assertTrue(result["notes"])

    def test_neighbor_cells_are_context_and_not_independent_matches(self):
        csv = self.write("neighbors.csv", "标题,字段,内容\nleft-public,标记,right-public\n")
        sheet = self.directory / "neighbors.xlsx"
        rows = '<row r="2"><c r="A2" t="inlineStr"><is><t>left-public</t></is></c><c r="B2" t="inlineStr"><is><t>标记</t></is></c><c r="C2" t="inlineStr"><is><t>right-public</t></is></c></row>'
        make_xlsx(sheet, rows)
        for path, location in ((csv, "CSV!B2 (line 2)"), (sheet, "示例名单!B2")):
            with self.subTest(path=path.name):
                result = self.scan(path, ["标记"])
                self.assertEqual(result["status"], "complete", result)
                match, = result["matches"]
                self.assertEqual(match["location"], location)
                self.assertIn("left-public", match["context"])
                self.assertIn("right-public", match["context"])

    def test_biff8_xls_sheet_protection_and_filepass_marker(self):
        path = self.directory / "legacy.xls"
        make_biff8(path, protected=True)
        result = self.scan(path, ["标记"])
        self.assertEqual(result["status"], "complete", result)
        self.assertTrue(result["worksheetProtected"])
        match, = result["matches"]
        self.assertEqual(match["location"], "传统样表!B2")
        self.assertIn("left-public", match["context"])
        self.assertIn("right-public", match["context"])
        make_biff8(path, filepass=True)
        encrypted = self.scan(path, ["标记"])
        self.assertEqual((encrypted["status"], encrypted["matches"]), ("encrypted", []))

    def test_ooxml_dtd_and_entities_are_rejected(self):
        target = self.write("entity-source.txt", "public-entity-marker")
        path = self.directory / "entities.xlsx"
        make_xlsx(path, "")
        with zipfile.ZipFile(path) as archive:
            entries = {item.filename: archive.read(item) for item in archive.infolist()}
        document = f'<!DOCTYPE worksheet [<!ENTITY sample SYSTEM "{target.as_uri()}">]>'
        document += f'<worksheet xmlns="{SHEET_NS}"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>&sample;</t></is></c></row></sheetData></worksheet>'
        entries["xl/worksheets/data.xml"] = document.encode("utf-8")
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
            for name, content in entries.items():
                archive.writestr(name, content)
        result = self.scan(path, ["public-entity-marker"])
        self.assertEqual((result["status"], result["matches"]), ("error", []))

    def test_cfb_stream_markers_and_truncated_magic_are_distinguished(self):
        path = self.directory / "office.xlsx"
        make_cfb_encryption_container(path)
        result = self.scan(path, ["anything"])
        self.assertEqual(result["status"], "encrypted", result)
        broken = self.directory / "truncated.xlsx"
        broken.write_bytes(bytes.fromhex("D0CF11E0A1B11AE1") + b"EncryptionInfo EncryptedPackage")
        failure = self.scan(broken, ["anything"])
        self.assertIn(failure["status"], ("error", "unsupported"), failure)

    def test_invalid_zip_and_unsupported_binary_do_not_report_a_completed_search(self):
        path = self.directory / "truncated.xlsx"
        path.write_bytes(b"PK\x03\x04" + bytes(17))
        self.assertIn(self.scan(path, ["anything"])["status"], ("error", "unsupported"))
        binary = self.directory / "unsupported.bin"
        binary.write_bytes(bytes(range(256)))
        self.assertEqual(self.scan(binary, ["anything"])["status"], "unsupported")

    def test_empty_keywords_and_missing_file_report_errors(self):
        path = self.write("sample.txt", "public fixture")
        for keywords in ([], [""], ["   "]):
            with self.subTest(keywords=keywords):
                self.assertEqual(self.scan(path, keywords)["status"], "error")
        self.assertEqual(self.scan(self.directory / "missing.txt", ["fixture"])["status"], "error")

    def test_match_row_cell_and_byte_limits_report_partial_searches(self):
        path = self.write("limits.csv", "marker\n" * 20)
        result = self.scan(path, ["marker"], maxMatches=3)
        self.assertEqual(result["status"], "partial", result)
        self.assertTrue(result["truncated"])
        self.assertEqual(len(result["matches"]), 3)
        later = self.write("rows.csv", "header\nfirst\nneedle\n")
        limited = self.scan(later, ["needle"], limits={"maxRows": 1})
        self.assertEqual((limited["status"], limited["truncated"], limited["matches"]), ("partial", True, []))
        sheet = self.directory / "cell-limit.xlsx"
        rows = '<row r="1"><c r="A1" t="inlineStr"><is><t>first</t></is></c><c r="B1" t="inlineStr"><is><t>needle</t></is></c></row>'
        make_xlsx(sheet, rows)
        limited = self.scan(sheet, ["needle"], limits={"maxCells": 1})
        self.assertEqual((limited["status"], limited["truncated"], limited["matches"]), ("partial", True, []))
        large = self.write("bytes.txt", "padding " * 2000 + "needle")
        limited = self.scan(large, ["needle"], limits={"maxBytes": 4096})
        self.assertEqual((limited["status"], limited["truncated"]), ("partial", True))

    def test_context_is_bounded_around_a_late_match(self):
        path = self.write("long.txt", "a" * 10000 + "needle" + "b" * 10000)
        result = self.scan(path, ["needle"])
        self.assertEqual(result["status"], "complete", result)
        match, = result["matches"]
        self.assertIn("needle", match["context"])
        self.assertLessEqual(len(match["context"]), 240)


if __name__ == "__main__":
    unittest.main()
