import codecs
import csv
import io
import json
import os
import posixpath
import re
import struct
import sys
import threading
import time
import zipfile
from pathlib import Path
from urllib.parse import unquote, urlsplit

from defusedxml import ElementTree
from defusedxml.common import DefusedXmlException


MAX_FILE_BYTES = 128 * 1024 * 1024
MAX_TEXT_LENGTH = 1024 * 1024
MAX_ARCHIVE_MEMBERS = 4096
CFB_MAGIC = bytes.fromhex("d0cf11e0a1b11ae1")
LIMITS = {"maxRows": 250000, "maxCells": 1000000, "maxBytes": 64 * 1024 * 1024, "timeoutSeconds": 12}


class ScanLimit(Exception):
    pass


class EncryptedFile(Exception):
    pass


class UnsupportedFile(Exception):
    pass


class InvalidFile(Exception):
    pass


class Scan:
    def __init__(self, request):
        keywords = request.get("keywords")
        if isinstance(keywords, str):
            keywords = keywords.splitlines()
        if not isinstance(keywords, list) or not keywords or len(keywords) > 32:
            raise ValueError("请输入 1 至 32 个检索关键词。")
        if any(not isinstance(word, str) or not word.strip() or len(word) > 128 for word in keywords):
            raise ValueError("关键词不能为空，每个关键词最多 128 个字符。")
        case_sensitive = request.get("caseSensitive", False)
        if not isinstance(case_sensitive, bool):
            raise ValueError("caseSensitive 必须为布尔值。")
        self.patterns = [(word, re.compile(re.escape(word), 0 if case_sensitive else re.IGNORECASE))
                         for word in dict.fromkeys(word.strip() for word in keywords)]
        self.limits = dict(LIMITS)
        requested_limits = request.get("limits", {})
        if not isinstance(requested_limits, dict):
            raise ValueError("limits 格式无效。")
        for name, maximum in LIMITS.items():
            value = requested_limits.get(name, maximum)
            if type(value) not in (int, float) or not 0 < value <= maximum:
                raise ValueError("检索限制只能设置为正数并降低默认上限。")
            self.limits[name] = value
        self.max_matches = request.get("maxMatches", 100)
        if type(self.max_matches) is not int or not 1 <= self.max_matches <= 100:
            raise ValueError("maxMatches 应为 1 至 100 的整数。")
        self.deadline = time.monotonic() + self.limits["timeoutSeconds"]
        self.bytes_read = 0
        self.report = {"status": "complete", "format": "UNKNOWN", "encoding": None,
                       "worksheetProtected": False, "matches": [], "scannedRows": 0,
                       "scannedCells": 0, "truncated": False, "notes": []}

    def check(self):
        if time.monotonic() >= self.deadline:
            raise ScanLimit("已达到检索时间上限，仅显示已检查部分的结果。")

    def consume(self, amount):
        self.check()
        self.bytes_read += amount
        if self.bytes_read > self.limits["maxBytes"]:
            raise ScanLimit("已达到读取数据上限，文件尚未检查完毕。")

    def row(self):
        self.check()
        if self.report["scannedRows"] >= self.limits["maxRows"]:
            raise ScanLimit("已达到行数上限，后续行尚未检查。")
        self.report["scannedRows"] += 1

    def note(self, message):
        if message not in self.report["notes"] and len(self.report["notes"]) < 12:
            self.report["notes"].append(message)

    def cell(self, text, location, neighbors=()):
        self.check()
        if self.report["scannedCells"] >= self.limits["maxCells"]:
            raise ScanLimit("已达到单元格数量上限，后续内容尚未检查。")
        self.report["scannedCells"] += 1
        if len(text) > MAX_TEXT_LENGTH:
            raise ScanLimit("遇到超过大小上限的单元格，检索已提前结束。")
        for keyword, pattern in self.patterns:
            found = pattern.search(text)
            if found is None:
                continue
            surrounding = [f"{label}={value[:32]}" for label, value in neighbors if value]
            available = max(130, 238 - sum(len(value) + 3 for value in surrounding))
            start = max(0, found.start() - min(50, max(0, (available - len(found[0])) // 2)))
            end = min(len(text), start + available)
            context = text[start:end].replace("\r", " ").replace("\n", " ")
            context = ("…" if start else "") + context + ("…" if end < len(text) else "")
            if surrounding:
                context += " | " + " | ".join(surrounding)
            context = context.replace("\r", " ").replace("\n", " ")[:240]
            self.report["matches"].append({"keyword": keyword, "location": location, "context": context})
            if len(self.report["matches"]) >= self.max_matches:
                raise ScanLimit("已达到结果数量上限，文件可能还有更多匹配。")

    def finish(self, status, message=None):
        reply = dict(self.report)
        reply["matches"] = list(self.report["matches"])
        reply["notes"] = list(self.report["notes"])
        reply["status"] = status
        reply["truncated"] = status == "partial"
        if message:
            reply["notes"].append(message)
        return reply


class BudgetReader(io.RawIOBase):
    def __init__(self, source, scan):
        self.source = source
        self.scan = scan

    def readable(self):
        return True

    def readinto(self, buffer):
        self.scan.check()
        remaining = int(self.scan.limits["maxBytes"] - self.scan.bytes_read)
        chunk = self.source.read(min(len(buffer), 65536, max(1, remaining + 1)))
        self.scan.consume(len(chunk))
        buffer[:len(chunk)] = chunk
        return len(chunk)


def column_name(index):
    result = ""
    while index:
        index, remainder = divmod(index - 1, 26)
        result = chr(65 + remainder) + result
    return result


def scan_row(values, locations, scan):
    for index, (text, location) in enumerate(zip(values, locations)):
        neighbors = [(locations[neighbor].split("!")[-1].split(" ")[0], values[neighbor])
                     for neighbor in (index - 1, index + 1) if 0 <= neighbor < len(values)]
        scan.cell(text, location, neighbors)


def text_encoding(source, scan):
    sample = source.read(4096)
    source.seek(0)
    if sample.startswith(codecs.BOM_UTF8):
        return "utf-8-sig"
    if sample.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return "utf-16"
    if len(sample) > 8:
        odd = sample[1::2]
        even = sample[::2]
        if odd.count(0) > len(odd) // 3 and not even.count(0):
            return "utf-16-le"
        if even.count(0) > len(even) // 3 and not odd.count(0):
            return "utf-16-be"
    if b"\x00" in sample:
        raise UnsupportedFile("所选文本包含二进制数据，未作为文本检索。")
    decoder = codecs.getincrementaldecoder("utf-8")("strict")
    remaining = int(scan.limits["maxBytes"])
    try:
        while remaining > 0:
            scan.check()
            chunk = source.read(min(65536, remaining))
            if not chunk:
                decoder.decode(b"", final=True)
                return "utf-8"
            remaining -= len(chunk)
            decoder.decode(chunk, final=False)
        return "utf-8"
    except UnicodeDecodeError:
        return "gb18030"
    finally:
        source.seek(0)


def bounded_lines(stream, scan):
    while True:
        scan.check()
        line = stream.readline(MAX_TEXT_LENGTH + 1)
        if not line:
            return
        if len(line) > MAX_TEXT_LENGTH:
            raise ScanLimit("文本单行超过长度上限，检索已提前结束。")
        yield line


def scan_text(source, suffix, scan):
    scan.report["format"] = {".csv": "CSV", ".tsv": "TSV"}.get(suffix, "TXT")
    encoding = text_encoding(source, scan)
    scan.report["encoding"] = encoding
    with io.TextIOWrapper(io.BufferedReader(BudgetReader(source, scan)), encoding=encoding,
                          errors="strict", newline="") as stream:
        lines = bounded_lines(stream, scan)
        if suffix not in (".csv", ".tsv"):
            for number, line in enumerate(lines, 1):
                scan.row()
                scan.cell(line.rstrip("\r\n"), "Line " + str(number))
            return
        csv.field_size_limit(MAX_TEXT_LENGTH)
        reader = csv.reader(lines, delimiter="\t" if suffix == ".tsv" else ",", strict=True)
        previous_line = 0
        for number, row in enumerate(reader, 1):
            scan.row()
            start_line = previous_line + 1
            line_range = str(start_line) if start_line == reader.line_num else f"{start_line}-{reader.line_num}"
            previous_line = reader.line_num
            locations = [f"{scan.report['format']}!{column_name(column)}{number} (line {line_range})"
                         for column in range(1, len(row) + 1)]
            scan_row(row, locations, scan)


def xml_events(archive, name, scan):
    try:
        info = archive.getinfo(name)
    except KeyError as error:
        raise InvalidFile("工作簿引用了缺失的 XML 文件。") from error
    if info.flag_bits & 1:
        raise EncryptedFile("工作簿的 ZIP 内容已加密，请先解密为副本。")
    if info.file_size > scan.limits["maxBytes"] or (info.file_size > 1048576 and
                                                  info.file_size > max(1, info.compress_size) * 200):
        raise ScanLimit("XML 文件大小或压缩比超过限制，未继续展开。")
    with archive.open(info) as source:
        for event, element in ElementTree.iterparse(BudgetReader(source, scan), events=("start", "end"),
                                                   forbid_dtd=True, forbid_entities=True, forbid_external=True):
            scan.check()
            yield event, element


def local_tag(element):
    return element.tag.rsplit("}", 1)[-1]


def package_target(base, target):
    if len(target) > 2048:
        raise InvalidFile("工作簿内部引用过长。")
    parsed = urlsplit(target)
    if parsed.scheme or parsed.netloc or parsed.query or parsed.fragment or "\\" in parsed.path:
        raise InvalidFile("工作簿包含无效的内部文件引用。")
    decoded = unquote(parsed.path)
    result = posixpath.normpath(decoded.lstrip("/") if decoded.startswith("/")
                              else posixpath.join(posixpath.dirname(base), decoded))
    if result.startswith("../") or result in ("..", ".") or "\x00" in result:
        raise InvalidFile("工作簿包含越界的内部文件引用。")
    return result


def relationships(archive, filename, scan):
    result = {}
    for event, element in xml_events(archive, filename, scan):
        if event == "end" and local_tag(element) == "Relationship":
            if element.get("TargetMode", "Internal").lower() != "external":
                result[element.get("Id")] = (element.get("Type", ""), element.get("Target", ""))
            element.clear()
    return result


def string_value(element):
    parts = []
    for child in element:
        if local_tag(child) == "t":
            parts.append(child.text or "")
        elif local_tag(child) == "r":
            parts.extend(nested.text or "" for nested in child if local_tag(nested) == "t")
    value = re.sub(r"_x([0-9a-fA-F]{4})_", lambda found: chr(int(found[1], 16)), "".join(parts))
    return value.encode("utf-16-le", "surrogatepass").decode("utf-16-le", "replace")


def scan_sheet(archive, filename, name, strings, scan):
    row_number = 0
    column = 0
    root = None
    values = []
    locations = []
    for event, element in xml_events(archive, filename, scan):
        tag = local_tag(element)
        if root is None:
            root = element
        if event == "start" and tag == "row":
            row_number = int(element.get("r", row_number + 1))
            column = 0
            values = []
            locations = []
            scan.row()
        elif event == "end" and tag == "sheetProtection":
            scan.report["worksheetProtected"] = True
            scan.note("检测到工作表编辑保护，内容仍可读取。")
            element.clear()
        elif event == "end" and tag == "c":
            column += 1
            address = element.get("r", f"{column_name(column)}{row_number}")
            if not re.fullmatch(r"[A-Za-z]{1,3}[1-9][0-9]{0,6}", address):
                raise InvalidFile("工作表单元格位置无效。")
            value_node = next((child for child in element if local_tag(child) == "v"), None)
            value = value_node.text or "" if value_node is not None else ""
            kind = element.get("t", "n")
            if kind == "s":
                index = int(value)
                if not 0 <= index < len(strings):
                    raise InvalidFile("工作表共享字符串索引无效。")
                value = strings[index]
            elif kind == "inlineStr":
                inline = next((child for child in element if local_tag(child) == "is"), None)
                value = string_value(inline) if inline is not None else ""
            elif kind == "b":
                value = "TRUE" if value == "1" else "FALSE"
            if any(local_tag(child) == "f" for child in element):
                scan.note("公式仅检索文件中已有的缓存值，未重新计算。")
            if len(value) > MAX_TEXT_LENGTH or len(values) >= 16384:
                raise ScanLimit("工作表单行内容超过大小上限。")
            values.append(value)
            locations.append(name + "!" + address.upper())
            element.clear()
        elif event == "end" and tag == "row":
            scan_row(values, locations, scan)
            element.clear()
            root.clear()


def check_zip_directory(source):
    size = os.fstat(source.fileno()).st_size
    source.seek(max(0, size - 65557))
    tail = source.read(65557)
    source.seek(0)
    position = tail.rfind(b"PK\x05\x06")
    if position < 0 or position + 22 > len(tail):
        raise InvalidFile("工作簿 ZIP 目录不完整。")
    entries, directory_size = struct.unpack_from("<HI", tail, position + 10)
    if entries > MAX_ARCHIVE_MEMBERS or directory_size > 4 * 1024 * 1024:
        raise ScanLimit("工作簿 ZIP 目录超过大小限制，未继续展开。")


def scan_ooxml(source, suffix, scan):
    scan.report["format"] = "XLSM" if suffix == ".xlsm" else "XLSX"
    check_zip_directory(source)
    with zipfile.ZipFile(source) as archive:
        members = archive.infolist()
        if len(members) > MAX_ARCHIVE_MEMBERS:
            raise ScanLimit("工作簿内部文件数量超过限制。")
        names = [member.filename for member in members]
        if len(names) != len(set(names)):
            raise InvalidFile("工作簿中存在重复的内部文件名。")
        workbook = "xl/workbook.xml"
        if "_rels/.rels" in names:
            for kind, target in relationships(archive, "_rels/.rels", scan).values():
                if kind.endswith("/officeDocument"):
                    workbook = package_target("", target)
                    break
        relation_file = posixpath.join(posixpath.dirname(workbook), "_rels", posixpath.basename(workbook) + ".rels")
        relations = relationships(archive, relation_file, scan)
        sheets = []
        for event, element in xml_events(archive, workbook, scan):
            if event == "end" and local_tag(element) == "sheet":
                relation_id = next((value for key, value in element.attrib.items() if key.endswith("}id")), None)
                relation = relations.get(relation_id)
                if relation is None:
                    raise InvalidFile("工作表的内部引用缺失或指向外部文件。")
                kind, target = relation
                if kind.endswith("/worksheet"):
                    name = element.get("name", "Sheet")
                    if len(name) > 128:
                        raise InvalidFile("工作表名称超过长度限制。")
                    sheets.append((name, package_target(workbook, target)))
                element.clear()
            elif event == "end" and local_tag(element) == "workbookProtection":
                scan.note("工作簿结构受编辑保护，内容仍可读取。")
                element.clear()
        if len(sheets) > 256:
            raise ScanLimit("工作表数量超过限制。")
        if not sheets:
            raise UnsupportedFile("工作簿不包含可检索的工作表。")
        strings = []
        for kind, target in relations.values():
            if not kind.endswith("/sharedStrings"):
                continue
            root = None
            for event, element in xml_events(archive, package_target(workbook, target), scan):
                if root is None:
                    root = element
                if event == "end" and local_tag(element) == "si":
                    if len(strings) >= 250000:
                        raise ScanLimit("共享字符串数量超过限制。")
                    strings.append(string_value(element))
                    element.clear()
                    root.clear()
        for name, filename in sheets:
            scan_sheet(archive, filename, name, strings, scan)


def xlrd_module():
    try:
        import xlrd
    except ImportError as error:
        raise UnsupportedFile("传统 XLS 读取组件缺失，请检查随附的 xlrd 组件。") from error
    return xlrd


def inspect_biff(data, scan):
    position = 0
    worksheet = False
    while position + 4 <= len(data):
        scan.check()
        record, length = struct.unpack_from("<HH", data, position)
        position += 4
        if position + length > len(data):
            raise InvalidFile("XLS 记录不完整。")
        if record == 0x2F:
            raise EncryptedFile("XLS 文件以密码加密，请先解密为副本。")
        if record in (0x09, 0x209, 0x409, 0x809) and length >= 4:
            worksheet = struct.unpack_from("<H", data, position + 2)[0] == 0x10
        elif worksheet and record == 0x12 and length >= 2 and struct.unpack_from("<H", data, position)[0]:
            scan.report["worksheetProtected"] = True
            scan.note("检测到工作表编辑保护，内容仍可读取。")
        position += length


def scan_xls(source, scan):
    xlrd = xlrd_module()
    data = source.read(int(scan.limits["maxBytes"]) + 1)
    scan.consume(len(data))
    workbook_data = data
    if data.startswith(CFB_MAGIC):
        from xlrd.compdoc import CompDoc, CompDocError
        try:
            compound = CompDoc(data, logfile=io.StringIO())
            stream_names = {entry.name.lower() for entry in compound.dirlist
                            if entry.etype == 2 and entry.parent == 0 and entry.tot_size >= 8}
            if {"encryptedpackage", "encryptioninfo"} <= stream_names:
                raise EncryptedFile("Office 文件以打开密码加密，请先解密为副本。")
            workbook_data = compound.get_named_stream("Workbook")
            if workbook_data is None:
                workbook_data = compound.get_named_stream("Book")
            if workbook_data is None:
                raise UnsupportedFile("此复合文档不包含可检索的 XLS 工作簿。")
        except CompDocError as error:
            raise InvalidFile("复合文档目录或数据流已损坏。") from error
    scan.report["format"] = "XLS"
    inspect_biff(workbook_data, scan)
    workbook = xlrd.open_workbook(file_contents=data, logfile=io.StringIO(), on_demand=True, ragged_rows=True)
    try:
        for sheet_index in range(workbook.nsheets):
            scan.check()
            sheet = workbook.sheet_by_index(sheet_index)
            for row in range(sheet.nrows):
                scan.row()
                values = []
                locations = []
                for column, cell in enumerate(sheet.row(row), 1):
                    if cell.ctype == xlrd.XL_CELL_DATE:
                        value = xlrd.xldate.xldate_as_datetime(cell.value, workbook.datemode).isoformat(sep=" ")
                    elif cell.ctype == xlrd.XL_CELL_BOOLEAN:
                        value = "TRUE" if cell.value else "FALSE"
                    elif cell.ctype == xlrd.XL_CELL_ERROR:
                        value = xlrd.error_text_from_code.get(cell.value, "#ERROR")
                    elif cell.ctype == xlrd.XL_CELL_NUMBER and cell.value.is_integer():
                        value = str(int(cell.value))
                    else:
                        value = str(cell.value)
                    values.append(value)
                    locations.append(sheet.name + "!" + column_name(column) + str(row + 1))
                scan_row(values, locations, scan)
            workbook.unload_sheet(sheet_index)
    finally:
        workbook.release_resources()


def process(request, scan):
    path = Path(request.get("path", ""))
    if not path.is_file():
        raise ValueError("请选择一个可读取的本地文件。")
    suffix = path.suffix.lower()
    if suffix not in (".txt", ".csv", ".tsv", ".xlsx", ".xlsm", ".xls"):
        raise UnsupportedFile("支持 TXT、CSV、TSV、XLSX、XLSM 和 XLS 文件。")
    scan.report["format"] = suffix[1:].upper()
    with path.open("rb") as source:
        size = os.fstat(source.fileno()).st_size
        if size > MAX_FILE_BYTES:
            raise ScanLimit("文件超过 128 MiB 的检查上限，未读取全部内容。")
        signature = source.read(8)
        source.seek(0)
        if suffix in (".txt", ".csv", ".tsv"):
            scan_text(source, suffix, scan)
        elif signature == CFB_MAGIC or suffix == ".xls":
            scan_xls(source, scan)
        else:
            scan_ooxml(source, suffix, scan)
    return scan.finish("complete")


def main():
    output = sys.stdout
    delivered = threading.Event()
    output_lock = threading.Lock()

    def emit(reply):
        with output_lock:
            if delivered.is_set():
                return
            output.write(json.dumps(reply, ensure_ascii=True) + "\n")
            output.flush()
            delivered.set()

    try:
        if len(sys.argv) > 1:
            sys.path.insert(0, sys.argv[1])
        payload = sys.stdin.buffer.readline(128 * 1024 + 1)
        if len(payload) > 128 * 1024:
            raise ValueError("检索请求超过长度限制。")
        request = json.loads(payload)
        if not isinstance(request, dict):
            raise ValueError("检索请求格式无效。")
        scan = Scan(request)
    except (ValueError, TypeError) as error:
        emit({"status": "error", "format": "UNKNOWN", "encoding": None, "worksheetProtected": False,
              "matches": [], "scannedRows": 0, "scannedCells": 0, "truncated": False, "notes": [str(error)]})
        return

    def expire():
        if not delivered.wait(scan.limits["timeoutSeconds"]):
            emit(scan.finish("partial", "已达到检索时间上限，仅显示已检查部分的结果。"))
            os._exit(0)

    threading.Thread(target=expire, daemon=True).start()
    try:
        result = process(request, scan)
    except ScanLimit as error:
        result = scan.finish("partial", str(error))
    except EncryptedFile as error:
        result = scan.finish("encrypted", str(error))
    except UnsupportedFile as error:
        result = scan.finish("unsupported", str(error))
    except UnicodeDecodeError:
        result = scan.finish("error", "文件内容无法按识别的文本编码完整解码。")
    except (InvalidFile, ValueError, TypeError) as error:
        result = scan.finish("error", str(error))
    except csv.Error as error:
        if "field larger than field limit" in str(error):
            result = scan.finish("partial", "CSV/TSV 字段超过长度上限，后续内容尚未检查。")
        else:
            result = scan.finish("error", "CSV/TSV 格式无效。")
    except DefusedXmlException:
        result = scan.finish("unsupported", "XML 包含被禁用的 DTD、实体或外部引用。")
    except (zipfile.BadZipFile, ElementTree.ParseError):
        result = scan.finish("error", "工作簿 ZIP 或 XML 数据已损坏。")
    except OSError:
        result = scan.finish("error", "无法读取所选文件，请检查权限、占用情况及文件完整性。")
    except Exception:
        result = scan.finish("error", "文件格式损坏或包含组件尚不支持的结构。")
    emit(result)


if __name__ == "__main__":
    main()
