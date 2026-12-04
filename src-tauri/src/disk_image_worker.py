import json
import os
import re
import struct
import sys
from contextlib import contextmanager
from pathlib import Path

from dissect.evidence.ewf import EWF
from dissect.fve.bde import BDE, is_bde_volume
from dissect.fve.luks import LUKS, is_luks_volume
from dissect.hypervisor.disk.vhd import VHD, read_footer
from dissect.hypervisor.disk.vhdx import VHDX
from dissect.util.stream import RangeStream
from dissect.volume.disk import Disk
from dissect.volume.exceptions import DiskError


class ImageError(Exception):
    pass


def read_at(stream, offset, length):
    stream.seek(offset)
    return stream.read(length)


class StreamingEWF(EWF):
    def segment(self, idx):
        cached = idx in self._segments
        segment = super().segment(idx)
        if not cached:
            for table in segment.tables:
                table.read_chunk = table.read_chunk.__wrapped__
        return segment


class BlockAlignedVHDX(VHDX):
    def read_sectors(self, sector, count):
        chunks = []
        while count:
            remaining = self._sectors_per_block - sector % self._sectors_per_block
            amount = min(count, remaining)
            chunks.append(super().read_sectors(sector, amount))
            sector += amount
            count -= amount
        return b"".join(chunks)


@contextmanager
def ewf_stream(path):
    segments = []
    for sibling in path.parent.iterdir():
        if sibling.stem.casefold() != path.stem.casefold():
            continue
        if not re.fullmatch(r"\.(?:e[0-9]{2}|[e-z][a-z]{2})", sibling.suffix, re.I):
            continue
        with sibling.open("rb") as segment:
            header = segment.read(13)
        if len(header) != 13 or not header.startswith(b"EVF\x09\x0d\x0a\xff\x00"):
            raise ImageError("E01 分段文件签名无效。")
        segments.append((int.from_bytes(header[9:11], "little"), sibling))
    segments.sort()
    if not segments or any(number != position for position, (number, _) in enumerate(segments, 1)):
        raise ImageError("E01 分段不连续，请将全部分段放在同一目录后选择 E01。")
    ewf = StreamingEWF([sibling for _, sibling in segments])
    try:
        chunks = 0
        for index in range(len(segments)):
            part = ewf.segment(index)
            chunks += part.chunk_count
        if part.sections[-1].type != b"done" or chunks != ewf.volume.chunk_count:
            raise ImageError("E01 分段不完整，或末段与镜像头声明的长度不符。")
        stream = ewf.open()
        stream.align = stream.sector_size
        yield stream
    finally:
        for segment in ewf._segments.values():
            segment.fh.close()


@contextmanager
def open_image(path):
    suffix = path.suffix.lower()
    with path.open("rb") as source:
        size = os.fstat(source.fileno()).st_size
        if not size:
            raise ImageError("镜像文件为空。")
        if suffix == ".e01":
            with ewf_stream(path) as image:
                yield image, image.size, image.sector_size, "E01"
        elif suffix == ".vhd":
            footer = read_footer(source)
            if footer.cookie != b"conectix":
                raise ImageError("无效的 VHD 文件尾。")
            if footer.disk_type not in (2, 3):
                raise ImageError("请选择独立的固定或动态 VHD。差分盘须先合并到副本。")
            if footer.disk_type == 2 and footer.current_size > size - 511:
                raise ImageError("固定 VHD 长度与文件尾声明不符。")
            image = VHD(source)
            yield image, image.size, 512, "VHD"
        elif suffix == ".vhdx":
            from dissect.hypervisor.disk import vhdx
            regions = vhdx.RegionTable(source, 3 * vhdx.ALIGNMENT)
            entry = regions.get(vhdx.METADATA_REGION_GUID)
            metadata = vhdx.MetadataTable(source, entry.file_offset, entry.length)
            if metadata.get(vhdx.FILE_PARAMETERS_GUID).has_parent:
                raise ImageError("此 VHDX 依赖父盘，请先将差分链合并到独立副本。")
            source.seek(0)
            image = BlockAlignedVHDX(source)
            image.align = image.sector_size
            yield image, image.size, image.sector_size, "VHDX"
        elif suffix in (".raw", ".dd", ".img"):
            sector_size = 4096 if read_at(source, 4096, 8) == b"EFI PART" and read_at(source, 512, 8) != b"EFI PART" else 512
            yield source, size, sector_size, "RAW"
        else:
            raise ImageError("请选择 RAW、DD、IMG、E01 首段、VHD 或 VHDX 镜像。")


def encryption(volume, size):
    if size >= 512 and is_bde_volume(volume):
        return "BitLocker"
    if is_luks_volume(volume):
        return "LUKS"
    return None


def inspect_volumes(image, size, sector_size):
    if not size or sector_size not in (512, 1024, 2048, 4096):
        raise ImageError("镜像声明的大小或逻辑扇区大小无效。")
    header = read_at(image, sector_size, 92)
    is_gpt = header[:8] == b"EFI PART"
    if is_gpt:
        table_lba, count, entry_size = struct.unpack_from("<QII", header, 72)
        if (not 1 <= count <= 16384 or entry_size < 128 or table_lba < 2
                or table_lba * sector_size + count * entry_size > size):
            raise ImageError("GPT 分区表大小或位置无效。")
    image.seek(0)
    try:
        disk = Disk(image, sector_size=sector_size)
    except DiskError:
        if is_gpt:
            raise ImageError("GPT 分区表无法读取。")
        disk = None
    notes = []
    partitions = []
    seen = set()
    if disk and disk.partitions:
        notes.append("分区表类型：" + type(disk.scheme).__name__)
        for part in disk.partitions:
            offset = part.offset
            length = part.size
            if hasattr(part.raw, "last_lba"):
                length = (part.raw.last_lba - part.raw.first_lba + 1) * sector_size
            if offset < 0 or length <= 0 or offset + length > size:
                notes.append(f"分区 {part.number} 的范围超出镜像或长度无效，已跳过。")
                continue
            index = part.number
            if index in seen:
                index = max(seen) + 1
            seen.add(index)
            view = RangeStream(image, offset, length)
            description = " · ".join(filter(None, (part.name, part.type_str)))
            partitions.append(dict(index=index, startBytes=offset, sizeBytes=length,
                                   description=description, encryption=encryption(view, length)))
    else:
        notes.append("未识别到可用的分区表，已检查整个镜像的卷头。")
        view = RangeStream(image, 0, size)
        partitions.append(dict(index=0, startBytes=0, sizeBytes=size,
                               description="整卷镜像", encryption=encryption(view, size)))
    return partitions, notes


def export_volume(image, partition, request):
    kind = partition["encryption"]
    credential = request["credential"]
    method = request["credentialType"]
    if not kind or not isinstance(credential, str) or not credential:
        raise ImageError("请选择已识别的加密卷并输入已知凭据。")
    source = RangeStream(image, partition["startBytes"], partition["sizeBytes"])
    volume = BDE(source) if kind == "BitLocker" else LUKS(source)
    try:
        if method == "recovery" and kind == "BitLocker":
            digits = credential.strip()
            if re.fullmatch(r"[0-9]{48}", digits):
                digits = "-".join(digits[index:index + 6] for index in range(0, 48, 6))
            if not re.fullmatch(r"[0-9]{6}(?:-[0-9]{6}){7}", digits):
                raise ImageError("BitLocker 恢复密钥应为 48 位数字，可用连字符分组。")
            volume.unlock_with_recovery_password(digits)
        elif method == "passphrase":
            volume.unlock_with_passphrase(credential)
        else:
            raise ImageError("该卷不支持所选凭据类型。")
    except (ValueError, KeyError) as exc:
        raise ImageError("解锁失败，请核对凭据、保护器类型及卷元数据。") from exc
    decrypted = volume.open()
    size = decrypted.size
    if not isinstance(size, int) or size <= 0 or size > partition["sizeBytes"]:
        raise ImageError("解密流声明的长度无效。")
    with Path(request["output"]).open("r+b") as output:
        if os.fstat(output.fileno()).st_size != 0:
            raise ImageError("导出临时文件必须为空。")
        written = 0
        while written < size:
            amount = min(1024 * 1024, size - written)
            chunk = decrypted.read(amount)
            if len(chunk) != amount:
                raise ImageError("解密流提前结束，请检查镜像是否完整。")
            if output.write(chunk) != amount:
                raise ImageError("导出文件写入不完整。")
            written += amount
        output.flush()
        os.fsync(output.fileno())
    return {"bytesWritten": written}


def process(request):
    path = Path(request["path"])
    with open_image(path) as (image, size, sector_size, image_format):
        partitions, notes = inspect_volumes(image, size, sector_size)
        if request["action"] == "inspect":
            return dict(path=str(path), sizeBytes=size, format=image_format, partitions=partitions, notes=notes)
        if request["action"] == "export":
            for partition in partitions:
                if partition["index"] == request["index"]:
                    return export_volume(image, partition, request)
            raise ImageError("未找到所选卷，请重新分析镜像。")
        raise ImageError("未知的镜像操作。")


if __name__ == "__main__":
    try:
        result = process(json.loads(sys.stdin.buffer.readline()))
    except ImageError as error:
        result = {"error": str(error)}
    except PermissionError:
        result = {"error": "无法访问镜像、分段或导出文件，请检查文件权限及占用情况。"}
    except FileNotFoundError:
        result = {"error": "镜像、所需分段或导出临时文件不存在。"}
    except OSError as error:
        result = {"error": "磁盘空间不足。" if error.errno == 28 else "文件读写失败，或镜像数据不完整。"}
    except Exception:
        result = {"error": "镜像或卷元数据无法解析，可能已损坏，或使用了组件尚不支持的格式。"}
    print(json.dumps(result, ensure_ascii=True))
