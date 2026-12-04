import io
import runpy
import struct
import tempfile
import unittest
import zlib
from pathlib import Path
from uuid import UUID

from dissect.evidence.ewf.c_ewf import c_ewf


worker = runpy.run_path(str(Path(__file__).resolve().parents[1] / "src-tauri/src/disk_image_worker.py"))


def write_ewf_segment(path, number, contents, total):
    with path.open("xb") as segment:
        segment.write(c_ewf.EWFHeader(signature=b"EVF\x09\x0d\x0a\xff\x00", fields_start=1,
                                      segment_number=number).dumps())

        def section(name, data, terminal=False):
            offset = segment.tell()
            span = 76 + len(data)
            header = c_ewf.EWFSectionDescriptor(type=name, next=offset if terminal else offset + span, size=span)
            header.checksum = zlib.adler32(header.dumps()[:-4])
            segment.write(header.dumps())
            segment.write(data)

        if number == 1:
            section(b"header", zlib.compress(b"1\r\nmain\r\n"))
            volume = c_ewf.EWFVolumeSection(chunk_count=total, sector_count=1, sector_size=512,
                                            total_sector_count=total)
            volume.checksum = zlib.adler32(volume.dumps()[:-4])
            section(b"volume", volume.dumps())
        chunk_offset = segment.tell() + 76
        section(b"sectors", zlib.compress(contents))
        table = c_ewf.EWFTableSection(num_entries=1, entries=[0x80000000 | chunk_offset])
        table.checksum = zlib.adler32(table.dumps()[:20])
        payload = table.dumps() + struct.pack("<I", zlib.adler32(table.dumps()[24:]))
        section(b"table", payload)
        section(b"done" if number == total else b"next", b"", terminal=True)


class DiskImageTests(unittest.TestCase):
    def test_segments_with_short_final_chunk(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "evidence[1].E01"
            first = bytes(range(256)) * 2
            last = b"tail data"
            write_ewf_segment(path, 1, first, 2)
            with self.assertRaises(worker["ImageError"]):
                with worker["open_image"](path):
                    pass
            write_ewf_segment(path.with_suffix(".E02"), 2, last, 2)
            with worker["open_image"](path) as (image, size, sector, name):
                self.assertEqual((size, sector, name), (521, 512, "E01"))
                self.assertEqual(image.read(), first + last)
                image.seek(509)
                self.assertEqual(image.read(), first[-3:] + last)

    def test_gpt_counts_last_lba_on_four_k_disk(self):
        sector = 4096
        disk = bytearray(20 * sector)
        disk[510:512] = b"\x55\xaa"
        struct.pack_into("<B3xII", disk, 450, 0xEE, 1, 19)
        disk[sector:sector + 8] = b"EFI PART"
        struct.pack_into("<QII", disk, sector + 72, 2, 4, 128)
        entry = 2 * sector
        disk[entry:entry + 16] = UUID("ebd0a0a2-b9e5-4433-87c0-68b6b72699c7").bytes_le
        struct.pack_into("<QQ", disk, entry + 32, 8, 8)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.dd"
            path.write_bytes(disk)
            result = worker["process"]({"action": "inspect", "path": str(path)})
            part, = result["partitions"]
            self.assertEqual((part["startBytes"], part["sizeBytes"]), (8 * sector, sector))

    def test_fixed_vhd_and_differencing_vhd(self):
        payload = bytes(4096)
        footer = bytearray(512)
        struct.pack_into(">8sIIQ", footer, 0, b"conectix", 2, 0x10000, 2**64 - 1)
        struct.pack_into(">QQ", footer, 40, len(payload), len(payload))
        struct.pack_into(">I", footer, 60, 2)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.vhd"
            path.write_bytes(payload + footer)
            with worker["open_image"](path) as (image, size, _, name):
                self.assertEqual((size, name, image.read()), (len(payload), "VHD", payload))
            struct.pack_into(">I", footer, 60, 4)
            path.write_bytes(payload + footer)
            with self.assertRaises(worker["ImageError"]):
                with worker["open_image"](path):
                    pass

    def test_out_of_bounds_mbr_partition(self):
        disk = bytearray(2048)
        struct.pack_into("<B3xII", disk, 450, 7, 3, 2)
        disk[510:512] = b"\x55\xaa"
        partitions, notes = worker["inspect_volumes"](io.BytesIO(disk), len(disk), 512)
        self.assertFalse(partitions)
        self.assertTrue(any("跳过" in message for message in notes))


if __name__ == "__main__":
    unittest.main()
