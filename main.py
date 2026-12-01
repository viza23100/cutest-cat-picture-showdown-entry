"""Write 'A Tiny Yawn in a Tiny Box' to the output directory and validate it:
a whole PNG/JPEG, at most 1 MiB, exactly 1024x1024 pixels.
"""

import os
from pathlib import Path
import shutil
import struct
import zlib


MAX_BYTES = 1_048_576
PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
JPEG_SOF = {0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7,
            0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF}


def _png_dimensions(data):
    offset = len(PNG_MAGIC)
    dimensions = None
    image_data = bytearray()
    while offset < len(data):
        if offset + 12 > len(data):
            raise ValueError("PNG is truncated: incomplete chunk")
        length = struct.unpack_from(">I", data, offset)[0]
        kind = data[offset + 4:offset + 8]
        end = offset + 12 + length
        if end > len(data):
            raise ValueError("PNG is truncated: incomplete chunk payload")
        payload = data[offset + 8:end - 4]
        expected_crc = struct.unpack_from(">I", data, end - 4)[0]
        if zlib.crc32(kind + payload) != expected_crc:
            raise ValueError("PNG has an invalid chunk checksum")
        if dimensions is None:
            if kind != b"IHDR" or length != 13:
                raise ValueError("PNG must begin with a complete IHDR chunk")
            dimensions = struct.unpack_from(">II", payload)
        elif kind == b"IHDR":
            raise ValueError("PNG has duplicate IHDR chunks")
        if kind == b"IDAT":
            image_data.extend(payload)
        if kind == b"IEND":
            if length or end != len(data) or not image_data:
                raise ValueError("PNG has an invalid ending or missing image data")
            # Bound expansion even for a malicious compressed stream.
            stream = zlib.decompressobj()
            try:
                stream.decompress(image_data, 16 * MAX_BYTES)
            except zlib.error as exc:
                raise ValueError("PNG has invalid compressed image data") from exc
            if not stream.eof or stream.unused_data or stream.unconsumed_tail:
                raise ValueError("PNG image data is incomplete or invalid")
            return dimensions
        offset = end
    raise ValueError("PNG is truncated: missing IEND chunk")


def _jpeg_dimensions(data):
    offset = 2
    dimensions = None
    saw_scan = False
    in_scan = False
    while offset < len(data):
        if in_scan:
            marker_start = data.find(b"\xff", offset)
            if marker_start < 0:
                break
            offset = marker_start
        if data[offset] != 0xFF:
            raise ValueError("JPEG has invalid marker framing")
        while offset < len(data) and data[offset] == 0xFF:
            offset += 1
        if offset >= len(data):
            break
        marker = data[offset]
        offset += 1
        if in_scan and (marker == 0 or 0xD0 <= marker <= 0xD7):
            continue
        in_scan = False
        if marker == 0xD9:
            if offset != len(data) or dimensions is None or not saw_scan:
                raise ValueError("JPEG has an invalid ending or missing image data")
            return dimensions
        if marker in {0, 0xD8} or 0xD0 <= marker <= 0xD7:
            raise ValueError("JPEG contains an unexpected marker")
        if marker == 0x01:
            continue
        if offset + 2 > len(data):
            break
        length = struct.unpack_from(">H", data, offset)[0]
        if length < 2 or offset + length > len(data):
            raise ValueError("JPEG is truncated: incomplete marker segment")
        if marker in JPEG_SOF:
            if length < 8:
                raise ValueError("JPEG has an incomplete SOF dimensions segment")
            height, width = struct.unpack_from(">HH", data, offset + 3)
            if dimensions is not None and dimensions != (width, height):
                raise ValueError("JPEG contains conflicting dimensions")
            dimensions = (width, height)
        if marker == 0xDA:
            if dimensions is None or length < 6:
                raise ValueError("JPEG has an invalid scan header")
            saw_scan = True
            in_scan = True
        offset += length
    raise ValueError("JPEG is truncated: missing EOI marker")


def validate(path):
    """Check a complete PNG/JPEG output's signature, size, and dimensions."""
    path = Path(path)
    if not path.is_file():
        raise ValueError(f"Output file does not exist or is not a regular file: {path}")
    if path.stat().st_size > MAX_BYTES:
        raise ValueError(f"Output exceeds the {MAX_BYTES}-byte size limit: {path}")
    data = path.read_bytes()
    if len(data) > MAX_BYTES:
        raise ValueError(f"Output exceeds the {MAX_BYTES}-byte size limit: {path}")
    if data.startswith(PNG_MAGIC):
        dimensions = _png_dimensions(data)
    elif data.startswith(b"\xff\xd8\xff"):
        dimensions = _jpeg_dimensions(data)
    else:
        raise ValueError("Output must be a PNG or JPEG (invalid magic bytes)")
    if dimensions != (1024, 1024):
        raise ValueError(f"Output must be exactly 1024x1024 pixels; got {dimensions[0]}x{dimensions[1]}")
    return True


def main():
    source = Path(__file__).resolve().parent / "entry.png"
    output_dir = Path(os.environ.get("MAKEFUN_OUTPUT_DIR", "/output"))
    output_dir.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, output_dir / "entry.png")
    validate(output_dir / "entry.png")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
