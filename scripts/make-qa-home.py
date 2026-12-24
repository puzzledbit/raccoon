#!/usr/bin/env python3
"""Create a new, disposable general-user home for native desktop acceptance."""
import argparse
import os
from pathlib import Path
import struct
import time
import zlib


def pdf():
    objects = [b"<< /Type /Catalog /Pages 2 0 R >>", b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
               b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 600 800] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
               b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"]
    content = b"BT /F1 24 Tf 70 700 Td (Raccoon generated preview fixture) Tj ET\n" + b" " * (2 * 1024 * 1024)
    objects.append(b"<< /Length " + str(len(content)).encode() + b" >>\nstream\n" + content + b"\nendstream")
    data = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for index, obj in enumerate(objects, 1):
        offsets.append(len(data))
        data.extend(f"{index} 0 obj\n".encode() + obj + b"\nendobj\n")
    start = len(data)
    data.extend(f"xref\n0 {len(offsets)}\n0000000000 65535 f \n".encode())
    for offset in offsets[1:]:
        data.extend(f"{offset:010d} 00000 n \n".encode())
    data.extend(f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{start}\n%%EOF\n".encode())
    return data


def png():
    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    # Uncompressed generated pixels keep the fixture above the discovery threshold.
    pixels = b"".join(b"\0" + bytes((40 + y % 100, 100, 200)) * 800 for y in range(600))
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 800, 600, 8, 2, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(pixels, 0)) + chunk(b"IEND", b"")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    root = args.directory.resolve()
    root.mkdir(parents=True, exist_ok=False)
    (root / ".raccoon-qa-home").write_text("Generated fixtures only; safe to discard this entire folder.\n")
    for folder in ("Downloads", "Desktop", "Documents", "Pictures", "Movies", "Music", "ArchiveDrive", ".config/raccoon"):
        (root / folder).mkdir(parents=True)
    (root / ".config/raccoon/config.toml").write_text('[ai]\nbackend = "none"\n')
    document = pdf()
    for name in ("Downloads/Trip itinerary.pdf", "Downloads/Trip itinerary copy.pdf", "Documents/Household guide.pdf"):
        (root / name).write_bytes(document)
    (root / "Desktop/Screenshot 2026-12-01 at 10.00.00.png").write_bytes(png())
    for name in ("Downloads/Old installer.dmg", "Downloads/Backup.zip", "Downloads/Screen Recording 2026-12-01.mov"):
        (root / name).write_bytes(b"Generated discovery fixture; not a playable or installable file.\n" * 40000)
    old = time.time() - 60 * 86400
    for file in root.rglob("*"):
        if file.is_file() and not file.name.startswith("."):
            os.utime(file, (old, old))
    print(root)


if __name__ == "__main__":
    main()
