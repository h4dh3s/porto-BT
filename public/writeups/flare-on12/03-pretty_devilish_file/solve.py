#!/usr/bin/env python3
"""
Flare-On 12 - Challenge 3: pretty_devilish_file (PDF)
Standalone Solution & Key Verification Script (Zero-Knowledge)
"""

import subprocess
import os
import zlib
import struct

def solve():
    pdf_path = "pretty_devilish_file.pdf"
    prefix = "flag_img"

    # Step 1: Extract inline embedded images from the PDF using pdfimages
    subprocess.run(
        ["pdfimages", "-png", pdf_path, prefix],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE
    )

    png_file = f"{prefix}-000.png"
    if not os.path.exists(png_file):
        raise FileNotFoundError(f"Expected extracted image {png_file} not found")

    # Step 2: Parse PNG pixel bytes using pure standard library
    with open(png_file, "rb") as f:
        png_data = f.read()

    # Clean up temporary PNG artifact
    os.remove(png_file)

    assert png_data.startswith(b"\x89PNG\r\n\x1a\n"), "Invalid PNG header"
    pos = 8
    idat = b""
    while pos < len(png_data):
        length, ctype = struct.unpack(">I4s", png_data[pos:pos+8])
        pos += 8
        chunk_data = png_data[pos:pos+length]
        pos += length + 4 # skip CRC
        if ctype == b"IDAT":
            idat += chunk_data

    decompressed = zlib.decompress(idat)
    filter_type = decompressed[0]
    raw_scanline = decompressed[1:]

    # Apply PNG scanline reconstruction filter
    if filter_type == 0:
        pixel_bytes = raw_scanline
    elif filter_type == 1: # Sub filter
        pixel_bytes = bytearray()
        prev = 0
        for b in raw_scanline:
            val = (b + prev) & 0xFF
            pixel_bytes.append(val)
            prev = val
    else:
        raise ValueError(f"Unsupported PNG filter type: {filter_type}")

    flag = bytes(pixel_bytes).decode("ascii")
    print(f"Extracted Image Dimensions: {len(pixel_bytes)} x 1 (8-bit grayscale)")
    print(f"Decoded Flag: {flag}")
    return flag

if __name__ == "__main__":
    solve()
