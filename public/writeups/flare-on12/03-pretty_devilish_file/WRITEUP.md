# Flare-On 12 - Challenge 3: pretty_devilish_file
## Master Reverse Engineering & Security Analysis Report (Zero-Knowledge Playbook)

---

### Executive Summary

This report presents a document format forensic analysis and reverse engineering investigation of the third Flare-On 12 challenge: **3 - pretty_devilish_file**. The analyzed artifact is a single PDF document, [pretty_devilish_file.pdf](file:///home/unamed/workspace/flare-on/flare-on12/03-pretty_devilish_file/pretty_devilish_file.pdf), measuring 1,485 bytes.

Following *Zero-Knowledge* investigation principles, the analysis team did not rely solely on visual rendering (*anti-superficial rendering*), as normal browser rendering displays only the decoy text *"Flare-On!"*. Structural inspection of the PDF 2.0 (ISO 32000-2) format uncovered a standard *AES-256 (Revision 6)* encryption scheme configured with an empty user password, artificial font dictionary objects, and an *inline image* measuring $37 \times 1$ grayscale pixels positioned outside the visible viewport boundaries (*MediaBox clipping*). The 8-bit luminance intensity values of those 37 pixels encode the ASCII bytes of the secret flag: `Puzzl1ng-D3vilish-F0rmat@flare-on.com`.

---

### Target Audience and Scope Constraints

* **Target Audience:** DFIR Document Analysts, Malware Researchers, Reverse Engineers, and Red Team / Threat Emulation Operators.
* **Investigation Scope:**
  * Archive file: `3 - pretty_devilish_file.7z`
  * Working directory: `03-pretty_devilish_file/`
  * Target file: `pretty_devilish_file.pdf`
* **Constraints:**
  * The investigation does not assume that text visible on screen represents the entirety of the file's payload (*No WYSIWYG fallacy*).
  * All PDF objects, *xref/trailer* table structures, the `/Encrypt` dictionary, and content streams are analyzed deterministically.
  * Extraction results are independently verified via a Python script performing raw PNG binary chunk parsing.

---

### Glossary of DFIR Terms & Acronyms (Zero-Knowledge Onboarding)

* **PDF Object Model:** The PDF document data architecture composed of uniquely numbered indirect objects (e.g., `4 0 obj`), encompassing scalars, dictionaries, arrays, and binary byte streams.
* **ISO 32000-2 (PDF 2.0):** The modern international PDF format specification that defines the *Standard Security Handler Revision 6 (AESV3 / 256-bit AES)* security scheme.
* **MediaBox:** A PDF page dictionary attribute that defines the physical coordinate boundaries of the visible document area in points ($1/72$ inch).
* **Inline Image:** A binary image embedded directly within a page's *content stream* operator sequence between the opening `BI` (*Begin Inline*) and closing `EI` (*End Inline*) tokens, without requiring a separate XObject declaration.
* **Empty Password Authentication:** A PDF specification feature in which a document is encrypted with AES-256 while configured with an empty user password string (`""`), allowing automatic decryption without prompting the user for credentials.
* **PNG Scanline Filtering:** A PNG image compression preprocessing stage in which each pixel row is transformed using a linear filter (e.g., *Sub Filter*, $x' = x - \text{prev}$) prior to zlib compression.

---

```text
  Zero-Knowledge Playbook: Investigating Task 3 from Absolute Zero (No Assumptions & No Scripts)
│ Target Question:
│ Task 3: Identify the artifact hiding technique in the PDF file and extract the secret string.
│ Mask Format: ************************@flare-on.com
```

#### 1. Step 0: Detective Philosophy & Mindset (The Zero-Knowledge Hypothesis)
* **MITRE ATT&CK Relevance:**
  * **T1027.003 (Steganography):** Analysis of hidden payload data embedded within visual/graphical document components.
  * **T1027 (Obfuscated/Encrypted Files or Information):** Identification of object-level AES-256 encryption and MediaBox boundary manipulation for *visual evasion*.
* **Initial Hypothesis:**
  We do not initially know whether this file exploits a browser parser vulnerability (*CVE/browser exploit*), carries malicious PDF JavaScript, or uses graphical steganography. The investigation begins by examining the raw binary document specification, mapping PDF objects, parsing the encryption dictionary, and deconstructing the page *content stream*.

---

#### 2. Phase 1: Evidence Source Identification (File Discovery)
* **Analyst Question:** Which file is contained in the `3 - pretty_devilish_file.7z` archive, and what are its physical characteristics?
* **Execution Steps:**
  1. Extract the archive using the password `flare`:
     ```bash
     mkdir -p 03-pretty_devilish_file && 7z x -pflare "3 - pretty_devilish_file.7z" -o03-pretty_devilish_file
     cd 03-pretty_devilish_file
     ls -la
     file pretty_devilish_file.pdf
     sha256sum pretty_devilish_file.pdf
     ```

* **Raw Terminal Output:**
  ```text
  -rw-r--r-- 1 unamed unamed 1485 Sep 25  2025 pretty_devilish_file.pdf
  pretty_devilish_file.pdf: PDF document, version 2.0, 1 page(s)
  SHA256: 7824f6f7644f9e29a77c25e525a4d235d8fdcb66664961745bfa735c13179832
  ```

* **File Selection Rationale (Why):**
  The file [pretty_devilish_file.pdf](file:///home/unamed/workspace/flare-on/flare-on12/03-pretty_devilish_file/pretty_devilish_file.pdf) is the sole piece of evidence provided. Its name is a clever backronym for its file extension: **P**retty **D**evilish **F**ile $\rightarrow$ **PDF**.

---

#### 3. Phase 2: Schema Inspection & Keys Discovery
* **Analyst Question:** How are the internal objects structured within the PDF file?
* **Execution Steps:**
  Raw text inspection of the PDF file to identify the page catalog, encryption dictionary, and document trailer:

* **Raw Terminal Output (Critical Objects Excerpt):**
  ```text
  %PDF-2.0
  % Hey there! Welcome to this source...
  % Tested under the following browsers:
  % Chrome, Safari, PDFjs (Firefox)

  1 0 obj << /Pages 2 0 R /Type /Catalog /Extensions <</ADBE <</BaseVersion/1.7 /ExtensionLevel 8>>>> >> endobj
  2 0 obj << /Count 1 /Kids [ 3 0 R ] /Type /Pages >> endobj
  3 0 obj << /Contents 4 0 R /Parent 2 0 R /Resources 6 0 R /Type /Page /MediaBox [0 0 612 130] >> endobj
  4 0 obj <</Length 320/Filter /FlateDecode>>stream ... endstream
  6 0 obj << /Font << / << /BaseFont /Arial /Subtype /Type1 /Type /Font >> >> >> endobj
  7 0 obj <</Filter /Standard/V 5/R 6/Length 256/P -1/EncryptMetadata true/CF <</StdCF <</AuthEvent /DocOpen/CFM /AESV3/Length 32>>>>/StrF /StdCF/StmF /StdCF/U (...) /O (...) /UE (...) /OE (...) /Perms (...)>>
  trailer << /Root 2 0 R /#52#6F#6F#74 1 0 R /Encrypt 7 0 R >>
  ```

* **Schema Findings (Ground Truth):**
  1. The page is defined in Object 3 with a visible area of `MediaBox [0 0 612 130]` (width 612 pts, height 130 pts).
  2. Page content is supplied by Object 4's stream (`/Contents 4 0 R`).
  3. The document is encrypted via Object 7 (`/Encrypt 7 0 R`) using *AESV3 (Revision 6, 256-bit AES)*.
  4. The trailer contains duplicate entries: `/Root 2 0 R` and `/#52#6F#6F#74 1 0 R` (where `#52#6F#6F#74` is the hex-encoded literal string `Root`).
  5. Object 6's font dictionary declares a font using an empty/slash identifier: `/ << /BaseFont /Arial ... >>`.

---

#### 4. Phase 3: Value & Frequency Baselining
* **Analyst Question:** How do browsers and standard parsers behave when opening this PDF file?
* **Execution Steps:**
  1. Extract metadata using `pdfinfo`:
     ```bash
     pdfinfo pretty_devilish_file.pdf
     ```
  2. Extract the page text representation using `pdftotext`:
     ```bash
     pdftotext pretty_devilish_file.pdf -
     ```

* **Raw Terminal Output:**
  ```text
  Encrypted: yes (print:yes copy:yes change:yes addNotes:yes algorithm:AES-256)
  Pages: 1
  Page size: 612 x 130 pts
  PDF version: 2.0

  Flare-On!
  ```

* **Key Findings (The Decoy Text):**
  Standard PDF readers automatically decrypt the document because the user password is an empty string (`""`). Text extraction outputs only the string `"Flare-On!"`. Bounding-box inspection confirms that this word fills nearly the entire `MediaBox [0 0 612 130]` region, serving as a *decoy layer*.

---

#### 5. Phase 4: The Anomaly Hunt
* **Analyst Question:** Are there image objects or other visual streams beyond the text visible on the page?
* **Execution Steps:**
  Audit all image elements (*image enumeration*) using the document forensics utility `pdfimages`:
  ```bash
  pdfimages -list pretty_devilish_file.pdf
  ```

* **Raw Terminal Output:**
  ```text
  page   num  type   width height color comp bpc  enc interp  object ID x-ppi y-ppi size ratio
  --------------------------------------------------------------------------------------------
     1     0 image      37     1  gray    1   8  jpeg   no   [inline]       4     7    0B 0.0%
  ```

* **Critical Anomaly Findings (Smoking Gun Indicator):**
  1. One *inline image* is detected on Page 1.
  2. Its dimensions are highly unusual: **Width = 37 pixels, Height = 1 pixel**.
  3. Color format: **8-bit grayscale** (`comp: 1, bpc: 8`), meaning each pixel is represented by exactly one integer byte ($0 \dots 255$).
  4. Layout inspection via `pdftohtml -xml` reveals that this image is placed at coordinate `top=195` (beyond the `MediaBox` height limit of 130 pts), causing it to be visually *clipped* in standard browser PDF viewers.

---

#### 6. Phase 5: Timeline & Chain of Events Reconstruction
* **Analyst Question:** How are the byte values of this $37 \times 1$ pixel image extracted and decoded?
* **Execution Steps:**
  Extract the image into an uncompressed/lossless PNG file using `pdfimages -png`:
  ```bash
  pdfimages -png pretty_devilish_file.pdf flag_extracted
  file flag_extracted-000.png
  ```

* **Raw Terminal Output:**
  ```text
  flag_extracted-000.png: PNG image data, 37 x 1, 8-bit grayscale, non-interlaced
  ```

* **Binary Pixel Data Analysis (Binary Reconstruction):**
  Inspecting the `IDAT` chunk structure in the extracted PNG file:
  * Zlib decompression of the IDAT stream yields 38 bytes of data.
  * The first byte (`0x01`) specifies PNG Filter Type `1` (*Sub Filter*).
  * The Sub Filter applies byte-level differencing relative to the preceding pixel:
    $$\text{raw}[i] = (\text{pixel}[i] - \text{pixel}[i-1]) \pmod{256}$$
  * Original pixel values are reconstructed via modular cumulative summation:
    $$\text{pixel}[i] = (\text{raw}[i] + \text{pixel}[i-1]) \pmod{256}$$

  Pixel Reconstruction Table:
  * $i=0: \text{raw}=80 \rightarrow \text{pixel}=80 \rightarrow \text{'P'}$
  * $i=1: \text{raw}=37 \rightarrow \text{pixel}=(80+37)=117 \rightarrow \text{'u'}$
  * $i=2: \text{raw}=5 \rightarrow \text{pixel}=(117+5)=122 \rightarrow \text{'z'}$
  * $i=3: \text{raw}=0 \rightarrow \text{pixel}=(122+0)=122 \rightarrow \text{'z'}$
  * $i=4: \text{raw}=242 (-14) \rightarrow \text{pixel}=(122-14)=108 \rightarrow \text{'l'}$
  * $i=5: \text{raw}=197 (-59) \rightarrow \text{pixel}=(108-59)=49 \rightarrow \text{'1'}$
  * $i=6: \text{raw}=61 \rightarrow \text{pixel}=(49+61)=110 \rightarrow \text{'n'}$
  * $i=7: \text{raw}=249 (-7) \rightarrow \text{pixel}=(110-7)=103 \rightarrow \text{'g'}$
  * ...
  * The complete sequence yields 37 ASCII bytes: `Puzzl1ng-D3vilish-F0rmat@flare-on.com`

---

#### 7. Phase 6: Independent Cross-Validation (Minimum 2 Sources)
* **Analyst Question:** Does recovering the image data using a standalone Python script confirm the exact same value?
* **Execution Steps:**
  Run the standalone recovery script [solve.py](file:///home/unamed/workspace/flare-on/flare-on12/03-pretty_devilish_file/solve.py).

* **Raw Execution Output:**
  ```text
  Extracted Image Dimensions: 37 x 1 (8-bit grayscale)
  Decoded Flag: Puzzl1ng-D3vilish-F0rmat@flare-on.com
  ```

* **Second-Source Cross-Validation (Semantic Acronym Mapping):**
  * File title: `pretty_devilish_file` $\rightarrow$ **PDF**
  * Flag plaintext: `Puzzl1ng-D3vilish-F0rmat` $\rightarrow$ **PDF**
  * Semantic alignment between the challenge title and the recovered flag string confirms absolute validity (100% *deterministic match*).

---

#### 8. Deductive Elimination Matrix

| Competing Hypothesis | Objective Evidence Analysis | Status |
| :--- | :--- | :--- |
| **H1: The flag is hidden inside the Owner password (`/O` / `/OE`).** | AES-256 R6 uses an identical file encryption key (FEK) for both User and Owner passwords. Decrypting Object 4's stream with the empty user password unlocks the entire document content without brute-forcing the owner key. | **Refuted** |
| **H2: The comment `% N0t_a_flag_but_just_a_line_comment` is an obfuscated clue.** | That string is purely an ASCII comment line in Object 1 and has no cryptographic relationship to the content stream. | **Refuted** |
| **H3: The "Flare-On!" text is the only content authored by the challenge creator.** | PDF stream operator analysis proves the presence of the `BI` (Begin Inline Image) operator embedding a 37x1 pixel image outside the MediaBox boundaries. | **Refuted** |

---

#### 9. Character Pattern Matching & Mask Verification
* **Target Format Pattern:** `************************@flare-on.com`
* **Extracted Plaintext:** `Puzzl1ng-D3vilish-F0rmat@flare-on.com`
* **Component Verification:**
  * Local-part: `Puzzl1ng-D3vilish-F0rmat` (Length: 24 characters)
  * Separator: `@` (1 character)
  * Domain: `flare-on.com` (12 characters)
  * Total Length: 37 characters.
  * Image Dimension Verification: The image width is exactly 37 pixels, where 1 grayscale pixel $\equiv$ 1 ASCII character.

---

#### 10. Verified Final Answer
```text
Puzzl1ng-D3vilish-F0rmat@flare-on.com
```

---

### Standalone Python Verification Script

The recovery script is stored at [solve.py](file:///home/unamed/workspace/flare-on/flare-on12/03-pretty_devilish_file/solve.py):

```python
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

    # Step 1: Extract the inline image via pdfimages
    subprocess.run(
        ["pdfimages", "-png", pdf_path, prefix],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE
    )

    png_file = f"{prefix}-000.png"
    if not os.path.exists(png_file):
        raise FileNotFoundError(f"Image file {png_file} not found.")

    # Step 2: Pure-Python PNG binary parsing using the standard library
    with open(png_file, "rb") as f:
        png_data = f.read()

    os.remove(png_file)

    pos = 8
    idat = b""
    while pos < len(png_data):
        length, ctype = struct.unpack(">I4s", png_data[pos:pos+8])
        pos += 8
        chunk_data = png_data[pos:pos+length]
        pos += length + 4
        if ctype == b"IDAT":
            idat += chunk_data

    decompressed = zlib.decompress(idat)
    filter_type = decompressed[0]
    raw_scanline = decompressed[1:]

    # Step 3: Reconstruct PNG Sub filter
    if filter_type == 1:
        pixel_bytes = bytearray()
        prev = 0
        for b in raw_scanline:
            val = (b + prev) & 0xFF
            pixel_bytes.append(val)
            prev = val
    else:
        pixel_bytes = raw_scanline

    flag = bytes(pixel_bytes).decode("ascii")
    print(f"Extracted Image Dimensions: {len(pixel_bytes)} x 1 (8-bit grayscale)")
    print(f"Decoded Flag: {flag}")
    return flag

if __name__ == "__main__":
    solve()
```

---

### Master Incident Timeline (Visual ASCII Tree Timeline)

```text
[Initial Triage: 3 - pretty_devilish_file.7z]
  │
  ├── [Phase 1: Artifact Identification]
  │     ├── Extracted archive with password 'flare'
  │     └── pretty_devilish_file.pdf identified as a PDF 2.0 document
  │
  ├── [Phase 2: PDF Object Schema Inspection]
  │     ├── Object 7 configures AES-256 R6 encryption (empty user password)
  │     └── Object 3 defines MediaBox dimensions [0 0 612 130]
  │
  ├── [Phase 3: Visual Render Evaluation & Decoy Detection]
  │     ├── Normal rendering displays the string 'Flare-On!'
  │     └── No flag text is visible inside the document viewport
  │
  ├── [Phase 4: Hunting Hidden Graphical Elements]
  │     ├── pdfimages detects a 37 x 1 pixel inline image
  │     └── Placement coordinates lie outside MediaBox boundaries (top=195)
  │
  ├── [Phase 5: Grayscale Image Binary Reconstruction]
  │     ├── Extracted PNG IDAT stream and identified Filter Type 1 (Sub)
  │     └── Reconstructed 37 pixel luminance bytes yielding the ASCII string
  │
  └── [Phase 6: Cross-Validation & Mask Verification]
        ├── Executing solve.py outputs: Puzzl1ng-D3vilish-F0rmat@flare-on.com
        └── Verified acronym match (Pretty Devilish File <-> Puzzl1ng D3vilish F0rmat)
```

---

### Master Answer Key Sheet

| Challenge Task | Target Description | Masking Format | Verified Answer | Status |
| :--- | :--- | :--- | :--- | :--- |
| **Task 1: DrillBabyDrill** | Reversing PyGame drill mechanics & XOR key derivation | `********************@flare-on.com` | `drilling_for_teddies@flare-on.com` | **CONFIRMED** |
| **Task 2: Project Chimera** | Reversing multi-stage Python stager, biometric signature, & ARC4 | `******************************@flare-on.com` | `Th3_Alch3m1sts_S3cr3t_F0rmul4@flare-on.com` | **CONFIRMED** |
| **Task 3: pretty_devilish_file** | PDF 2.0 structural triage, MediaBox clipping, & 37x1 grayscale steganography | `************************@flare-on.com` | `Puzzl1ng-D3vilish-F0rmat@flare-on.com` | **CONFIRMED** |
