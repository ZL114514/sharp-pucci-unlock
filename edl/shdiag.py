#!/usr/bin/env python3
"""Patch or inspect a Sharp 803SH (SG803SH) shdiag dump.

The ABL authenticated area stores each 4 KiB block AES-128-CBC encrypted and
authenticates it with a SHA-1 over the stored ciphertext.  The AES key is itself
wrapped in the same partition, so an offline dump can be patched and re-signed
without any device secret.

EDL marker: area 3, offset 0x60
  enable  -> "NBSOFTUPDATEENABLED" (next reboot enters EDL)
  disable -> 19 bytes of 0xff       (stock; next reboot boots Android)

Usage:
  ./shdiag.py enable  shdiag.bin [-o out.bin] [--emit DIR]
  ./shdiag.py disable shdiag.bin [-o out.bin] [--emit DIR]
  ./shdiag.py verify  shdiag.bin
  ./shdiag.py read    shdiag.bin --area 3 --offset 0x60 --length 0x13 [--string]
  ./shdiag.py key     shdiag.bin

`on` and `off` are accepted as aliases for `enable` and `disable`.
Without `-o`, the input image is patched in place.

Requires pycryptodome (`python3 -m pip install pycryptodome`).
"""

from __future__ import annotations

import hashlib
import os
import struct
import sys

try:
    from Crypto.Cipher import AES
except ImportError as exc:  # pragma: no cover
    AES = None
    _AES_IMPORT_ERROR = exc

BLOCK = 4096
AREA_STRIDE_BLOCKS = 32
DATA_BLOCKS = 15
TABLE_ENTRIES = 32
ENTRY = 20
TABLE_BYTES = TABLE_ENTRIES * ENTRY
IMAGE_SIZE = 2 * 1024 * 1024

KEY_BLOB_BLOCK = 0xC1
WRAP_KEY_BLOCK = 0xE0
SHIDIAG_LUN0_SECTOR = 6

MARKER = b"NBSOFTUPDATEENABLED"
MARKER_AREA = 3
MARKER_OFFSET = 0x60
MARKER_DISABLED = b"\xff" * len(MARKER)
AUTH_AREAS = (2, 3, 4, 5)

_WRAP_CANDIDATES = (
    (0x008, 0x03C, 0x049, 0x084, 0x09E, 0x17E, 0x20F, 0x2D3,
     0x34A, 0x358, 0x498, 0x61E, 0x734, 0x7A3, 0x85A, 0x965),
    (0xA03, 0xAE3, 0xAFD, 0xB12, 0xB45, 0xB98, 0xBCF, 0xBE3,
     0xC61, 0xC90, 0xCDC, 0xD85, 0xD9A, 0xE6A, 0xEC1, 0xF45),
    (0x1072, 0x1090, 0x12A3, 0x134F, 0x135A, 0x14AB, 0x16AA, 0x1754,
     0x18B3, 0x19E0, 0x1A34, 0x1B67, 0x1CCA, 0x1D1C, 0x1E16, 0x1FD3),
)


class ShdiagError(Exception):
    pass


def area_base_block(area: int) -> int:
    return area * AREA_STRIDE_BLOCKS


def data_block(area: int, offset: int) -> int:
    return area_base_block(area) + (offset >> 12) + 16


def table_index(area: int, offset: int) -> int:
    return (area_base_block(area) + (offset >> 12)) & (TABLE_ENTRIES - 1)


def table_blocks(area: int) -> tuple[int, int]:
    base = area_base_block(area)
    return base + 15, base + 31


def check_span(area: int, offset: int, length: int) -> None:
    if not 0 <= area <= 15:
        raise ShdiagError(f"area out of range: {area}")
    if offset < 0 or length < 0:
        raise ShdiagError("negative offset or length")
    if offset + length > DATA_BLOCKS * BLOCK:
        raise ShdiagError(
            f"area {area}: 0x{offset:x}+0x{length:x} exceeds data area size"
        )


def _iv(block: int) -> bytes:
    return struct.pack("<I", block) * 4


def _unwrap_key(image: bytes) -> bytes:
    buf = image[WRAP_KEY_BLOCK * BLOCK:(WRAP_KEY_BLOCK + 2) * BLOCK]
    if len(buf) < 2 * BLOCK:
        raise ShdiagError("image is too small for the 0xE0 key wrapper")
    a, b, c = (bytes(buf[o] for o in offs) for offs in _WRAP_CANDIDATES)

    def unset(value: bytes) -> bool:
        return value == b"\x00" * 16 or value == b"\xff" * 16

    if not unset(a) and not unset(b) and a == b:
        return a
    if not unset(a) and not unset(c) and a == c:
        return a
    if not unset(b) and not unset(c) and b == c:
        return b
    raise ShdiagError("no valid key-wrapper key at 0xE0")


def device_key(image: bytes) -> bytes:
    rec = image[KEY_BLOB_BLOCK * BLOCK:KEY_BLOB_BLOCK * BLOCK + 0x80]
    if len(rec) < 0x80:
        raise ShdiagError("image is too small for the 0xC1 key record")
    blob = rec[:16]
    digest = hashlib.sha1(blob).digest()
    if digest not in (rec[0x20:0x34], rec[0x60:0x74]):
        raise ShdiagError("0xC1 key record SHA-1 mismatch (not a shdiag dump?)")
    wrap = _unwrap_key(image)
    return AES.new(wrap, AES.MODE_CBC, _iv(KEY_BLOB_BLOCK)).decrypt(blob)


def decrypt_block(image: bytes, key: bytes, block: int) -> bytes:
    return AES.new(key, AES.MODE_CBC, _iv(block)).decrypt(
        image[block * BLOCK:(block + 1) * BLOCK]
    )


def encrypt_block(plain: bytes, key: bytes, block: int) -> bytes:
    if len(plain) != BLOCK:
        raise ShdiagError("block must be 4096 bytes")
    return AES.new(key, AES.MODE_CBC, _iv(block)).encrypt(plain)


def read_area(image: bytes, key: bytes, area: int, offset: int, length: int) -> bytes:
    check_span(area, offset, length)
    out = bytearray()
    pos = offset
    left = length
    while left:
        blk = data_block(area, pos)
        plain = decrypt_block(image, key, blk)
        inner = pos & (BLOCK - 1)
        take = min(left, BLOCK - inner)
        out += plain[inner:inner + take]
        pos += take
        left -= take
    return bytes(out)


def write_area(image: bytes, key: bytes, area: int, offset: int,
               data: bytes) -> tuple[bytes, list[int]]:
    check_span(area, offset, len(data))
    img = bytearray(image)
    updates: dict[int, bytes] = {}
    touched: list[int] = []

    pos = offset
    left = len(data)
    while left:
        blk = data_block(area, pos)
        plain = bytearray(decrypt_block(bytes(img), key, blk))
        inner = pos & (BLOCK - 1)
        take = min(left, BLOCK - inner)
        plain[inner:inner + take] = data[pos - offset:pos - offset + take]
        cipher = encrypt_block(bytes(plain), key, blk)
        img[blk * BLOCK:(blk + 1) * BLOCK] = cipher
        touched.append(blk)
        updates[table_index(area, pos)] = hashlib.sha1(cipher).digest()
        pos += take
        left -= take

    tbl_b, tbl_a = table_blocks(area)
    for tbl in (tbl_b, tbl_a):
        start = tbl * BLOCK
        for idx, digest in updates.items():
            off = start + idx * ENTRY
            img[off:off + ENTRY] = digest
        touched.append(tbl)

    return bytes(img), sorted(set(touched))


def verify_area(image: bytes, key: bytes, area: int,
                verbose: bool = False) -> tuple[int, int]:
    del key  # verification uses the stored ciphertext table only
    tbl_b, tbl_a = table_blocks(area)
    table = image[tbl_a * BLOCK:tbl_a * BLOCK + TABLE_BYTES]
    table_b = image[tbl_b * BLOCK:tbl_b * BLOCK + TABLE_BYTES]
    if table != table_b and verbose:
        print(f"area {area}: table copies differ", file=sys.stderr)

    ok = 0
    bad = 0
    for idx in range(TABLE_ENTRIES):
        digest = table[idx * ENTRY:(idx + 1) * ENTRY]
        if digest in (b"\x00" * ENTRY, b"\xff" * ENTRY):
            continue
        blk = area_base_block(area) + idx + 16
        actual = hashlib.sha1(
            image[blk * BLOCK:(blk + 1) * BLOCK]
        ).digest()
        if actual == digest:
            ok += 1
            if verbose:
                print(f"area {area} entry {idx:2d} block {blk:3d} OK")
        else:
            bad += 1
            print(
                f"area {area} entry {idx:2d} block {blk:3d} BAD "
                f"(stored {digest.hex()} computed {actual.hex()})",
                file=sys.stderr,
            )
    return ok, bad


def load_image(path: str) -> bytes:
    try:
        with open(path, "rb") as fh:
            image = fh.read()
    except OSError as exc:
        raise ShdiagError(f"cannot read {path}: {exc}") from exc
    if len(image) < IMAGE_SIZE:
        raise ShdiagError(
            f"{path}: expected at least {IMAGE_SIZE} bytes, got {len(image)}"
        )
    return image


def write_image(path: str, image: bytes) -> None:
    try:
        with open(path, "wb") as fh:
            fh.write(image)
    except OSError as exc:
        raise ShdiagError(f"cannot write {path}: {exc}") from exc


def emit_blocks(image: bytes, blocks: list[int], outdir: str) -> None:
    os.makedirs(outdir, exist_ok=True)
    for blk in blocks:
        path = os.path.join(outdir, f"blk{blk}.bin")
        with open(path, "wb") as fh:
            fh.write(image[blk * BLOCK:(blk + 1) * BLOCK])
        sector = blk + SHIDIAG_LUN0_SECTOR
        print(f"  block {blk:3d} -> {path}  (LUN0 sector {sector})")


def parse_options(args: list[str]) -> tuple[str | None, str | None, list[str]]:
    output = None
    emit = None
    rest: list[str] = []
    i = 0
    while i < len(args):
        arg = args[i]
        if arg in ("-o", "--output") and i + 1 < len(args):
            output = args[i + 1]
            i += 2
        elif arg == "--emit" and i + 1 < len(args):
            emit = args[i + 1]
            i += 2
        else:
            rest.append(arg)
            i += 1
    return output, emit, rest


def cmd_patch(state: str, image_path: str, output: str | None,
              emit: str | None) -> int:
    enable = state in ("enable", "on")
    image = load_image(image_path)
    key = device_key(image)
    payload = MARKER if enable else MARKER_DISABLED
    patched, touched = write_area(
        image, key, MARKER_AREA, MARKER_OFFSET, payload
    )

    ok, bad = verify_area(patched, key, MARKER_AREA, verbose=False)
    if bad:
        raise ShdiagError(f"forged area verification failed ({bad} bad block(s))")
    marker = read_area(
        patched, key, MARKER_AREA, MARKER_OFFSET, len(MARKER)
    )
    if marker != payload:
        raise ShdiagError("forged marker readback mismatch")

    out_path = output or image_path
    write_image(out_path, patched)
    newline = "on" if enable else "off"
    print(f"EDL marker {newline}: {out_path}")
    print(f"touched blocks: {' '.join(str(b) for b in touched)}")
    print(f"area 3 entries verified: {ok}")
    if emit:
        emit_blocks(patched, touched, emit)
    return 0


def cmd_verify(image_path: str) -> int:
    image = load_image(image_path)
    key = device_key(image)
    total_ok = 0
    total_bad = 0
    for area in AUTH_AREAS:
        ok, bad = verify_area(image, key, area, verbose=False)
        total_ok += ok
        total_bad += bad
    print(f"{total_ok} committed block(s) verified")
    if total_bad:
        print(f"{total_bad} block(s) FAILED", file=sys.stderr)
        return 1
    return 0


def cmd_read(image_path: str, args: list[str]) -> int:
    area = offset = None
    length = 0x100
    as_string = False
    i = 0
    while i < len(args):
        arg = args[i]
        if arg == "--area" and i + 1 < len(args):
            area = int(args[i + 1], 0)
            i += 2
        elif arg == "--offset" and i + 1 < len(args):
            offset = int(args[i + 1], 0)
            i += 2
        elif arg == "--length" and i + 1 < len(args):
            length = int(args[i + 1], 0)
            i += 2
        elif arg == "--string":
            as_string = True
            i += 1
        else:
            raise ShdiagError(f"read: unknown argument {arg}")
    if area is None or offset is None:
        raise ShdiagError("read: --area and --offset are required")
    image = load_image(image_path)
    key = device_key(image)
    data = read_area(image, key, area, offset, length)
    if as_string:
        print(data.decode("ascii", "replace"))
    else:
        print(data.hex())
    return 0


def cmd_key(image_path: str) -> int:
    image = load_image(image_path)
    print(f"wrapper key (0xE0): {_unwrap_key(image).hex()}")
    print(f"device key  (0xC1): {device_key(image).hex()}")
    return 0


def usage(code: int = 2) -> int:
    print(__doc__.strip(), file=sys.stderr if code else sys.stdout)
    return code


def main(argv: list[str] | None = None) -> int:
    if AES is None:
        print(
            "shdiag.py requires pycryptodome: "
            f"python3 -m pip install pycryptodome ({_AES_IMPORT_ERROR})",
            file=sys.stderr,
        )
        return 1

    args = list(sys.argv[1:] if argv is None else argv)
    if not args:
        return usage()

    cmd = args[0]
    if cmd in ("-h", "--help"):
        return usage(0)
    try:
        if cmd in ("enable", "disable", "on", "off"):
            if len(args) < 2:
                return usage()
            output, emit, rest = parse_options(args[2:])
            if rest:
                raise ShdiagError(f"unexpected argument: {rest[0]}")
            return cmd_patch(cmd, args[1], output, emit)
        if cmd == "loaderflg":
            if len(args) < 3:
                return usage()
            state = args[1]
            output, emit, rest = parse_options(args[3:])
            if rest:
                raise ShdiagError(f"unexpected argument: {rest[0]}")
            return cmd_patch(state, args[2], output, emit)
        if cmd == "verify":
            if len(args) != 2:
                return usage()
            return cmd_verify(args[1])
        if cmd == "read":
            if len(args) < 2:
                return usage()
            return cmd_read(args[1], args[2:])
        if cmd == "key":
            if len(args) != 2:
                return usage()
            return cmd_key(args[1])
        return usage()
    except ShdiagError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
