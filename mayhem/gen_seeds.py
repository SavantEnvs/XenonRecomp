#!/usr/bin/env python3
"""Regenerates the committed seed corpora and test fixtures (mayhem/<target>/testsuite, mayhem/tests).

Run from the repo root: python3 mayhem/gen_seeds.py. Output is deterministic.
"""
import hashlib
import os
import struct

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

BASE = 0x82000000
TEXT_VA, PDATA_VA, RDATA_VA = BASE + 0x1000, BASE + 0x2000, BASE + 0x3000

# f1 @0x82001000: mflr r12; bl f2; mtlr r12; blr
# f2 @0x82001010: cmplwi cr6,r3,3; bgt cr6,default; lis r11,0x8200; addi r11,r11,0x3000;
#                 rlwinm r0,r3,2,0,29; lwzx r0,r11,r0; mtctr r0; bctr
# case_a @0x82001030: li r3,10; blr     default @0x82001038: li r3,0; blr
CODE = [
    0x7D8802A6, 0x4800000D, 0x7D8803A6, 0x4E800020,
    0x2B030003, 0x41990024, 0x3D608200, 0x396B3000,
    0x5460103A, 0x7C0B002E, 0x7C0903A6, 0x4E800420,
    0x3860000A, 0x4E800020, 0x38600000, 0x4E800020,
]


def be32(*v):
    return b"".join(struct.pack(">I", x) for x in v)


def elf():
    text = be32(*CODE)
    # IMAGE_CE_RUNTIME_FUNCTION: BeginAddress, Data (PrologLength:8, FunctionLength:22, ...)
    pdata = be32(TEXT_VA, (4 << 8)) + be32(TEXT_VA + 0x10, (12 << 8))
    rdata = be32(TEXT_VA + 0x30, TEXT_VA + 0x30, TEXT_VA + 0x38, TEXT_VA + 0x38)
    shstr = b"\0.text\0.pdata\0.rdata\0.shstrtab\0"
    names = {n: shstr.index(n.encode()) for n in (".text", ".pdata", ".rdata", ".shstrtab")}
    off = {"text": 0x100, "pdata": 0x200, "rdata": 0x240, "shstr": 0x280, "sh": 0x300}
    img = bytearray(off["sh"] + 5 * 40)
    ident = b"\x7fELF" + bytes([1, 2, 1]) + bytes(9)
    img[0:52] = ident + struct.pack(">HHIIIIIHHHHHH", 2, 20, 1, TEXT_VA, 52, off["sh"], 0, 52, 32, 1, 40, 5, 4)
    img[52:84] = struct.pack(">IIIIIIII", 1, 0, BASE, BASE, 0x4000, 0x4000, 7, 0x1000)
    for k, data in (("text", text), ("pdata", pdata), ("rdata", rdata), ("shstr", shstr)):
        img[off[k]:off[k] + len(data)] = data
    shdrs = [bytes(40)]
    shdrs.append(struct.pack(">IIIIIIIIII", names[".text"], 1, 6, TEXT_VA, off["text"], len(text), 0, 0, 4, 0))
    shdrs.append(struct.pack(">IIIIIIIIII", names[".pdata"], 1, 2, PDATA_VA, off["pdata"], len(pdata), 0, 0, 4, 0))
    shdrs.append(struct.pack(">IIIIIIIIII", names[".rdata"], 1, 2, RDATA_VA, off["rdata"], len(rdata), 0, 0, 4, 0))
    shdrs.append(struct.pack(">IIIIIIIIII", names[".shstrtab"], 3, 0, 0, off["shstr"], len(shstr), 0, 0, 1, 0))
    img[off["sh"]:] = b"".join(shdrs)
    return bytes(img)


def xex_stub():
    # XEX2 header with no optional headers, security info right after it, image size 0x100.
    hdr = b"XEX2" + be32(0, 0x200, 0, 0x18, 0)
    sec = be32(0x180, 0x100) + bytes(0x180 - 8)
    body = bytes(0x200 - len(hdr) - len(sec))
    return hdr + sec + body + bytes(0x100)


def xdbf():
    def xstr(strings):
        out = b"XSTR" + be32(1, 0) + struct.pack(">H", len(strings))
        for i, s in strings:
            out += struct.pack(">HH", i, len(s)) + s
        return out

    english = xstr([(1, b"First Blood"), (2, b"Win one game"), (3, b"Locked"), (4, b"Title")])
    ach = b"XACH" + be32(1, 0) + struct.pack(">H", 1)
    ach += struct.pack(">HHHHIH", 7, 1, 2, 3, 0x10, 25) + bytes(2) + be32(3) + bytes(0x10)
    xstc = be32(0x58535443, 1, 4, 1)  # XSTC: default language English
    image = b"\x89PNG\r\n\x1a\n" + bytes(8)
    content = [(1, 0x58414348, ach), (3, 1, english), (2, 3, image), (1, 0x58535443, xstc)]
    entries, blob = b"", b""
    for ns, rid, data in content:
        entries += struct.pack(">HQII", ns, rid, len(blob), len(data))
        blob += data
    hdr = be32(0x58444246, 0x10000, len(content), len(content), 0, 0)
    return hdr + entries + blob + b"\x00\x07"


# --- XEX delta patches (XexPatcher::apply) -------------------------------------------------------
XEX2_RETAIL_KEY = bytes.fromhex("20B185A59D28FDC340583FBB0896BF91")  # Xex2RetailKey, XenonUtils/xex.h
SEC_SIZE = 0x184                    # sizeof(Xex2SecurityInfo)
SEC_AESKEY = 0x150                  # offsetof(Xex2SecurityInfo, aesKey)


def aes_cbc(key, data, decrypt=False):
    c = Cipher(algorithms.AES(key), modes.CBC(bytes(16)))
    op = c.decryptor() if decrypt else c.encryptor()
    return op.update(data) + op.finalize()


def security_info(image_size, aes_key):
    sec = bytearray(SEC_SIZE)
    sec[0:8] = be32(SEC_SIZE, image_size)
    sec[SEC_AESKEY:SEC_AESKEY + 16] = aes_key
    return bytes(sec)


def xex_with_opts(module_flags, opts, sec, data, header_size=0x400):
    """XEX2 with `opts` = [(key, payload bytes)] laid out after the security info."""
    hdr_len = 24 + 8 * len(opts)
    sec_off = (hdr_len + 15) & ~15
    cursor = sec_off + len(sec)
    table, blobs = b"", b""
    for key, payload in opts:
        table += be32(key, cursor)
        blobs += payload
        cursor += len(payload)
    assert cursor <= header_size
    hdr = b"XEX2" + be32(module_flags, header_size, 0, sec_off, len(opts)) + table
    head = hdr + bytes(sec_off - len(hdr)) + sec + blobs
    return head + bytes(header_size - len(head)) + data


def delta(old, new, ulen, clen=0, payload=b""):
    # Xex2DeltaPatch record: compressedLength 0 = zero-fill, 1 = move, else LZX data of that length.
    return be32(old, new) + struct.pack(">HH", ulen, clen) + payload


DELTA_END = bytes(12)


def xex_patch_pair(base_enc=0, base_comp=0, patch_enc=0, lzx=False):
    """A base XEX and a delta patch for it that pass every check in XexPatcher::apply."""
    image = bytes((i * 7) & 0xFF for i in range(0x100))
    k_image = bytes(range(16))                         # the base's decrypted image key
    base_aes = aes_cbc(XEX2_RETAIL_KEY, k_image)       # stored encrypted with the retail key
    if base_comp == 1:  # basic compression: one block of 0x80 data + 0x80 zero bytes
        ffi = struct.pack(">IHH", 16, base_enc, 1) + be32(0x80, 0x80)
        data = image[:0x80] + bytes(0x80)
    else:
        ffi = struct.pack(">IHH", 8, base_enc, 0)
        data = image
    if base_enc == 1:
        data = aes_cbc(k_image, data)
    base = xex_with_opts(0, [(0x3FF, ffi)], security_info(0x100, base_aes), data)

    # Patch: decrypting imageKeySource with the new (= base) key must give the base's image key.
    image_key_source = aes_cbc(k_image, k_image)
    patch_aes = bytes(range(0x10, 0x20))
    k_patch = aes_cbc(k_image, patch_aes, decrypt=True)
    hdr_recs = delta(0, 0x3F0, 8, 0) + DELTA_END  # zero 8 bytes of header padding
    desc = be32(0, 2, 1) + bytes(0x14) + image_key_source
    desc += be32(0x400, 0, 0, 0, 0, 0, 0)
    desc = be32(len(hdr_recs)) + desc[4:] + hdr_recs
    recs = delta(0, 0x10, 8, 0) + delta(0x20, 0x40, 0x10, 1)
    if lzx:  # an LZX record (verbatim block header, then data) for lzxd to chew on
        recs += delta(0x80, 0x90, 0x20, 0x10, bytes.fromhex("30000000400000000102030405060708"))
    recs += DELTA_END
    block = be32(0) + bytes(20) + recs                 # next-block info (none), then the records
    block += bytes(-len(block) % 16)
    ffi_patch = struct.pack(">IHH", 36, patch_enc, 3) + be32(0x8000, len(block)) + hashlib.sha1(block).digest()
    pdata = aes_cbc(k_patch, block) if patch_enc == 1 else block
    patch = xex_with_opts(0x40, [(0x3FF, ffi_patch), (0x5FF, desc)], security_info(0, patch_aes), pdata)
    return be32(len(base)) + base + patch


def write(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)


if __name__ == "__main__":
    e, x = elf(), xex_stub()
    for t in ("fuzz_recompile", "fuzz_analyse"):
        write(f"mayhem/{t}/testsuite/switch.elf", e)
        write(f"mayhem/{t}/testsuite/stub.xex", x)
    write("mayhem/fuzz_xex_patcher/testsuite/stub_pair", be32(len(x)) + x + x)
    write("mayhem/fuzz_xex_patcher/testsuite/delta_plain", xex_patch_pair())
    write("mayhem/fuzz_xex_patcher/testsuite/delta_enc_base", xex_patch_pair(base_enc=1))
    write("mayhem/fuzz_xex_patcher/testsuite/delta_basic_base", xex_patch_pair(base_comp=1))
    write("mayhem/fuzz_xex_patcher/testsuite/delta_enc_patch", xex_patch_pair(patch_enc=1))
    write("mayhem/fuzz_xex_patcher/testsuite/delta_lzx", xex_patch_pair(lzx=True))
    write("mayhem/fuzz_xdbf/testsuite/achievements.xdbf", xdbf())
    write("mayhem/tests/switch.elf", e)
