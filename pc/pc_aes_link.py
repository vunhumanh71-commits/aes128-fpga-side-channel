#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
pc_aes_link.py - Phan mem phia PC cho Secure Link AES-128 <-> FPGA DE2-115 (UART)

Giao thuc: PC gui 32 byte (KEY 16 + PLAINTEXT 16) -> FPGA tra 16 byte CIPHERTEXT.
Doi chieu bang AES phan mem (pure-Python, FIPS-197) -> khong can cai them thu vien AES.

Cai dat:   pip install pyserial
Liet ke cong COM:   python pc_aes_link.py ports

Cac che do (chay lan luot dung thu tu nay khi len lab):
  1) python pc_aes_link.py echo     --port COM3     (gat SW0 = 1 truoc)
  2) python pc_aes_link.py nist     --port COM3     (SW0 = 0)
  3) python pc_aes_link.py random   --port COM3 -n 200
  4) python pc_aes_link.py text     --port COM3 --msg "Xin chao hoi dong 23DDTA1"
  5) python pc_aes_link.py bench    --port COM3 -n 500
  Them --dry-run de chay thu khong can kit (dung AES phan mem gia lap FPGA).
"""
import argparse, os, sys, time

# ============================================================================
# AES-128 phan mem (FIPS-197) - dung lam "trong tai" doi chieu ket qua FPGA
# ============================================================================
SBOX = bytes.fromhex(
 "637c777bf26b6fc53001672bfed7ab76ca82c97dfa5947f0add4a2af9ca472c0"
 "b7fd9326363ff7cc34a5e5f171d8311504c723c31896059a071280e2eb27b275"
 "09832c1a1b6e5aa0523bd6b329e32f8453d100ed20fcb15b6acbbe394a4c58cf"
 "d0efaafb434d338545f9027f503c9fa851a3408f929d38f5bcb6da2110fff3d2"
 "cd0c13ec5f974417c4a77e3d645d197360814fdc222a908846eeb814de5e0bdb"
 "e0323a0a4906245cc2d3ac629195e479e7c8376d8dd54ea96c56f4ea657aae08"
 "ba78252e1ca6b4c6e8dd741f4bbd8b8a703eb5664803f60e613557b986c11d9e"
 "e1f8981169d98e949b1e87e9ce5528df8ca1890dbfe6426841992d0fb054bb16")
INV_SBOX = bytes(SBOX.index(i) for i in range(256))
RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]

def _xt(a):  return ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else a << 1
def _mul(a, b):
    r = 0
    while b:
        if b & 1: r ^= a
        a = _xt(a); b >>= 1
    return r

def key_expand(key):
    w = [list(key[i:i+4]) for i in range(0, 16, 4)]
    for i in range(4, 44):
        t = w[i-1][:]
        if i % 4 == 0:
            t = [SBOX[b] for b in t[1:] + t[:1]]
            t[0] ^= RCON[i//4 - 1]
        w.append([a ^ b for a, b in zip(w[i-4], t)])
    return [sum(w[4*r:4*r+4], []) for r in range(11)]

def _shift(s, inv=False):
    o = [0]*16
    for c in range(4):
        for r in range(4):
            src = (c + r) % 4 if not inv else (c - r) % 4
            o[4*c + r] = s[4*src + r]
    return o

def _mix(s, m):
    o = []
    for c in range(4):
        col = s[4*c:4*c+4]
        for r in range(4):
            o.append(_mul(m[r][0], col[0]) ^ _mul(m[r][1], col[1]) ^
                     _mul(m[r][2], col[2]) ^ _mul(m[r][3], col[3]))
    return o
_M  = [[2,3,1,1],[1,2,3,1],[1,1,2,3],[3,1,1,2]]
_MI = [[14,11,13,9],[9,14,11,13],[13,9,14,11],[11,13,9,14]]

def aes_encrypt(key, pt):
    rk = key_expand(key); s = [a ^ b for a, b in zip(pt, rk[0])]
    for r in range(1, 11):
        s = _shift([SBOX[b] for b in s])
        if r != 10: s = _mix(s, _M)
        s = [a ^ b for a, b in zip(s, rk[r])]
    return bytes(s)

def aes_decrypt(key, ct):
    rk = key_expand(key); s = [a ^ b for a, b in zip(ct, rk[10])]
    for r in range(9, -1, -1):
        s = [INV_SBOX[b] for b in _shift(s, inv=True)]
        s = [a ^ b for a, b in zip(s, rk[r])]
        if r != 0: s = _mix(s, _MI)
    return bytes(s)

# ============================================================================
# Lien ket voi FPGA
# ============================================================================
class FpgaLink:
    def __init__(self, port, baud, timeout, dry=False):
        self.dry = dry
        if dry:
            print("[dry-run] gia lap FPGA bang AES phan mem")
            return
        import serial
        self.ser = serial.Serial(port, baud, bytesize=8, parity="N", stopbits=1,
                                 timeout=timeout)
        time.sleep(0.1)
        self.ser.reset_input_buffer()

    def encrypt(self, key, pt):
        if self.dry: return aes_encrypt(key, pt)
        self.ser.write(key + pt)
        ct = self.ser.read(16)
        if len(ct) != 16:
            # resync: cho > watchdog 20 ms cua FPGA roi xa bo dem
            time.sleep(0.05); self.ser.reset_input_buffer()
            raise IOError(f"chi nhan {len(ct)}/16 byte (kiem tra cap, baud, SW0=0, reset KEY0)")
        return ct

    def raw(self, data, n):
        if self.dry: return data
        self.ser.write(data); return self.ser.read(n)

    def close(self):
        if not self.dry: self.ser.close()

NIST = [  # (key, pt, ct) - FIPS-197 Appendix C.1, Appendix B, va 2 vector bien
 ("000102030405060708090a0b0c0d0e0f", "00112233445566778899aabbccddeeff", "69c4e0d86a7b0430d8cdb78070b4c55a"),
 ("2b7e151628aed2a6abf7158809cf4f3c", "3243f6a8885a308d313198a2e0370734", "3925841d02dc09fbdc118597196a0b32"),
 ("00000000000000000000000000000000", "00000000000000000000000000000000", "66e94bd4ef8a2c3b884cfa59ca342b2e"),
 ("ffffffffffffffffffffffffffffffff", "ffffffffffffffffffffffffffffffff", "bcbf217cb280cf30b2517052193ab979"),
]

def cmd_ports(_):
    from serial.tools import list_ports
    for p in list_ports.comports(): print(f"  {p.device:8s} {p.description}")

def cmd_echo(link, a):
    msg = b"Hello DE2-115 UART 0123456789"
    got = link.raw(msg, len(msg))
    print(f"gui : {msg!r}\nnhan: {got!r}")
    print("ECHO OK - duong UART thong suot" if got == msg
          else "ECHO FAIL - kiem tra: SW0=1? cap RS-232? dung COM? baud 115200?")
    return got == msg

def cmd_nist(link, a):
    ok = 0
    for k, p, c in NIST:
        got = link.encrypt(bytes.fromhex(k), bytes.fromhex(p))
        r = got.hex() == c; ok += r
        print(f"{'PASS' if r else 'FAIL'}  key={k}\n      pt ={p}\n      ct ={got.hex()}  (chuan {c})")
    print(f"\nNIST: {ok}/{len(NIST)} PASS")
    return ok == len(NIST)

def cmd_random(link, a):
    ok = 0
    for i in range(a.n):
        k, p = os.urandom(16), os.urandom(16)
        got = link.encrypt(k, p)
        if got == aes_encrypt(k, p) and aes_decrypt(k, got) == p: ok += 1
        else: print(f"FAIL #{i}: key={k.hex()} pt={p.hex()} got={got.hex()}")
        if (i+1) % 50 == 0: print(f"  ... {i+1}/{a.n}")
    print(f"RANDOM: {ok}/{a.n} PASS (FPGA khop AES phan mem, giai ma nguoc ve dung plaintext)")
    return ok == a.n

def cmd_text(link, a):
    key = bytes.fromhex(a.key)
    data = a.msg.encode("utf-8")
    pad = 16 - len(data) % 16
    data += bytes([pad]) * pad                         # PKCS#7
    print(f"Ban ro   : {a.msg!r}  ({len(data)//16} block, PKCS#7)")
    print(f"Khoa     : {key.hex()}")
    print("-- PHIA PHAT: FPGA ma hoa tung block (ECB) --")
    ct = b""
    for i in range(0, len(data), 16):
        blk = link.encrypt(key, data[i:i+16]); ct += blk
        print(f"  blk{i//16}: {data[i:i+16].hex()} -> {blk.hex()}")
    print(f"Ban ma tren kenh truyen: {ct.hex()}")
    print("-- PHIA THU: giai ma bang khoa chung --")
    pt = b"".join(aes_decrypt(key, ct[i:i+16]) for i in range(0, len(ct), 16))
    pt = pt[:-pt[-1]]
    txt = pt.decode("utf-8", errors="replace")
    print(f"Khoi phuc: {txt!r}  -> {'KHOP 100%' if txt == a.msg else 'SAI'}")
    return txt == a.msg

def cmd_bench(link, a):
    k = os.urandom(16)
    t0 = time.perf_counter()
    for _ in range(a.n): link.encrypt(k, os.urandom(16))
    dt = time.perf_counter() - t0
    print(f"{a.n} block trong {dt:.3f} s -> {a.n/dt:.1f} block/s, "
          f"{a.n*16*8/dt/1000:.2f} kbit/s payload")
    bit_t = 10 / a.baud
    print(f"Ly thuyet UART: 48 byte/block x 10 bit = {48*bit_t*1e3:.2f} ms/block "
          f"-> toi da {1/(48*bit_t):.0f} block/s; AES core chi 21 clk = 0.42 us")
    return True

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("mode", choices=["ports", "echo", "nist", "random", "text", "bench"])
    ap.add_argument("--port", default="COM3")
    ap.add_argument("--baud", type=int, default=115200)
    ap.add_argument("--timeout", type=float, default=1.0)
    ap.add_argument("-n", type=int, default=100)
    ap.add_argument("--msg", default="Xin chao hoi dong - Secure Link AES-128 tren DE2-115")
    ap.add_argument("--key", default="2b7e151628aed2a6abf7158809cf4f3c")
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()

    # tu kiem AES phan mem truoc (neu sai thi moi so sanh deu vo nghia)
    for k, p, c in NIST:
        assert aes_encrypt(bytes.fromhex(k), bytes.fromhex(p)).hex() == c
        assert aes_decrypt(bytes.fromhex(k), bytes.fromhex(c)).hex() == p

    if a.mode == "ports": return cmd_ports(a)
    link = FpgaLink(a.port, a.baud, a.timeout, a.dry_run)
    try:
        ok = {"echo": cmd_echo, "nist": cmd_nist, "random": cmd_random,
              "text": cmd_text, "bench": cmd_bench}[a.mode](link, a)
    finally:
        link.close()
    sys.exit(0 if ok else 1)

if __name__ == "__main__":
    main()
