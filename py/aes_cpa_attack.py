#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
aes_cpa_attack.py -- Correlation Power Analysis (CPA) tren vet ro ri AES-128
                     trich xuat tu ModelSim (tb_aes_sca_trace.v)

Pipeline:
  [1] parse   : traces_input.txt + traces_leakage_raw.txt  -> numpy arrays
  [2] verify  : (a) ciphertext RTL == AES-128 tham chieu Python (FIPS-197)
                (b) can chinh probe: vi tri mau ma dbg_sbox == SBOX[PT^K]
  [3] power   : P[n,t] = w_hd*HD(state[t-1],state[t]) + w_hw*HW(sbox[t]) + N(0,sigma^2)
  [4] CPA     : Pearson rho[byte, guess, t] cho 16 byte x 256 gia thuyet, tinh STREAMING
                (cong don tong) -> co lich su rho/rank theo so traces ma khong tinh lai.
                - hw_r1 : HW(SBOX[p_j ^ k])                -> khoa vong 0 (= master key)
                - hd_lr : HW(INV_SBOX[c_i ^ k] ^ c_SR(i))  -> khoa vong 10 -> dao key schedule
  [5] report  : bang ket qua, MTD, du doan so traces theo Mangard, hinh PNG cho bao cao

Vi du:
  python aes_cpa_attack.py --sigma 4
  python aes_cpa_attack.py --attack hw_r1 --sigma 8 --byte 3
  python aes_cpa_attack.py --sigma-sweep 0,2,4,8,12,16
"""
import argparse
import json
import math
import os
import sys
import time

import numpy as np

# =============================================================================
# 0. Bang AES
# =============================================================================
SBOX = np.array([
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
], dtype=np.uint8)
INV_SBOX = np.zeros(256, dtype=np.uint8)
INV_SBOX[SBOX] = np.arange(256, dtype=np.uint8)
HW8 = np.array([bin(i).count("1") for i in range(256)], dtype=np.uint8)
XT = np.array([((i << 1) ^ (0x1B if i & 0x80 else 0)) & 0xFF for i in range(256)], dtype=np.uint8)
RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]
# Byte i cua output ShiftRows lay tu byte SR_SRC[i] cua input (state cot-truoc, FIPS-197)
SR_SRC = np.array([(i % 4) + 4 * (((i // 4) + (i % 4)) % 4) for i in range(16)])

# Mau (palette tham chieu: categorical slot 1/2 + muc trung tinh cho "nen")
C_KEY, C_WRONG_BEST, C_BG = "#257de0", "#f47230", "#c9c9c9"
C_TEXT, C_TEXT2, C_GRID = "#191919", "#666666", "#e6e6e6"


# =============================================================================
# 1. AES-128 tham chieu (vector hoa tren N khoi) + key schedule thuan/nghich
# =============================================================================
def key_expansion(key16):
    """key16: 16 bytes -> list 11 round key (np.uint8[16])."""
    w = [list(key16[4 * i:4 * i + 4]) for i in range(4)]
    for i in range(4, 44):
        t = list(w[i - 1])
        if i % 4 == 0:
            t = t[1:] + t[:1]
            t = [int(SBOX[b]) for b in t]
            t[0] ^= RCON[i // 4 - 1]
        w.append([w[i - 4][j] ^ t[j] for j in range(4)])
    return [np.array(sum(w[4 * r:4 * r + 4], []), dtype=np.uint8) for r in range(11)]


def inv_key_schedule(rk10):
    """Khoa vong 10 -> master key (dao nguoc tung word)."""
    w = [None] * 44
    for j in range(4):
        w[40 + j] = [int(b) for b in rk10[4 * j:4 * j + 4]]
    for i in range(43, 3, -1):
        t = list(w[i - 1])
        if i % 4 == 0:
            t = t[1:] + t[:1]
            t = [int(SBOX[b]) for b in t]
            t[0] ^= RCON[i // 4 - 1]
        w[i - 4] = [w[i][j] ^ t[j] for j in range(4)]
    return np.array(sum(w[0:4], []), dtype=np.uint8)


def _mix_columns(s):
    out = np.empty_like(s)
    for c in range(4):
        a0, a1, a2, a3 = (s[:, 4 * c + r] for r in range(4))
        out[:, 4 * c + 0] = XT[a0] ^ XT[a1] ^ a1 ^ a2 ^ a3
        out[:, 4 * c + 1] = a0 ^ XT[a1] ^ XT[a2] ^ a2 ^ a3
        out[:, 4 * c + 2] = a0 ^ a1 ^ XT[a2] ^ XT[a3] ^ a3
        out[:, 4 * c + 3] = XT[a0] ^ a0 ^ a1 ^ a2 ^ XT[a3]
    return out


def aes128_encrypt(pt, key16):
    """pt: uint8[N,16] -> ct uint8[N,16]."""
    rks = key_expansion(key16)
    s = pt ^ rks[0]
    for r in range(1, 11):
        s = SBOX[s][:, SR_SRC]
        if r != 10:
            s = _mix_columns(s)
        s = s ^ rks[r]
    return s


def _inv_mix_columns(s):
    m = lambda b, k: _gmul(b, k)
    out = np.empty_like(s)
    for c in range(4):
        a0, a1, a2, a3 = (s[:, 4 * c + r] for r in range(4))
        out[:, 4 * c + 0] = m(a0, 14) ^ m(a1, 11) ^ m(a2, 13) ^ m(a3, 9)
        out[:, 4 * c + 1] = m(a0, 9) ^ m(a1, 14) ^ m(a2, 11) ^ m(a3, 13)
        out[:, 4 * c + 2] = m(a0, 13) ^ m(a1, 9) ^ m(a2, 14) ^ m(a3, 11)
        out[:, 4 * c + 3] = m(a0, 11) ^ m(a1, 13) ^ m(a2, 9) ^ m(a3, 14)
    return out


def _gmul(b, k):
    """Nhan GF(2^8) tung phan tu voi hang so k."""
    r = np.zeros_like(b)
    x = b.copy()
    while k:
        if k & 1:
            r ^= x
        x = XT[x]
        k >>= 1
    return r


INV_SR = np.argsort(SR_SRC)


def aes128_decrypt(ct, key16):
    """ct: uint8[N,16] -> pt uint8[N,16] (dung de giai ma bang khoa CPA lay duoc)."""
    rks = key_expansion(key16)
    s = ct ^ rks[10]
    for r in range(9, -1, -1):
        s = INV_SBOX[s[:, INV_SR]]
        s = s ^ rks[r]
        if r != 0:
            s = _inv_mix_columns(s)
    return s


def aes128_round_states(pt16, key16):
    """Tra ve list cac buoc trung gian cho 1 khoi (phuc vu giai thich):
       [(ten_buoc, vong, state16), ...]"""
    rks = key_expansion(key16)
    s = np.frombuffer(bytes(pt16), dtype=np.uint8)[None, :].copy()
    steps = [("Plaintext", 0, s[0].copy())]
    s = s ^ rks[0]
    steps.append(("AddRoundKey", 0, s[0].copy()))
    for r in range(1, 11):
        s = SBOX[s]
        steps.append(("SubBytes", r, s[0].copy()))
        s = s[:, SR_SRC]
        steps.append(("ShiftRows", r, s[0].copy()))
        if r != 10:
            s = _mix_columns(s)
            steps.append(("MixColumns", r, s[0].copy()))
        s = s ^ rks[r]
        steps.append(("AddRoundKey", r, s[0].copy()))
    return steps, rks


# =============================================================================
# 2. Doc file ModelSim
# =============================================================================
def _hex_rows(hex_list, what):
    """List chuoi hex 32 ky tu -> uint8[N,16]. Thay x/z bang 0 va canh bao."""
    blob = "".join(hex_list)
    bad = sum(blob.count(ch) for ch in "xXzZ")
    if bad:
        print(f"[WARN] {what}: {bad} ky tu x/z (tin hieu chua khoi tao / sai do rong cong) -> thay bang 0")
        for ch in "xXzZ":
            blob = blob.replace(ch, "0")
    return np.frombuffer(bytes.fromhex(blob), dtype=np.uint8).reshape(-1, 16).copy()


def parse_input(path):
    key, idx, pts, cts, lat = None, [], [], [], []
    with open(path) as f:
        for line in f:
            if line.startswith("#"):
                tok = line.split()
                if "KEY" in tok:
                    key = np.frombuffer(bytes.fromhex(tok[tok.index("KEY") + 1]), dtype=np.uint8)
                continue
            tok = line.split()
            if len(tok) < 3:
                continue
            idx.append(int(tok[0]))
            pts.append(tok[1].zfill(32))
            cts.append(tok[2].zfill(32))
            lat.append(int(tok[3]) if len(tok) > 3 else -1)
    return dict(key=key, idx=np.array(idx), pt=_hex_rows(pts, "plaintext"),
                ct=_hex_rows(cts, "ciphertext"), lat=np.array(lat))


def parse_leakage(path):
    idx, rnd, ph, sb, st = [], [], [], [], []
    with open(path) as f:
        for line in f:
            if line.startswith("#"):
                continue
            tok = line.split()
            if len(tok) < 6:
                continue
            idx.append(int(tok[0]))
            rnd.append(int(tok[2], 16) if tok[2].isalnum() and "x" not in tok[2].lower() else -1)
            ph.append(int(tok[3], 16) if tok[3].isalnum() and "x" not in tok[3].lower() else -1)
            sb.append(tok[4].zfill(32))
            st.append(tok[5].zfill(32))
    idx = np.array(idx)
    _, counts = np.unique(idx, return_counts=True)
    T = int(counts.min())
    if counts.max() != T:
        print(f"[WARN] So mau/trace khong deu ({T}..{counts.max()}) -> cat ve {T} mau dau (can chinh theo START)")
    keep = np.concatenate([np.arange(c)[:T] for c in counts]) if counts.max() != T else None
    sbox = _hex_rows(sb, "dbg_sbox")
    state = _hex_rows(st, "dbg_state")
    rnd, ph = np.array(rnd), np.array(ph)
    if keep is not None:
        mask = np.concatenate([np.arange(c) < T for c in counts])
        sbox, state, rnd, ph = sbox[mask], state[mask], rnd[mask], ph[mask]
    N = len(counts)
    return dict(N=N, T=T, round=rnd.reshape(N, T), phase=ph.reshape(N, T),
                sbox=sbox.reshape(N, T, 16), state=state.reshape(N, T, 16))


# =============================================================================
# 3. Kiem chung (dung KEY that -- CHI de kiem tra, khong dung trong tan cong)
# =============================================================================
def verify(inp, lk):
    key = inp["key"]
    ok = True
    ref = aes128_encrypt(inp["pt"], key)
    n_bad = int(np.any(ref != inp["ct"], axis=1).sum())
    print(f"[VERIFY] Ciphertext RTL vs AES-128 Python : {len(ref) - n_bad}/{len(ref)} khop"
          + ("  -> PASS" if n_bad == 0 else "  -> FAIL"))
    ok &= n_bad == 0

    target = SBOX[inp["pt"] ^ key]                          # SubBytes vong 1
    hit = [t for t in range(lk["T"]) if np.array_equal(lk["sbox"][:, t, :], target)]
    print(f"[VERIFY] Probe B (dbg_sbox == SBOX[PT^K])  : mau t = {hit if hit else 'KHONG TIM THAY'}")
    s0 = inp["pt"] ^ key                                    # AddRoundKey ban dau
    hit0 = [t for t in range(lk["T"]) if np.array_equal(lk["state"][:, t, :], s0)]
    print(f"[VERIFY] Probe A (dbg_state == PT^K)       : mau t = {hit0 if hit0 else 'KHONG TIM THAY'}")
    hitc = [t for t in range(lk["T"]) if np.array_equal(lk["state"][:, t, :], inp["ct"])]
    print(f"[VERIFY] Probe A (dbg_state == CT)         : mau t = {hitc if hitc else 'KHONG TIM THAY'}")
    if not hit:
        print("         -> Tan cong hw_r1 se THAT BAI: dbg_sbox khong mang SubBytes vong 1.")
    if not hitc:
        print("         -> Tan cong hd_lr se THAT BAI: thanh ghi state khong nap CT cuoi cung.")
    return ok


# =============================================================================
# 4. Mo hinh cong suat tong hop
# =============================================================================
def synth_power(lk, w_hd, w_hw, sigma, seed):
    N, T = lk["N"], lk["T"]
    flat = lk["state"].reshape(N * T, 16)
    prev = np.vstack([np.zeros((1, 16), np.uint8), flat[:-1]])   # mau truoc (ke ca cuoi trace truoc)
    hd = HW8[flat ^ prev].sum(1).reshape(N, T).astype(np.float64)
    hw = HW8[lk["sbox"]].sum(2).astype(np.float64)
    signal = w_hd * hd + w_hw * hw
    rng = np.random.default_rng(seed)
    P = signal + (rng.normal(0.0, sigma, size=signal.shape) if sigma > 0 else 0.0)
    var_sig = float(signal.var(axis=0).mean())
    snr = var_sig / sigma ** 2 if sigma > 0 else float("inf")
    return P, snr


# =============================================================================
# 5. CPA streaming
# =============================================================================
GUESS = np.arange(256, dtype=np.uint8)[None, :, None]           # [1,256,1]


def hyp_hw_r1(pt):
    """[16,256,n]: HW(SBOX[p_j ^ k])."""
    return HW8[SBOX[pt.T[:, None, :] ^ GUESS]].astype(np.float64)


def hyp_hd_lr(ct):
    """[16,256,n]: HD thanh ghi vong cuoi s9 -> CT tai vi tri SR_SRC[i]."""
    s9 = INV_SBOX[ct.T[:, None, :] ^ GUESS]
    cur = ct[:, SR_SRC].T[:, None, :]
    return HW8[s9 ^ cur].astype(np.float64)


class StreamingCPA:
    """rho = (n*Shp - Sh*Sp) / sqrt((n*Shh - Sh^2)(n*Spp - Sp^2)), cong don theo chunk."""

    def __init__(self, T):
        self.n = 0
        self.Sh = np.zeros((16, 256))
        self.Shh = np.zeros((16, 256))
        self.Sp = np.zeros(T)
        self.Spp = np.zeros(T)
        self.Shp = np.zeros((16, 256, T))

    def update(self, H, P):
        self.n += P.shape[0]
        self.Sh += H.sum(2)
        self.Shh += (H * H).sum(2)
        self.Sp += P.sum(0)
        self.Spp += (P * P).sum(0)
        self.Shp += H @ P

    def corr(self):
        n = self.n
        num = n * self.Shp - self.Sh[..., None] * self.Sp[None, None, :]
        den = (n * self.Shh - self.Sh ** 2)[..., None] * (n * self.Spp - self.Sp ** 2)[None, None, :]
        with np.errstate(invalid="ignore", divide="ignore"):
            r = np.where(den > 0, num / np.sqrt(np.maximum(den, 1e-300)), 0.0)
        return r


def run_cpa(inp, P, attack, n_ckpt, ckpts=None, on_ckpt=None):
    """ckpts : danh sach so traces de chot ket qua (mac dinh: n_ckpt diem thang log).
       on_ckpt(n, best[16], rank[16], rho_key[16]) : callback moi checkpoint (demo live)."""
    pt, ct = inp["pt"], inp["ct"]
    N, T = P.shape
    if attack == "hw_r1":
        hyp, correct = (lambda a, b: hyp_hw_r1(pt[a:b])), inp["key"]
    else:
        hyp, correct = (lambda a, b: hyp_hd_lr(ct[a:b])), key_expansion(inp["key"])[10]
    if ckpts is None:
        ckpts = np.round(np.geomspace(min(20, N), N, n_ckpt)).astype(int)
    ckpts = np.unique(np.clip(np.asarray(ckpts, dtype=int), 1, N))
    eng = StreamingCPA(T)
    hist = dict(n=[], rank=[], rho_key=[], rho_wrong=[])
    a = 0
    for b in ckpts:
        eng.update(hyp(a, b), P[a:b])
        a = b
        r = np.abs(eng.corr())                                  # [16,256,T]
        score = r.max(2)                                        # [16,256]
        sk = score[np.arange(16), correct]
        wrong = score.copy()
        wrong[np.arange(16), correct] = -1
        hist["n"].append(int(b))
        hist["rank"].append((score > sk[:, None]).sum(1))
        hist["rho_key"].append(sk)
        hist["rho_wrong"].append(wrong.max(1))
        if on_ckpt is not None:
            on_ckpt(int(b), score.argmax(1).astype(np.uint8), hist["rank"][-1], sk)
    for k in ("rank", "rho_key", "rho_wrong"):
        hist[k] = np.array(hist[k])
    rho = eng.corr()
    best = np.abs(rho).max(2).argmax(1).astype(np.uint8)
    # MTD: so traces nho nhat ma tu do tro di ca 16 byte deu rank 0
    all_ok = (hist["rank"] == 0).all(1)
    mtd = None
    for i in range(len(all_ok)):
        if all_ok[i:].all():
            mtd = hist["n"][i]
            break
    # lock_trace[j]: so traces nho nhat ma tu do byte j giu rank 0 den cuoi
    n_arr = np.array(hist["n"])
    lock = np.full(16, -1)
    for j in range(16):
        ok = hist["rank"][:, j] == 0
        for i in range(len(ok)):
            if ok[i:].all():
                lock[j] = n_arr[i]
                break
    return dict(attack=attack, rho=rho, best=best, correct=correct,
                hist=hist, mtd=mtd, lock=lock)


def mangard_n(rho, z=3.719):
    """So traces du doan de phan biet rho voi 0 o muc tin cay 99.99% (Mangard 2004)."""
    rho = min(abs(rho), 0.999999)
    if rho <= 0:
        return float("inf")
    return 3 + 8 * (z / math.log((1 + rho) / (1 - rho))) ** 2


# =============================================================================
# 6. Ve hinh (matplotlib, khong can GUI)
# =============================================================================
def _plt():
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    plt.rcParams.update({
        "figure.dpi": 150, "savefig.dpi": 200, "font.size": 10,
        "axes.edgecolor": C_TEXT2, "axes.labelcolor": C_TEXT, "axes.titlecolor": C_TEXT,
        "xtick.color": C_TEXT2, "ytick.color": C_TEXT2, "axes.grid": True,
        "grid.color": C_GRID, "grid.linewidth": 0.8,
        "axes.spines.top": False, "axes.spines.right": False, "legend.frameon": False,
    })
    return plt


def plot_all(res, lk, byte, outdir, tag, sigma):
    plt = _plt()
    rho, corr_k = res["rho"], int(res["correct"][byte])
    hist = res["hist"]
    T = rho.shape[2]
    name = "khoa vong 0 (master)" if res["attack"] == "hw_r1" else "khoa vong 10"
    files = []

    # (a) rho theo thoi gian (chu ky clock), 256 gia thuyet
    fig, ax = plt.subplots(figsize=(8, 3.6))
    rounds = lk["round"][0]
    start = 0
    for t in range(1, T + 1):
        if t == T or rounds[t] != rounds[start]:
            if rounds[start] % 2 == 1:
                ax.axvspan(start - 0.5, t - 0.5, color="#f4f4f4", zorder=0, lw=0)
            ax.text((start + t - 1) / 2, 1.0, f"R{rounds[start]}" if rounds[start] > 0 else "DONE", transform=ax.get_xaxis_transform(),
                    ha="center", va="bottom", fontsize=7, color=C_TEXT2)
            start = t
    x = np.arange(T)
    for g in range(256):
        if g != corr_k:
            ax.plot(x, rho[byte, g], color=C_BG, lw=0.6, zorder=1)
    ax.plot(x, rho[byte, corr_k], color=C_KEY, lw=2, zorder=3, label=f"Khoa dung 0x{corr_k:02x}")
    ax.plot([], [], color=C_BG, lw=2, label="255 gia thuyet sai")
    ax.set_xlabel("Mau (chu ky clock ke tu START)")
    ax.set_ylabel("He so tuong quan Pearson ρ")
    ax.set_title(f"CPA {res['attack']} | byte {byte} ({name}) | N={hist['n'][-1]}, σ={sigma}", pad=14)
    ax.set_xlim(-0.5, T - 0.5)
    ax.set_xticks(np.arange(0, T, 2))
    ax.legend(loc="lower right", fontsize=8)
    f = os.path.join(outdir, f"{tag}_a_corr_vs_time_byte{byte}.png")
    fig.tight_layout(); fig.savefig(f); plt.close(fig); files.append(f)

    # (b) dinh khoa (key spike): max_t |rho| theo 256 gia thuyet
    score = np.abs(rho[byte]).max(1)
    fig, ax = plt.subplots(figsize=(8, 3.2))
    ax.vlines(np.arange(256), 0, score, color=C_BG, lw=1.2)
    ax.vlines([corr_k], 0, [score[corr_k]], color=C_KEY, lw=2.5)
    ax.plot([corr_k], [score[corr_k]], "o", color=C_KEY, ms=8, mec="white", mew=2)
    ax.annotate(f"0x{corr_k:02x}  ρ={score[corr_k]:.3f}", (corr_k, score[corr_k]),
                xytext=(8, -2), textcoords="offset points", color=C_TEXT, fontsize=9)
    ax.set_xlim(-2, 257)
    ax.set_ylim(0, score.max() * 1.15)
    ax.set_xlabel("Gia thuyet khoa k (0..255)")
    ax.set_ylabel("max |ρ| theo thoi gian")
    ax.set_title(f"Key Rank Spike | {res['attack']} | byte {byte}")
    f = os.path.join(outdir, f"{tag}_b_key_spike_byte{byte}.png")
    fig.tight_layout(); fig.savefig(f); plt.close(fig); files.append(f)

    # (c) |rho| theo so traces: khoa dung vs gia thuyet sai tot nhat + nguong 4/sqrt(n)
    n = np.array(hist["n"])
    fig, ax = plt.subplots(figsize=(6.4, 3.6))
    ax.plot(n, hist["rho_key"][:, byte], color=C_KEY, lw=2, marker="o", ms=4, label="Khoa dung")
    ax.plot(n, hist["rho_wrong"][:, byte], color=C_WRONG_BEST, lw=2, marker="s", ms=4,
            label="Gia thuyet sai cao nhat")
    ax.plot(n, 4 / np.sqrt(n), color=C_TEXT2, lw=1.2, ls="--", label="Nguong nhieu 4/√N")
    ax.set_xscale("log")
    ax.set_xlabel("So traces N")
    ax.set_ylabel("max |ρ|")
    ax.set_title(f"Correlation vs Traces | {res['attack']} | byte {byte}")
    ax.legend(fontsize=8)
    f = os.path.join(outdir, f"{tag}_c_corr_vs_traces_byte{byte}.png")
    fig.tight_layout(); fig.savefig(f); plt.close(fig); files.append(f)

    # (d) rank khoa dung theo so traces: 16 byte (xam) + trung binh (guessing entropy)
    fig, ax = plt.subplots(figsize=(6.4, 3.6))
    rk = hist["rank"]
    for j in range(16):
        ax.plot(n, rk[:, j] + 1, color=C_BG, lw=1)
    ax.plot(n, rk.mean(1) + 1, color=C_KEY, lw=2.2, label="Trung binh 16 byte (GE)")
    ax.plot([], [], color=C_BG, lw=2, label="Tung byte")
    if res["mtd"]:
        ax.axvline(res["mtd"], color=C_TEXT2, ls="--", lw=1.2)
        ax.text(res["mtd"], 20, f"MTD = {res['mtd']}  ", color=C_TEXT, fontsize=9, va="center", ha="right")
    ax.set_xscale("log"); ax.set_yscale("log")
    ax.set_ylim(0.8, 300)
    ax.set_xlabel("So traces N")
    ax.set_ylabel("Rank khoa dung + 1  (1 = tim ra)")
    ax.set_title(f"Key Rank vs Traces | {res['attack']}")
    ax.legend(fontsize=8, loc="lower left")
    f = os.path.join(outdir, f"{tag}_d_key_rank_vs_traces.png")
    fig.tight_layout(); fig.savefig(f); plt.close(fig); files.append(f)

    # (e) tong ket 16 byte
    fig, ax = plt.subplots(figsize=(8, 3.2))
    xb = np.arange(16)
    ax.bar(xb - 0.2, hist["rho_key"][-1], 0.38, color=C_KEY, label="Khoa dung")
    ax.bar(xb + 0.2, hist["rho_wrong"][-1], 0.38, color=C_WRONG_BEST, label="Sai cao nhat")
    ax.set_xticks(xb)
    ax.set_xlabel("Byte khoa")
    ax.set_ylabel("max |ρ|")
    ax.set_title(f"Tong ket 16 byte | {res['attack']} | N={hist['n'][-1]}")
    ax.legend(fontsize=8, ncol=2, loc="upper right")
    ax.set_ylim(0, max(hist["rho_key"][-1].max(), hist["rho_wrong"][-1].max()) * 1.3)
    f = os.path.join(outdir, f"{tag}_e_all_bytes_summary.png")
    fig.tight_layout(); fig.savefig(f); plt.close(fig); files.append(f)
    return files


def plot_sweep(rows, N, outdir, attack):
    plt = _plt()
    fig, ax = plt.subplots(figsize=(6.4, 3.6))
    s = [r["sigma"] for r in rows]
    m = [r["mtd"] if r["mtd"] else np.nan for r in rows]
    ax.plot(s, m, color=C_KEY, lw=2, marker="o", ms=6, label="MTD (16/16 byte)")
    fail = [r["sigma"] for r in rows if not r["mtd"]]
    if fail:
        ax.plot(fail, [N] * len(fail), "x", color=C_WRONG_BEST, ms=9, mew=2, label=f"Chua pha duoc voi N={N}")
    ax.set_yscale("log")
    ax.set_xlabel("Do lech chuan nhieu σ")
    ax.set_ylabel("So traces can de lo khoa")
    ax.set_title(f"Do ben voi nhieu | {attack}")
    ax.legend(fontsize=8)
    f = os.path.join(outdir, f"sweep_{attack}_mtd_vs_sigma.png")
    fig.tight_layout(); fig.savefig(f); plt.close(fig)
    return f


def plot_power_trace(lk, P, outdir, tag, n_show=8):
    """Dang song cong suat mo phong: P[n,t] cua vai trace dau + duong trung binh."""
    plt = _plt()
    T = P.shape[1]
    rounds = lk["round"][0]
    fig, ax = plt.subplots(figsize=(8, 3.2))
    x = np.arange(T)
    start = 0
    for t in range(1, T + 1):
        if t == T or rounds[t] != rounds[start]:
            if rounds[start] % 2 == 1:
                ax.axvspan(start - 0.5, t - 0.5, color="#f4f4f4", zorder=0, lw=0)
            lbl = f"R{rounds[start]}" if rounds[start] > 0 else "DONE"
            ax.text((start + t - 1) / 2, 1.0, lbl, transform=ax.get_xaxis_transform(),
                    ha="center", va="bottom", fontsize=7, color=C_TEXT2)
            start = t
    for i in range(min(n_show, P.shape[0])):
        ax.plot(x, P[i], color=C_BG, lw=0.8, zorder=1)
    ax.plot(x, P.mean(0), color=C_KEY, lw=2.2, zorder=3, label="Trung binh")
    ax.plot([], [], color=C_BG, lw=1.5, label=f"{n_show} trace dau")
    ax.set_xticks(np.arange(0, T, 2))
    ax.set_xlim(-0.5, T - 0.5)
    ax.set_xlabel("Mau (chu ky clock ke tu START)")
    ax.set_ylabel("Cong suat mo phong (HD+HW+nhieu)")
    ax.set_title("Power Trace mo phong tu RTL", pad=14)
    ax.legend(fontsize=8, loc="upper right")
    f = os.path.join(outdir, f"{tag}_power_trace.png")
    fig.tight_layout(); fig.savefig(f); plt.close(fig)
    return f


def print_reveal(res):
    """In tien trinh 'boc tach' khoa theo so traces (giai thich truc quan MTD)."""
    h = res["hist"]
    name = {"hw_r1": "vong 1 (master key)", "hd_lr": "vong 10"}[res["attack"]]
    print(f"\n----- TIEN TRINH BOC TACH KHOA ({res['attack']}, {name}) -----")
    prev = np.zeros(16, bool)
    for i, n in enumerate(h["n"]):
        locked = res["lock"] != -1
        now = (res["lock"] <= n) & locked
        new = now & ~prev
        if new.any():
            lst = ", ".join(f"byte{j}=0x{res['correct'][j]:02x}" for j in np.where(new)[0])
            print(f"  Trace {n:5d}: lo them {new.sum():2d} byte -> {lst}   (tong {now.sum():2d}/16)")
            prev = now
    if res["mtd"]:
        print(f"  => Trace {res['mtd']}: LO HOAN TOAN 16/16 byte. MTD = {res['mtd']}.")
    else:
        print(f"  => Chua lo du 16/16 voi N = {h['n'][-1]} traces (tang N hoac giam sigma).")


def _img64(path):
    import base64
    with open(path, "rb") as f:
        return "data:image/png;base64," + base64.b64encode(f.read()).decode()


def build_dashboard(res, snr, pngs, outpath, key_hex, demo_rows=None):
    """Dashboard HTML tu chua (base64), mo bang trinh duyet / chup cho bao cao."""
    h = res["hist"]
    nok = int((res["best"] == res["correct"]).sum())
    name = {"hw_r1": "SubBytes vòng 1 → master key", "hd_lr": "thanh ghi vòng 10"}[res["attack"]]
    rec = (inv_key_schedule(res["best"]) if res["attack"] == "hd_lr" else res["best"]).tobytes().hex()
    demo_html = ""
    if demo_rows:
        rows = "".join(
            f"<tr><td>{i}</td><td class=m>{r['text']}</td><td class=m>{r['pt']}</td>"
            f"<td class=m>{r['ct']}</td></tr>" for i, r in enumerate(demo_rows))
        demo_html = f"""
    <section><h2>1 · Mã hóa chuỗi văn bản thật (ciphertext từ RTL)</h2>
    <p>Khóa bí mật <code>{key_hex}</code>. Chuỗi được đệm PKCS#7 rồi cắt thành các khối 16 byte,
    mỗi khối chạy qua 10 vòng AES (SubBytes → ShiftRows → MixColumns → AddRoundKey) trong lõi RTL.</p>
    <table><tr><th>#</th><th>Khối text</th><th>Plaintext (hex)</th><th>Ciphertext RTL (hex)</th></tr>
    {rows}</table></section>"""
    cards = ""
    for title, key in [("Power Trace mô phỏng từ RTL", "power"),
                       ("Đỉnh tương quan — khóa đúng vượt 255 giả thuyết sai", "spike"),
                       ("Tương quan theo thời gian (byte chi tiết)", "time"),
                       ("Key Rank vs Traces — khái niệm MTD", "rank")]:
        if key in pngs:
            cards += f'<figure><img src="{_img64(pngs[key])}"><figcaption>{title}</figcaption></figure>'
    status = "#008a17" if nok == 16 else "#ec4647"
    html = f"""<!DOCTYPE html><html lang=vi><head><meta charset=utf-8>
<title>AES-128 SCA Demo Dashboard</title><style>
*{{box-sizing:border-box}}body{{font-family:-apple-system,Segoe UI,Roboto,sans-serif;
color:#191919;max-width:1100px;margin:0 auto;padding:24px;background:#fafafa}}
h1{{font-size:22px;margin:0 0 4px}}h2{{font-size:16px;margin:28px 0 10px;color:#1b64be}}
.sub{{color:#666;font-size:13px;margin:0 0 18px}}
.kpi{{display:flex;gap:12px;flex-wrap:wrap;margin:16px 0}}
.kpi div{{background:#fff;border:1px solid #e6e6e6;border-radius:10px;padding:12px 16px;min-width:150px}}
.kpi b{{display:block;font-size:22px}}.kpi span{{color:#666;font-size:12px}}
table{{border-collapse:collapse;width:100%;background:#fff;font-size:13px}}
td,th{{border:1px solid #e6e6e6;padding:6px 9px;text-align:left}}th{{background:#f4f4f4}}
.m{{font-family:ui-monospace,Consolas,monospace;font-size:12px}}
code{{background:#eef3fb;padding:2px 6px;border-radius:5px;font-size:12px}}
figure{{margin:0 0 20px;background:#fff;border:1px solid #e6e6e6;border-radius:10px;padding:12px}}
figure img{{width:100%;display:block}}figcaption{{color:#666;font-size:12px;margin-top:8px}}
.pill{{color:#fff;background:{status};padding:2px 10px;border-radius:20px;font-size:13px}}
</style></head><body>
<h1>AES-128 Side-Channel — Bảng điều khiển Demo &amp; Tấn công CPA</h1>
<p class=sub>Phân tích CPA trên vết rò rỉ mô phỏng từ lõi RTL · byte mục tiêu: {name}</p>
<div class=kpi>
<div><b>{nok}/16</b><span>byte khóa lấy lại đúng</span></div>
<div><b>{res['mtd'] if res['mtd'] else '—'}</b><span>MTD (traces tối thiểu)</span></div>
<div><b>{h['n'][-1]}</b><span>tổng số traces</span></div>
<div><b>{snr:.2f}</b><span>SNR mô phỏng (σ)</span></div>
<div><b class=pill>{'LỘ KHÓA' if nok==16 else 'CHƯA ĐỦ'}</b><span>kết quả</span></div>
</div>
<p>Khóa bí mật: <code>{key_hex}</code> · Khóa lấy lại: <code>{rec}</code>
{'✓ trùng khớp' if rec==key_hex else '✗ lệch'}</p>
{demo_html}
<section><h2>2 · Trực quan hóa quá trình bẻ khóa CPA</h2>{cards}</section>
<p class=sub>Sinh tự động bởi aes_cpa_attack.py · {time.strftime('%Y-%m-%d %H:%M')}</p>
</body></html>"""
    with open(outpath, "w") as f:
        f.write(html)
    return outpath


# =============================================================================
# 7. Main
# =============================================================================
def report(res, snr):
    h = res["hist"]
    ok = np.array_equal(res["best"], res["correct"])
    print(f"\n=== CPA {res['attack']}  (N = {h['n'][-1]}, SNR_total = {snr:.2f}) ===")
    print(" byte | dung | doan | rank | rho_dung | rho_sai_max | N_du_doan(Mangard)")
    for j in range(16):
        print(f"  {j:2d}  |  {res['correct'][j]:02x}  |  {res['best'][j]:02x}  | {h['rank'][-1][j]:4d} |"
              f"  {h['rho_key'][-1][j]:.4f}  |   {h['rho_wrong'][-1][j]:.4f}    | {mangard_n(h['rho_key'][-1][j]):8.0f}")
    print(f" -> {int((res['best'] == res['correct']).sum())}/16 byte dung | MTD = {res['mtd']}")
    return ok


def main():
    ap = argparse.ArgumentParser(description="CPA tren vet ro ri AES-128 tu ModelSim")
    ap.add_argument("--input", default="traces_input.txt")
    ap.add_argument("--leak", default="traces_leakage_raw.txt")
    ap.add_argument("--attack", choices=["hw_r1", "hd_lr", "both"], default="both")
    ap.add_argument("--sigma", type=float, default=4.0, help="do lech chuan nhieu Gauss")
    ap.add_argument("--w-hd", type=float, default=1.0, help="trong so HD thanh ghi state")
    ap.add_argument("--w-hw", type=float, default=1.0, help="trong so HW thanh ghi sbox")
    ap.add_argument("--n", type=int, default=0, help="chi dung N traces dau (0 = tat ca)")
    ap.add_argument("--byte", type=int, default=0, help="byte ve chi tiet (0..15)")
    ap.add_argument("--checkpoints", type=int, default=30)
    ap.add_argument("--seed", type=int, default=2026)
    ap.add_argument("--sigma-sweep", default="", help="vd: 0,2,4,8,16 -> ve MTD theo sigma")
    ap.add_argument("--outdir", default="cpa_out")
    ap.add_argument("--no-plot", action="store_true")
    ap.add_argument("--reveal", action="store_true", help="in tien trinh boc tach khoa theo traces")
    ap.add_argument("--dashboard", action="store_true", help="tao bao cao HTML tu chua")
    ap.add_argument("--demo-cipher", default="", help="demo_cipher.txt de hien bang text->CT trong dashboard")
    args = ap.parse_args()

    t0 = time.time()
    os.makedirs(args.outdir, exist_ok=True)
    inp = parse_input(args.input)
    lk = parse_leakage(args.leak)
    if inp["key"] is None:
        sys.exit("[FATAL] Khong doc duoc KEY trong header traces_input.txt")
    N = min(len(inp["pt"]), lk["N"])
    if args.n:
        N = min(N, args.n)
    for k in ("pt", "ct", "idx", "lat"):
        inp[k] = inp[k][:N]
    for k in ("round", "phase", "sbox", "state"):
        lk[k] = lk[k][:N]
    lk["N"] = N
    print(f"[PARSE] N = {N} traces, T = {lk['T']} mau/trace, KEY = {inp['key'].tobytes().hex()}"
          f"  ({time.time() - t0:.2f}s)")
    verify(inp, lk)

    attacks = ["hw_r1", "hd_lr"] if args.attack == "both" else [args.attack]
    summary = dict(N=N, T=lk["T"], sigma=args.sigma, w_hd=args.w_hd, w_hw=args.w_hw, attacks={})

    if args.sigma_sweep:
        sig_list = [float(s) for s in args.sigma_sweep.split(",")]
        for atk in attacks:
            rows = []
            print(f"\n=== SWEEP sigma | {atk} ===\n  sigma |  SNR   |  MTD   | byte dung")
            for s in sig_list:
                P, snr = synth_power(lk, args.w_hd, args.w_hw, s, args.seed)
                r = run_cpa(inp, P, atk, args.checkpoints)
                nok = int((r["best"] == r["correct"]).sum())
                rows.append(dict(sigma=s, snr=snr, mtd=r["mtd"], bytes_ok=nok))
                print(f"  {s:5.1f} | {snr:6.2f} | {str(r['mtd']):>6} | {nok}/16")
            if not args.no_plot:
                print("[PLOT]", plot_sweep(rows, N, args.outdir, atk))
            summary["attacks"][atk + "_sweep"] = rows

    # Doc demo_cipher.txt (text->CT tu RTL) neu co, de dua vao dashboard
    demo_rows = None
    if args.demo_cipher and os.path.exists(args.demo_cipher):
        demo_rows = []
        with open(args.demo_cipher) as fdc:
            for line in fdc:
                if line.startswith("#"):
                    continue
                tok = line.split()
                if len(tok) >= 3:
                    pt_hex = tok[1]
                    try:
                        txt = bytes.fromhex(pt_hex).decode("ascii", "replace").replace("\x00", "·")
                    except Exception:
                        txt = "?"
                    demo_rows.append(dict(pt=pt_hex, ct=tok[2], text=txt))

    P, snr = synth_power(lk, args.w_hd, args.w_hw, args.sigma, args.seed)
    key_hex = inp["key"].tobytes().hex()
    for atk in attacks:
        res = run_cpa(inp, P, atk, args.checkpoints)
        report(res, snr)
        if args.reveal:
            print_reveal(res)
        entry = dict(best=res["best"].tobytes().hex(), correct=res["correct"].tobytes().hex(),
                     mtd=res["mtd"], snr=snr, lock=res["lock"].tolist(),
                     rho_key=res["hist"]["rho_key"][-1].round(5).tolist(),
                     rank=res["hist"]["rank"][-1].tolist())
        if atk == "hd_lr":
            mk = inv_key_schedule(res["best"])
            entry["recovered_master_key"] = mk.tobytes().hex()
            print(f" -> Dao key schedule tu K10 doan duoc: master key = {mk.tobytes().hex()}"
                  f"  [{'DUNG' if np.array_equal(mk, inp['key']) else 'SAI'}]")
        else:
            entry["recovered_master_key"] = res["best"].tobytes().hex()
        if not args.no_plot:
            pj = plot_all(res, lk, args.byte, args.outdir, atk, args.sigma)
            for f in pj:
                print("[PLOT]", f)
            if args.dashboard:
                ppow = plot_power_trace(lk, P, args.outdir, atk)
                print("[PLOT]", ppow)
                pngs = {"power": ppow, "spike": pj[1], "time": pj[0], "rank": pj[3]}
                dash = build_dashboard(res, snr, pngs,
                                       os.path.join(args.outdir, f"dashboard_{atk}.html"),
                                       key_hex, demo_rows if atk == attacks[0] else None)
                print("[DASHBOARD]", dash)
        summary["attacks"][atk] = entry

    with open(os.path.join(args.outdir, "cpa_results.json"), "w") as f:
        json.dump(summary, f, indent=2)
    print(f"\n[DONE] {time.time() - t0:.1f}s  -> {args.outdir}/cpa_results.json")


if __name__ == "__main__":
    main()
