# -*- coding: utf-8 -*-
"""
demo_report.py -- Dung bao cao truc quan cho demo SCA AES-128.

Xuat 2 thu:
  - dashboard.png  : 1 trang tong hop (nen sang) de dan vao slide
  - dashboard.html : Interactive Hardware Security Research Dashboard (nen toi,
                     glassmorphism) -- tu chua, mo offline, khong can Internet.

Duoc goi tu run_full_demo.py voi 1 dict `ctx`.
"""
import base64
import html
import io
import json
import os

import numpy as np

# =============================================================================
# Theme: 2 bang mau dung chung cho cac ham ve. TH tro toi bang dang hieu luc.
#   LIGHT -> PNG slide (nen trang).   DARK -> hinh nhung trong HTML (nen toi).
# Cap mau chuoi (key=lam, alt=cam) la cap CVD-safe chuan.
# =============================================================================
LIGHT = dict(key="#257de0", alt="#f47230", bg="#c9c9c9", text="#191919",
             text2="#666666", grid="#e6e6e6", surface="#ffffff")
DARK = dict(key="#4d9fff", alt="#ff9e4d", bg="#3a4150", text="#e7ecf3",
            text2="#93a1b5", grid="#273040", surface="#121925")
TH = LIGHT


def _plt(dark=False):
    global TH
    TH = DARK if dark else LIGHT
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    plt.rcParams.update({
        "figure.dpi": 110, "savefig.dpi": 160, "font.size": 9.5,
        "font.family": "DejaVu Sans",
        "figure.facecolor": TH["surface"], "savefig.facecolor": TH["surface"],
        "axes.facecolor": TH["surface"],
        "axes.edgecolor": TH["text2"], "axes.labelcolor": TH["text"], "axes.titlecolor": TH["text"],
        "axes.titlesize": 10.5, "axes.titleweight": "bold",
        "text.color": TH["text"],
        "xtick.color": TH["text2"], "ytick.color": TH["text2"], "axes.grid": True,
        "grid.color": TH["grid"], "grid.linewidth": 0.8,
        "axes.spines.top": False, "axes.spines.right": False, "legend.frameon": False,
    })
    return plt


def hx(b, group=4):
    s = bytes(b).hex()
    return " ".join(s[i:i + 2 * group] for i in range(0, len(s), 2 * group))


def hx2(b):
    return bytes(b).hex()


def show_chunk(b):
    return "".join(chr(c) if 32 <= c < 127 else f"\\x{c:02x}" for c in b)


# =============================================================================
# Cac do thi thanh phan (ve len 1 Axes, doc mau tu TH)
# =============================================================================
def _band(c0):
    """Mau dai nen cho vong le, dua theo surface hien tai."""
    return "#f3f3f3" if TH is LIGHT else "#1b2433"


def _round_bands(ax, rounds, T, label=True):
    start = 0
    for t in range(1, T + 1):
        if t == T or rounds[t] != rounds[start]:
            if rounds[start] % 2 == 1:
                ax.axvspan(start - 0.5, t - 0.5, color=_band(TH), zorder=0, lw=0)
            if label:
                ax.text((start + t - 1) / 2, 1.0, f"R{rounds[start]}" if rounds[start] > 0 else "DONE",
                        transform=ax.get_xaxis_transform(), ha="center", va="bottom",
                        fontsize=7, color=TH["text2"])
            start = t


def ax_power(ax, ctx):
    P, Pt, rounds = ctx["P"], ctx["P_text"], ctx["rounds"]
    T = P.shape[1]
    x = np.arange(T)
    _round_bands(ax, rounds, T)
    ax.plot(x, P.mean(0), color=TH["bg"], lw=2.2, marker="o", ms=3.5,
            label=f"Trung bình {P.shape[0]} vết ngẫu nhiên")
    ax.plot(x, Pt[0], color=TH["key"], lw=2, marker="o", ms=4,
            label=f"Khối văn bản #0 (σ = {ctx['sigma']:g})")
    ax.set_xlim(-0.5, T - 0.5)
    ax.set_xticks(np.arange(0, T, 2))
    ax.set_xlabel("Chu kỳ clock kể từ START")
    ax.set_ylabel("Công suất mô phỏng (đv. bit lật)")
    ax.set_title("Vết công suất mô phỏng từ RTL: P = HD(state) + HW(sbox) + nhiễu", pad=14)
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.2), ncol=2, fontsize=8)


def ax_corr_time(ax, ctx, byte=0):
    rho = ctx["res"]["rho"]
    k = int(ctx["res"]["correct"][byte])
    T = rho.shape[2]
    x = np.arange(T)
    _round_bands(ax, ctx["rounds"], T)
    for g in range(256):
        if g != k:
            ax.plot(x, rho[byte, g], color=TH["bg"], lw=0.5, zorder=1, alpha=0.7)
    ax.plot(x, rho[byte, k], color=TH["key"], lw=2.2, zorder=3, label=f"Khóa đúng 0x{k:02x}")
    ax.plot([], [], color=TH["bg"], lw=2, label="255 giả thuyết sai")
    ax.set_xlim(-0.5, T - 0.5)
    ax.set_xticks(np.arange(0, T, 4))
    ax.set_xlabel("Chu kỳ clock")
    ax.set_ylabel("Hệ số tương quan ρ")
    ax.set_title(f"Rò rỉ xảy ra KHI NÀO? (byte {byte})", pad=14)
    ax.legend(loc="upper right", fontsize=7.5)


def ax_spike(ax, ctx, byte=0):
    rho = ctx["res"]["rho"]
    k = int(ctx["res"]["correct"][byte])
    score = np.abs(rho[byte]).max(1)
    ax.vlines(np.arange(256), 0, score, color=TH["bg"], lw=1.1)
    ax.vlines([k], 0, [score[k]], color=TH["key"], lw=2.6)
    ax.plot([k], [score[k]], "o", color=TH["key"], ms=8, mec=TH["surface"], mew=2)
    ax.annotate(f"0x{k:02x}\nρ = {score[k]:.3f}", (k, score[k]), xytext=(8, -8),
                textcoords="offset points", color=TH["text"], fontsize=8.5)
    ax.set_xlim(-3, 258)
    ax.set_ylim(0, score.max() * 1.25)
    ax.set_xlabel("Giả thuyết khóa k (0 … 255)")
    ax.set_ylabel("max |ρ| theo thời gian")
    ax.set_title(f"Khóa NÀO? CPA spike byte {byte}")


def ax_corr_traces(ax, ctx, byte=0):
    h = ctx["res"]["hist"]
    n = np.array(h["n"])
    ax.plot(n, h["rho_key"][:, byte], color=TH["key"], lw=2, label="Khóa đúng")
    ax.plot(n, h["rho_wrong"][:, byte], color=TH["alt"], lw=2, label="Giả thuyết sai cao nhất")
    ax.plot(n, 4 / np.sqrt(n), color=TH["text2"], lw=1.1, ls="--", label="Ngưỡng nhiễu 4/√N")
    ax.set_xscale("log")
    ax.set_ylim(0, min(1.0, max(h["rho_wrong"][:, byte].max(), h["rho_key"][:, byte].max()) * 1.1))
    ax.set_xlabel("Số vết N")
    ax.set_ylabel("max |ρ|")
    ax.set_title(f"Tín hiệu tách khỏi nhiễu (byte {byte})")
    ax.legend(fontsize=7.5, loc="upper right")


def ax_rank(ax, ctx):
    h = ctx["res"]["hist"]
    n = np.array(h["n"])
    rk = h["rank"]
    for j in range(16):
        ax.plot(n, rk[:, j] + 1, color=TH["bg"], lw=0.9, alpha=0.8)
    ax.plot(n, rk.mean(1) + 1, color=TH["key"], lw=2.4, label="Hạng trung bình 16 byte (Guessing Entropy)")
    ax.plot([], [], color=TH["bg"], lw=2, label="Từng byte khóa")
    mtd = ctx["res"]["mtd"]
    if mtd:
        ax.axvline(mtd, color=TH["alt"], ls="--", lw=1.4)
        ax.annotate(f"MTD = {mtd} vết\nTừ đây cả 16 byte\nluôn hạng 1",
                    (mtd, 30), xytext=(-10, 0), textcoords="offset points", ha="right",
                    fontsize=8.5, color=TH["text"], va="center")
    ax.set_yscale("log")
    ax.set_ylim(0.8, 300)
    ax.set_xlim(n[0], n[-1])
    ax.set_xlabel("Số vết N")
    ax.set_ylabel("Hạng của khóa đúng (1 = lộ)")
    ax.set_title("Key Rank vs Traces: khóa đúng tụt hạng từ ~128 về 1")
    ax.legend(fontsize=7.5, loc="lower left")


def ax_reveal(ax, ctx):
    from matplotlib.colors import ListedColormap
    h = ctx["res"]["hist"]
    n = np.array(h["n"])
    M = (h["rank"] == 0).T.astype(float)
    off = "#2a3342" if TH is DARK else "#ececec"
    ax.imshow(M, aspect="auto", cmap=ListedColormap([off, TH["key"]]), interpolation="nearest",
              extent=[0, len(n), 15.5, -0.5])
    ticks = np.linspace(0, len(n) - 1, 6).astype(int)
    ax.set_xticks(ticks + 0.5)
    ax.set_xticklabels([str(n[i]) for i in ticks])
    ax.set_yticks(range(16))
    key = ctx["res"]["correct"]
    ax.set_yticklabels([f"{j:2d}: {key[j]:02x}" for j in range(16)], fontsize=7, family="DejaVu Sans Mono")
    ax.grid(False)
    ax.set_xlabel("Số vết N")
    ax.set_title("Bản đồ lộ khóa (sáng = byte đã đoán đúng)")


# =============================================================================
# Dashboard PNG 1 trang (nen sang, cho slide)
# =============================================================================
def build_dashboard_png(ctx, path):
    plt = _plt(dark=False)
    fig = plt.figure(figsize=(17, 11.5))
    gs = fig.add_gridspec(3, 3, height_ratios=[1.0, 1.0, 1.05], hspace=0.55, wspace=0.28,
                          left=0.05, right=0.98, top=0.90, bottom=0.06)
    fig.suptitle("AES-128 Iterative trên FPGA | Demo tấn công kênh kề CPA trên vết rò rỉ mô phỏng từ RTL",
                 fontsize=15, fontweight="bold", color=TH["text"], x=0.05, ha="left", y=0.975)
    fig.text(0.05, 0.937, f"{ctx['team']} | GVHD: {ctx['advisor']} | {ctx['date']} | "
             f"N = {ctx['N']} vết, σ = {ctx['sigma']:g}, SNR = {ctx['snr']:.2f} | mô phỏng: {ctx['backend']}",
             fontsize=9.5, color=TH["text2"])
    ax = fig.add_subplot(gs[0, 0])
    ax.axis("off")
    ok = ctx["key_ok"]
    lines = [
        ("Văn bản gốc", ctx["text"][:46] + ("…" if len(ctx["text"]) > 46 else "")),
        ("Khóa bí mật", hx(ctx["key"])),
        ("Bản mã RTL #0", hx(ctx["blocks"][0]["ct_rtl"])),
        ("Khóa CPA tìm được", hx(ctx["res"]["best"])),
        ("Giải mã bằng khóa đó", ctx["recovered_text"][:46]),
    ]
    y = 0.98
    for lab, val in lines:
        ax.text(0.0, y, lab, fontsize=9, color=TH["text2"], transform=ax.transAxes, va="top")
        ax.text(0.0, y - 0.075, val, fontsize=10.5, color=TH["text"], transform=ax.transAxes, va="top",
                family="DejaVu Sans Mono")
        y -= 0.17
    badge = f"KẾT QUẢ: {ctx['n_ok']}/16 byte | MTD = {ctx['res']['mtd']}" if ok else \
        f"KẾT QUẢ: {ctx['n_ok']}/16 byte (chưa đủ vết)"
    ax.text(0.0, -0.08, badge, fontsize=11, fontweight="bold", color="white", transform=ax.transAxes,
            bbox=dict(boxstyle="round,pad=0.4", fc=TH["key"] if ok else TH["alt"], ec="none"))
    ax_power(fig.add_subplot(gs[0, 1:]), ctx)
    ax_spike(fig.add_subplot(gs[1, 0]), ctx)
    ax_corr_time(fig.add_subplot(gs[1, 1]), ctx)
    ax_corr_traces(fig.add_subplot(gs[1, 2]), ctx)
    ax_rank(fig.add_subplot(gs[2, 0:2]), ctx)
    ax_reveal(fig.add_subplot(gs[2, 2]), ctx)
    fig.savefig(path)
    plt.close(fig)
    return path


def _fig_b64(draw, ctx, size, dark=True):
    plt = _plt(dark=dark)
    fig, ax = plt.subplots(figsize=(size[0], size[1] + (0.5 if draw is ax_power else 0)))
    draw(ax, ctx)
    fig.tight_layout()
    buf = io.BytesIO()
    fig.savefig(buf, format="png")
    plt.close(fig)
    return base64.b64encode(buf.getvalue()).decode()


# =============================================================================
# Du lieu cho JS (state explorer + CPA timeline)
# =============================================================================
OPS = {
    "Plaintext":   ("Bản rõ", "16 byte văn bản đầu vào, xếp theo cột."),
    "AddRoundKey": ("AddRoundKey", "XOR state với khóa vòng Kr (sinh động từ Key Expansion). Tuyến tính."),
    "SubBytes":    ("SubBytes", "Tra bảng S-box phi tuyến. ĐIỂM RÒ RỈ MẠNH NHẤT — đầu ra phụ thuộc trực tiếp (PT ⊕ K)."),
    "ShiftRows":   ("ShiftRows", "Dịch vòng hàng r sang trái r byte. Chỉ là đi dây, khuếch tán giữa các cột."),
    "MixColumns":  ("MixColumns", "Nhân mỗi cột với ma trận [2 3 1 1] trong GF(2⁸). Vòng 10 bỏ bước này."),
}


def _state_steps(steps):
    """Chuyen list (op, round, state16) -> list dict cho JS, kem co bao byte thay doi."""
    out, prev = [], None
    for name, r, st in steps:
        cur = [int(x) for x in st]
        chg = [prev is not None and cur[i] != prev[i] for i in range(16)]
        out.append(dict(op=name, r=int(r), hx=[f"{v:02x}" for v in cur], chg=chg))
        prev = cur
    return out


# =============================================================================
# CSS + JS (chuoi thuong, khong f-string -> tranh xung dot dau ngoac)
# =============================================================================
CSS = r"""
:root{
  --bg0:#0a0e16; --bg1:#0e1420; --card:rgba(22,30,44,.72); --card2:rgba(30,40,58,.55);
  --bd:rgba(120,140,180,.18); --bd2:rgba(120,140,180,.30);
  --t1:#e7ecf3; --t2:#93a1b5; --t3:#64748b;
  --accent:#4d9fff; --accent2:#7cc0ff; --amber:#ffb347; --amber2:#ffcf7a;
  --ok:#34d399; --ok2:#6ee7b7; --bad:#ff5c7a; --bad-glow:rgba(255,92,122,.45);
  --mono:'JetBrains Mono','Fira Code','Cascadia Code',Consolas,'DejaVu Sans Mono',monospace;
  --sans:'Inter','Segoe UI',Roboto,'Helvetica Neue',Arial,sans-serif;
}
*{box-sizing:border-box;margin:0;padding:0}
html{scroll-behavior:smooth}
body{font-family:var(--sans);color:var(--t1);line-height:1.6;
  background:radial-gradient(1200px 700px at 80% -10%,rgba(77,159,255,.10),transparent 60%),
             radial-gradient(900px 600px at -10% 20%,rgba(124,192,255,.06),transparent 55%),
             var(--bg0);
  background-attachment:fixed;min-height:100vh;padding:0 0 70px}
.wrap{max-width:1240px;margin:0 auto;padding:0 22px}
.mono{font-family:var(--mono);font-variant-ligatures:none}

/* ---- header ---- */
header.hero{padding:40px 0 26px;border-bottom:1px solid var(--bd);margin-bottom:28px;
  background:linear-gradient(180deg,rgba(77,159,255,.05),transparent)}
.eyebrow{display:inline-flex;align-items:center;gap:8px;font-size:12px;letter-spacing:.14em;
  text-transform:uppercase;color:var(--accent2);font-weight:600;margin-bottom:12px;
  padding:5px 12px;border:1px solid var(--bd2);border-radius:999px;background:var(--card2)}
.eyebrow .dot{width:7px;height:7px;border-radius:50%;background:var(--bad);
  box-shadow:0 0 10px var(--bad-glow);animation:pulse 1.8s ease-in-out infinite}
@keyframes pulse{0%,100%{opacity:1}50%{opacity:.35}}
h1.title{font-size:30px;font-weight:800;letter-spacing:-.02em;line-height:1.22;
  background:linear-gradient(120deg,#fff,#9fc6ff);-webkit-background-clip:text;
  background-clip:text;-webkit-text-fill-color:transparent;max-width:900px}
.meta{margin-top:14px;display:flex;flex-wrap:wrap;gap:8px 18px;color:var(--t2);font-size:13.5px}
.meta b{color:var(--t1);font-weight:600}
.meta .sep{color:var(--t3)}

/* ---- KPI ---- */
.kpis{display:grid;grid-template-columns:repeat(5,1fr);gap:14px;margin:26px 0 8px}
@media(max-width:980px){.kpis{grid-template-columns:repeat(2,1fr)}}
@media(max-width:560px){.kpis{grid-template-columns:1fr}}
.kpi{position:relative;background:var(--card);border:1px solid var(--bd);border-radius:16px;
  padding:18px 16px 16px;backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px);
  overflow:hidden;transition:transform .18s ease,border-color .18s ease,box-shadow .18s ease}
.kpi:hover{transform:translateY(-3px);border-color:var(--bd2);box-shadow:0 12px 30px rgba(0,0,0,.35)}
.kpi::before{content:"";position:absolute;inset:0 0 auto 0;height:3px;
  background:linear-gradient(90deg,var(--accent),transparent)}
.kpi.good::before{background:linear-gradient(90deg,var(--ok),transparent)}
.kpi.warn::before{background:linear-gradient(90deg,var(--amber),transparent)}
.kpi .lab{font-size:11.5px;letter-spacing:.06em;text-transform:uppercase;color:var(--t2);font-weight:600}
.kpi .val{font-size:27px;font-weight:800;margin:8px 0 2px;letter-spacing:-.02em;font-family:var(--mono)}
.kpi .val.ok{color:var(--ok2)} .kpi .val.ac{color:var(--accent2)} .kpi .val.wm{color:var(--amber2)}
.kpi .sub{font-size:11.5px;color:var(--t3);line-height:1.4}

/* ---- sections / cards ---- */
section{margin-top:38px}
.sec-h{display:flex;align-items:baseline;gap:12px;margin-bottom:16px}
.sec-h .num{font-family:var(--mono);font-size:13px;color:var(--accent);border:1px solid var(--bd2);
  border-radius:8px;padding:3px 9px;background:var(--card2)}
.sec-h h2{font-size:21px;font-weight:700;letter-spacing:-.01em}
.sec-h .hint{margin-left:auto;font-size:12.5px;color:var(--t3)}
.card{background:var(--card);border:1px solid var(--bd);border-radius:18px;padding:22px;
  backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px)}
.card + .card{margin-top:16px}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:16px}
@media(max-width:900px){.grid2{grid-template-columns:1fr}}
.lead{color:var(--t2);font-size:14px;margin-bottom:14px}
.lead b{color:var(--t1)}

/* ---- flow ---- */
.flow{font-family:var(--mono);font-size:12.5px;color:var(--t2);background:rgba(8,12,20,.6);
  border:1px solid var(--bd);border-radius:12px;padding:16px 18px;overflow-x:auto;white-space:pre;line-height:1.7}
.flow b{color:var(--accent2)} .flow .lk{color:var(--bad)}

/* ---- tables ---- */
table{border-collapse:collapse;width:100%;font-size:13px;margin:4px 0}
th,td{border-bottom:1px solid var(--bd);padding:9px 10px;text-align:left;vertical-align:middle}
th{color:var(--t2);font-weight:600;font-size:11.5px;letter-spacing:.04em;text-transform:uppercase}
td.mono,th.mono{font-family:var(--mono);white-space:nowrap}
tr:hover td{background:rgba(120,140,180,.05)}
.tag{display:inline-flex;align-items:center;gap:5px;font-size:12px;font-weight:600;
  padding:3px 9px;border-radius:7px}
.tag.ok{color:var(--ok2);background:rgba(52,211,153,.12);border:1px solid rgba(52,211,153,.3)}
.tag.bad{color:var(--bad);background:rgba(255,92,122,.12);border:1px solid rgba(255,92,122,.3)}

/* ---- state matrix explorer ---- */
.round-tabs{display:flex;flex-wrap:wrap;gap:7px;margin-bottom:18px}
.round-tabs button{font-family:var(--mono);font-size:12.5px;color:var(--t2);cursor:pointer;
  background:var(--card2);border:1px solid var(--bd);border-radius:9px;padding:7px 12px;
  transition:all .14s ease}
.round-tabs button:hover{color:var(--t1);border-color:var(--bd2)}
.round-tabs button.active{color:#06101f;background:linear-gradient(120deg,var(--accent),var(--accent2));
  border-color:transparent;font-weight:700;box-shadow:0 6px 18px rgba(77,159,255,.35)}
.round-tabs button.leak{position:relative}
.round-tabs button.leak::after{content:"";position:absolute;top:-3px;right:-3px;width:8px;height:8px;
  border-radius:50%;background:var(--bad);box-shadow:0 0 8px var(--bad-glow)}
.steps{display:flex;gap:14px;flex-wrap:wrap;align-items:stretch}
.stepbox{flex:1 1 210px;min-width:200px;background:rgba(8,12,20,.5);border:1px solid var(--bd);
  border-radius:14px;padding:14px;animation:fadein .35s ease}
@keyframes fadein{from{opacity:0;transform:translateY(6px)}to{opacity:1;transform:none}}
.stepbox.leak{border-color:rgba(255,92,122,.45);box-shadow:inset 0 0 30px rgba(255,92,122,.07)}
.stepbox h4{font-size:13.5px;margin-bottom:3px;display:flex;align-items:center;gap:7px}
.stepbox h4 .ldot{width:7px;height:7px;border-radius:50%;background:var(--bad);box-shadow:0 0 8px var(--bad-glow)}
.stepbox .desc{font-size:11px;color:var(--t3);line-height:1.4;margin-bottom:11px;min-height:30px}
.mat{display:grid;grid-template-columns:repeat(4,1fr);gap:5px}
.mat span{font-family:var(--mono);font-size:13px;text-align:center;padding:7px 0;border-radius:7px;
  background:rgba(120,140,180,.08);color:var(--t2);transition:all .25s ease}
.mat span.chg{background:rgba(77,159,255,.18);color:var(--accent2);
  box-shadow:inset 0 0 0 1px rgba(77,159,255,.4)}
.stepbox.leak .mat span.chg{background:rgba(255,179,71,.16);color:var(--amber2);
  box-shadow:inset 0 0 0 1px rgba(255,179,71,.45)}
.rk-badge{margin-top:14px;font-size:12px;color:var(--t2)}
.rk-badge .tag{margin-left:6px}

/* ---- physics ---- */
.formula{font-family:var(--mono);font-size:17px;color:var(--accent2);text-align:center;
  padding:16px;background:rgba(8,12,20,.5);border:1px solid var(--bd);border-radius:12px;margin:6px 0 14px}
.chips{display:flex;flex-wrap:wrap;gap:8px;margin-top:10px}
.chip{font-size:12px;color:var(--t2);background:var(--card2);border:1px solid var(--bd);
  border-radius:8px;padding:5px 10px}
.chip b{color:var(--t1)}

/* ---- CPA timeline ---- */
.tl-ctrl{display:flex;align-items:center;gap:14px;flex-wrap:wrap;margin-bottom:16px}
.tl-ctrl button{font-family:var(--sans);font-weight:600;font-size:13px;cursor:pointer;color:#06101f;
  background:linear-gradient(120deg,var(--accent),var(--accent2));border:none;border-radius:10px;
  padding:9px 18px;transition:transform .12s ease,box-shadow .12s ease}
.tl-ctrl button:hover{transform:translateY(-1px);box-shadow:0 8px 20px rgba(77,159,255,.35)}
.tl-ctrl input[type=range]{flex:1;min-width:180px;accent-color:var(--accent);height:5px}
.tl-stat{font-family:var(--mono);font-size:13px;color:var(--t2);white-space:nowrap}
.tl-stat b{color:var(--accent2)}
.keyrow{display:grid;grid-template-columns:repeat(16,1fr);gap:5px;margin:4px 0 8px}
@media(max-width:760px){.keyrow{grid-template-columns:repeat(8,1fr)}}
.kb{font-family:var(--mono);font-size:13px;text-align:center;padding:10px 0;border-radius:8px;
  position:relative;transition:all .3s cubic-bezier(.2,.8,.2,1);
  background:rgba(120,140,180,.08);color:var(--t3);border:1px solid transparent}
.kb .ix{position:absolute;top:2px;left:4px;font-size:8px;color:var(--t3)}
.kb.on{background:rgba(52,211,153,.16);color:var(--ok2);border-color:rgba(52,211,153,.5);
  box-shadow:0 0 14px rgba(52,211,153,.25)}
.kb.just{background:rgba(255,179,71,.2);color:var(--amber2);border-color:rgba(255,179,71,.6);
  box-shadow:0 0 16px rgba(255,179,71,.4)}
.tl-msg{font-size:12.5px;color:var(--t2);min-height:20px;margin-top:4px}
.tl-msg .up{color:var(--ok2)} .tl-msg .dn{color:var(--bad)}
.milestones{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-top:18px}
@media(max-width:760px){.milestones{grid-template-columns:repeat(2,1fr)}}
.ms{background:rgba(8,12,20,.45);border:1px solid var(--bd);border-radius:12px;padding:14px;cursor:pointer;
  transition:all .15s ease}
.ms:hover{border-color:var(--bd2);transform:translateY(-2px)}
.ms .n{font-family:var(--mono);font-size:20px;font-weight:800;color:var(--accent2)}
.ms .d{font-size:12px;color:var(--t2);margin-top:4px}
.ms.full .n{color:var(--ok2)}

/* ---- plots ---- */
.plots{display:grid;grid-template-columns:1fr 1fr;gap:16px;margin-top:4px}
@media(max-width:900px){.plots{grid-template-columns:1fr}}
.plot{background:rgba(8,12,20,.4);border:1px solid var(--bd);border-radius:14px;padding:12px;overflow:hidden}
.plot.wide{grid-column:1/-1}
.plot img{width:100%;display:block;border-radius:8px}
.plot .cap{font-size:12px;color:var(--t3);margin-top:8px;line-height:1.45}

/* ---- proof ---- */
.proof{display:grid;gap:12px}
.proof .row{display:grid;grid-template-columns:230px 1fr;gap:14px;align-items:center;
  background:rgba(8,12,20,.4);border:1px solid var(--bd);border-radius:12px;padding:14px 16px}
@media(max-width:700px){.proof .row{grid-template-columns:1fr}}
.proof .row .k{font-size:12.5px;color:var(--t2);font-weight:600}
.proof .row .v{font-family:var(--mono);font-size:14px;color:var(--t1);word-break:break-all}
.proof .row.match{border-color:rgba(52,211,153,.4);background:rgba(52,211,153,.06)}
.verdict{margin-top:18px;padding:20px;border-radius:14px;border:1px solid rgba(255,92,122,.3);
  background:linear-gradient(120deg,rgba(255,92,122,.08),rgba(255,179,71,.05));font-size:14.5px;line-height:1.65}
.verdict b{color:var(--amber2)}
.callout{border-left:3px solid var(--accent);background:rgba(77,159,255,.07);padding:12px 16px;
  border-radius:0 10px 10px 0;font-size:13.5px;color:var(--t2);margin:14px 0}
.callout b{color:var(--t1)}
.warnbox{border-left:3px solid var(--amber);background:rgba(255,179,71,.07);padding:12px 16px;
  border-radius:0 10px 10px 0;font-size:13.5px;color:var(--t2);margin:14px 0}
footer{margin-top:44px;padding-top:20px;border-top:1px solid var(--bd);color:var(--t3);font-size:12px;text-align:center}
.limits{font-size:12.5px;color:var(--t3);line-height:1.7}
.limits b{color:var(--t2)}
"""

JS = r"""
const DATA = __DATA__;
const $ = (s, r=document) => r.querySelector(s);

// ---------- State Matrix Explorer ----------
(function(){
  const steps = DATA.state_steps, match = DATA.round_match;
  const tabsEl = $('#round-tabs'), stepsEl = $('#steps');
  const rounds = [...new Set(steps.map(s=>s.r))].sort((a,b)=>a-b);
  function cell(hx, chg, leak){
    return `<span class="${chg?'chg':''}">${hx}</span>`;
  }
  function render(r){
    const subset = steps.filter(s=>s.r===r);
    stepsEl.innerHTML = subset.map(s=>{
      const leak = (s.op==='SubBytes' && r===1);
      const desc = (DATA.ops[s.op]||['',''])[1];
      const cells = s.hx.map((h,i)=>cell(h, s.chg[i], leak)).join('');
      return `<div class="stepbox ${leak?'leak':''}">
        <h4>${leak?'<span class="ldot"></span>':''}${(DATA.ops[s.op]||[s.op])[0]}</h4>
        <div class="desc">${desc}</div><div class="mat">${cells}</div></div>`;
    }).join('');
    const cyc = match[r];
    const badge = cyc!==null && cyc!==undefined
      ? `<span class="tag ok">✓ RTL dbg_state khớp @ chu kỳ ${cyc}</span>`
      : `<span class="tag bad">RTL không thấy</span>`;
    stepsEl.insertAdjacentHTML('beforeend',
      `<div class="rk-badge" style="flex-basis:100%">Đối chứng phần cứng vòng ${r}: ${badge}</div>`);
    [...tabsEl.children].forEach(b=>b.classList.toggle('active', +b.dataset.r===r));
  }
  tabsEl.innerHTML = rounds.map(r=>{
    const leak = r===1 ? 'leak':'';
    const lab = r===0 ? 'R0 · Init' : (r===10 ? 'R10 · Final' : 'R'+r);
    return `<button class="${leak}" data-r="${r}">${lab}</button>`;
  }).join('');
  tabsEl.addEventListener('click', e=>{ if(e.target.dataset.r) render(+e.target.dataset.r); });
  render(1);
})();

// ---------- CPA Disclosure Timeline ----------
(function(){
  const ev = DATA.events;
  const row = $('#keyrow'), slider = $('#tl-slider'), stat = $('#tl-stat'),
        msg = $('#tl-msg'), playBtn = $('#tl-play');
  slider.max = ev.length-1; slider.value = ev.length-1;
  let prevOn = [];
  function draw(i, animate=true){
    const e = ev[i];
    const onNow = e.cells.map(c=>c[1]);
    row.innerHTML = e.cells.map((c,j)=>{
      const just = animate && onNow[j] && !prevOn[j];
      const cls = c[1] ? (just?'kb just':'kb on') : 'kb';
      return `<div class="${cls}"><span class="ix">${j}</span>${c[0]}</div>`;
    }).join('');
    prevOn = onNow;
    stat.innerHTML = `N = <b>${e.n}</b> vết &nbsp;·&nbsp; <b>${e.cnt}</b>/16 byte`;
    let m = e.msg;
    m = m.replace(/lộ thêm byte [0-9,]+/g, s=>`<span class="up">${s}</span>`)
         .replace(/mất byte [0-9,]+ \(nhiễu\)/g, s=>`<span class="dn">${s}</span>`);
    msg.innerHTML = m;
  }
  slider.addEventListener('input', ()=>{ prevOn=[]; draw(+slider.value, false); });
  let timer=null;
  playBtn.addEventListener('click', ()=>{
    if(timer){ clearInterval(timer); timer=null; playBtn.textContent='▶ Phát lại tiến trình'; return; }
    let i=0; prevOn=[]; playBtn.textContent='⏸ Dừng';
    draw(0); slider.value=0;
    timer=setInterval(()=>{
      i++; if(i>=ev.length){ clearInterval(timer); timer=null; playBtn.textContent='▶ Phát lại tiến trình'; return; }
      slider.value=i; draw(i);
    }, 420);
  });
  document.querySelectorAll('.ms').forEach(el=>{
    el.addEventListener('click', ()=>{
      const target = +el.dataset.n; let bi=0;
      for(let k=0;k<ev.length;k++){ if(ev[k].n<=target) bi=k; }
      prevOn=[]; slider.value=bi; draw(bi, false);
      $('#keyrow').scrollIntoView({behavior:'smooth',block:'center'});
    });
  });
  draw(ev.length-1, false);
})();
"""


# =============================================================================
# HTML
# =============================================================================
def build_html(ctx, path, qa=None):
    e = html.escape
    res, h = ctx["res"], ctx["res"]["hist"]
    ok = ctx["key_ok"]

    imgs = {
        "power": _fig_b64(ax_power, ctx, (10, 3.6)),
        "spike": _fig_b64(ax_spike, ctx, (6, 3.6)),
        "ctime": _fig_b64(ax_corr_time, ctx, (6, 3.6)),
        "ctr": _fig_b64(ax_corr_traces, ctx, (6, 3.6)),
        "rank": _fig_b64(ax_rank, ctx, (10, 3.8)),
        "reveal": _fig_b64(ax_reveal, ctx, (6, 4.2)),
    }

    data = dict(
        state_steps=_state_steps(ctx["steps"]),
        round_match={r["r"]: r["cyc"] for r in ctx["round_rows"]},
        events=[dict(n=ev["n"], msg=ev["msg"], cnt=ev["cnt"],
                     cells=[[v, bool(o)] for v, o in ev["cells"]]) for ev in ctx["events"]],
        ops={k: [v[0], v[1]] for k, v in OPS.items()},
    )
    data_json = json.dumps(data, ensure_ascii=False)

    mtd = res["mtd"]
    # milestone traces (chon tu events)
    def cnt_at(nmax):
        c = 0
        for ev in ctx["events"]:
            if ev["n"] <= nmax:
                c = ev["cnt"]
        return c
    ms = [(100, cnt_at(100)), (225, cnt_at(225)), (450, cnt_at(450)),
          (mtd or ctx["events"][-1]["n"], 16)]

    o = []
    w = o.append
    w("<!DOCTYPE html><html lang='vi'><head><meta charset='utf-8'>")
    w("<meta name='viewport' content='width=device-width,initial-scale=1'>")
    w(f"<title>SCA AES-128 Dashboard · {e(ctx['date'])}</title>")
    w("<style>" + CSS + "</style></head><body>")

    # ---------- HEADER ----------
    w("<header class='hero'><div class='wrap'>")
    w("<span class='eyebrow'><span class='dot'></span>Hardware Security Research · Side-Channel Analysis</span>")
    w("<h1 class='title'>Nghiên cứu thiết kế và đánh giá an toàn kênh kề (Side-Channel) "
      "của AES-128 trên FPGA</h1>")
    w("<div class='meta'>"
      f"<span><b>{e(ctx['team'])}</b></span><span class='sep'>|</span>"
      f"<span>GVHD: <b>{e(ctx['advisor'])}</b></span><span class='sep'>|</span>"
      f"<span>{e(ctx['date'])}</span></div>")
    w("<div class='meta'>"
      f"<span>Lõi <b>AES-128 Iterative</b> ({ctx['latency']} clock/khối, M9K ROM)</span><span class='sep'>·</span>"
      f"<span>Mô phỏng: <b>{e(ctx['backend'])}</b></span><span class='sep'>·</span>"
      "<span>Đánh giá: <b>Pearson CPA</b></span></div>")
    w("</div></header>")

    w("<div class='wrap'>")

    # ---------- KPI ----------
    w("<div class='kpis'>")
    kpi = [
        ("good" if ctx["ct_ok"] else "warn", "RTL Verification",
         f"{ctx['n_blk_ok']}/{len(ctx['blocks'])}", "ok" if ctx["ct_ok"] else "wm",
         "khối khớp chuẩn NIST (FIPS-197)"),
        ("", "Traces Collected", f"{ctx['N']}", "ac", "mẫu năng lượng mô phỏng từ RTL"),
        ("", "Leakage Model", "HW · HD", "ac", "HW S-box vòng 1 · HD state vòng 10"),
        ("good" if ok else "warn", "Key Recovery", f"{ctx['n_ok']}/16", "ok" if ok else "wm",
         "byte khóa (128-bit) phục hồi"),
        ("good" if mtd else "warn", "MTD", f"{mtd if mtd else '—'}", "ac",
         "số vết tối thiểu để lộ khóa"),
    ]
    for cls, lab, val, vc, sub in kpi:
        w(f"<div class='kpi {cls}'><div class='lab'>{lab}</div>"
          f"<div class='val {vc}'>{val}</div><div class='sub'>{sub}</div></div>")
    w("</div>")

    # flow
    w("<div class='card' style='margin-top:16px'><div class='flow'>"
      "  Văn bản <b>──PKCS#7──►</b> khối 16 B <b>──►</b> [ RTL aes128_iter_core ] <b>──►</b> Bản mã (ECB)\n"
      "                                          │ <b>dbg_state / dbg_sbox</b> mỗi chu kỳ\n"
      "                                          ▼\n"
      "  N bản rõ ngẫu nhiên <b>──►</b> vết rò rỉ <b>──►</b> P=HD+HW+nhiễu <b>──►</b> "
      "<span class='lk'>CPA 16×256 giả thuyết</span> <b>──►</b> Khóa <b>──►</b> Giải mã"
      "</div></div>")

    # ---------- MODULE 2 ----------
    w("<section><div class='sec-h'><span class='num'>01</span>"
      "<h2>Pipeline dữ liệu & biến đổi 10 vòng</h2>"
      "<span class='hint'>bấm chọn vòng để xem ma trận state</span></div>")
    w("<div class='card'>")
    w(f"<p class='lead'><b>Văn bản gốc</b> ({len(ctx['text_bytes'])} byte UTF-8): "
      f"<span class='mono'>{e(ctx['text'])}</span><br>"
      f"<b>Khóa bí mật</b>: <span class='mono'>{hx(ctx['key'])}</span></p>")
    w(f"<div class='callout'><b>Đệm PKCS#7:</b> thiếu p byte để đủ bội 16 thì thêm p byte giá trị p "
      f"(đủ 16 vẫn thêm 1 khối 0x10). Ở đây thêm {ctx['pad']} byte "
      f"<span class='mono'>0x{ctx['pad']:02x}</span> → {len(ctx['blocks'])} khối.</div>")
    w("<table><thead><tr><th>#</th><th>Đoạn văn bản</th><th class='mono'>Plaintext (hex)</th>"
      "<th class='mono'>Ciphertext RTL</th><th>NIST</th></tr></thead><tbody>")
    for b in ctx["blocks"]:
        w(f"<tr><td>{b['i']}</td><td class='mono'>{e(show_chunk(b['pt']))}</td>"
          f"<td class='mono'>{hx(b['pt'])}</td><td class='mono'>{hx(b['ct_rtl'])}</td>"
          f"<td><span class='tag {'ok' if b['ok'] else 'bad'}'>{'✓ khớp' if b['ok'] else '✗ sai'}</span></td></tr>")
    w("</tbody></table>")
    w("<div class='warnbox'>Chế độ ghép khối ở đây là <b>ECB</b> (mỗi khối mã độc lập), đủ để kiểm chứng lõi. "
      "Hệ thống thật cần CBC/CTR/GCM để hai khối rõ giống nhau không cho ra hai khối mã giống nhau.</div>")
    w("</div>")

    # state explorer
    w("<div class='card' style='margin-top:16px'>"
      "<div class='sec-h' style='margin-bottom:12px'><h2 style='font-size:16px'>Interactive State Matrix Explorer</h2>"
      "<span class='hint'>ô sáng = byte vừa thay đổi · ma trận 4×4 cột-trước (FIPS-197)</span></div>"
      "<div class='round-tabs' id='round-tabs'></div><div class='steps' id='steps'></div></div>")
    w("</section>")

    # ---------- MODULE 3 ----------
    w("<section><div class='sec-h'><span class='num'>02</span>"
      "<h2>Nguyên lý vật lý & mô hình hóa rò rỉ công suất</h2></div>")
    w("<div class='grid2'>")
    w("<div class='card'>")
    w("<div class='formula'>P ≈ α · C · V<sub>dd</sub>² · f</div>")
    w("<p class='lead'>CMOS tiêu thụ năng lượng động khi bit <b>lật</b>. Mỗi lần nạp/xả điện dung dây nối "
      "sinh ra dòng tức thời trên lưới nguồn V<sub>CCINT</sub>. Số bit lật của thanh ghi state và ngõ ra "
      "S-box phụ thuộc trực tiếp vào (PT ⊕ K), nên <b>công suất mang thông tin về khóa</b>.</p>")
    w("<div class='chips'>"
      "<span class='chip'><b>Probe A</b> · Hamming Distance thanh ghi state</span>"
      "<span class='chip'><b>Probe B</b> · Hamming Weight ngõ ra S-box</span>"
      "<span class='chip'><b>2 pha/vòng</b> · Phase 0 nạp ROM, Phase 1 datapath</span>"
      "</div>")
    w("</div>")
    w(f"<div class='card'><div class='plot' style='border:none;padding:0'>"
      f"<img src='data:image/png;base64,{imgs['power']}'>"
      f"<div class='cap'>Dạng sóng công suất mô phỏng. Mốc <b>t=[1,2]</b> là pha SubBytes vòng 1 "
      "(điểm tấn công), mốc <b>t=20</b> là pha chốt bản mã vòng 10. Cấu trúc răng cưa do kiến trúc 2 pha.</div>"
      "</div></div>")
    w("</div></section>")

    # ---------- MODULE 4 ----------
    w("<section><div class='sec-h'><span class='num'>03</span>"
      "<h2>Trực quan hóa bẻ khóa CPA theo tiến trình</h2>"
      "<span class='hint'>kéo thanh trượt hoặc bấm ▶ để xem khóa lộ dần</span></div>")
    w("<div class='card'>")
    w("<div class='tl-ctrl'>"
      "<button id='tl-play'>▶ Phát lại tiến trình</button>"
      "<input type='range' id='tl-slider' min='0' value='0'>"
      "<span class='tl-stat' id='tl-stat'></span></div>")
    w("<div class='keyrow' id='keyrow'></div>")
    w("<div class='tl-msg' id='tl-msg'></div>")
    w("<div class='milestones'>")
    labels = ["Phân lập ứng viên đầu", "Khóa bắt đầu nổi lên", "Gần hoàn tất", "LỘ DIỆN HOÀN TOÀN"]
    for idx, (n, c) in enumerate(ms):
        full = "full" if c >= 16 else ""
        w(f"<div class='ms {full}' data-n='{n}'><div class='n'>{c}/16</div>"
          f"<div class='d'>Trace {n} · {labels[idx]}</div></div>")
    w("</div></div>")

    # plots grid
    w("<div class='card' style='margin-top:16px'>"
      "<div class='sec-h' style='margin-bottom:12px'><h2 style='font-size:16px'>Research Plots</h2></div>"
      "<div class='plots'>")
    w(f"<div class='plot'><img src='data:image/png;base64,{imgs['spike']}'>"
      "<div class='cap'>Khóa đúng (đỉnh lam) vượt trội 255 giả thuyết sai (ρ<sub>sai</sub> &lt; 0.10).</div></div>")
    w(f"<div class='plot'><img src='data:image/png;base64,{imgs['ctime']}'>"
      "<div class='cap'>ρ chỉ nhô cao tại vòng 1. Sau MixColumns mỗi byte phụ thuộc 4 byte khóa → giả thuyết 1 byte mất tác dụng.</div></div>")
    w(f"<div class='plot'><img src='data:image/png;base64,{imgs['ctr']}'>"
      "<div class='cap'>Giả thuyết sai giảm theo 1/√N (thuần nhiễu); khóa đúng hội tụ về ρ thật. Giao điểm = số vết cần.</div></div>")
    w(f"<div class='plot'><img src='data:image/png;base64,{imgs['reveal']}'>"
      "<div class='cap'>Bản đồ lộ khóa: mỗi hàng 1 byte, ô sáng = đang xếp hạng 1.</div></div>")
    w(f"<div class='plot wide'><img src='data:image/png;base64,{imgs['rank']}'>"
      f"<div class='cap'><b>MTD (Minimum Traces to Disclose)</b>: số vết tối thiểu mà từ đó cả 16 byte luôn hạng 1. "
      f"Ở đây MTD = {mtd}. Đây là thước đo bảo mật chính — biện pháp chống (masking/hiding) đánh giá bằng mức tăng MTD.</div></div>")
    w("</div></div></section>")

    # ---------- MODULE 5 ----------
    w("<section><div class='sec-h'><span class='num'>04</span>"
      "<h2>Bằng chứng giải mã thực nghiệm (End-to-End PoC)</h2></div>")
    w("<div class='card'><div class='proof'>")
    w(f"<div class='row'><div class='k'>Khóa bí mật nạp trong RTL</div>"
      f"<div class='v'>{hx(ctx['key'])}</div></div>")
    w(f"<div class='row match'><div class='k'>Khóa bóc tách bằng CPA</div>"
      f"<div class='v'>{hx(res['best'])} &nbsp;<span class='tag ok'>KHỚP {ctx['n_ok']*100//16}%</span></div></div>")
    w(f"<div class='row match'><div class='k'>Giải mã ngược bằng khóa CPA</div>"
      f"<div class='v'>\"{e(ctx['recovered_text'])}\" &nbsp;<span class='tag ok'>TOÀN VẸN</span></div></div>")
    w("</div>")
    w("<div class='verdict'>Minh chứng thực nghiệm: kiến trúc AES-128 chuẩn NIST dù <b>an toàn tuyệt đối "
      "về mặt toán học</b> vẫn bị <b>vô hiệu hóa hoàn toàn bởi phân tích kênh kề (CPA)</b> nếu triển khai "
      "phần cứng không có giải pháp che dấu năng lượng (Masking / Hiding).</div>")
    w("</div></section>")

    # ---------- limits ----------
    w("<section><div class='sec-h'><span class='num'>05</span><h2>Giới hạn & hướng phát triển</h2></div>")
    w("<div class='card'><div class='limits'>"
      "• Rò rỉ là <b>mô hình hành vi</b> từ RTL (HD/HW + nhiễu Gauss), chưa phải đo dao động ký trên chip; "
      "glitch tổ hợp, coupling và jitter chưa được mô hình hóa.<br>"
      "• Kết quả đánh giá <b>khả năng bị khai thác của kiến trúc</b>; bước tiếp theo là đo thật "
      "(ChipWhisperer / oscilloscope) để hiệu chỉnh σ.<br>"
      "• Hướng chống: <b>masking</b> (che giá trị trung gian bằng mặt nạ ngẫu nhiên) và <b>hiding</b> "
      "(làm phẳng công suất), đánh giá lại bằng cùng pipeline để so MTD trước/sau.<br>"
      f"• Thông số lần chạy: N = {ctx['N']}, σ = {ctx['sigma']:g}, seed = {ctx['seed']}, "
      "w<sub>HD</sub> = w<sub>HW</sub> = 1.</div></div></section>")

    w("<footer>AES-128 Side-Channel Research Dashboard · tạo tự động từ pipeline RTL → ModelSim → CPA · "
      f"{e(ctx['date'])}</footer>")
    w("</div>")  # wrap

    w("<script>" + JS.replace("__DATA__", data_json) + "</script>")
    w("</body></html>")

    with open(path, "w", encoding="utf-8") as f:
        f.write("".join(o))
    return path
