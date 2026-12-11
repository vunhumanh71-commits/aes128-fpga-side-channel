#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
run_full_demo.py -- Pipeline 1 cham: Van ban -> RTL (ModelSim batch) -> CPA live -> Dashboard

  [1/5] Chuan bi   : chuoi ASCII -> PKCS#7 -> sim/demo_pt.hex
  [2/5] Mo phong   : vsim -c -do "do run_sca_sim.do N SEED BLOCKS KEY; quit -f"
                     (hoac iverilog neu khong co ModelSim: --sim iverilog)
  [3/5] Kiem chung : CT RTL == AES Python, doi chieu state tung vong
  [4/5] CPA live   : in tien trinh boc tach khoa theo so vet, giai ma ban ma bang khoa tim duoc
  [5/5] Bao cao    : demo_out/dashboard.html + dashboard.png (+ mo trinh duyet)

Vi du:
  python py/run_full_demo.py
  python py/run_full_demo.py --text "hello 23DDTA1 toi la Manh va An" --n 2000 --sigma 4
  python py/run_full_demo.py --skip-sim          # dung lai trace cu, chi chay CPA + bao cao
  python py/run_full_demo.py --live-delay 0.08   # cham lai de trinh dien truoc hoi dong
  python py/run_full_demo.py --vsim "C:/intelFPGA_lite/20.1/modelsim_ase/win32aloem/vsim.exe"
"""
import argparse
import datetime
import glob
import os
import shutil
import subprocess
import sys
import time
import webbrowser

import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import aes_cpa_attack as cpa      # noqa: E402
import demo_report as rep          # noqa: E402

ROOT = os.path.dirname(HERE)
SIM_DIR = os.path.join(ROOT, "sim")
RTL_DIR = os.path.join(ROOT, "rtl")
STUB_DIR = os.path.join(ROOT, "rtl_stub")
TB_FILE = os.path.join(ROOT, "tb", "tb_aes_sca_trace.v")
DEFAULT_TEXT = "hello 23DDTA1 toi la Manh va An"
NIST_KEY = "2b7e151628aed2a6abf7158809cf4f3c"
MAX_BLOCKS = 64

# ---------------------------------------------------------------------------
# Console: UTF-8 + mau ANSI (Windows 10+)
# ---------------------------------------------------------------------------
try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass
if os.name == "nt":
    os.system("")                  # bat VT100 tren cmd
USE_COLOR = sys.stdout.isatty()


def c(s, code):
    return f"\033[{code}m{s}\033[0m" if USE_COLOR else s


def step(i, title):
    print("\n" + c(f"[{i}/5] {title}", "1;36"))
    print(c("-" * 72, "2"))


def die(msg):
    print(c(f"[LỖI] {msg}", "1;31"))
    sys.exit(1)


# =============================================================================
# 1. Chuan bi du lieu
# =============================================================================
def pkcs7(data, bs=16):
    p = bs - len(data) % bs
    return data + bytes([p]) * p, p


def pkcs7_unpad(data):
    p = data[-1] if data else 0
    if 1 <= p <= 16 and data.endswith(bytes([p]) * p):
        return data[:-p], True
    return data, False


def prepare_text(text):
    raw = text.encode("utf-8")
    padded, p = pkcs7(raw)
    blocks = [padded[i:i + 16] for i in range(0, len(padded), 16)]
    if len(blocks) > MAX_BLOCKS:
        die(f"Văn bản quá dài: {len(blocks)} khối > {MAX_BLOCKS} (giới hạn MAX_TEXT trong TB)")
    with open(os.path.join(SIM_DIR, "demo_pt.hex"), "w") as f:
        f.write("\n".join(b.hex() for b in blocks) + "\n")
    return raw, blocks, p


# =============================================================================
# 2. Mo phong
# =============================================================================
def find_vsim(user_path):
    if user_path:
        return user_path if os.path.isfile(user_path) else die(f"Không thấy vsim tại {user_path}")
    p = shutil.which("vsim")
    if p:
        return p
    env = os.environ.get("MODELSIM_BIN")
    cands = [os.path.join(env, "vsim.exe")] if env else []
    pats = ["C:/intelFPGA*/*/modelsim_ase/win32aloem/vsim.exe", "C:/intelFPGA*/*/modelsim_ae/win32aloem/vsim.exe",
            "C:/intelFPGA*/*/questa_fse/win64/vsim.exe", "C:/altera/*/modelsim_ase/win32aloem/vsim.exe",
            "D:/intelFPGA*/*/modelsim_ase/win32aloem/vsim.exe", "D:/intelFPGA*/*/questa_fse/win64/vsim.exe",
            os.path.expanduser("~/intelFPGA*/*/modelsim_ase/linuxaloem/vsim"),
            os.path.expanduser("~/intelFPGA*/*/questa_fse/bin/vsim")]
    for pat in pats:
        cands += sorted(glob.glob(pat), reverse=True)
    return next((x for x in cands if os.path.isfile(x)), None)


def rtl_files():
    files = sorted(glob.glob(os.path.join(RTL_DIR, "*.v")))
    if files:
        return files, False
    stub = sorted(glob.glob(os.path.join(STUB_DIR, "*.v")))
    if stub:
        return stub, True
    die(f"Không có file .v trong {RTL_DIR}")


def run_stream(cmd, cwd, log_path, env=None):
    """Chay lenh, in song song ra man hinh (thut le) va ghi log."""
    print(c("  $ " + " ".join(f'"{x}"' if " " in x else x for x in cmd), "2"))
    with open(log_path, "w", encoding="utf-8") as log:
        # stdin=DEVNULL: neu .do dung giua chung, vsim -c khong treo cho nhap lenh
        proc = subprocess.Popen(cmd, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace")
        for line in proc.stdout:
            log.write(line)
            s = line.rstrip().lstrip("# ").rstrip()
            if s.startswith("echo ") or s.startswith("sca_die"):
                continue                       # ModelSim lap lai ca dong lenh -> bo qua
            if ("[TB]" in s or s.startswith("DO>") or "** Error" in s or "FATAL" in s
                    or "ERROR" in s or "** Warning" in s and "vlog" not in s):
                col = "31" if ("FATAL" in s or "Error" in s or "ERROR" in s) else (
                    "33" if ("WARN" in s or "Warning" in s) else "0")
                print("  " + c(s, col))
        proc.wait()
    return proc.returncode


def simulate(args, n_blocks):
    for f in ("traces_input.txt", "traces_leakage_raw.txt", "demo_text_io.txt", "demo_text_leak.txt"):
        fp = os.path.join(SIM_DIR, f)
        if os.path.exists(fp):
            os.remove(fp)
    backend = args.sim
    vsim = None
    if backend in ("auto", "modelsim"):
        vsim = find_vsim(args.vsim)
        if vsim:
            backend = "modelsim"
        elif backend == "modelsim":
            die("Không tìm thấy vsim. Thêm thư mục ModelSim vào PATH hoặc dùng --vsim <đường dẫn vsim.exe>")
        else:
            backend = "iverilog" if shutil.which("iverilog") else die(
                "Không có ModelSim lẫn iverilog. Cài một trong hai hoặc chỉ định --vsim.")
    log = os.path.join(SIM_DIR, "sim_log.txt")
    t0 = time.time()
    if backend == "modelsim":
        print(f"  ModelSim: {vsim}")
        # 3 lop chi dinh thu muc doc lap (khong phu thuoc [info script] cua ModelSim):
        #   (a) bien moi truong SCA_SIM_DIR / SCA_RTL_DIR
        #   (b) lenh Tcl "cd {...}" ngay dau chuoi -do (dau / va {} chiu duoc dau cach)
        #   (c) cwd cua tien trinh vsim = sim/
        sim_tcl = os.path.abspath(SIM_DIR).replace("\\", "/")
        do_path = sim_tcl + "/run_sca_sim.do"
        do = (f"cd {{{sim_tcl}}}; do {{{do_path}}} {args.n} {args.seed} {n_blocks} {args.key}; quit -f")
        env = dict(os.environ, SCA_SIM_DIR=os.path.abspath(SIM_DIR), SCA_RTL_DIR=os.path.abspath(RTL_DIR))
        rc = run_stream([vsim, "-c", "-do", do], SIM_DIR, log, env=env)
        label = "ModelSim (batch)"
        if "WARN_STUB" in open(log, encoding="utf-8", errors="replace").read():
            print(c("  [CẢNH BÁO] rtl/ trống -> ModelSim đã dùng rtl_stub (KHÔNG phải core thật)", "1;33"))
            label += " + rtl_stub"
        if rc not in (0, None):
            die(f"ModelSim thoát với mã {rc} (1 = thiếu file/tham số, 2 = lỗi biên dịch). Xem {log}")
    else:
        files, is_stub = rtl_files()
        if is_stub:
            print(c("  [CẢNH BÁO] rtl/ trống -> dùng rtl_stub (core mô phỏng thay thế, KHÔNG phải core thật)", "1;33"))
        out = os.path.join(SIM_DIR, "tb_sca.vvp")
        P = lambda k, v: ["-P", f"tb_aes_sca_trace.{k}={v}"]
        cmd = (["iverilog", "-g2005", "-o", out] + P("N_TRACES", args.n) + P("SEED", args.seed)
               + P("TEXT_BLOCKS", n_blocks) + P("KEY", f"128'h{args.key}") + files + [TB_FILE])
        r = subprocess.run(cmd, cwd=SIM_DIR, capture_output=True, text=True)
        if r.returncode != 0:
            print(r.stderr)
            die("iverilog biên dịch lỗi")
        rc = run_stream(["vvp", "-n", out], SIM_DIR, log)
        label = "Icarus Verilog" + (" + rtl_stub" if is_stub else "")
    dt = time.time() - t0
    txt = open(log, encoding="utf-8", errors="replace").read()
    if "NIST sanity PASS" not in txt:
        die(f"Mô phỏng không qua kiểm tinh NIST, xem {log}")
    if not os.path.exists(os.path.join(SIM_DIR, "traces_leakage_raw.txt")):
        die(f"Không sinh được file trace (rc={rc}), xem {log}")
    print(c(f"  ✓ Mô phỏng xong trong {dt:.1f} s", "32"))
    return label


# =============================================================================
# 3-4. Kiem chung, CPA live
# =============================================================================
def key_cells(best, rank):
    return [(f"{best[j]:02x}" if rank[j] == 0 else "??", rank[j] == 0) for j in range(16)]


def fmt_cells(cells):
    return " ".join(c(v, "1;32") if on else c(v, "2") for v, on in cells)


def live_cpa(inp, P, step_n, delay):
    N = P.shape[0]
    ckpts = list(range(step_n, N + 1, step_n))
    if not ckpts or ckpts[-1] != N:
        ckpts.append(N)
    events, prev = [], set()

    def on(n, best, rank, rho):
        nonlocal prev
        now = {j for j in range(16) if rank[j] == 0}
        if now != prev or n == N:
            add, lost = sorted(now - prev), sorted(prev - now)
            parts = []
            if add:
                parts.append("lộ thêm byte " + ",".join(map(str, add)))
            if lost:
                parts.append("mất byte " + ",".join(map(str, lost)) + " (nhiễu)")
            msg = "; ".join(parts) if parts else "ổn định"
            cells = key_cells(best, rank)
            events.append(dict(n=n, msg=msg, cells=cells, cnt=len(now)))
            tag = c(" ◄ KHÓA LỘ DIỆN 16/16", "1;32") if len(now) == 16 and len(prev) < 16 else ""
            print(f"  Vết {n:5d} | {fmt_cells(cells)} | {len(now):2d}/16 | {msg}{tag}")
            prev = now
            if delay:
                time.sleep(delay)

    res = cpa.run_cpa(inp, P, "hw_r1", 0, ckpts=ckpts, on_ckpt=on)
    return res, events


def qa_items(ctx):
    rho = float(np.mean(ctx["res"]["hist"]["rho_key"][-1]))
    nm = cpa.mangard_n(rho)
    mtd = ctx["res"]["mtd"]
    return [
        ("Câu 1: Tại sao nhập văn bản để mã hóa một đằng, mà tấn công lại dùng hàng nghìn vết ngẫu nhiên?",
         f"""<p><b>Trả lời ngắn:</b> Văn bản chứng minh lõi <i>mã hóa đúng</i> (chức năng). Vết ngẫu nhiên đo <i>độ rò rỉ</i> (bảo mật).
CPA là phép thống kê nên cần nhiều phép đo cùng một khóa với bản rõ khác nhau.</p><ul>
<li>Pearson ρ cần phương sai: với 1 khối, giả thuyết H = HW(S-box[p⊕k]) chỉ là 1 con số, không có tương quan. Văn bản {len(ctx['blocks'])} khối = {len(ctx['blocks'])} vết, quá ít.</li>
<li>Tương quan của giả thuyết sai là nhiễu thống kê, giảm theo 1/√N. Khóa đúng ở đây có ρ ≈ {rho:.2f}, theo công thức Mangard cần
N ≈ 3 + 8·(z/ln((1+ρ)/(1−ρ)))² ≈ {nm:.0f} vết; thực nghiệm MTD = {mtd}.</li>
<li>Kịch bản thực tế: thiết bị (thẻ thông minh, nút IoT) dùng <b>cùng một khóa</b> cho hàng nghìn gói tin; kẻ tấn công ghi công suất mỗi lần mã hóa và biết bản rõ
(known-plaintext) hoặc chỉ biết bản mã (khi đó dùng tấn công HD vòng 10, script đã hỗ trợ <span class='mono'>--attack hd_lr</span>).</li>
<li>Hai phần nối với nhau bằng chính khóa: khóa lấy từ vết ngẫu nhiên giải mã được bản mã của văn bản (mục 5).</li></ul>"""),
        ("Câu 2: Điểm rò rỉ tại SubBytes vòng 1 có ý nghĩa vật lý thế nào trên chip FPGA?",
         """<p><b>Trả lời ngắn:</b> Đầu ra S-box được chốt vào thanh ghi ở cạnh clock; mỗi bit lật nạp/xả điện dung dây nối,
nên dòng tức thời trên lưới nguồn VCCINT tỷ lệ với số bit lật. Giá trị đó phụ thuộc trực tiếp vào (PT ⊕ K) nên công suất mang thông tin về khóa.</p><ul>
<li>Năng lượng mỗi lần chuyển mức ≈ ½·C·V²; 128 flip-flop + dây routing + đầu vào LUT kế tiếp tạo nên đỉnh dòng ở đúng chu kỳ đó.</li>
<li><b>Chia để trị:</b> S-box[p<sub>j</sub>⊕k<sub>j</sub>] chỉ phụ thuộc 8 bit khóa, nên 16 × 256 = 4096 giả thuyết thay vì 2¹²⁸.
Sau MixColumns vòng 1, mỗi byte phụ thuộc 4 byte khóa (2³²), nên ρ ở các chu kỳ sau gần 0 (thấy rõ trên hình ρ theo thời gian).</li>
<li>Chọn SubBytes chứ không phải AddRoundKey: S-box <b>phi tuyến</b> làm các giả thuyết sai cho dự đoán khác hẳn giả thuyết đúng, nên đỉnh nhọn và ít đỉnh ma.
Sau phép XOR (tuyến tính), k và k⊕0xFF cho HW đối xứng (ρ đổi dấu), gây mơ hồ.</li>
<li>Probe chỉ là "camera" trong mô phỏng. Trên chip thật, kẻ tấn công chỉ cần điện trở shunt 1 đến 10 Ω trên đường nguồn và dao động ký, hoặc đầu dò trường điện từ (EM).</li></ul>"""),
        ("Câu 3: Nếu kẻ tấn công không biết trước khóa, làm sao biết đỉnh tương quan nào là khóa đúng?",
         """<p><b>Trả lời ngắn:</b> Thuật toán không dùng khóa thật: với mỗi byte, chọn k có max|ρ| lớn nhất. Khóa thật chỉ dùng để
<i>tô màu và tính hạng</i> trong chế độ đánh giá (evaluator). Cuối cùng kiểm chứng tuyệt đối bằng 1 cặp (bản rõ, bản mã).</p><ul>
<li>Tiêu chí tin cậy: đỉnh nhất vượt ngưỡng nhiễu 4/√N (ρ của giả thuyết sai ~ N(0, 1/N)), cách xa đỉnh nhì, và ổn định khi N tăng.</li>
<li>Kiểm chứng: mã hóa 1 bản rõ đã biết bằng khóa đoán, so 128 bit với bản mã; trùng ngẫu nhiên có xác suất 2⁻¹²⁸.
Trong demo, khóa CPA giải mã bản mã RTL ra đúng câu văn ban đầu.</li>
<li>Nếu vài byte chưa chắc: <b>liệt kê khóa</b> (key enumeration), thử top-2/top-3 ứng viên mỗi byte (ví dụ 3⁴ = 81 tổ hợp cho 4 byte nghi ngờ), mỗi tổ hợp kiểm bằng bản mã, mất vài mili-giây.</li></ul>"""),
    ]


def write_qa_md(qa, path):
    import re
    out = ["# Bộ câu hỏi phòng thủ: Demo CPA AES-128\n"]
    for q, a in qa:
        t = re.sub(r"<li>", "- ", a)
        t = re.sub(r"</li>|</?ul>|</p>", "\n", t)
        t = re.sub(r"<b>|</b>", "**", t)
        t = re.sub(r"<i>|</i>", "*", t)
        t = re.sub(r"<sub>(.*?)</sub>", r"_\1", t)
        t = re.sub(r"<[^>]+>", "", t)
        t = re.sub(r"\n\s*\n+", "\n", t).strip()
        out.append(f"## {q}\n\n{t}\n")
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(out))


# =============================================================================
# Main
# =============================================================================
def main():
    ap = argparse.ArgumentParser(description="One-click demo: van ban -> RTL -> CPA -> dashboard")
    ap.add_argument("--text", default=None, help="chuoi van ban (bo trong -> hoi khi chay)")
    ap.add_argument("--key", default=NIST_KEY, help="khoa 128-bit hex")
    ap.add_argument("--n", type=int, default=2000, help="so vet ngau nhien cho CPA")
    ap.add_argument("--seed", type=int, default=1553997862)
    ap.add_argument("--sigma", type=float, default=4.0)
    ap.add_argument("--step", type=int, default=25, help="buoc in tien trinh CPA (so vet)")
    ap.add_argument("--live-delay", type=float, default=0.0, help="giay tre moi dong live (trinh dien)")
    ap.add_argument("--sim", choices=["auto", "modelsim", "iverilog"], default="auto")
    ap.add_argument("--vsim", default=None, help="duong dan vsim.exe neu khong co trong PATH")
    ap.add_argument("--skip-sim", action="store_true", help="dung lai file trace co san trong sim/")
    ap.add_argument("--outdir", default=os.path.join(ROOT, "demo_out"))
    ap.add_argument("--team", default="Vũ Như Mạnh, Dương Quốc An | 23DDTA1")
    ap.add_argument("--advisor", default="ThS. Trần Duy Cường")
    ap.add_argument("--no-open", action="store_true")
    args = ap.parse_args()

    args.key = args.key.lower().replace(" ", "")
    if len(args.key) != 32 or any(ch not in "0123456789abcdef" for ch in args.key):
        die("--key phải là 32 ký tự hex")
    if args.text is None:
        try:
            t = input(f"Nhập văn bản cần mã hóa [Enter = \"{DEFAULT_TEXT}\"]: ").strip()
        except EOFError:
            t = ""
        args.text = t or DEFAULT_TEXT
    os.makedirs(args.outdir, exist_ok=True)
    key = np.frombuffer(bytes.fromhex(args.key), dtype=np.uint8)
    T0 = time.time()
    print(c("=" * 72, "1"))
    print(c(" AES-128 SCA DEMO | Văn bản → RTL → Vết công suất → CPA → Khóa → Giải mã", "1"))
    print(c("=" * 72, "1"))

    # ---- [1] -----------------------------------------------------------------
    step(1, "Chuẩn bị dữ liệu: văn bản → PKCS#7 → khối 16 byte")
    raw, blocks, pad = prepare_text(args.text)
    print(f"  Văn bản : \"{args.text}\"  ({len(raw)} byte, đệm {pad} × 0x{pad:02x} → {len(blocks)} khối)")
    print(f"  Khóa    : {rep.hx(key)}")
    for i, b in enumerate(blocks):
        print(f"  Khối {i}: {rep.show_chunk(b):<34} → {rep.hx(b)}")

    # ---- [2] -----------------------------------------------------------------
    step(2, "Mô phỏng RTL: biên dịch + mã hóa văn bản + trích xuất vết")
    if args.skip_sim:
        backend = "dùng lại trace có sẵn"
        if not os.path.exists(os.path.join(SIM_DIR, "demo_text_io.txt")):
            die("--skip-sim nhưng sim/demo_text_io.txt chưa có")
        print("  Bỏ qua mô phỏng (--skip-sim)")
    else:
        backend = simulate(args, len(blocks))

    # ---- [3] -----------------------------------------------------------------
    step(3, "Kiểm chứng: bản mã RTL so với AES-128 chuẩn (Python, FIPS-197)")
    tio = cpa.parse_input(os.path.join(SIM_DIR, "demo_text_io.txt"))
    tlk = cpa.parse_leakage(os.path.join(SIM_DIR, "demo_text_leak.txt"))
    if not np.array_equal(tio["key"], key):
        print(c(f"  [CẢNH BÁO] Khóa trong trace ({tio['key'].tobytes().hex()}) khác --key; dùng khóa trong trace", "33"))
        key = tio["key"]
    if len(tio["pt"]) != len(blocks) or any(tio["pt"][i].tobytes() != blocks[i] for i in range(len(blocks))):
        die("Trace văn bản không khớp văn bản hiện tại (chạy lại không có --skip-sim)")
    ct_py = cpa.aes128_encrypt(tio["pt"], key)
    blk = []
    for i in range(len(blocks)):
        ok = np.array_equal(ct_py[i], tio["ct"][i])
        blk.append(dict(i=i, pt=blocks[i], ct_rtl=tio["ct"][i].tobytes(), ok=ok))
        print(f"  Khối {i}: CT_RTL = {rep.hx(tio['ct'][i])}  {c('✓ khớp', '32') if ok else c('✗ SAI', '31')}")
    steps_, rks = cpa.aes128_round_states(blocks[0], key)
    round_rows = []
    st0 = tlk["state"][0]
    for name, r, s in steps_:
        if name == "AddRoundKey":
            hit = [t for t in range(tlk["T"]) if np.array_equal(st0[t], s)]
            round_rows.append(dict(r=r, state=s, rk=rks[r], cyc=hit[0] if hit else None))
    n_match = sum(r["cyc"] is not None for r in round_rows)
    print(f"  State từng vòng khối 0: {n_match}/11 vòng khớp giữa RTL dbg_state và Python")
    print("  " + " ".join(f"R{r['r']}@{r['cyc']}" if r["cyc"] is not None else f"R{r['r']}@?" for r in round_rows))

    # ---- [4] -----------------------------------------------------------------
    step(4, "Tấn công CPA (HW S-box vòng 1), tiến trình bóc tách khóa")
    inp = cpa.parse_input(os.path.join(SIM_DIR, "traces_input.txt"))
    lk = cpa.parse_leakage(os.path.join(SIM_DIR, "traces_leakage_raw.txt"))
    N = min(len(inp["pt"]), lk["N"])
    ref_ok = np.array_equal(cpa.aes128_encrypt(inp["pt"][:N], inp["key"]), inp["ct"][:N])
    print(f"  {N} vết × {lk['T']} mẫu | CT ngẫu nhiên khớp AES: {'✓' if ref_ok else '✗'} | σ = {args.sigma:g}")
    P, snr = cpa.synth_power(lk, 1.0, 1.0, args.sigma, args.seed)
    Pt, _ = cpa.synth_power(tlk, 1.0, 1.0, args.sigma, args.seed + 1)
    print(f"  SNR = {snr:.2f} | Khóa: thuật toán KHÔNG dùng khóa thật để chọn, chỉ để tô màu/xếp hạng\n")
    res, events = live_cpa(inp, P, args.step, args.live_delay)
    n_ok = int((res["best"] == res["correct"]).sum())
    print(f"\n  Khóa CPA : {c(rep.hx(res['best']), '1;32' if n_ok == 16 else '1;33')}")
    print(f"  Khóa thật: {rep.hx(res['correct'])}  → {n_ok}/16 byte | MTD = {res['mtd']}")
    rec = cpa.aes128_decrypt(tio["ct"], res["best"]).tobytes()
    rec_txt, pad_ok = cpa_unpad_text(rec)
    print(f"  Giải mã bản mã RTL bằng khóa CPA: {c(repr(rec_txt), '1;32' if pad_ok else '1;31')}")

    # ---- [5] -----------------------------------------------------------------
    step(5, "Dựng báo cáo trực quan")
    ctx = dict(text=args.text, text_bytes=raw, key=key, pad=pad, blocks=blk, steps=steps_,
               round_rows=round_rows, P=P, P_text=Pt, rounds=lk["round"][0], res=res, events=events,
               N=N, sigma=args.sigma, snr=snr, seed=args.seed, backend=backend,
               latency=int(tio["lat"][0]), n_ok=n_ok, key_ok=(n_ok == 16),
               ct_ok=all(b["ok"] for b in blk), n_blk_ok=sum(b["ok"] for b in blk),
               recovered_text=rec_txt, team=args.team, advisor=args.advisor,
               date=datetime.datetime.now().strftime("%d/%m/%Y %H:%M"))
    qa = qa_items(ctx)
    f_png = rep.build_dashboard_png(ctx, os.path.join(args.outdir, "dashboard.png"))
    f_html = rep.build_html(ctx, os.path.join(args.outdir, "dashboard.html"), qa)
    write_qa_md(qa, os.path.join(args.outdir, "HOI_DAP_BAO_VE.md"))
    print(f"  {f_html}\n  {f_png}\n  {os.path.join(args.outdir, 'HOI_DAP_BAO_VE.md')}")
    print(c(f"\n✓ HOÀN TẤT trong {time.time() - T0:.1f} s", "1;32"))
    if not args.no_open:
        webbrowser.open("file:///" + os.path.abspath(f_html).replace("\\", "/"))


def cpa_unpad_text(rec):
    data, ok = pkcs7_unpad(rec)
    return data.decode("utf-8", errors="replace"), ok


if __name__ == "__main__":
    main()
