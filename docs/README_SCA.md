# AES-128 SCA: trích xuất vết từ ModelSim và tấn công CPA bằng Python

## ⚡ Cách nhanh nhất — pipeline 1 chạm

Sau khi chép core thật vào `rtl\` và khớp tên cổng (Bước 0 bên dưới):

```
cd AES_SCA_10R\py
run_demo.bat                          # Windows: nháy đúp, hoặc chạy trong cmd
```
hoặc gọi trực tiếp:
```
python run_full_demo.py --text "hello 23DDTA1 toi la Manh va An" --traces 2000 --sigma 4
python run_full_demo.py --sim iverilog          # nếu máy chưa cài ModelSim
python run_full_demo.py --skip-sim              # chạy lại CPA trên trace cũ (nhanh)
python run_full_demo.py --rtl-dir ..\rtl_stub   # thử nhanh bằng core stand-in
```

Một lệnh này tự động làm 4 việc, không phải copy file thủ công:
1. **[A]** Mã hóa chuỗi text bằng lõi RTL → bảng `text → hex → ciphertext`.
2. **[B]** Chạy testbench trích xuất N trace ngẫu nhiên.
3. **[C]** Tấn công CPA + in tiến trình bóc tách khóa theo số trace.
4. **[D]** Xuất `sim\cpa_out\dashboard_<attack>.html` — mở bằng trình duyệt hoặc chụp đưa vào báo cáo.

> `run_full_demo.py` cần `vsim` (ModelSim) hoặc `iverilog` trong PATH. Thêm ModelSim vào PATH:
> `set PATH=%PATH%;D:\intelFPGA\20.1\modelsim_ase\win64` (sửa theo máy bạn).

Phần dưới là quy trình thủ công từng bước (khi cần debug lẻ từng khâu).

---



## Cấu trúc thư mục (chép vào `D:\FPGA\AES_SCA_10R\`)

```
AES_SCA_10R\
├── rtl\        aes128_iter_core.v   ← CORE THẬT của bạn (+ các file .v phụ trợ)
├── tb\         tb_aes_sca_trace.v
├── sim\        run_sca_sim.do       ← chạy ModelSim từ đây; file .txt sinh ra ở đây
├── py\         aes_cpa_attack.py
└── rtl_stub\   aes128_iter_core.v   ← CHỈ dùng để tự kiểm TB, KHÔNG chép vào rtl\
```

## Bước 0: Khớp giao diện (làm 1 lần, khoảng 5 phút)

Testbench giả định core của bạn có các cổng sau:

| Cổng | Hướng | Rộng | Ghi chú |
|---|---|---|---|
| clk, rst_n | in | 1 | reset tích cực mức thấp |
| start | in | 1 | xung 1 chu kỳ, lấy mẫu ở cạnh lên |
| key, plaintext | in | 128 | byte 0 = bit [127:120] (FIPS-197) |
| ciphertext | out | 128 | hợp lệ khi done = 1 |
| done | out | 1 | 1 chu kỳ (hoặc mức cũng được) |
| busy | out | 1 | không dùng, có thể bỏ |
| dbg_state, dbg_sbox | out | 128 | Probe A / Probe B |
| dbg_round | out | `DBG_ROUND_W` | mặc định 4 |
| dbg_phase | out | `DBG_PHASE_W` | mặc định 2 |

Nếu tên cổng khác thì sửa **duy nhất** khối `aes128_iter_core u_dut (...)` trong TB.
Nếu độ rộng khác thì sửa `DBG_DEFS` trong `run_sca_sim.do`.

**Checklist:** `vlog` không có warning *port size mismatch*.

## Bước 1: Chạy ModelSim

GUI: `File > Change Directory` chọn `sim\`, rồi gõ trong Transcript:
```
do run_sca_sim.do              # N = 2000
do run_sca_sim.do 5000 12345   # N = 5000, SEED = 12345
```
Batch (cmd):
```
cd D:\FPGA\AES_SCA_10R\sim
vsim -c -do "do run_sca_sim.do 2000; quit -f"
```

**Checklist:** Transcript phải có `NIST sanity PASS`, `Latency min 21 / max 21 -> HANG SO`,
`42000 dong (21 mau/trace)`, và 2 file `traces_input.txt` (khoảng 145 KB), `traces_leakage_raw.txt` (khoảng 3,2 MB).
Nếu báo `NIST sanity FAIL` thì TB dừng ngay, không ghi vết rác. Khi đó kiểm tra tên cổng, thứ tự byte và giao thức start/done.

## Bước 2: Chạy Python CPA

```
pip install numpy matplotlib
cd D:\FPGA\AES_SCA_10R\sim
python ..\py\aes_cpa_attack.py --sigma 4
python ..\py\aes_cpa_attack.py --sigma-sweep 0,2,4,6,8,12     # độ bền với nhiễu
python ..\py\aes_cpa_attack.py --attack hw_r1 --sigma 8 --byte 5 --n 1000
```

**Checklist (đọc khối `[VERIFY]` trước tiên):**
- `Ciphertext RTL vs AES-128 Python : 2000/2000 khop -> PASS`
- `Probe B (dbg_sbox == SBOX[PT^K]) : mau t = [...]` không rỗng (nếu rỗng thì tấn công hw_r1 chắc chắn thất bại)
- `Probe A (dbg_state == CT) : mau t = [20]` không rỗng (nếu rỗng thì tấn công hd_lr chắc chắn thất bại)

Kết quả nằm trong `sim\cpa_out\`: 5 hình cho mỗi kiểu tấn công, hình sweep và `cpa_results.json`.

| Hình | Ý nghĩa đưa vào báo cáo |
|---|---|
| `*_a_corr_vs_time` | ρ theo chu kỳ clock: đỉnh xanh tại vòng mục tiêu, cho thấy *khi nào* rò rỉ xảy ra |
| `*_b_key_spike` | max ρ theo 256 giả thuyết: khóa đúng nhô lên, cho thấy *khóa nào* |
| `*_c_corr_vs_traces` | ρ khóa đúng tách khỏi ngưỡng 4/√N: điểm tách là số traces cần thiết |
| `*_d_key_rank_vs_traces` | rank trung bình (Guessing Entropy) về 1, kèm MTD |
| `*_e_all_bytes_summary` | 16 byte: ρ khóa đúng so với ρ giả thuyết sai cao nhất |
| `sweep_*_mtd_vs_sigma` | MTD theo σ: đánh giá độ bền với nhiễu |

## Tham số tham khảo (đo trên stand-in core, 2000 traces)

| σ | SNR | hw_r1 (vòng 1) | hd_lr (vòng 10) |
|---|---|---|---|
| 0 | ∞ | MTD 658, 16/16 | MTD 1242, 16/16 |
| 4 | 3,08 | MTD 904, 16/16 | 15/16 (cần khoảng 1250 với 6000 traces) |
| 8 | 0,77 | 15/16 | 13/16 |
| 16 | 0,19 | 9/16 | 7/16 |

---

## DEMO 1 CHẠM (văn bản → RTL → CPA → dashboard)

```
run_demo.bat                                   # hỏi văn bản, mặc định "hello 23DDTA1 toi la Manh va An"
run_demo.bat --text "Bao ve do an 2026" --n 3000 --sigma 4
run_demo.bat --live-delay 0.08                 # chậm lại để trình chiếu trước hội đồng
run_demo.bat --skip-sim                        # dùng lại trace cũ (không cần ModelSim lúc bảo vệ)
run_demo.bat --vsim "C:\intelFPGA_lite\20.1\modelsim_ase\win32aloem\vsim.exe"
```

Runner tự tìm `vsim` theo thứ tự: PATH, biến `MODELSIM_BIN`, rồi `C:\intelFPGA*\*\modelsim_ase|questa_fse`.
Nếu không có ModelSim mà máy có iverilog thì tự chuyển sang iverilog.

Kết quả nằm trong `demo_out\`:
- `dashboard.html`: báo cáo đầy đủ, mở offline, in ra PDF được (Ctrl+P)
- `dashboard.png`: 1 trang tổng hợp để dán vào slide
- `HOI_DAP_BAO_VE.md`: 3 câu hỏi phòng thủ kèm số liệu của lần chạy

**Checklist:** console có `2/2 khối ✓ khớp`, `11/11 vòng khớp`, dòng `KHÓA LỘ DIỆN 16/16`,
và câu giải mã bằng khóa CPA trùng văn bản gốc.
