# AES-128 on FPGA with Side-Channel (CPA) Evaluation

NIST FIPS-197 AES-128 encryption core in Verilog using an **iterative round
architecture**, verified in ModelSim and implemented on Terasic **DE2-115**
(Intel Cyclone IV EP4CE115F29C7). A simulation-based **Correlation Power
Analysis (CPA)** flow evaluates the core's side-channel leakage.

> Student research project – HUTECH, Faculty of Electrical & Electronic Engineering
> Author: Vũ Như Mạnh · Supervisor: MSc. Trần Duy Cường

## Key results

| Metric | Value |
|---|---|
| Standard | NIST FIPS-197, full 10 rounds |
| Logic elements | 728 LE (core) · 1,498 LE (full UART top) |
| Registers | 277 (core) |
| Memory | 40,960 bits (20 × M9K for S-box) |
| Latency | 21 clock cycles / block |
| Verification | 100 random vectors + NIST vectors – ALL PASS |
| On-board test | DE2-115 reproduces NIST FIPS-197 ciphertexts on 7-segment display |
| CPA attack | 16/16 key bytes recovered (simulated traces + Gaussian noise) |

## Side-channel evaluation flow

```
rtl/ core ──► tb/tb_aes_sca_trace.v (ModelSim) ──► switching traces
                                                      │
                                                      ▼
                py/aes_cpa_attack.py (HD / HW model + Gaussian noise) ──► key recovery
```

![CPA all bytes](docs/img/hd_lr_e_all_bytes_summary.png)
![Key rank vs traces](docs/img/hd_lr_d_key_rank_vs_traces.png)

## Repository structure

```
rtl/          Verilog source (AES core, key schedule, UART, 7-seg driver)
tb/           Testbenches and ModelSim scripts
py/           CPA attack and demo report scripts
pc/           PC ↔ FPGA UART link script
quartus_kit/  Quartus project, pin assignments, timing constraints (.qpf .qsf .sdc)
sim/          Simulation script and pass log
docs/         Detailed notes and figures
run_demo.bat  One-click demo (simulation → CPA → report)
```

## How to run

1. **Simulation + CPA demo:** run `run_demo.bat` (requires ModelSim and Python 3 with NumPy, Matplotlib)
2. **Synthesis:** open `quartus_kit/aes_uart_top.qpf` in Quartus Prime Lite 17.1 → Compile
3. Details: [docs/README_SCA.md](docs/README_SCA.md) · [docs/README_KIT_UART.md](docs/README_KIT_UART.md)

## Limitations

- CPA uses **simulated switching activity**, not measured power traces
  (no oscilloscope / ChipWhisperer available).
- The PC ↔ FPGA UART link is implemented but was verified on hardware only in self-test mode.

## Tools

Verilog HDL · Quartus Prime Lite 17.1 · ModelSim · Python (NumPy, Matplotlib)
