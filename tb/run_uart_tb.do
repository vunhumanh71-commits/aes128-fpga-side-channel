# =============================================================================
# run_uart_tb.do - Mo phong he thong aes_uart_top trong ModelSim
# Cach chay: ModelSim -> File > Change Directory -> chon thu muc tb\
#            Transcript: do run_uart_tb.do      (mat ~2-5 phut, 15.6 ms mo phong)
# =============================================================================
if {[file exists work]} { vdel -lib work -all }
vlib work
vlog -work work ../rtl/aes_sbox_rom.v ../rtl/aes_shift_rows.v ../rtl/aes_mix_columns.v \
                ../rtl/aes_round_dp.v ../rtl/aes_key_sched_iter.v ../rtl/aes128_iter_core.v \
                ../rtl/uart_rx.v ../rtl/uart_tx.v ../rtl/hex7seg.v ../rtl/aes_uart_top.v \
                tb_aes_uart_top.v
vsim -t 1ps work.tb_aes_uart_top

# ---- Song can chup cho bao cao ----
add wave -divider "PC <-> FPGA"
add wave -label UART_RXD      /tb_aes_uart_top/rxd
add wave -label UART_TXD      /tb_aes_uart_top/txd
add wave -divider "UART RX"
add wave -label rx_valid      /tb_aes_uart_top/dut/rx_valid
add wave -label rx_byte -radix hex /tb_aes_uart_top/dut/rx_byte
add wave -label rx_cnt  -radix unsigned /tb_aes_uart_top/dut/rx_cnt
add wave -divider "CONTROLLER"
add wave -label fsm_st  -radix unsigned /tb_aes_uart_top/dut/st
add wave -label frame_buf -radix hex /tb_aes_uart_top/dut/frame_buf
add wave -divider "AES CORE"
add wave -label aes_start     /tb_aes_uart_top/dut/aes_start
add wave -label aes_busy      /tb_aes_uart_top/dut/aes_busy
add wave -label aes_done      /tb_aes_uart_top/dut/aes_done
add wave -label round -radix unsigned /tb_aes_uart_top/dut/u_aes/round_cnt
add wave -label ciphertext -radix hex /tb_aes_uart_top/dut/aes_ct
add wave -divider "UART TX / LED"
add wave -label tx_start      /tb_aes_uart_top/dut/tx_start
add wave -label tx_byte -radix hex /tb_aes_uart_top/dut/tx_byte
add wave -label LEDR17_timeout {/tb_aes_uart_top/LEDR[17]}
add wave -label blk_cnt -radix unsigned /tb_aes_uart_top/dut/blk_cnt

run -all
wave zoom full
