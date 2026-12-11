# =============================================================================
# aes_uart_top.sdc - Rang buoc timing
# =============================================================================
# Clock he thong 50 MHz tu thach anh tren kit (chu ky 20 ns)
create_clock -name CLOCK_50 -period 20.000 [get_ports {CLOCK_50}]
derive_clock_uncertainty

# Cac cong bat dong bo voi CLOCK_50 da co bo dong bo 2 FF trong RTL
# (UART_RXD, KEY, SW) hoac la dau ra cham cho mat nguoi (LED, HEX, UART_TXD
# 115200 baud = 8.68 us/bit >> 20 ns)  -> khong phan tich timing I/O.
set_false_path -from [get_ports {UART_RXD KEY[*] SW[*]}]
set_false_path -to   [get_ports {UART_TXD LEDG[*] LEDR[*] HEX*}]
