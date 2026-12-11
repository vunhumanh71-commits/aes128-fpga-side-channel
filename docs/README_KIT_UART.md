# Đồ án Hệ thống Viễn thông: Secure Link AES-128 PC ↔ FPGA DE2-115 qua UART

Giải nén gói này vào **`D:\FPGA\AES_SCA_10R\`**. Gói chỉ **thêm** file mới, không ghi đè file nào của project SCA.

```
AES_SCA_10R\
├── rtl\           (core cũ giữ nguyên) + uart_rx.v  uart_tx.v  hex7seg.v  aes_uart_top.v  ← MỚI
├── tb\            tb_aes_uart_top.v  uart_vectors.hex  run_uart_tb.do                      ← MỚI
├── quartus_kit\   aes_uart_top.qpf / .qsf (88 chân DE2-115) / .sdc                         ← MỚI
└── pc\            pc_aes_link.py                                                           ← MỚI
```

## Kiến trúc

```
 PC (Python) ─RS-232 DB9─> [ZT3232] ─UART_RXD(G12)─> 2FF sync ─> uart_rx ──byte──┐
                                                                                 v
                                     ┌───────────── CONTROLLER FSM ─────────────────────┐
                                     │ S_RX: gom 32 B (KEY 16 + PT 16), watchdog 20 ms  │
                                     │ S_START ─> aes128_iter_core (NIST 10 round)      │
                                     │ S_WAIT  <─ done sau 21 clk = 0.42 µs             │
                                     │ S_TX/S_TXW: gửi 16 B ciphertext                  │
                                     └──────────────────────────────────────────────────┘
 PC <─RS-232── [ZT3232] <─UART_TXD(G9)── uart_tx <──byte─────────────────────────┘
 HEX7..HEX0 = 4 byte đầu ciphertext | LEDR[15:0] = số block | LEDR17 = timeout | LEDR16 = frame_err
 SW0 = 1 → chế độ ECHO (loopback) để thử riêng đường UART
```

Kết quả mô phỏng (iverilog, ModelSim chạy tương tự): **ALL PASS 36/36**, gồm 4 vector NIST, 20 vector ngẫu nhiên, watchdog, lệch baud ±2%, echo và hiển thị HEX.

---

## LỘ TRÌNH NẠP KIT: làm đúng thứ tự, xong checklist của bước này mới sang bước sau

### Bước 1: Mô phỏng lại trên máy bạn (ModelSim, ~5 phút)
ModelSim → `File > Change Directory` → chọn thư mục `tb\` → gõ `do run_uart_tb.do` vào ô Transcript.
- [ ] Transcript in ra `KET QUA: ALL PASS (36 kiem tra)`
- [ ] Chụp màn hình transcript, và chụp waveform phóng vào 1 frame (thấy `rx_cnt` đếm 0→31, `aes_busy`, `round` 1→10, `tx_byte`) để đưa vào báo cáo

### Bước 2: Compile Quartus
Quartus → `File > Open Project` → `quartus_kit\aes_uart_top.qpf` → `Processing > Start Compilation`.
- [ ] Không có lỗi (Error = 0)
- [ ] Flow Summary (ước tính): khoảng 1.200–1.800 LE (khoảng 1–2% chip), khoảng 900 register (vì có thêm bộ đệm frame 256 bit và ciphertext 2×128 bit), 40.960 memory bits (20 M9K), **88 chân**. Ghi lại số thật để đưa vào báo cáo
- [ ] TimeQuest: Slow 1200mV 85C Model → Setup slack của CLOCK_50 **dương**; ghi lại Fmax
- [ ] Chụp Flow Summary và bảng Fmax cho báo cáo
- [ ] Mở Pin Planner, đối chiếu vài chân với file `DE2_115_pin_assignments.csv` trong System CD (CLOCK_50=Y2, KEY0=M23, SW0=AB28, UART_RXD=G12, UART_TXD=G9)

### Bước 3: Nạp kit và kiểm tra mạch sống
Cắm USB Blaster (cổng USB gần nút nguồn), bật kit, `Tools > Programmer` → Hardware Setup chọn USB-Blaster → chế độ JTAG → nạp `output_files\aes_uart_top.sof`.
- [ ] LEDG0 nhấp nháy khoảng 1,5 Hz (clock và reset hoạt động)
- [ ] HEX hiện `00000000`, LEDR tắt hết
- [ ] Nhấn KEY0 → mạch reset, không bị treo

### Bước 4: Test riêng đường UART (ECHO)
Nối cáp **USB↔RS232** vào cổng DB9 của kit → Device Manager xem số cổng COM → gạt **SW0 lên 1** (LEDG3 sáng).
```
pip install pyserial
python pc_aes_link.py ports
python pc_aes_link.py echo --port COM5
```
- [ ] In ra `ECHO OK`. LED TX/RX cạnh cổng DB9 chớp khi truyền
- Nếu lỗi: xem bảng xử lý lỗi bên dưới. **Chưa ECHO OK thì chưa test AES.**

### Bước 5: Test AES trên phần cứng (SW0 về 0)
```
python pc_aes_link.py nist   --port COM5
python pc_aes_link.py random --port COM5 -n 200
python pc_aes_link.py text   --port COM5 --msg "Xin chao hoi dong 23DDTA1"
python pc_aes_link.py bench  --port COM5 -n 500
```
- [ ] `NIST: 4/4 PASS` và HEX hiện **69C4E0D8** sau vector đầu tiên
- [ ] `RANDOM: 200/200 PASS`, LEDR đếm block tăng theo
- [ ] `text` in ra `KHOP 100%`
- [ ] `bench` đạt khoảng 230 block/s (giới hạn lý thuyết của UART là 240)
- [ ] **Quay video điện thoại** cảnh terminal chạy lệnh và HEX/LED trên kit thay đổi. Đây là bằng chứng dự phòng nếu hôm bảo vệ kit trục trặc

---

## Xử lý lỗi nhanh

| Hiện tượng | Nguyên nhân thường gặp → cách xử lý |
|---|---|
| LEDG0 không nháy | Chưa nạp .sof / sai chân CLOCK_50 / KEY0 bị giữ → kiểm tra Pin Planner |
| ECHO không nhận được gì | Sai cổng COM; cáp USB-RS232 thiếu driver (PL2303/CH340); **SW0 chưa bật** |
| ECHO ra ký tự rác | Sai baud (phải là 115200 8N1, không flow control) |
| Chỉ nhận <16 byte, LEDR17 sáng | PC gửi thiếu hoặc ngắt quãng >20 ms → chạy lại; nhấn KEY0 để xoá cờ |
| LEDR16 sáng (frame_err) | Nhiễu hoặc lệch baud → thử cáp khác |
| NIST FAIL nhưng ECHO OK | Thứ tự byte (byte 0 = MSB). Script đã xử lý đúng, đừng sửa giao thức |
| Kit không có cổng DB9 (kit DE-series mới) | Dùng mạch USB-TTL **3.3V** vào GPIO, đổi 2 chân UART trong .qsf. **Không dùng mạch 5V** |

---

## Câu hỏi hội đồng hay hỏi (luật sư của quỷ)

1. **"UART_RXD không đồng bộ với clock FPGA, có bị metastability không?"** → Có 2 FF đồng bộ trong `uart_rx`. Thời gian chờ để thoát trạng thái lửng (MTBF) ở 50 MHz là cực lớn. Thêm nữa, mẫu được lấy ở giữa bit, cách cạnh chuyển 4,3 µs. KEY0 và SW0 cũng đều qua 2 FF. Reset dùng kiểu "assert bất đồng bộ, nhả đồng bộ".
2. **"Một block mất bao nhiêu chu kỳ? Nghẽn ở đâu?"** → Lõi AES mất 21 clk = 0,42 µs. UART cần 48 byte × 10 bit / 115200 = **4,17 ms** mỗi block. Như vậy **nghẽn hoàn toàn nằm ở kênh UART** (chậm hơn khoảng 10.000 lần). Hướng nâng cấp: tăng baud, chuyển sang SPI/Ethernet, hoặc chỉ gửi khóa 1 lần thay vì kèm theo mỗi block. Đây là phần của giai đoạn 2.
3. **"Mất 1 byte giữa chừng thì sao?"** → Watchdog 20 ms đưa bộ đếm frame về 0 và bật LEDR17. Frame kế tiếp vẫn đúng (đã kiểm ở test T3).
4. **"Sao không giải mã trên FPGA?"** → Giai đoạn 1 kiểm chứng chiều mã hóa trên phần cứng. Phía thu giải mã bằng phần mềm chuẩn FIPS-197, và việc giải mã khôi phục đúng chứng minh ciphertext đúng chuẩn. Inverse cipher trên phần cứng nằm trong giai đoạn 2.
5. **"ECB có an toàn không?"** → Không an toàn cho dữ liệu có cấu trúc (khối giống nhau cho ra ciphertext giống nhau). Ở đây ECB chỉ dùng để kiểm chứng lõi. Mode CBC/CTR là phần bọc ngoài và là bước nâng cấp tiếp theo.
6. **"Khóa gửi qua UART dạng rõ thì bảo mật gì?"** → Đúng, đây là giới hạn của bản demo. Thực tế khóa phải được nạp sẵn hoặc trao đổi qua cơ chế riêng (Diffie-Hellman, khóa lưu trong eFuse). Bản demo gửi khóa để hội đồng có thể đổi khóa tùy ý và đối chiếu.
