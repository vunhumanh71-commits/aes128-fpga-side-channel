`timescale 1ns/1ps
// ============================================================================
// tb_aes_uart_top.v - Testbench he thong: PC ao <-UART-> aes_uart_top
//
//  T1  4 vector chuan (FIPS-197 C.1, FIPS-197 App.B, all-0, all-F)
//  T2  20 vector ngau nhien gui lien tiep (doi chieu pycryptodome)
//  T3  Watchdog: gui 10 byte rac -> im lang -> LEDR[17]=1 -> frame sau van DUNG
//  T4  Sai lech baud PC +2% / -2%  (dong ho thach anh/USB-RS232 khong ly tuong)
//  T5  Che do ECHO (SW0=1)
//  T6  Kiem tra HEX hien thi 4 byte dau ciphertext
//
//  De mo phong nhanh: BAUD = 1 Mbaud (50 clk/bit), TIMEOUT = 1 ms.
//  Ban nap kit dung BAUD 115200, TIMEOUT 20 ms (tham so mac dinh cua top).
//  File vector: uart_vectors.hex (moi dong: key | pt | ct, 384 bit)
// ============================================================================
module tb_aes_uart_top;
    localparam integer CLK_HZ = 50_000_000;
    localparam integer BAUD   = 1_000_000;
    localparam real    BIT_NS = 1.0e9 / BAUD;
    localparam integer NVEC   = 24;

    reg        clk = 0;
    reg  [1:0] KEY = 2'b10;
    reg  [1:0] SW  = 2'b00;
    reg        rxd = 1'b1;       // PC -> FPGA
    wire       txd;              // FPGA -> PC
    wire [8:0] LEDG;  wire [17:0] LEDR;
    wire [6:0] HEX0, HEX1, HEX2, HEX3, HEX4, HEX5, HEX6, HEX7;

    always #10 clk = ~clk;       // 50 MHz

    aes_uart_top #(.CLK_HZ(CLK_HZ), .BAUD(BAUD), .TIMEOUT_MS(1)) dut (
        .CLOCK_50(clk), .KEY(KEY), .SW(SW), .UART_RXD(rxd), .UART_TXD(txd), .GPIO_RX(1'b1), .GPIO_TX(),
        .LEDG(LEDG), .LEDR(LEDR),
        .HEX0(HEX0), .HEX1(HEX1), .HEX2(HEX2), .HEX3(HEX3),
        .HEX4(HEX4), .HEX5(HEX5), .HEX6(HEX6), .HEX7(HEX7)
    );

    reg [383:0] vec [0:NVEC-1];
    integer errors = 0, passes = 0;

    // ---------------- PC ao: gui byte ----------------
    real bit_ns_tx;
    task send_byte(input [7:0] b);
        integer i;
        begin
            rxd = 1'b0; #(bit_ns_tx);
            for (i = 0; i < 8; i = i + 1) begin rxd = b[i]; #(bit_ns_tx); end
            rxd = 1'b1; #(bit_ns_tx);
        end
    endtask

    task send_frame(input [127:0] k, input [127:0] p);
        integer i;
        begin
            for (i = 15; i >= 0; i = i - 1) send_byte(k[8*i +: 8]);
            for (i = 15; i >= 0; i = i - 1) send_byte(p[8*i +: 8]);
        end
    endtask

    // ---------------- PC ao: nhan byte (lay mau giua bit) ----------------
    reg [7:0]  rxq [0:255];
    integer    rx_wr = 0;
    always begin : pc_rx
        integer i; reg [7:0] b;
        @(negedge txd);
        #(BIT_NS * 1.5);
        for (i = 0; i < 8; i = i + 1) begin b[i] = txd; #(BIT_NS); end
        if (txd !== 1'b1) begin
            $display("  [PC-RX] LOI stop bit @%0t", $time); errors = errors + 1;
        end
        rxq[rx_wr[7:0]] = b; rx_wr = rx_wr + 1;
    end

    task get_ct(output [127:0] ct);
        integer i, base, t;
        begin
            base = rx_wr; t = 0;
            while ((rx_wr - base) < 16 && t < 400000) begin @(posedge clk); t = t + 1; end
            if ((rx_wr - base) < 16) begin
                $display("  TIMEOUT: chi nhan %0d/16 byte", rx_wr - base);
                ct = 128'hx; errors = errors + 1;
            end else
                for (i = 0; i < 16; i = i + 1) ct[127 - 8*i -: 8] = rxq[(base + i) & 8'hFF];
        end
    endtask

    task check_vec(input integer n, input [8*24-1:0] tag);
        reg [127:0] k, p, exp, got;
        begin
            {k, p, exp} = vec[n];
            fork
                send_frame(k, p);
                get_ct(got);
            join
            if (got === exp) begin
                passes = passes + 1;
                $display("  PASS %0s #%0d ct=%032h", tag, n, got);
            end else begin
                errors = errors + 1;
                $display("  FAIL %0s #%0d got=%032h exp=%032h", tag, n, got, exp);
            end
        end
    endtask

    integer n, i;
    reg [7:0] eb;
    initial begin
        $readmemh("uart_vectors.hex", vec);
        bit_ns_tx = BIT_NS;
        #200 KEY = 2'b11;
        #1000;

        $display("== T1: vector chuan FIPS-197 ==");
        for (n = 0; n < 4; n = n + 1) check_vec(n, "NIST");

        $display("== T6: HEX hien thi (sau vector all-F) ==");
        check_vec(0, "NIST-C1");
        if (dut.ct_show[127:96] === 32'h69c4e0d8 && HEX7 === 7'b0000010 /*6*/ && HEX6 === 7'b0010000 /*9*/) begin
            passes = passes + 1; $display("  PASS HEX7..0 = 69C4E0D8");
        end else begin
            errors = errors + 1; $display("  FAIL HEX: ct_show=%h HEX7=%b", dut.ct_show[127:96], HEX7);
        end

        $display("== T2: 20 vector ngau nhien lien tiep ==");
        for (n = 4; n < NVEC; n = n + 1) check_vec(n, "RAND");

        $display("== T3: watchdog chong lech khung ==");
        for (i = 0; i < 10; i = i + 1) send_byte(8'hEE);
        #(1_500_000);                        // > 1 ms timeout
        if (LEDR[17] === 1'b1 && dut.rx_cnt == 0) begin
            passes = passes + 1; $display("  PASS timeout -> rx_cnt reset, LEDR17=1");
        end else begin
            errors = errors + 1; $display("  FAIL timeout: rx_cnt=%0d LEDR17=%b", dut.rx_cnt, LEDR[17]);
        end
        check_vec(1, "AFTER-TO");

        $display("== T4: lech baud +2%% / -2%% ==");
        bit_ns_tx = BIT_NS * 1.02; check_vec(5, "BAUD+2%");
        bit_ns_tx = BIT_NS * 0.98; check_vec(6, "BAUD-2%");
        bit_ns_tx = BIT_NS;

        $display("== T5: che do ECHO (SW0=1) ==");
        SW = 2'b01; #2000;
        for (i = 0; i < 5; i = i + 1) begin
            eb = 8'h41 + i;
            n = rx_wr;
            send_byte(eb);
            wait (rx_wr == n + 1);
            if (rxq[n[7:0]] === eb) passes = passes + 1;
            else begin errors = errors + 1; $display("  FAIL echo %h -> %h", eb, rxq[n[7:0]]); end
        end
        $display("  echo 'ABCDE' xong");
        SW = 2'b00; #2000;
        check_vec(0, "AFTER-ECHO");

        $display("--------------------------------------------");
        $display(" so block FPGA da ma hoa (LEDR[14:0]) = %0d", LEDR[14:0]);
        if (errors == 0) $display(" KET QUA: ALL PASS (%0d kiem tra)", passes);
        else             $display(" KET QUA: %0d LOI, %0d pass", errors, passes);
        $display("--------------------------------------------");
        $finish;
    end

    initial begin #200_000_000; $display("WATCHDOG TB: treo!"); $finish; end
endmodule
