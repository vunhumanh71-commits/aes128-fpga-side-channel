`timescale 1ns/1ps
// ============================================================================
// aes_uart_top.v  -  TOP-LEVEL NAP KIT DE2-115 : Secure Link PC <-> FPGA qua UART
//
//  So do khoi:
//
//   PC (Python) ==RS-232==> UART_RXD -> [2FF sync] -> uart_rx --byte--> +----------------+
//                                                                       | CONTROLLER FSM |
//                                                    watchdog timeout ->| S_RX: gom 32 B |
//                                                                       |  key(16)+pt(16)|
//                                         aes128_iter_core <--start----| S_START        |
//                                         (NIST 10 round, 21 clk) -done->| S_WAIT       |
//                                                                       | S_TX : 16 B ct |
//   PC <==RS-232== UART_TXD <- uart_tx <--------------byte--------------+----------------+
//
//  Giao thuc (byte 0 = bit [127:120], dung thu tu FIPS-197):
//    PC -> FPGA : 32 byte = KEY[0..15] roi PLAINTEXT[0..15]
//    FPGA -> PC : 16 byte = CIPHERTEXT[0..15]
//    Neu giua 2 byte im lang > TIMEOUT_MS  -> bo dem frame ve 0 (chong lech khung),
//    LEDR[17] sang bao loi (xoa bang reset KEY0).
//    Byte den trong luc FPGA dang tinh/gui bi bo qua -> PC phai cho 16 byte tra ve.
//
//  Duong vat ly: DB9 RS-232 (UART_RXD/TXD) HOAC mach USB-TTL 3.3V cam header GPIO
//    (GPIO pin1 = FPGA RX, pin2 = FPGA TX, pin30 = GND) - ca hai chay song song.
//  KEY1     : SELF-TEST khong can PC - ma hoa vector NIST nap san, SW1 chon vector,
//             LEDG7 sang = khop chuan, LEDR15 sang = sai.
//  SW0 = 1 : CHE DO ECHO (loopback) - nhan byte nao tra lai byte do,
//            dung de kiem tra duong UART/cap TRUOC khi test AES.
//
//  Hien thi:
//    HEX7..HEX0 : 4 byte dau ciphertext gan nhat (vector NIST C.1 -> 69C4E0D8)
//    LEDG[0] nhip tim ~1.5 Hz (mach song) | LEDG[1] dang nhan frame
//    LEDG[2] AES busy/dang gui           | LEDG[3] che do ECHO
//    LEDG[4] SW1 (vector self-test)      | LEDG[7] self-test PASS
//    LEDG[8] nhay khi co frame_err       | LEDR[14:0] so block | LEDR[15] self-test FAIL
//    LEDR[16] frame_err da xay ra (chot) | LEDR[17] timeout da xay ra (chot)
// ============================================================================
module aes_uart_top #(
    parameter integer CLK_HZ     = 50_000_000,
    parameter integer BAUD       = 115_200,
    parameter integer TIMEOUT_MS = 20
)(
    input  wire        CLOCK_50,
    input  wire [1:0]  KEY,        // KEY[0] = reset, KEY[1] = self-test (active-low)
    input  wire [1:0]  SW,         // SW[0]  = che do echo, SW[1] = chon vector self-test
    input  wire        UART_RXD,   // RS-232 DB9 (qua ZT3232)
    output wire        UART_TXD,
    input  wire        GPIO_RX,    // UART TTL 3.3V tren header GPIO pin 1 (GPIO[0])
    output wire        GPIO_TX,    // UART TTL 3.3V tren header GPIO pin 2 (GPIO[1])
    output wire [8:0]  LEDG,
    output wire [17:0] LEDR,
    output wire [6:0]  HEX0, HEX1, HEX2, HEX3, HEX4, HEX5, HEX6, HEX7
);
    wire clk = CLOCK_50;

    // ------------------------------------------------------------------
    // Reset: assert bat dong bo, nha dong bo (tranh recovery/removal violation)
    // ------------------------------------------------------------------
    reg [1:0] rst_sync;
    always @(posedge clk or negedge KEY[0]) begin
        if (!KEY[0]) rst_sync <= 2'b00;
        else         rst_sync <= {rst_sync[0], 1'b1};
    end
    wire rst_n = rst_sync[1];

    // SW la tin hieu co hoc, khong dong bo -> qua 2 FF
    reg [1:0] sw_sync, sw1_sync, k1_sync;
    reg       k1_d;
    always @(posedge clk or negedge rst_n)
        if (!rst_n) begin
            sw_sync <= 2'b00; sw1_sync <= 2'b00; k1_sync <= 2'b11; k1_d <= 1'b1;
        end else begin
            sw_sync  <= {sw_sync[0],  SW[0]};
            sw1_sync <= {sw1_sync[0], SW[1]};
            k1_sync  <= {k1_sync[0],  KEY[1]};
            k1_d     <= k1_sync[1];
        end
    wire echo_mode = sw_sync[1];
    wire vec_sel   = sw1_sync[1];
    wire k1_press  = k1_d & ~k1_sync[1];   // suon xuong KEY1 (KEY DE2-115 da co Schmitt chong doi)

    // Hai cong UART song song: DB9 va GPIO. Duong khong dung o muc idle '1'
    // (ZT3232 khi khong cam cap -> 1; GPIO_RX co pull-up yeu) nen AND khong anh huong.
    wire uart_rx_line = UART_RXD & GPIO_RX;
    wire uart_tx_line;
    assign UART_TXD = uart_tx_line;
    assign GPIO_TX  = uart_tx_line;

    // ------------------------------------------------------------------
    // UART
    // ------------------------------------------------------------------
    wire [7:0] rx_byte;
    wire       rx_valid, rx_ferr;
    reg  [7:0] tx_byte;
    reg        tx_start;
    wire       tx_busy;

    uart_rx #(.CLK_HZ(CLK_HZ), .BAUD(BAUD)) u_rx (
        .clk(clk), .rst_n(rst_n), .rx_in(uart_rx_line),
        .data_out(rx_byte), .data_valid(rx_valid), .frame_err(rx_ferr)
    );
    uart_tx #(.CLK_HZ(CLK_HZ), .BAUD(BAUD)) u_tx (
        .clk(clk), .rst_n(rst_n), .tx_data(tx_byte), .tx_start(tx_start),
        .tx_out(uart_tx_line), .tx_busy(tx_busy)
    );

    // ------------------------------------------------------------------
    // AES core (giu nguyen core da verify; probe SCA de trong -> Quartus tu cat bo)
    // ------------------------------------------------------------------
    reg  [255:0] frame_buf;          // {key, plaintext}, byte dau o MSB
    reg          aes_start;
    wire [127:0] aes_ct;
    wire         aes_busy, aes_done;

    aes128_iter_core u_aes (
        .clk(clk), .rst_n(rst_n), .start(aes_start),
        .plaintext(frame_buf[127:0]), .key(frame_buf[255:128]),
        .ciphertext(aes_ct), .busy(aes_busy), .done(aes_done),
        .dbg_state(), .dbg_sbox(), .dbg_key(), .dbg_round(), .dbg_phase()
    );

    // ------------------------------------------------------------------
    // CONTROLLER FSM
    // ------------------------------------------------------------------
    localparam [2:0] S_RX = 3'd0, S_START = 3'd1, S_WAIT = 3'd2,
                     S_TX = 3'd3, S_TXW = 3'd4;

    localparam integer TIMEOUT_CYC = (CLK_HZ / 1000) * TIMEOUT_MS;
    localparam integer TW          = $clog2(TIMEOUT_CYC + 1);

    reg [2:0]    st;
    reg [5:0]    rx_cnt;             // 0..32
    reg [4:0]    tx_cnt;             // 0..16
    reg [127:0]  ct_buf;             // ciphertext chot de gui (dich trai)
    reg [127:0]  ct_show;            // ciphertext hien thi HEX
    reg [TW-1:0] idle_cnt;
    reg [15:0]   blk_cnt;
    reg          to_flag, fe_flag;
    reg  [7:0]   echo_byte;
    reg          echo_pend;
    // Self-test: vector chuan nap san trong FPGA (khong can PC)
    localparam [127:0] ST0_KEY = 128'h000102030405060708090a0b0c0d0e0f,  // FIPS-197 C.1
                       ST0_PT  = 128'h00112233445566778899aabbccddeeff,
                       ST0_CT  = 128'h69c4e0d86a7b0430d8cdb78070b4c55a,
                       ST1_KEY = 128'h2b7e151628aed2a6abf7158809cf4f3c,  // FIPS-197 App.B
                       ST1_PT  = 128'h3243f6a8885a308d313198a2e0370734,
                       ST1_CT  = 128'h3925841d02dc09fbdc118597196a0b32;
    reg          st_run;              // block hien tai la self-test
    reg  [127:0] st_exp;
    reg          st_pass, st_fail;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            st <= S_RX; rx_cnt <= 0; tx_cnt <= 0;
            frame_buf <= 256'h0; ct_buf <= 128'h0; ct_show <= 128'h0;
            aes_start <= 1'b0; tx_start <= 1'b0; tx_byte <= 8'h00;
            idle_cnt <= 0; blk_cnt <= 16'h0; to_flag <= 1'b0; fe_flag <= 1'b0;
            echo_byte <= 8'h00; echo_pend <= 1'b0;
            st_run <= 1'b0; st_exp <= 128'h0; st_pass <= 1'b0; st_fail <= 1'b0;
        end else begin
            aes_start <= 1'b0;
            tx_start  <= 1'b0;
            if (rx_ferr) fe_flag <= 1'b1;

            if (echo_mode) begin
                // ---------- che do loopback ----------
                // 1 byte dem (echo_pend) de khong mat byte khi PC gui lien tuc
                st <= S_RX; rx_cnt <= 0; idle_cnt <= 0;
                if (rx_valid) begin
                    echo_byte <= rx_byte;
                    echo_pend <= 1'b1;
                end else if (echo_pend && !tx_busy && !tx_start) begin
                    tx_byte   <= echo_byte;
                    tx_start  <= 1'b1;
                    echo_pend <= 1'b0;
                end
            end else begin
                case (st)
                // ---------- gom 32 byte ----------
                S_RX: begin
                    if (k1_press) begin
                        // nhan KEY1: ma hoa vector chuan, bo frame UART dang do dang
                        frame_buf <= vec_sel ? {ST1_KEY, ST1_PT} : {ST0_KEY, ST0_PT};
                        st_exp    <= vec_sel ? ST1_CT : ST0_CT;
                        st_run    <= 1'b1;
                        rx_cnt    <= 0;
                        idle_cnt  <= 0;
                        st        <= S_START;
                    end else if (rx_valid) begin
                        frame_buf <= {frame_buf[247:0], rx_byte};
                        idle_cnt  <= 0;
                        if (rx_cnt == 6'd31) begin
                            rx_cnt <= 0;
                            st_run <= 1'b0;
                            st     <= S_START;
                        end else rx_cnt <= rx_cnt + 1'b1;
                    end else if (rx_cnt != 0) begin
                        // watchdog: chi dem khi frame dang do dang
                        if (idle_cnt == TIMEOUT_CYC - 1) begin
                            rx_cnt   <= 0;
                            idle_cnt <= 0;
                            to_flag  <= 1'b1;
                        end else idle_cnt <= idle_cnt + 1'b1;
                    end else idle_cnt <= 0;
                end
                // ---------- kich AES ----------
                S_START: begin
                    aes_start <= 1'b1;
                    st        <= S_WAIT;
                end
                S_WAIT: begin
                    if (aes_done) begin
                        ct_buf  <= aes_ct;
                        ct_show <= aes_ct;
                        blk_cnt <= blk_cnt + 1'b1;
                        tx_cnt  <= 0;
                        if (st_run) begin
                            st_pass <= (aes_ct == st_exp);
                            st_fail <= (aes_ct != st_exp);
                        end
                        st      <= S_TX;
                    end
                end
                // ---------- gui 16 byte ----------
                S_TX: begin
                    if (!tx_busy) begin
                        tx_byte  <= ct_buf[127:120];
                        tx_start <= 1'b1;
                        ct_buf   <= {ct_buf[119:0], 8'h00};
                        tx_cnt   <= tx_cnt + 1'b1;
                        st       <= S_TXW;
                    end
                end
                S_TXW: begin                 // cho uart_tx bat busy (tre 1 clk)
                    if (tx_busy) st <= (tx_cnt == 5'd16) ? S_RX : S_TX;
                end
                default: st <= S_RX;
                endcase
            end
        end
    end
    // Luu y S_TXW -> S_RX khi byte 16 vua BAT DAU gui; byte moi tu PC chi toi
    // sau khi PC nhan du 16 byte, nen khong mat du lieu.

    // ------------------------------------------------------------------
    // Hien thi
    // ------------------------------------------------------------------
    reg [24:0] hb;
    always @(posedge clk or negedge rst_n)
        if (!rst_n) hb <= 0; else hb <= hb + 1'b1;

    reg [22:0] fe_blink;             // keo dai xung frame_err ~0.17 s de mat thay
    always @(posedge clk or negedge rst_n)
        if (!rst_n) fe_blink <= 0;
        else if (rx_ferr) fe_blink <= {23{1'b1}};
        else if (fe_blink != 0) fe_blink <= fe_blink - 1'b1;

    assign LEDG[0]   = hb[24];
    assign LEDG[1]   = (st == S_RX) && (rx_cnt != 0);
    assign LEDG[2]   = (st != S_RX);
    assign LEDG[3]   = echo_mode;
    assign LEDG[4]   = vec_sel;          // vector self-test dang chon (0: C.1, 1: App.B)
    assign LEDG[6:5] = 2'b00;
    assign LEDG[7]   = st_pass;          // self-test DUNG chuan NIST
    assign LEDG[8]   = (fe_blink != 0);
    assign LEDR[14:0] = blk_cnt[14:0];
    assign LEDR[15]   = st_fail;         // self-test SAI
    assign LEDR[16]   = fe_flag;
    assign LEDR[17]   = to_flag;

    hex7seg h7 (.nib(ct_show[127:124]), .seg(HEX7));
    hex7seg h6 (.nib(ct_show[123:120]), .seg(HEX6));
    hex7seg h5 (.nib(ct_show[119:116]), .seg(HEX5));
    hex7seg h4 (.nib(ct_show[115:112]), .seg(HEX4));
    hex7seg h3 (.nib(ct_show[111:108]), .seg(HEX3));
    hex7seg h2 (.nib(ct_show[107:104]), .seg(HEX2));
    hex7seg h1 (.nib(ct_show[103:100]), .seg(HEX1));
    hex7seg h0 (.nib(ct_show[99:96]),   .seg(HEX0));
endmodule
