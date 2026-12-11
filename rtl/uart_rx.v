`timescale 1ns/1ps
// ============================================================================
// uart_rx.v  -  UART receiver 8N1, tham so hoa
//
//   - rx_in di qua bo dong bo 2 tang FF (chong meta-stability: tin hieu tu PC
//     khong dong bo voi CLOCK_50 cua FPGA).
//   - Phat hien suon xuong start bit -> cho nua bit -> kiem tra lai muc 0
//     (loc gai nhieu) -> lay mau 8 bit data o GIUA moi bit -> kiem tra stop bit.
//   - data_valid : xung 1 clock khi nhan xong 1 byte DUNG khung
//   - frame_err  : xung 1 clock khi stop bit = 0 (sai baud / nhieu duong truyen)
//
//   CLKS_PER_BIT = CLK_HZ / BAUD  (50 MHz / 115200 = 434, sai so lam tron 0.006%)
// ============================================================================
module uart_rx #(
    parameter integer CLK_HZ = 50_000_000,
    parameter integer BAUD   = 115_200
)(
    input  wire       clk,
    input  wire       rst_n,
    input  wire       rx_in,
    output reg  [7:0] data_out,
    output reg        data_valid,
    output reg        frame_err
);
    localparam integer CLKS_PER_BIT = (CLK_HZ + BAUD/2) / BAUD;  // lam tron
    localparam integer HALF_BIT     = CLKS_PER_BIT / 2;
    localparam integer CW           = $clog2(CLKS_PER_BIT + 1);

    localparam [1:0] S_IDLE = 2'd0, S_START = 2'd1, S_DATA = 2'd2, S_STOP = 2'd3;

    // ---- Bo dong bo 2 FF (idle UART = muc 1) ----
    (* altera_attribute = "-name SYNCHRONIZER_IDENTIFICATION FORCED_IF_ASYNCHRONOUS" *)
    reg rx_meta, rx_sync;
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin rx_meta <= 1'b1; rx_sync <= 1'b1; end
        else        begin rx_meta <= rx_in; rx_sync <= rx_meta; end
    end

    reg [1:0]    state;
    reg [CW-1:0] clk_cnt;
    reg [2:0]    bit_idx;
    reg [7:0]    shift;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            state <= S_IDLE; clk_cnt <= 0; bit_idx <= 0; shift <= 8'h00;
            data_out <= 8'h00; data_valid <= 1'b0; frame_err <= 1'b0;
        end else begin
            data_valid <= 1'b0;
            frame_err  <= 1'b0;
            case (state)
                S_IDLE: begin
                    clk_cnt <= 0; bit_idx <= 0;
                    if (rx_sync == 1'b0) state <= S_START;      // suon xuong start
                end
                S_START: begin                                  // toi giua start bit
                    if (clk_cnt == HALF_BIT - 1) begin
                        clk_cnt <= 0;
                        state   <= (rx_sync == 1'b0) ? S_DATA : S_IDLE; // gai nhieu -> bo
                    end else clk_cnt <= clk_cnt + 1'b1;
                end
                S_DATA: begin                                   // giua moi bit data
                    if (clk_cnt == CLKS_PER_BIT - 1) begin
                        clk_cnt <= 0;
                        shift   <= {rx_sync, shift[7:1]};       // LSB truoc
                        if (bit_idx == 3'd7) state <= S_STOP;
                        bit_idx <= bit_idx + 1'b1;
                    end else clk_cnt <= clk_cnt + 1'b1;
                end
                S_STOP: begin
                    if (clk_cnt == CLKS_PER_BIT - 1) begin
                        clk_cnt <= 0;
                        state   <= S_IDLE;
                        if (rx_sync == 1'b1) begin data_out <= shift; data_valid <= 1'b1; end
                        else                 frame_err <= 1'b1;
                    end else clk_cnt <= clk_cnt + 1'b1;
                end
            endcase
        end
    end
endmodule
