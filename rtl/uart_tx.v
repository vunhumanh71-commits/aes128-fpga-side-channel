`timescale 1ns/1ps
// ============================================================================
// uart_tx.v  -  UART transmitter 8N1, tham so hoa
//
//   tx_start : xung 1 clock, chi nhan khi tx_busy = 0; tx_data duoc chot luc do
//   tx_busy  : =1 tu luc nhan byte den het stop bit
//   tx_out   : idle = 1 ; khung = start(0) + 8 bit LSB truoc + stop(1)
//   Dau ra di qua thanh ghi -> khong co glitch to hop ra chan FPGA.
// ============================================================================
module uart_tx #(
    parameter integer CLK_HZ = 50_000_000,
    parameter integer BAUD   = 115_200
)(
    input  wire       clk,
    input  wire       rst_n,
    input  wire [7:0] tx_data,
    input  wire       tx_start,
    output reg        tx_out,
    output wire       tx_busy
);
    localparam integer CLKS_PER_BIT = (CLK_HZ + BAUD/2) / BAUD;
    localparam integer CW           = $clog2(CLKS_PER_BIT + 1);

    reg [CW-1:0] clk_cnt;
    reg [3:0]    bit_cnt;      // 0..9 : start, d0..d7, stop
    reg [9:0]    frame;        // {stop, data[7:0], start}
    reg          busy_r;

    assign tx_busy = busy_r;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            tx_out <= 1'b1; busy_r <= 1'b0; clk_cnt <= 0; bit_cnt <= 0; frame <= 10'h3FF;
        end else if (!busy_r) begin
            tx_out <= 1'b1;
            if (tx_start) begin
                frame   <= {1'b1, tx_data, 1'b0};
                busy_r  <= 1'b1;
                clk_cnt <= 0;
                bit_cnt <= 0;
                tx_out  <= 1'b0;                     // start bit ra ngay
            end
        end else begin
            if (clk_cnt == CLKS_PER_BIT - 1) begin
                clk_cnt <= 0;
                if (bit_cnt == 4'd9) begin
                    busy_r <= 1'b0;                  // het stop bit
                    tx_out <= 1'b1;
                end else begin
                    bit_cnt <= bit_cnt + 1'b1;
                    tx_out  <= frame[bit_cnt + 1'b1];
                end
            end else clk_cnt <= clk_cnt + 1'b1;
        end
    end
endmodule
