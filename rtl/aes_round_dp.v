`timescale 1ns/1ps
// ============================================================================
// aes_round_dp.v  -  Datapath 1 round AES-128 (phan SAU SubBytes), TO HOP THUAN
//
//   sub_bytes  : 128 bit dau ra 16 S-box (SubBytes da thuc hien ben ngoai, trong M9K)
//   round_key  : round key cua vong dang xu ly
//   last_round : 1 = vong cuoi (BO MixColumns)
//   next_state : trang thai moi, ghi vao state_reg o canh clock ke tiep
//
//   sub_bytes -> ShiftRows -> [MixColumns] -> XOR round_key -> next_state
//                                 (bo qua neu last_round)
//
// Vi sao tach SubBytes ra ngoai: S-box nam trong M9K (doc dong bo) nen khong the
// dat giua mot duong to hop. SubBytes va ShiftRows giao hoan (SubBytes tac dong
// tung byte doc lap) nen thu tu SubBytes->ShiftRows van dung.
// ============================================================================
module aes_round_dp (
    input  wire [127:0] sub_bytes,
    input  wire [127:0] round_key,
    input  wire         last_round,
    output wire [127:0] next_state
);
    wire [127:0] sr_out;
    wire [127:0] mc_out;

    aes_shift_rows  u_sr (.in(sub_bytes), .out(sr_out));
    aes_mix_columns u_mc (.in(sr_out),    .out(mc_out));

    assign next_state = (last_round ? sr_out : mc_out) ^ round_key;
endmodule
