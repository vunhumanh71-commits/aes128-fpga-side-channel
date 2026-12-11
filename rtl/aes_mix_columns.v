`timescale 1ns/1ps
// ============================================================================
// aes_mix_columns.v  -  MixColumns (FIPS-197 muc 5.1.3), THUAN TUY TO HOP
// Moi cot [a0 a1 a2 a3] nhan voi ma tran circ(2,3,1,1) trong GF(2^8):
//   b0 = 2*a0 ^ 3*a1 ^   a2 ^   a3
//   b1 =   a0 ^ 2*a1 ^ 3*a2 ^   a3
//   b2 =   a0 ^   a1 ^ 2*a2 ^ 3*a3
//   b3 = 3*a0 ^   a1 ^   a2 ^ 2*a3
// "xtime" = nhan 2: dich trai 1 bit, neu bit cao la 1 thi XOR 0x1B (da thuc toi
// thieu x^8+x^4+x^3+x+1). 3*a = xtime(a) ^ a. Chi dung dich + XOR, khong DSP.
// ============================================================================
module aes_mix_columns (
    input  wire [127:0] in,
    output wire [127:0] out
);
    function [7:0] xtime;
        input [7:0] a;
        begin
            xtime = {a[6:0], 1'b0} ^ (a[7] ? 8'h1B : 8'h00);
        end
    endfunction

    genvar c;
    generate
        for (c = 0; c < 4; c = c + 1) begin : g_col
            wire [7:0] a0 = in[127 - 32*c      -: 8];
            wire [7:0] a1 = in[127 - 32*c - 8  -: 8];
            wire [7:0] a2 = in[127 - 32*c - 16 -: 8];
            wire [7:0] a3 = in[127 - 32*c - 24 -: 8];

            wire [7:0] x0 = xtime(a0);
            wire [7:0] x1 = xtime(a1);
            wire [7:0] x2 = xtime(a2);
            wire [7:0] x3 = xtime(a3);

            assign out[127 - 32*c      -: 8] = x0 ^ (x1 ^ a1) ^ a2 ^ a3;
            assign out[127 - 32*c - 8  -: 8] = a0 ^ x1 ^ (x2 ^ a2) ^ a3;
            assign out[127 - 32*c - 16 -: 8] = a0 ^ a1 ^ x2 ^ (x3 ^ a3);
            assign out[127 - 32*c - 24 -: 8] = (x0 ^ a0) ^ a1 ^ a2 ^ x3;
        end
    endgenerate
endmodule
