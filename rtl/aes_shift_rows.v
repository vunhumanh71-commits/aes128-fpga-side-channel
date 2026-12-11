`timescale 1ns/1ps
// ============================================================================
// aes_shift_rows.v  -  ShiftRows (FIPS-197 muc 5.1.2), THUAN TUY TO HOP
// Quy uoc state: byte i = in[127-8*i -: 8], i = 4*cot + hang (cot truoc, hang sau)
//   hang r quay vong trai r vi tri:  out[hang r][cot c] = in[hang r][cot (c+r)%4]
// Chi la di day lai (khong co logic) -> 0 LE.
// ============================================================================
module aes_shift_rows (
    input  wire [127:0] in,
    output wire [127:0] out
);
    genvar c, r;
    generate
        for (c = 0; c < 4; c = c + 1) begin : g_col
            for (r = 0; r < 4; r = r + 1) begin : g_row
                localparam integer SRC = 4 * ((c + r) % 4) + r;   // byte nguon
                localparam integer DST = 4 * c + r;               // byte dich
                assign out[127 - 8*DST -: 8] = in[127 - 8*SRC -: 8];
            end
        end
    endgenerate
endmodule
