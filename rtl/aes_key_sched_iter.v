`timescale 1ns/1ps
// ============================================================================
// aes_key_sched_iter.v
// Sinh khoa vong AES-128 "on-the-fly" (lap): moi lan `step` -> round key ke tiep.
// Dung 4 S-box ROM dong bo (aes_sbox_rom) cho SubWord.
//
// Cong thuc (FIPS-197 muc 5.2), key = {w0,w1,w2,w3}, w0 o bit [127:96]:
//   t  = SubWord(RotWord(w3)) ^ {Rcon, 24'h0}
//   w4 = w0 ^ t ;  w5 = w1 ^ w4 ;  w6 = w2 ^ w5 ;  w7 = w3 ^ w6
//
// HOP DONG THOI GIAN (S-box doc dong bo => tre 1 clock):
//   - Dia chi S-box noi THANG tu key_reg (RotWord(w3)), nen sau khi key_reg doi
//     gia tri, dau ra S-box chi hop le sau 1 canh clock nua.
//   - `ready`=1 nghia la S-box da hop le => cho phep `step`.
//   - `step` khi ready=0 bi BO QUA (tu bao ve, khong sinh khoa sai).
//   => moi round key can toi thieu 2 clock (1 cho S-box + 1 cap nhat).
//
//   load : nap khoa chinh (uu tien hon step), round_idx=0, rcon=01
//   step : tien toi round key ke tiep (chi nhan khi ready & !last)
//   last : round_idx == 10 (khong tien them)
//   next_key: round key ke tiep o dang to hop. Lop lap dung no lam round_key cua
//            vong dang tinh, DONG THOI `step` de key_reg tien len cung canh clock.
// ============================================================================
module aes_key_sched_iter (
    input  wire         clk,
    input  wire         rst_n,       // reset bat dong bo, tich cuc muc thap
    input  wire         load,
    input  wire [127:0] key_in,
    input  wire         step,
    output wire [127:0] round_key,   // round key hien tai (cung la diem quan sat)
    output wire [127:0] next_key,    // round key KE TIEP (to hop, hop le khi ready=1)
    output wire [3:0]   round_idx,   // 0..10
    output wire         ready,
    output wire         last
);

    reg [127:0] key_reg;
    reg [3:0]   idx_reg;
    reg [7:0]   rcon_reg;
    reg         ready_reg;

    wire [31:0] w0 = key_reg[127:96];
    wire [31:0] w1 = key_reg[95:64];
    wire [31:0] w2 = key_reg[63:32];
    wire [31:0] w3 = key_reg[31:0];

    // RotWord: [a0 a1 a2 a3] -> [a1 a2 a3 a0]
    wire [31:0] rot_w3 = {w3[23:0], w3[31:24]};

    // SubWord: 4 S-box ROM (M9K), doc dong bo
    wire [31:0] sub_w;
    aes_sbox_rom u_sb0 (.clk(clk), .addr(rot_w3[31:24]), .q(sub_w[31:24]));
    aes_sbox_rom u_sb1 (.clk(clk), .addr(rot_w3[23:16]), .q(sub_w[23:16]));
    aes_sbox_rom u_sb2 (.clk(clk), .addr(rot_w3[15:8]),  .q(sub_w[15:8]));
    aes_sbox_rom u_sb3 (.clk(clk), .addr(rot_w3[7:0]),   .q(sub_w[7:0]));

    wire [31:0] t  = sub_w ^ {rcon_reg, 24'h000000};
    wire [31:0] w4 = w0 ^ t;
    wire [31:0] w5 = w1 ^ w4;
    wire [31:0] w6 = w2 ^ w5;
    wire [31:0] w7 = w3 ^ w6;

    // Rcon tiep theo = nhan x trong GF(2^8): 01,02,04,08,10,20,40,80,1B,36
    wire [7:0] rcon_next = {rcon_reg[6:0], 1'b0} ^ (rcon_reg[7] ? 8'h1B : 8'h00);

    wire last_w  = (idx_reg == 4'd10);
    wire step_ok = step & ready_reg & ~last_w;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            key_reg   <= 128'h0;
            idx_reg   <= 4'd0;
            rcon_reg  <= 8'h01;
            ready_reg <= 1'b0;
        end else begin
            ready_reg <= 1'b1;                       // mac dinh: S-box hop le sau 1 clock
            if (load) begin
                key_reg   <= key_in;
                idx_reg   <= 4'd0;
                rcon_reg  <= 8'h01;
                ready_reg <= 1'b0;                   // key_reg doi => S-box chua hop le
            end else if (step_ok) begin
                key_reg   <= {w4, w5, w6, w7};
                idx_reg   <= idx_reg + 4'd1;
                rcon_reg  <= rcon_next;
                ready_reg <= 1'b0;
            end
        end
    end

    assign round_key = key_reg;
    assign next_key  = {w4, w5, w6, w7};   // datapath dung truc tiep khi step
    assign round_idx = idx_reg;
    assign ready     = ready_reg;
    assign last      = last_w;

endmodule
