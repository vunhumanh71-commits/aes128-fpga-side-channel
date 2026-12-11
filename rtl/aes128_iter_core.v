`timescale 1ns/1ps
// ============================================================================
// aes128_iter_core.v  -  AES-128 ma hoa, KIEN TRUC LAP (1 round + FSM 10 vong)
//
// Giao tiep:
//   start      : xung 1 clock; chi nhan khi dang IDLE hoac DONE (bo qua khi busy)
//   plaintext, key : duoc lay mau tai canh clock nhan start
//   done       : xung 1 clock; luc nay `ciphertext` hop le va GIU nguyen den lan start ke
//   busy       : dang tinh
//
// Do tre: 21 clock tu canh nhan start den khi done=1; 21 clock/block khi start lien tiep.
//   (1 clock nap + 10 round x 2 pha). Co the nhan start ngay tai chu ky done.
//
// FSM (2 pha moi round, vi S-box M9K doc dong bo):
//   IDLE/DONE --start--> [nap: state<=pt^key, key_sched load]
//   PH0 : cho S-box chot du lieu (sbox_q hop le sau canh cuoi PH0)
//   PH1 : datapath to hop tinh next_state tu sbox_q va next_key;
//         canh clock ket thuc PH1: state<=next_state  VA  key_sched tien 1 round
//   lap PH0/PH1 cho round 1..10 (round 10 bo MixColumns); xong -> DONE
//
// Diem quan sat SCA (khong anh huong chuc nang, to hop day noi):
//   dbg_state : state_reg  (Probe A - mo hinh Hamming Distance giua 2 gia tri lien tiep)
//   dbg_sbox  : dau ra 16 S-box SubBytes (Probe B - mo hinh Hamming Weight, round 1 CPA)
//   dbg_key   : round key hien tai
//   dbg_round : round dang tinh 1..10 (0 khi chua chay)
//   dbg_phase : 0=IDLE 1=PH0 2=PH1 3=DONE
// ============================================================================
module aes128_iter_core (
    input  wire         clk,
    input  wire         rst_n,
    input  wire         start,
    input  wire [127:0] plaintext,
    input  wire [127:0] key,
    output wire [127:0] ciphertext,
    output wire         busy,
    output wire         done,
    // ---- probe SCA ----
    output wire [127:0] dbg_state,
    output wire [127:0] dbg_sbox,
    output wire [127:0] dbg_key,
    output wire [3:0]   dbg_round,
    output wire [1:0]   dbg_phase
);

    localparam [1:0] S_IDLE = 2'd0, S_PH0 = 2'd1, S_PH1 = 2'd2, S_DONE = 2'd3;

    reg [1:0]   fsm;
    reg [3:0]   round_cnt;     // round dang tinh (1..10)
    reg [127:0] state_reg;

    wire        accept     = start & ((fsm == S_IDLE) | (fsm == S_DONE));
    wire        in_ph1     = (fsm == S_PH1);
    wire        last_round = (round_cnt == 4'd10);

    // ------------------------------------------------------------------
    // SubBytes: 16 S-box M9K, dia chi = tung byte cua state_reg
    // ------------------------------------------------------------------
    wire [127:0] sbox_q;
    genvar gi;
    generate
        for (gi = 0; gi < 16; gi = gi + 1) begin : g_sb
            aes_sbox_rom u_sb (
                .clk (clk),
                .addr(state_reg[127 - 8*gi -: 8]),
                .q   (sbox_q[127 - 8*gi -: 8])
            );
        end
    endgenerate

    // ------------------------------------------------------------------
    // Key schedule (4 S-box rieng ben trong)
    // ------------------------------------------------------------------
    wire [127:0] ks_round_key, ks_next_key;
    wire [3:0]   ks_round_idx;
    wire         ks_ready, ks_last;

    aes_key_sched_iter u_ks (
        .clk(clk), .rst_n(rst_n),
        .load(accept), .key_in(key),
        .step(in_ph1),
        .round_key(ks_round_key), .next_key(ks_next_key),
        .round_idx(ks_round_idx), .ready(ks_ready), .last(ks_last)
    );

    // ------------------------------------------------------------------
    // Datapath 1 round (to hop): dung round key CUA VONG DANG TINH = next_key
    // ------------------------------------------------------------------
    wire [127:0] dp_next;
    aes_round_dp u_dp (
        .sub_bytes (sbox_q),
        .round_key (ks_next_key),
        .last_round(last_round),
        .next_state(dp_next)
    );

    // ------------------------------------------------------------------
    // Thanh ghi state
    // ------------------------------------------------------------------
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n)          state_reg <= 128'h0;
        else if (accept)     state_reg <= plaintext ^ key;   // AddRoundKey ban dau
        else if (in_ph1)     state_reg <= dp_next;
    end

    // ------------------------------------------------------------------
    // FSM + dem round
    // ------------------------------------------------------------------
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            fsm       <= S_IDLE;
            round_cnt <= 4'd0;
        end else begin
            case (fsm)
                S_IDLE, S_DONE: begin
                    if (accept) begin
                        fsm       <= S_PH0;
                        round_cnt <= 4'd1;
                    end else begin
                        fsm       <= S_IDLE;     // DONE chi keo dai 1 clock
                    end
                end
                S_PH0: fsm <= S_PH1;
                S_PH1: begin
                    if (last_round) fsm <= S_DONE;       // giu round_cnt=10 de quan sat
                    else begin
                        fsm       <= S_PH0;
                        round_cnt <= round_cnt + 4'd1;
                    end
                end
                default: fsm <= S_IDLE;
            endcase
        end
    end

    assign ciphertext = state_reg;
    assign busy       = (fsm == S_PH0) | (fsm == S_PH1);
    assign done       = (fsm == S_DONE);

    assign dbg_state  = state_reg;
    assign dbg_sbox   = sbox_q;
    assign dbg_key    = ks_round_key;
    assign dbg_round  = round_cnt;
    assign dbg_phase  = fsm;

endmodule
