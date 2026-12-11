// =============================================================================
// tb_aes_sca_trace.v -- Testbench trich xuat vet ro ri (SCA leakage traces)
// Du an : Danh gia bao mat Side-Channel AES-128 tren FPGA (Iterative, 21 clk/blk)
// DUT   : aes128_iter_core
//
// Dau ra (ASCII HEX, khong dung .vcd):
//   traces_input.txt        : idx  plaintext  ciphertext  latency
//   traces_leakage_raw.txt  : idx  cyc  round  phase  sbox[127:0]  state[127:0]
//                             (1 dong / 1 chu ky clock, tu canh nap START den DONE)
//   [Che do DEMO VAN BAN, TEXT_BLOCKS > 0] doc TEXT_FILE ($readmemh, 1 khoi 128-bit/dong)
//   demo_text_io.txt        : idx  plaintext  ciphertext  latency   (cac khoi cua van ban)
//   demo_text_leak.txt      : cung dinh dang leakage, cho cac khoi van ban
//
// Quy uoc lay mau: stimulus va lay mau deu o CANH XUONG clk -> khong race voi
// thanh ghi cap nhat o canh len; gia tri ghi ra la gia tri da on dinh.
//   cyc 0  = mau ngay sau canh len da chot START (thanh ghi vua LOAD PT^K)
//   cyc L-1 = mau tai chu ky DONE = 1  (L = latency, ky vong 21)
//
// Ghi de tham so tu ModelSim :  vsim -gN_TRACES=5000 -gSEED=12345 ...
// Ghi de tham so tu iverilog :  iverilog -Ptb_aes_sca_trace.N_TRACES=200 ...
// =============================================================================
`timescale 1ns/1ps

// ---- Do rong cong debug: SUA cho khop voi aes128_iter_core.v cua ban --------
`ifndef DBG_ROUND_W
  `define DBG_ROUND_W 4
`endif
`ifndef DBG_PHASE_W
  `define DBG_PHASE_W 2
`endif

module tb_aes_sca_trace;

  // ---------------------------------------------------------------------------
  // 1. Tham so cau hinh
  // ---------------------------------------------------------------------------
  parameter integer N_TRACES    = 2000;          // so khoi ban ro ngau nhien
  parameter integer SEED        = 32'h5CA02026;  // seed tai lap (reproducible)
  parameter integer GAP_CYCLES  = 2;             // so chu ky nghi giua 2 khoi
  parameter integer EXPECT_LAT  = 21;            // latency ky vong (clk/block)
  parameter integer TIMEOUT_CYC = 200;           // watchdog moi khoi
  parameter integer PROGRESS    = 10;            // in tien do moi N/PROGRESS
  parameter real    CLK_PERIOD  = 20.0;          // ns (50 MHz, giong CLOCK_50)
  parameter [127:0] KEY         = 128'h2b7e151628aed2a6abf7158809cf4f3c;
  parameter         IN_FILE     = "traces_input.txt";
  parameter         LEAK_FILE   = "traces_leakage_raw.txt";
  // ---- Che do demo van ban (PKCS#7 da duoc Python dem san) ----
  parameter integer TEXT_BLOCKS    = 0;              // 0 = tat
  parameter integer MAX_TEXT       = 64;             // toi da 64 khoi = 1024 byte
  parameter         TEXT_FILE      = "demo_pt.hex";
  parameter         TEXT_IO_FILE   = "demo_text_io.txt";
  parameter         TEXT_LEAK_FILE = "demo_text_leak.txt";

  // Vector NIST FIPS-197 Appendix B (kiem tinh truoc khi trich xuat)
  localparam [127:0] NIST_PT = 128'h3243f6a8885a308d313198a2e0370734;
  localparam [127:0] NIST_CT = 128'h3925841d02dc09fbdc118597196a0b32;

  // ---------------------------------------------------------------------------
  // 2. Tin hieu DUT
  // ---------------------------------------------------------------------------
  reg                       clk   = 1'b0;
  reg                       rst_n = 1'b0;
  reg                       start = 1'b0;
  reg  [127:0]              pt_r  = 128'h0;
  wire [127:0]              ct_w;
  wire                      done_w;
  wire [127:0]              dbg_state;
  wire [127:0]              dbg_sbox;
  wire [`DBG_ROUND_W-1:0]   dbg_round;
  wire [`DBG_PHASE_W-1:0]   dbg_phase;

  always #(CLK_PERIOD/2.0) clk = ~clk;

  // ---------------------------------------------------------------------------
  // 3. DUT -- DIEM DUY NHAT CAN SUA neu ten cong cua ban khac
  // ---------------------------------------------------------------------------
  aes128_iter_core u_dut (
    .clk        (clk),
    .rst_n      (rst_n),
    .start      (start),
    .key        (KEY),
    .plaintext  (pt_r),
    .ciphertext (ct_w),
    .done       (done_w),
    .busy       (),            // khong dung -- TB chi bam theo DONE
    .dbg_state  (dbg_state),
    .dbg_sbox   (dbg_sbox),
    .dbg_round  (dbg_round),
    .dbg_phase  (dbg_phase)
  );

  // ---------------------------------------------------------------------------
  // 4. Bien noi bo
  // ---------------------------------------------------------------------------
  integer fd_in, fd_leak, fd_tio, fd_tleak;
  reg [127:0] text_mem [0:MAX_TEXT-1];
  integer seed_v;
  integer i;
  integer lat, lat_min, lat_max;
  integer n_lines;
  integer n_err;
  integer t_start_cyc, cyc_total;
  reg     timeout_flag;
  reg [127:0] ct_cap;
  reg [127:0] pt_rand;

  // Dem tong so chu ky de bao cao thong ke
  always @(posedge clk) cyc_total = cyc_total + 1;

  // ---------------------------------------------------------------------------
  // 5. Task chay 1 khoi: phat START 1 chu ky, lay mau moi canh xuong den DONE
  //    do_log = 1 -> ghi tung chu ky ra LEAK_FILE
  // ---------------------------------------------------------------------------
  task run_block;
    input [127:0] p;
    input integer idx;
    input         do_log;
    input integer fd;          // file dich cua vet leakage
    integer c;
    reg     got;
    begin
      @(negedge clk);
      pt_r  = p;
      start = 1'b1;
      @(negedge clk);          // canh len o giua da chot START -> mau cyc 0
      start = 1'b0;
      c   = 0;
      got = 1'b0;
      while (!got && (c < TIMEOUT_CYC)) begin
        if (do_log) begin
          $fdisplay(fd, "%0d %0d %h %h %h %h",
                    idx, c, dbg_round, dbg_phase, dbg_sbox, dbg_state);
          n_lines = n_lines + 1;
        end
        if (done_w === 1'b1) begin
          got    = 1'b1;
          ct_cap = ct_w;
        end
        c = c + 1;
        if (!got) @(negedge clk);
      end
      lat          = c;
      timeout_flag = !got;
      if (!got) ct_cap = {128{1'bx}};
    end
  endtask

  // ---------------------------------------------------------------------------
  // 6. Luong chinh
  // ---------------------------------------------------------------------------
  initial begin
    seed_v    = SEED;
    lat_min   = 32'h7fffffff;
    lat_max   = 0;
    n_lines   = 0;
    n_err     = 0;
    cyc_total = 0;

    fd_in   = $fopen(IN_FILE,   "w");
    fd_leak = $fopen(LEAK_FILE, "w");
    if (fd_in == 0 || fd_leak == 0) begin
      $display("[TB][FATAL] Khong mo duoc file output. Kiem tra quyen ghi thu muc.");
      $finish;
    end

    // Header (Python bo qua dong bat dau bang '#', nhung doc KEY/N tu day)
    $fdisplay(fd_in,   "# AES128 SCA trace set | KEY %h | N %0d | SEED %0d | EXPECT_LAT %0d",
              KEY, N_TRACES, SEED, EXPECT_LAT);
    $fdisplay(fd_in,   "# idx plaintext ciphertext latency");
    $fdisplay(fd_leak, "# AES128 SCA leakage | KEY %h | N %0d | sample @negedge clk", KEY, N_TRACES);
    $fdisplay(fd_leak, "# idx cyc round phase sbox[127:0] state[127:0]");

    // Reset dong bo 5 chu ky
    rst_n = 1'b0;
    repeat (5) @(posedge clk);
    @(negedge clk) rst_n = 1'b1;
    repeat (3) @(negedge clk);

    // ---- 6.1 Kiem tinh NIST (khong ghi vet) ---------------------------------
    run_block(NIST_PT, -1, 1'b0, fd_leak);
    if (timeout_flag || ct_cap !== NIST_CT) begin
      $display("[TB][FATAL] NIST sanity FAIL: CT=%h (ky vong %h), lat=%0d",
               ct_cap, NIST_CT, lat);
      $display("[TB][FATAL] Kiem tra: ten cong, byte order, giao thuc start/done.");
      $fclose(fd_in); $fclose(fd_leak);
      $finish;
    end
    $display("[TB] NIST sanity PASS  CT=%h  latency=%0d clk", ct_cap, lat);
    if (lat != EXPECT_LAT)
      $display("[TB][WARN] latency=%0d khac EXPECT_LAT=%0d (Python van tu dong can chinh)",
               lat, EXPECT_LAT);
    repeat (GAP_CYCLES) @(negedge clk);

    // ---- 6.1b Demo van ban: ma hoa tung khoi PKCS#7 do Python chuan bi -------
    if (TEXT_BLOCKS > 0) begin
      if (TEXT_BLOCKS > MAX_TEXT) begin
        $display("[TB][FATAL] TEXT_BLOCKS=%0d > MAX_TEXT=%0d", TEXT_BLOCKS, MAX_TEXT);
        $finish;
      end
      $readmemh(TEXT_FILE, text_mem, 0, TEXT_BLOCKS-1);
      fd_tio   = $fopen(TEXT_IO_FILE,   "w");
      fd_tleak = $fopen(TEXT_LEAK_FILE, "w");
      $fdisplay(fd_tio,   "# AES128 TEXT DEMO | KEY %h | BLOCKS %0d", KEY, TEXT_BLOCKS);
      $fdisplay(fd_tio,   "# idx plaintext ciphertext latency");
      $fdisplay(fd_tleak, "# idx cyc round phase sbox[127:0] state[127:0]");
      for (i = 0; i < TEXT_BLOCKS; i = i + 1) begin
        run_block(text_mem[i], i, 1'b1, fd_tleak);
        $fdisplay(fd_tio, "%0d %h %h %0d", i, text_mem[i], ct_cap, lat);
        $display("[TB][TEXT] khoi %0d  PT=%h -> CT=%h", i, text_mem[i], ct_cap);
        if (timeout_flag) n_err = n_err + 1;
        repeat (GAP_CYCLES) @(negedge clk);
      end
      $fclose(fd_tio);
      $fclose(fd_tleak);
    end

    // ---- 6.2 Trich xuat N_TRACES vet -----------------------------------------
    t_start_cyc = cyc_total;
    for (i = 0; i < N_TRACES; i = i + 1) begin
      pt_rand = {$random(seed_v), $random(seed_v), $random(seed_v), $random(seed_v)};
      run_block(pt_rand, i, 1'b1, fd_leak);

      if (timeout_flag) begin
        n_err = n_err + 1;
        $display("[TB][ERROR] idx=%0d TIMEOUT sau %0d chu ky", i, TIMEOUT_CYC);
      end
      if (lat < lat_min) lat_min = lat;
      if (lat > lat_max) lat_max = lat;

      $fdisplay(fd_in, "%0d %h %h %0d", i, pt_rand, ct_cap, lat);

      if ((PROGRESS > 0) && (N_TRACES >= PROGRESS) && ((i+1) % (N_TRACES/PROGRESS) == 0))
        $display("[TB] %0d / %0d traces  (t = %0t)", i+1, N_TRACES, $time);

      repeat (GAP_CYCLES) @(negedge clk);
    end

    // ---- 6.3 Thong ke & ket thuc ---------------------------------------------
    $fclose(fd_in);
    $fclose(fd_leak);
    $display("==================================================================");
    $display(" AES128 SCA TRACE EXTRACTION: %s", (n_err == 0) ? "DONE" : "DONE WITH ERRORS");
    $display("   Traces          : %0d  (loi/timeout: %0d)", N_TRACES, n_err);
    $display("   Latency (clk)   : min %0d / max %0d  -> %s", lat_min, lat_max,
             (lat_min == lat_max) ? "HANG SO (constant-time, vet tu can chinh)" : "THAY DOI - CAN KIEM TRA!");
    $display("   Mau leakage     : %0d dong  (%0d mau/trace)", n_lines,
             (N_TRACES > 0) ? n_lines / N_TRACES : 0);
    $display("   Chu ky mo phong : %0d  (%0d clk/trace ke ca GAP)", cyc_total - t_start_cyc,
             (N_TRACES > 0) ? (cyc_total - t_start_cyc) / N_TRACES : 0);
    $display("   Files           : %0s , %0s", IN_FILE, LEAK_FILE);
    $display("==================================================================");
    $finish;
  end

endmodule
