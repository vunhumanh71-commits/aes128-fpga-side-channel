# =============================================================================
# run_sca_sim.do -- Bien dich + chay tu dong testbench trich xuat vet SCA (v2.1)
#   Kiem thu cu phap: ModelSim ASE 10.5b (Quartus Lite 17.1) va moi ban moi hon.
#
# QUY TAC TCL QUAN TRONG: trong chuoi "...", dau [ ] la LENH CON (command
# substitution). Vi vay KHONG dung [TAG] trong echo; moi thong bao dung tien to
# "DO>" va tinh gia tri truoc vao bien.
#
# Cau truc thu muc:
#   AES_SCA_10R\ rtl\*.v   tb\tb_aes_sca_trace.v   sim\run_sca_sim.do   rtl_stub\*.v
#
# Cach chay:
#   GUI   : cd vao sim\  ->  do run_sca_sim.do [N] [SEED] [TEXT_BLOCKS] [KEY_HEX] [RTL_DIR]
#   Batch : vsim -c -do "do run_sca_sim.do 2000; quit -f"      (run_full_demo.py lam viec nay)
# =============================================================================
transcript on
onbreak {resume}

# ---- 0. Ham thoat an toan: batch -> quit voi ma loi (khong treo); GUI -> abort --
proc sca_die {msg} {
    echo "DO> FATAL: $msg"
    if {[batch_mode]} {
        quit -f -code 1
    } else {
        abort
    }
}
if {[batch_mode]} {
    # Bat ky lenh nao loi (vd: vlog bao loi cu phap) -> thoat ngay voi ma 2
    onerror {quit -f -code 2}
}

# ---- 1. Tham so dong lenh -----------------------------------------------------
set N_TRACES    2000
set SEED        1553997862
set TEXT_BLOCKS 0
set KEY_HEX     2b7e151628aed2a6abf7158809cf4f3c
set NIST_KEY    2b7e151628aed2a6abf7158809cf4f3c
set RTL_ARG     ""
if {$argc >= 1} { set N_TRACES    $1 }
if {$argc >= 2} { set SEED        $2 }
if {$argc >= 3} { set TEXT_BLOCKS $3 }
if {$argc >= 4} { set KEY_HEX     [string tolower $4] }
if {$argc >= 5} { set RTL_ARG     $5 }

# ---- 2. Dinh vi thu muc sim\ tuyet doi ----------------------------------------
#   KHONG tin [info script]: ModelSim 10.5b (Quartus 17.1) tra ve .../modelsim_ase/tcl/vsim.
#   Thu lan luot cac ung vien, chi chap nhan thu muc THUC SU chua run_sca_sim.do:
#     (1) bien moi truong SCA_SIM_DIR  (run_full_demo.py dat san)
#     (2) thu muc hien hanh [pwd]       (runner da cd + dat cwd = sim)
#     (3) [info script]                 (chi de tuong thich ModelSim/Questa ban moi)
proc sca_is_sim_dir {d} {
    if {$d eq ""} { return 0 }
    return [file exists [file join $d run_sca_sim.do]]
}
set SIM_CANDS {}
if {[info exists ::env(SCA_SIM_DIR)]} { lappend SIM_CANDS $::env(SCA_SIM_DIR) }
lappend SIM_CANDS [pwd]
set SCRIPT_PATH ""
catch { set SCRIPT_PATH [info script] }
if {$SCRIPT_PATH ne ""} { lappend SIM_CANDS [file dirname $SCRIPT_PATH] }
set SIM_DIR ""
foreach d $SIM_CANDS {
    set d [file normalize $d]
    if {[sca_is_sim_dir $d]} { set SIM_DIR $d; break }
}
if {$SIM_DIR eq ""} {
    sca_die "Khong xac dinh duoc thu muc sim. Da thu: $SIM_CANDS. Hay cd vao sim truoc hoac dat bien SCA_SIM_DIR"
}
cd $SIM_DIR
set ROOT_DIR [file normalize [file join $SIM_DIR ..]]
set TB_FILE  [file join $ROOT_DIR tb tb_aes_sca_trace.v]
set TOP      tb_aes_sca_trace

if {$RTL_ARG eq "" && [info exists ::env(SCA_RTL_DIR)]} {
    set RTL_ARG $::env(SCA_RTL_DIR)
}
if {$RTL_ARG ne ""} {
    set RTL_DIR [file normalize $RTL_ARG]
} else {
    set RTL_DIR [file join $ROOT_DIR rtl]
}
set RTL_FILES [lsort [glob -nocomplain -directory $RTL_DIR *.v]]
set USING_STUB 0
if {[llength $RTL_FILES] == 0} {
    set STUB_DIR  [file join $ROOT_DIR rtl_stub]
    set RTL_FILES [lsort [glob -nocomplain -directory $STUB_DIR *.v]]
    set USING_STUB 1
}

# Do rong cong debug -- phai KHOP voi aes128_iter_core.v (xem dau testbench)
set DBG_ROUND_W 4
set DBG_PHASE_W 2

# Dat 1 neu muon xem song sau khi chay (cham hon, ton RAM); batch khong can
set USE_ACC 0

echo "=================================================================="
echo "DO> AES-128 SCA trace extraction"
echo "DO> N_TRACES=$N_TRACES  SEED=$SEED  TEXT_BLOCKS=$TEXT_BLOCKS"
echo "DO> KEY      = $KEY_HEX"
echo "DO> SIM_DIR  = $SIM_DIR"
echo "DO> RTL_DIR  = $RTL_DIR"
echo "=================================================================="

# ---- 3. Kiem tra dau vao ------------------------------------------------------
if {[llength $RTL_FILES] == 0} {
    sca_die "Khong tim thay file .v nao trong $RTL_DIR (va rtl_stub)"
}
if {$USING_STUB} {
    echo "DO> WARN_STUB: rtl trong -> dang dung rtl_stub (core thay the, KHONG phai core that)"
}
if {![file exists $TB_FILE]} {
    sca_die "Khong tim thay testbench $TB_FILE"
}
if {$TEXT_BLOCKS > 0 && ![file exists [file join $SIM_DIR demo_pt.hex]]} {
    sca_die "TEXT_BLOCKS=$TEXT_BLOCKS nhung thieu demo_pt.hex"
}
if {![regexp {^[0-9a-f]{32}$} $KEY_HEX]} {
    sca_die "KEY_HEX phai la 32 ky tu hex, nhan duoc: $KEY_HEX"
}

# ---- 4. Thu vien work sach ----------------------------------------------------
if {[file exists work]} {
    catch { vdel -lib work -all }
    catch { file delete -force work }
}
vlib work
vmap work work

# ---- 5. Bien dich -------------------------------------------------------------
set DEF_R "+define+DBG_ROUND_W=$DBG_ROUND_W"
set DEF_P "+define+DBG_PHASE_W=$DBG_PHASE_W"
foreach f $RTL_FILES {
    echo "DO> vlog $f"
    vlog -work work -vlog01compat $DEF_R $DEF_P $f
}
echo "DO> vlog $TB_FILE"
vlog -work work -vlog01compat $DEF_R $DEF_P $TB_FILE

# ---- 6. Xoa output cu de khong doc nham ket qua lan truoc ---------------------
foreach f {traces_input.txt traces_leakage_raw.txt demo_text_io.txt demo_text_leak.txt} {
    if {[file exists $f]} { file delete -force $f }
}

# ---- 7. Mo phong --------------------------------------------------------------
#   -onfinish stop : $finish chi dung mo phong, khong dong ModelSim (GUI)
#   KEY chi truyen khi khac khoa NIST mac dinh (tranh phu thuoc cach -g phan tich 128'h)
set VSIM_ARGS [list -t 1ps -onfinish stop \
    -gN_TRACES=$N_TRACES -gSEED=$SEED -gTEXT_BLOCKS=$TEXT_BLOCKS]
if {$KEY_HEX ne $NIST_KEY} {
    lappend VSIM_ARGS "-gKEY=128'h$KEY_HEX"
}
if {$USE_ACC} {
    lappend VSIM_ARGS -voptargs=+acc
}
lappend VSIM_ARGS work.$TOP
echo "DO> vsim $VSIM_ARGS"
eval vsim $VSIM_ARGS

set t0 [clock seconds]
run -all
set dt [expr {[clock seconds] - $t0}]

# ---- 8. Tong ket --------------------------------------------------------------
if {[file exists traces_leakage_raw.txt]} {
    set kb_in   [expr {[file size traces_input.txt] / 1024}]
    set kb_leak [expr {[file size traces_leakage_raw.txt] / 1024}]
    echo "DO> traces_input.txt       : $kb_in KB"
    echo "DO> traces_leakage_raw.txt : $kb_leak KB"
    if {[file exists demo_text_io.txt]} {
        echo "DO> demo_text_io.txt       : OK"
    }
    echo "DO> Thoi gian mo phong     : $dt s"
    echo "DO> SIM_DONE"
} else {
    echo "DO> ERROR: khong co file output, xem log TB o tren"
}
quit -sim
