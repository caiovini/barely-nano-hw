// =============================================================================
// wal_crc_lz4_dma.sv — BRAM-Optimized Inline WAL_CMT2 Checksum + LZ4 DMA
// =============================================================================
// Offloads `Hart 14` (70.3% duty on K3) and cuts NVMe SSD write amplification:
//   1. Exact `barely-nano/common/src/storage/wal.rs` WAL_CMT2 checksum:
//        SEED = 64'h243F_6A88_85A3_08D3
//        For each 64-bit LE word v in the 4096-byte page (512 words):
//          h = (h ^ v) * 64'h9E37_79B9_7F4A_7C15;
//          h = h ^ (h >> 32);
//   2. Standard LZ4 Block Format Compressor over 4096-byte B-Tree pages.
//   3. All large buffers (`in_mem`, `out_mem`, `ht_mem`) use synchronous BRAM
//      read/write ports to infer Xilinx RAMB36E2/RAMB18E2 (zero FF bloat).
// =============================================================================

module wal_crc_lz4_dma (
    input  logic        clk,
    input  logic        rst_n,

    // Host 4 KB input page load port (valid when !busy)
    input  logic        in_we,
    input  logic [11:0] in_addr,
    input  logic [7:0]  in_wdata,

    // Host compressed output read port (1-cycle synchronous read when !busy)
    input  logic [12:0] out_addr,
    output logic [7:0]  out_rdata,

    // Control & checksum chaining
    input  logic        start,
    input  logic        init_seed,     // 1 = use WAL_CMT2 SEED, 0 = chain seed_in
    input  logic [63:0] seed_in,       // External/chained checksum seed
    input  logic        enable_lz4,    // 1 = run LZ4 compression after checksum

    output logic        busy,
    output logic        done,
    output logic [63:0] wal_checksum,  // Exact barely-nano WAL_CMT2 checksum
    output logic [12:0] comp_len,      // Compressed byte length in out_mem
    output logic        comp_saved     // 1 iff comp_len < 4096
);

    localparam logic [63:0] CHECKSUM_SEED = 64'h243F_6A88_85A3_08D3;
    localparam logic [63:0] CHECKSUM_MUL  = 64'h9E37_79B9_7F4A_7C15;
    localparam logic [12:0] PAGE_BYTES    = 13'd4096;
    localparam logic [12:0] MFLIMIT       = 13'd4084; // 4096 - 12
    localparam logic [12:0] LASTLITERALS  = 13'd4091; // 4096 - 5

    // -------------------------------------------------------------------------
    // Synchronous BRAMs (in_mem: 4 KB TDP, out_mem: 4.5 KB SP, ht_mem: 256x13)
    // -------------------------------------------------------------------------
    logic [7:0]  in_mem  [0:4095];
    logic [7:0]  out_mem [0:4607];
    logic [12:0] ht_mem  [0:255];

    logic        in_pa_we;
    logic [11:0] in_pa_addr, in_pb_addr;
    logic [7:0]  in_pa_wdata, in_pa_rdata, in_pb_rdata;

    always_ff @(posedge clk) begin
        if (in_pa_we) in_mem[in_pa_addr] <= in_pa_wdata;
        in_pa_rdata <= in_mem[in_pa_addr];
    end

    always_ff @(posedge clk) begin
        in_pb_rdata <= in_mem[in_pb_addr];
    end

    logic        out_we;
    logic [12:0] out_mux_addr;
    logic [7:0]  out_wdata, out_rdata_q;

    always_ff @(posedge clk) begin
        if (out_we) out_mem[out_mux_addr] <= out_wdata;
        out_rdata_q <= out_mem[out_mux_addr];
    end
    assign out_rdata = out_rdata_q;

    logic        ht_we;
    logic [7:0]  ht_addr;
    logic [12:0] ht_wdata, ht_rdata;

    always_ff @(posedge clk) begin
        if (ht_we) ht_mem[ht_addr] <= ht_wdata;
        ht_rdata <= ht_mem[ht_addr];
    end

    // -------------------------------------------------------------------------
    // FSM States
    // -------------------------------------------------------------------------
    typedef enum logic [4:0] {
        ST_IDLE,
        ST_CHK_RD,
        ST_CHK_ACC,
        ST_HT_CLEAR,
        ST_LZ4_LOAD4_RD,
        ST_LZ4_LOAD4_CAP,
        ST_LZ4_HT_RD,
        ST_LZ4_HT_UPD,
        ST_LZ4_CHK4_RD,
        ST_LZ4_CHK4_CMP,
        ST_LZ4_EXT_RD,
        ST_LZ4_EXT_CMP,
        ST_LZ4_TOKEN,
        ST_LZ4_LIT_EXT,
        ST_LZ4_LIT_RD,
        ST_LZ4_LIT_WR,
        ST_LZ4_OFF_LO,
        ST_LZ4_OFF_HI,
        ST_LZ4_ML_EXT,
        ST_LZ4_DONE
    } state_t;

    state_t      state;
    logic        en_lz4_q;
    logic [11:0] chk_addr;
    logic [55:0] w_shift;
    logic [63:0] h_reg;

    // LZ4 registers
    logic [7:0]  ht_clr_idx;
    logic [12:0] ip;
    logic [12:0] anchor;
    logic [12:0] op;
    logic [7:0]  win [0:3];
    logic [1:0]  sub_cnt;
    logic [7:0]  cur_hidx;
    logic [11:0] match_ref;
    logic [12:0] match_off;
    logic [12:0] lit_rem;
    logic [12:0] lit_copy_p;
    logic [12:0] ml_total;
    logic [12:0] ml_rem;
    logic        is_final;

    assign busy         = (state != ST_IDLE);
    assign wal_checksum = h_reg;
    assign comp_len     = op;
    assign comp_saved   = (op < PAGE_BYTES);

    function automatic logic [7:0] lz4_hash4(
        input logic [7:0] b0, input logic [7:0] b1,
        input logic [7:0] b2, input logic [7:0] b3
    );
        logic [31:0] v;
        /* verilator lint_off UNUSEDSIGNAL */
        logic [31:0] prod;
        /* verilator lint_on UNUSEDSIGNAL */
        v         = {b3, b2, b1, b0};
        prod      = v * 32'h9E37_79B1;
        lz4_hash4 = prod[31:24];
    endfunction

    // -------------------------------------------------------------------------
    // Combinational BRAM Port Multiplexers
    // -------------------------------------------------------------------------
    always_comb begin
        in_pa_we    = 1'b0;
        in_pa_addr  = in_addr;
        in_pa_wdata = in_wdata;
        in_pb_addr  = 12'd0;

        case (state)
            ST_IDLE: begin
                in_pa_we    = in_we;
                in_pa_addr  = in_addr;
                in_pa_wdata = in_wdata;
            end
            ST_CHK_RD: begin
                in_pa_addr = chk_addr;
            end
            ST_LZ4_LOAD4_RD: begin
                in_pa_addr = ip[11:0] + {10'd0, sub_cnt};
            end
            ST_LZ4_CHK4_RD: begin
                in_pb_addr = match_ref + {10'd0, sub_cnt};
            end
            ST_LZ4_EXT_RD: begin
                in_pa_addr = ip[11:0] + ml_total[11:0];
                in_pb_addr = match_ref + ml_total[11:0];
            end
            ST_LZ4_LIT_RD: begin
                in_pa_addr = lit_copy_p[11:0];
            end
            default: ;
        endcase
    end

    always_comb begin
        logic [3:0]  lit_nib;
        logic [3:0]  ml_nib;
        logic [12:0] ml_m4;

        lit_nib      = 4'd0;
        ml_nib       = 4'd0;
        ml_m4        = 13'd0;
        out_we       = 1'b0;
        out_mux_addr = (state == ST_IDLE) ? out_addr : op;
        out_wdata    = 8'd0;

        case (state)
            ST_LZ4_TOKEN: begin
                lit_nib   = (lit_rem >= 13'd15) ? 4'd15 : lit_rem[3:0];
                ml_m4     = is_final ? 13'd0 : (ml_total - 13'd4);
                ml_nib    = is_final ? 4'd0  : ((ml_m4 >= 13'd15) ? 4'd15 : ml_m4[3:0]);
                out_we    = 1'b1;
                out_wdata = {lit_nib, ml_nib};
            end
            ST_LZ4_LIT_EXT: begin
                out_we    = 1'b1;
                out_wdata = (lit_rem >= 13'd255) ? 8'd255 : lit_rem[7:0];
            end
            ST_LZ4_LIT_WR: begin
                out_we    = 1'b1;
                out_wdata = in_pa_rdata;
            end
            ST_LZ4_OFF_LO: begin
                out_we    = 1'b1;
                out_wdata = match_off[7:0];
            end
            ST_LZ4_OFF_HI: begin
                out_we    = 1'b1;
                out_wdata = {3'd0, match_off[12:8]};
            end
            ST_LZ4_ML_EXT: begin
                out_we    = 1'b1;
                out_wdata = (ml_rem >= 13'd255) ? 8'd255 : ml_rem[7:0];
            end
            default: ;
        endcase
    end

    always_comb begin
        ht_we    = 1'b0;
        ht_addr  = cur_hidx;
        ht_wdata = 13'd0;

        if (state == ST_HT_CLEAR) begin
            ht_we    = 1'b1;
            ht_addr  = ht_clr_idx;
            ht_wdata = 13'd0;
        end else if (state == ST_LZ4_HT_RD) begin
            ht_addr = lz4_hash4(win[0], win[1], win[2], win[3]);
        end else if (state == ST_LZ4_HT_UPD) begin
            ht_we    = 1'b1;
            ht_addr  = cur_hidx;
            ht_wdata = {1'b1, ip[11:0]};
        end
    end

    // -------------------------------------------------------------------------
    // Main Sequential FSM
    // -------------------------------------------------------------------------
    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            state      <= ST_IDLE;
            done       <= 1'b0;
            en_lz4_q   <= 1'b0;
            chk_addr   <= 12'd0;
            w_shift    <= 56'd0;
            h_reg      <= CHECKSUM_SEED;
            ht_clr_idx <= 8'd0;
            ip         <= 13'd0;
            anchor     <= 13'd0;
            op         <= 13'd0;
            win[0]     <= 8'd0; win[1] <= 8'd0; win[2] <= 8'd0; win[3] <= 8'd0;
            sub_cnt    <= 2'd0;
            cur_hidx   <= 8'd0;
            match_ref  <= 12'd0;
            match_off  <= 13'd0;
            lit_rem    <= 13'd0;
            lit_copy_p <= 13'd0;
            ml_total   <= 13'd0;
            ml_rem     <= 13'd0;
            is_final   <= 1'b0;
        end else begin
            done <= 1'b0;

            case (state)
                ST_IDLE: begin
                    if (start) begin
                        h_reg    <= init_seed ? CHECKSUM_SEED : seed_in;
                        en_lz4_q <= enable_lz4;
                        chk_addr <= 12'd0;
                        w_shift  <= 56'd0;
                        op       <= 13'd0;
                        state    <= ST_CHK_RD;
                    end
                end

                // -------------------------------------------------------------
                // Stage 1: Exact WAL_CMT2 Checksum over 4096B BRAM
                // -------------------------------------------------------------
                ST_CHK_RD: begin
                    state <= ST_CHK_ACC;
                end

                ST_CHK_ACC: begin
                    logic [63:0] w_next;
                    w_next  = {in_pa_rdata, w_shift};
                    w_shift <= w_next[63:8];

                    if (chk_addr[2:0] == 3'd7) begin
                        logic [63:0] m;
                        m     = (h_reg ^ w_next) * CHECKSUM_MUL;
                        h_reg <= m ^ {32'd0, m[63:32]};
                    end

                    if (chk_addr == 12'hFFF) begin
                        if (en_lz4_q) begin
                            ht_clr_idx <= 8'd0;
                            state      <= ST_HT_CLEAR;
                        end else begin
                            done  <= 1'b1;
                            state <= ST_IDLE;
                        end
                    end else begin
                        chk_addr <= chk_addr + 12'd1;
                        state    <= ST_CHK_RD;
                    end
                end

                // -------------------------------------------------------------
                // Stage 2: BRAM-Based Hardware LZ4 Block Compressor
                // -------------------------------------------------------------
                ST_HT_CLEAR: begin
                    if (ht_clr_idx == 8'd255) begin
                        ip       <= 13'd0;
                        anchor   <= 13'd0;
                        op       <= 13'd0;
                        is_final <= 1'b0;
                        sub_cnt  <= 2'd0;
                        state    <= ST_LZ4_LOAD4_RD;
                    end else begin
                        ht_clr_idx <= ht_clr_idx + 8'd1;
                    end
                end

                ST_LZ4_LOAD4_RD: begin
                    if (ip >= MFLIMIT) begin
                        lit_rem    <= PAGE_BYTES - anchor;
                        lit_copy_p <= anchor;
                        ml_total   <= 13'd0;
                        is_final   <= 1'b1;
                        state      <= ST_LZ4_TOKEN;
                    end else begin
                        state <= ST_LZ4_LOAD4_CAP;
                    end
                end

                ST_LZ4_LOAD4_CAP: begin
                    win[sub_cnt] <= in_pa_rdata;
                    if (sub_cnt == 2'd3) begin
                        sub_cnt <= 2'd0;
                        state   <= ST_LZ4_HT_RD;
                    end else begin
                        sub_cnt <= sub_cnt + 2'd1;
                        state   <= ST_LZ4_LOAD4_RD;
                    end
                end

                ST_LZ4_HT_RD: begin
                    cur_hidx <= lz4_hash4(win[0], win[1], win[2], win[3]);
                    state    <= ST_LZ4_HT_UPD;
                end

                ST_LZ4_HT_UPD: begin
                    if (ht_rdata[12] && ({1'b0, ht_rdata[11:0]} < ip)) begin
                        match_ref <= ht_rdata[11:0];
                        match_off <= ip - {1'b0, ht_rdata[11:0]};
                        sub_cnt   <= 2'd0;
                        state     <= ST_LZ4_CHK4_RD;
                    end else begin
                        ip      <= ip + 13'd1;
                        sub_cnt <= 2'd0;
                        state   <= ST_LZ4_LOAD4_RD;
                    end
                end

                ST_LZ4_CHK4_RD: begin
                    state <= ST_LZ4_CHK4_CMP;
                end

                ST_LZ4_CHK4_CMP: begin
                    if (in_pb_rdata != win[sub_cnt]) begin
                        ip      <= ip + 13'd1;
                        sub_cnt <= 2'd0;
                        state   <= ST_LZ4_LOAD4_RD;
                    end else if (sub_cnt == 2'd3) begin
                        ml_total <= 13'd4;
                        state    <= ST_LZ4_EXT_RD;
                    end else begin
                        sub_cnt <= sub_cnt + 2'd1;
                        state   <= ST_LZ4_CHK4_RD;
                    end
                end

                ST_LZ4_EXT_RD: begin
                    if ((ip + ml_total) >= LASTLITERALS) begin
                        lit_rem    <= ip - anchor;
                        lit_copy_p <= anchor;
                        is_final   <= 1'b0;
                        state      <= ST_LZ4_TOKEN;
                    end else begin
                        state <= ST_LZ4_EXT_CMP;
                    end
                end

                ST_LZ4_EXT_CMP: begin
                    if (in_pa_rdata == in_pb_rdata) begin
                        ml_total <= ml_total + 13'd1;
                        state    <= ST_LZ4_EXT_RD;
                    end else begin
                        lit_rem    <= ip - anchor;
                        lit_copy_p <= anchor;
                        is_final   <= 1'b0;
                        state      <= ST_LZ4_TOKEN;
                    end
                end

                ST_LZ4_TOKEN: begin
                    op <= op + 13'd1;
                    if (lit_rem >= 13'd15) begin
                        lit_rem <= lit_rem - 13'd15;
                        state   <= ST_LZ4_LIT_EXT;
                    end else if (lit_rem > 13'd0) begin
                        state <= ST_LZ4_LIT_RD;
                    end else begin
                        state <= is_final ? ST_LZ4_DONE : ST_LZ4_OFF_LO;
                    end
                end

                ST_LZ4_LIT_EXT: begin
                    op <= op + 13'd1;
                    if (lit_rem >= 13'd255) begin
                        lit_rem <= lit_rem - 13'd255;
                    end else begin
                        state <= ST_LZ4_LIT_RD;
                    end
                end

                ST_LZ4_LIT_RD: begin
                    logic [12:0] lit_end;
                    lit_end = is_final ? PAGE_BYTES : ip;
                    if (lit_copy_p < lit_end) begin
                        state <= ST_LZ4_LIT_WR;
                    end else begin
                        state <= is_final ? ST_LZ4_DONE : ST_LZ4_OFF_LO;
                    end
                end

                ST_LZ4_LIT_WR: begin
                    op         <= op + 13'd1;
                    lit_copy_p <= lit_copy_p + 13'd1;
                    state      <= ST_LZ4_LIT_RD;
                end

                ST_LZ4_OFF_LO: begin
                    op    <= op + 13'd1;
                    state <= ST_LZ4_OFF_HI;
                end

                ST_LZ4_OFF_HI: begin
                    logic [12:0] ml_m4;
                    ml_m4 = ml_total - 13'd4;
                    op    <= op + 13'd1;
                    if (ml_m4 >= 13'd15) begin
                        ml_rem <= ml_m4 - 13'd15;
                        state  <= ST_LZ4_ML_EXT;
                    end else begin
                        ip      <= ip + ml_total;
                        anchor  <= ip + ml_total;
                        sub_cnt <= 2'd0;
                        state   <= ST_LZ4_LOAD4_RD;
                    end
                end

                ST_LZ4_ML_EXT: begin
                    op <= op + 13'd1;
                    if (ml_rem >= 13'd255) begin
                        ml_rem <= ml_rem - 13'd255;
                    end else begin
                        ip      <= ip + ml_total;
                        anchor  <= ip + ml_total;
                        sub_cnt <= 2'd0;
                        state   <= ST_LZ4_LOAD4_RD;
                    end
                end

                ST_LZ4_DONE: begin
                    done  <= 1'b1;
                    state <= ST_IDLE;
                end

                default: state <= ST_IDLE;
            endcase
        end
    end

endmodule
