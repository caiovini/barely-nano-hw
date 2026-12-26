// =============================================================================
// nano_axi4lite_soc.sv — Unified AXI4-Lite MMIO SoC Top-Level
// =============================================================================
// Integrates all Phase 1 + Phase 2 + Phase 3 hardware accelerators behind a
// standard 32-bit AXI4-Lite slave interface for RV64 bare-metal `barely-nano`:
//   - 0x0000: SoC ID ("NANO") & Capability Register
//   - 0x0100: Ed25519 (Blake2b-512) RSNano-Compatible Verifier
//   - 0x0200: Post-Quantum FN-DSA (Falcon-512) Verifier
//   - 0x0300: B-Tree 4 KB Slotted-Page Shift & Compaction DMA
//   - 0x0400: Inline WAL_CMT2 Checksum + LZ4 Page Compressor DMA
//   - 0x0500: Nano Ingress Filter (StateBlock Parser, PoW, Bloom, ShortHashCache)
//   - 0x0600: Hardware Inter-Core Work Queue (64 x 64-bit FIFO)
// =============================================================================

module nano_axi4lite_soc (
    input  logic        clk,
    input  logic        rst_n,

    // AXI4-Lite Write Address Channel
    input  logic        s_axi_awvalid,
    output logic        s_axi_awready,
    /* verilator lint_off UNUSEDSIGNAL */
    input  logic [15:0] s_axi_awaddr,
    /* verilator lint_on UNUSEDSIGNAL */

    // AXI4-Lite Write Data Channel
    input  logic        s_axi_wvalid,
    output logic        s_axi_wready,
    input  logic [31:0] s_axi_wdata,
    /* verilator lint_off UNUSEDSIGNAL */
    input  logic [3:0]  s_axi_wstrb,
    /* verilator lint_on UNUSEDSIGNAL */

    // AXI4-Lite Write Response Channel
    output logic        s_axi_bvalid,
    input  logic        s_axi_bready,
    output logic [1:0]  s_axi_bresp,

    // AXI4-Lite Read Address Channel
    input  logic        s_axi_arvalid,
    output logic        s_axi_arready,
    /* verilator lint_off UNUSEDSIGNAL */
    input  logic [15:0] s_axi_araddr,
    /* verilator lint_on UNUSEDSIGNAL */

    // AXI4-Lite Read Data Channel
    output logic        s_axi_rvalid,
    input  logic        s_axi_rready,
    output logic [31:0] s_axi_rdata,
    output logic [1:0]  s_axi_rresp
);

    localparam logic [31:0] SOC_ID   = 32'h4E41_4E4F; // "NANO"
    localparam logic [31:0] SOC_CAPS = 32'h0000_007F; // All 7 accelerator blocks present

    // -------------------------------------------------------------------------
    // Accelerator 1: Ed25519 Verifier (0x0100)
    // -------------------------------------------------------------------------
    logic         ed_start, ed_busy, ed_done, ed_valid;
    logic         ed_done_q, ed_valid_q;
    logic [255:0] ed_pk, ed_r, ed_s, ed_msg;

    ed25519_verify u_ed25519 (
        .clk       (clk),
        .rst_n     (rst_n),
        .start     (ed_start),
        .pub_key   (ed_pk),
        .sig_r     (ed_r),
        .sig_s     (ed_s),
        .msg_hash  (ed_msg),
        .busy      (ed_busy),
        .done      (ed_done),
        .sig_valid (ed_valid)
    );

    // -------------------------------------------------------------------------
    // Accelerator 2: Post-Quantum Falcon-512 Verifier (0x0200)
    // -------------------------------------------------------------------------
    logic         fal_pk_we, fal_sig_we, fal_start, fal_busy, fal_done, fal_valid;
    logic         fal_done_q, fal_valid_q;
    logic [8:0]   fal_pk_addr;
    logic [13:0]  fal_pk_wdata;
    logic [9:0]   fal_sig_addr, fal_sig_len;
    logic [7:0]   fal_sig_wdata;
    logic [319:0] fal_salt;
    logic [255:0] fal_msg;

    falcon512_verify u_falcon512 (
        .clk       (clk),
        .rst_n     (rst_n),
        .pk_we     (fal_pk_we),
        .pk_addr   (fal_pk_addr),
        .pk_wdata  (fal_pk_wdata),
        .sig_we    (fal_sig_we),
        .sig_addr  (fal_sig_addr),
        .sig_wdata (fal_sig_wdata),
        .start     (fal_start),
        .sig_len   (fal_sig_len),
        .salt      (fal_salt),
        .msg_hash  (fal_msg),
        .busy      (fal_busy),
        .done      (fal_done),
        .sig_valid (fal_valid)
    );

    // -------------------------------------------------------------------------
    // Accelerator 3: B-Tree 4 KB Shift & Compaction DMA (0x0300)
    // -------------------------------------------------------------------------
    logic        bt_page_we, bt_start, bt_busy, bt_done, bt_done_q;
    logic [11:0] bt_page_addr, bt_rd_addr;
    logic [7:0]  bt_page_wdata, bt_page_rdata;
    logic [1:0]  bt_op;
    logic [7:0]  bt_ins_idx;
    logic [15:0] bt_new_slot, bt_new_free;
    logic [31:0] bt_new_head;

    btree_shift_dma u_btree_dma (
        .clk          (clk),
        .rst_n        (rst_n),
        .page_we      (bt_page_we),
        .page_addr    (bt_page_we ? bt_page_addr : bt_rd_addr),
        .page_wdata   (bt_page_wdata),
        .page_rdata   (bt_page_rdata),
        .start        (bt_start),
        .op           (bt_op),
        .insert_idx   (bt_ins_idx),
        .new_slot_off (bt_new_slot),
        .new_free_end (bt_new_free),
        .new_head     (bt_new_head),
        .busy         (bt_busy),
        .done         (bt_done)
    );

    // -------------------------------------------------------------------------
    // Accelerator 4: Inline WAL_CMT2 Checksum + LZ4 Page Compressor (0x0400)
    // -------------------------------------------------------------------------
    logic        wal_in_we, wal_start, wal_init_seed, wal_en_lz4;
    logic        wal_busy, wal_done, wal_done_q, wal_saved;
    logic [11:0] wal_in_addr;
    logic [7:0]  wal_in_wdata, wal_out_rdata;
    logic [12:0] wal_out_addr, wal_comp_len;
    logic [63:0] wal_seed_in, wal_checksum;

    wal_crc_lz4_dma u_wal_lz4 (
        .clk          (clk),
        .rst_n        (rst_n),
        .in_we        (wal_in_we),
        .in_addr      (wal_in_addr),
        .in_wdata     (wal_in_wdata),
        .out_addr     (wal_out_addr),
        .out_rdata    (wal_out_rdata),
        .start        (wal_start),
        .init_seed    (wal_init_seed),
        .seed_in      (wal_seed_in),
        .enable_lz4   (wal_en_lz4),
        .busy         (wal_busy),
        .done         (wal_done),
        .wal_checksum (wal_checksum),
        .comp_len     (wal_comp_len),
        .comp_saved   (wal_saved)
    );

    // -------------------------------------------------------------------------
    // Accelerator 5: Nano Ingress Filter + PoW + Bloom + ShortHashCache (0x0500)
    // -------------------------------------------------------------------------
    logic         ing_blk_we, ing_start, ing_bloom_clr;
    logic         ing_busy, ing_done, ing_done_q;
    logic         ing_pow_valid, ing_dup, ing_fwd;
    logic [7:0]   ing_blk_addr, ing_blk_wdata;
    logic [63:0]  ing_pow_thresh;
    /* verilator lint_off UNUSEDSIGNAL */
    logic [63:0]  ing_pow_diff;
    /* verilator lint_on UNUSEDSIGNAL */
    logic [255:0] ing_blk_hash;
    logic         ing_shc_en, ing_shc_hit, ing_shc_hit_q;
    logic [63:0]  ing_shc_prefix;
    logic [255:0] ing_shc_hash, ing_shc_hash_q;

    nano_ingress_filter u_ingress (
        .clk            (clk),
        .rst_n          (rst_n),
        .blk_we         (ing_blk_we),
        .blk_addr       (ing_blk_addr),
        .blk_wdata      (ing_blk_wdata),
        .start_block    (ing_start),
        .pow_threshold  (ing_pow_thresh),
        .bloom_clear    (ing_bloom_clr),
        .busy           (ing_busy),
        .block_done     (ing_done),
        .block_hash     (ing_blk_hash),
        .pow_difficulty (ing_pow_diff),
        .pow_valid      (ing_pow_valid),
        .is_duplicate   (ing_dup),
        .forward_to_cpu (ing_fwd),
        .shc_lookup_en  (ing_shc_en),
        .shc_prefix     (ing_shc_prefix),
        .shc_hit        (ing_shc_hit),
        .shc_hash_out   (ing_shc_hash)
    );

    // -------------------------------------------------------------------------
    // Accelerator 6: Hardware Inter-Core Work Queue (0x0600)
    // -------------------------------------------------------------------------
    logic        q_push_valid, q_full, q_pop_en, q_empty;
    logic [63:0] q_push_data, q_pop_data;
    logic [31:0] q_push_lo, q_pop_hi;
    logic [6:0]  q_count;

    hw_work_queue #(.DATA_W(64), .DEPTH_BITS(6)) u_work_queue (
        .clk        (clk),
        .rst_n      (rst_n),
        .push_valid (q_push_valid),
        .push_data  (q_push_data),
        .full       (q_full),
        .pop_en     (q_pop_en),
        .pop_data   (q_pop_data),
        .empty      (q_empty),
        .count      (q_count)
    );

    // -------------------------------------------------------------------------
    // AXI4-Lite Slave Handshake (Single-Cycle Accepted Write / Read)
    // -------------------------------------------------------------------------
    logic wr_fire, rd_fire;
    assign wr_fire       = s_axi_awvalid && s_axi_wvalid && !s_axi_bvalid;
    assign s_axi_awready = wr_fire;
    assign s_axi_wready  = wr_fire;
    assign s_axi_bresp   = 2'b00; // OKAY

    assign rd_fire       = s_axi_arvalid && !s_axi_rvalid;
    assign s_axi_arready = rd_fire;
    assign s_axi_rresp   = 2'b00; // OKAY

    logic shc_lookup_d1;

    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            s_axi_bvalid   <= 1'b0;
            s_axi_rvalid   <= 1'b0;
            s_axi_rdata    <= 32'd0;
            ed_start       <= 1'b0;
            ed_done_q      <= 1'b0;
            ed_valid_q     <= 1'b0;
            ed_pk          <= 256'd0;
            ed_r           <= 256'd0;
            ed_s           <= 256'd0;
            ed_msg         <= 256'd0;
            fal_pk_we      <= 1'b0;
            fal_sig_we     <= 1'b0;
            fal_start      <= 1'b0;
            fal_done_q     <= 1'b0;
            fal_valid_q    <= 1'b0;
            fal_pk_addr    <= 9'd0;
            fal_pk_wdata   <= 14'd0;
            fal_sig_addr   <= 10'd0;
            fal_sig_len    <= 10'd0;
            fal_sig_wdata  <= 8'd0;
            fal_salt       <= 320'd0;
            fal_msg        <= 256'd0;
            bt_page_we     <= 1'b0;
            bt_start       <= 1'b0;
            bt_done_q      <= 1'b0;
            bt_page_addr   <= 12'd0;
            bt_rd_addr     <= 12'd0;
            bt_page_wdata  <= 8'd0;
            bt_op          <= 2'd0;
            bt_ins_idx     <= 8'd0;
            bt_new_slot    <= 16'd0;
            bt_new_free    <= 16'd0;
            bt_new_head    <= 32'd0;
            wal_in_we      <= 1'b0;
            wal_start      <= 1'b0;
            wal_init_seed  <= 1'b1;
            wal_en_lz4     <= 1'b1;
            wal_done_q     <= 1'b0;
            wal_in_addr    <= 12'd0;
            wal_in_wdata   <= 8'd0;
            wal_out_addr   <= 13'd0;
            wal_seed_in    <= 64'd0;
            ing_blk_we     <= 1'b0;
            ing_start      <= 1'b0;
            ing_bloom_clr  <= 1'b0;
            ing_done_q     <= 1'b0;
            ing_blk_addr   <= 8'd0;
            ing_blk_wdata  <= 8'd0;
            ing_pow_thresh <= 64'd0;
            ing_shc_en     <= 1'b0;
            ing_shc_prefix <= 64'd0;
            shc_lookup_d1  <= 1'b0;
            ing_shc_hit_q  <= 1'b0;
            ing_shc_hash_q <= 256'd0;
            q_push_valid   <= 1'b0;
            q_push_data    <= 64'd0;
            q_push_lo      <= 32'd0;
            q_pop_en       <= 1'b0;
            q_pop_hi       <= 32'd0;
        end else begin
            // Clear 1-cycle command pulses
            ed_start      <= 1'b0;
            fal_pk_we     <= 1'b0;
            fal_sig_we    <= 1'b0;
            fal_start     <= 1'b0;
            bt_page_we    <= 1'b0;
            bt_start      <= 1'b0;
            wal_in_we     <= 1'b0;
            wal_start     <= 1'b0;
            ing_blk_we    <= 1'b0;
            ing_start     <= 1'b0;
            ing_bloom_clr <= 1'b0;
            ing_shc_en    <= 1'b0;
            q_push_valid  <= 1'b0;
            q_pop_en      <= 1'b0;

            // Sticky completion latches
            if (ed_done) begin
                ed_done_q  <= 1'b1;
                ed_valid_q <= ed_valid;
            end
            if (fal_done) begin
                fal_done_q  <= 1'b1;
                fal_valid_q <= fal_valid;
            end
            if (bt_done)  bt_done_q  <= 1'b1;
            if (wal_done) wal_done_q <= 1'b1;
            if (ing_done) ing_done_q <= 1'b1;

            shc_lookup_d1 <= ing_shc_en;
            if (shc_lookup_d1) begin
                ing_shc_hit_q  <= ing_shc_hit;
                ing_shc_hash_q <= ing_shc_hash;
            end

            // AXI4-Lite Write Response
            if (s_axi_bvalid && s_axi_bready) begin
                s_axi_bvalid <= 1'b0;
            end
            if (wr_fire) begin
                s_axi_bvalid <= 1'b1;

                case (s_axi_awaddr[15:8])
                    // Ed25519 (0x0100)
                    8'h01: begin
                        case (s_axi_awaddr[7:2])
                            6'h00: begin
                                if (s_axi_wdata[0]) begin
                                    ed_start  <= 1'b1;
                                    ed_done_q <= 1'b0;
                                end
                            end
                            6'h04, 6'h05, 6'h06, 6'h07, 6'h08, 6'h09, 6'h0A, 6'h0B: begin
                                logic [2:0] wi;
                                wi = s_axi_awaddr[4:2] - 3'd4;
                                ed_pk[{wi, 5'd0} +: 32] <= s_axi_wdata;
                            end
                            6'h0C, 6'h0D, 6'h0E, 6'h0F, 6'h10, 6'h11, 6'h12, 6'h13: begin
                                logic [2:0] wi;
                                wi = s_axi_awaddr[4:2] - 3'd4;
                                ed_r[{wi, 5'd0} +: 32] <= s_axi_wdata;
                            end
                            6'h14, 6'h15, 6'h16, 6'h17, 6'h18, 6'h19, 6'h1A, 6'h1B: begin
                                logic [2:0] wi;
                                wi = s_axi_awaddr[4:2] - 3'd4;
                                ed_s[{wi, 5'd0} +: 32] <= s_axi_wdata;
                            end
                            6'h1C, 6'h1D, 6'h1E, 6'h1F, 6'h20, 6'h21, 6'h22, 6'h23: begin
                                logic [2:0] wi;
                                wi = s_axi_awaddr[4:2] - 3'd4;
                                ed_msg[{wi, 5'd0} +: 32] <= s_axi_wdata;
                            end
                            default: ;
                        endcase
                    end

                    // Falcon-512 (0x0200)
                    8'h02: begin
                        case (s_axi_awaddr[7:2])
                            6'h00: begin
                                if (s_axi_wdata[0]) begin
                                    fal_start  <= 1'b1;
                                    fal_done_q <= 1'b0;
                                end
                            end
                            6'h01: fal_sig_len <= s_axi_wdata[9:0];
                            6'h02: begin
                                fal_pk_we    <= 1'b1;
                                fal_pk_addr  <= s_axi_wdata[24:16];
                                fal_pk_wdata <= s_axi_wdata[13:0];
                            end
                            6'h03: begin
                                fal_sig_we    <= 1'b1;
                                fal_sig_addr  <= s_axi_wdata[25:16];
                                fal_sig_wdata <= s_axi_wdata[7:0];
                            end
                            6'h04: fal_salt[31:0]    <= s_axi_wdata;
                            6'h05: fal_salt[63:32]   <= s_axi_wdata;
                            6'h06: fal_salt[95:64]   <= s_axi_wdata;
                            6'h07: fal_salt[127:96]  <= s_axi_wdata;
                            6'h08: fal_salt[159:128] <= s_axi_wdata;
                            6'h09: fal_salt[191:160] <= s_axi_wdata;
                            6'h0A: fal_salt[223:192] <= s_axi_wdata;
                            6'h0B: fal_salt[255:224] <= s_axi_wdata;
                            6'h0C: fal_salt[287:256] <= s_axi_wdata;
                            6'h0D: fal_salt[319:288] <= s_axi_wdata;
                            6'h10: fal_msg[31:0]     <= s_axi_wdata;
                            6'h11: fal_msg[63:32]    <= s_axi_wdata;
                            6'h12: fal_msg[95:64]    <= s_axi_wdata;
                            6'h13: fal_msg[127:96]   <= s_axi_wdata;
                            6'h14: fal_msg[159:128]  <= s_axi_wdata;
                            6'h15: fal_msg[191:160]  <= s_axi_wdata;
                            6'h16: fal_msg[223:192]  <= s_axi_wdata;
                            6'h17: fal_msg[255:224]  <= s_axi_wdata;
                            default: ;
                        endcase
                    end

                    // B-Tree Shift/Compact DMA (0x0300)
                    8'h03: begin
                        case (s_axi_awaddr[7:2])
                            6'h00: begin
                                bt_op <= s_axi_wdata[2:1];
                                if (s_axi_wdata[0]) begin
                                    bt_start  <= 1'b1;
                                    bt_done_q <= 1'b0;
                                end
                            end
                            6'h01: begin
                                bt_ins_idx  <= s_axi_wdata[7:0];
                                bt_new_slot <= s_axi_wdata[23:8];
                            end
                            6'h02: bt_new_free <= s_axi_wdata[15:0];
                            6'h03: bt_new_head <= s_axi_wdata;
                            6'h04: begin
                                bt_page_we    <= 1'b1;
                                bt_page_addr  <= s_axi_wdata[27:16];
                                bt_page_wdata <= s_axi_wdata[7:0];
                            end
                            6'h05: bt_rd_addr <= s_axi_wdata[11:0];
                            default: ;
                        endcase
                    end

                    // WAL_CMT2 + LZ4 DMA (0x0400)
                    8'h04: begin
                        case (s_axi_awaddr[7:2])
                            6'h00: begin
                                wal_init_seed <= s_axi_wdata[1];
                                wal_en_lz4    <= s_axi_wdata[2];
                                if (s_axi_wdata[0]) begin
                                    wal_start  <= 1'b1;
                                    wal_done_q <= 1'b0;
                                end
                            end
                            6'h01: wal_seed_in[31:0]  <= s_axi_wdata;
                            6'h02: wal_seed_in[63:32] <= s_axi_wdata;
                            6'h03: begin
                                wal_in_we    <= 1'b1;
                                wal_in_addr  <= s_axi_wdata[27:16];
                                wal_in_wdata <= s_axi_wdata[7:0];
                            end
                            6'h04: wal_out_addr <= s_axi_wdata[12:0];
                            default: ;
                        endcase
                    end

                    // Nano Ingress Filter + ShortHashCache (0x0500)
                    8'h05: begin
                        case (s_axi_awaddr[7:2])
                            6'h00: begin
                                if (s_axi_wdata[1]) ing_bloom_clr <= 1'b1;
                                if (s_axi_wdata[0]) begin
                                    ing_start  <= 1'b1;
                                    ing_done_q <= 1'b0;
                                end
                            end
                            6'h01: ing_pow_thresh[31:0]  <= s_axi_wdata;
                            6'h02: ing_pow_thresh[63:32] <= s_axi_wdata;
                            6'h03: begin
                                ing_blk_we    <= 1'b1;
                                ing_blk_addr  <= s_axi_wdata[23:16];
                                ing_blk_wdata <= s_axi_wdata[7:0];
                            end
                            6'h0C: ing_shc_prefix[31:0] <= s_axi_wdata;
                            6'h0D: begin
                                ing_shc_prefix[63:32] <= s_axi_wdata;
                                ing_shc_en            <= 1'b1;
                            end
                            default: ;
                        endcase
                    end

                    // Hardware Inter-Core Work Queue (0x0600)
                    8'h06: begin
                        case (s_axi_awaddr[7:2])
                            6'h00: q_push_lo <= s_axi_wdata;
                            6'h01: begin
                                q_push_valid <= 1'b1;
                                q_push_data  <= {s_axi_wdata, q_push_lo};
                            end
                            default: ;
                        endcase
                    end

                    default: ;
                endcase
            end

            // AXI4-Lite Read Response
            if (s_axi_rvalid && s_axi_rready) begin
                s_axi_rvalid <= 1'b0;
            end
            if (rd_fire) begin
                s_axi_rvalid <= 1'b1;
                s_axi_rdata  <= 32'd0;

                case (s_axi_araddr[15:8])
                    8'h00: begin
                        case (s_axi_araddr[7:2])
                            6'h00: s_axi_rdata <= SOC_ID;
                            6'h01: s_axi_rdata <= SOC_CAPS;
                            default: ;
                        endcase
                    end
                    8'h01: begin
                        if (s_axi_araddr[7:2] == 6'h00)
                            s_axi_rdata <= {29'd0, ed_valid_q, ed_done_q, ed_busy};
                    end
                    8'h02: begin
                        if (s_axi_araddr[7:2] == 6'h00)
                            s_axi_rdata <= {29'd0, fal_valid_q, fal_done_q, fal_busy};
                    end
                    8'h03: begin
                        case (s_axi_araddr[7:2])
                            6'h00: s_axi_rdata <= {30'd0, bt_done_q, bt_busy};
                            6'h05: s_axi_rdata <= {24'd0, bt_page_rdata};
                            default: ;
                        endcase
                    end
                    8'h04: begin
                        case (s_axi_araddr[7:2])
                            6'h00: s_axi_rdata <= {16'd0, wal_comp_len, wal_saved, wal_done_q, wal_busy};
                            6'h01: s_axi_rdata <= wal_checksum[31:0];
                            6'h02: s_axi_rdata <= wal_checksum[63:32];
                            6'h04: s_axi_rdata <= {24'd0, wal_out_rdata};
                            default: ;
                        endcase
                    end
                    8'h05: begin
                        case (s_axi_araddr[7:2])
                            6'h00: s_axi_rdata <= {27'd0, ing_fwd, ing_dup, ing_pow_valid, ing_done_q, ing_busy};
                            6'h04, 6'h05, 6'h06, 6'h07, 6'h08, 6'h09, 6'h0A, 6'h0B: begin
                                logic [2:0] ri;
                                ri = s_axi_araddr[4:2] - 3'd4;
                                s_axi_rdata <= ing_blk_hash[{ri, 5'd0} +: 32];
                            end
                            6'h0E: s_axi_rdata <= {31'd0, ing_shc_hit_q};
                            6'h10, 6'h11, 6'h12, 6'h13, 6'h14, 6'h15, 6'h16, 6'h17:
                                s_axi_rdata <= ing_shc_hash_q[{s_axi_araddr[4:2], 5'd0} +: 32];
                            default: ;
                        endcase
                    end
                    8'h06: begin
                        case (s_axi_araddr[7:2])
                            6'h02: begin
                                q_pop_en    <= 1'b1;
                                q_pop_hi    <= q_pop_data[63:32];
                                s_axi_rdata <= q_empty ? 32'd0 : q_pop_data[31:0];
                            end
                            6'h03: s_axi_rdata <= q_pop_hi;
                            6'h04: s_axi_rdata <= {23'd0, q_empty, q_full, q_count};
                            default: ;
                        endcase
                    end
                    default: ;
                endcase
            end
        end
    end

endmodule
