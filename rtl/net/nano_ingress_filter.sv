// =============================================================================
// nano_ingress_filter.sv — Wire-Speed Publish(State) Parser, PoW Filter,
//                          SRAM Bloom Deduplicator & ShortHashCache Resolver
// =============================================================================
// Implements Module 3 of `barely-nano-hw`:
//   1. StateBlock Wire Parser (216-byte Nano StateBlock payload):
//        account(32) || previous(32) || representative(32) || balance(16) ||
//        link(32) || signature(64) || work_be(8)
//   2. Hardware Block Hasher (24 cycles = 2 x blake2b_core blocks):
//        Blake2b-256(STATE_PREAMBLE(32) || account || previous || rep || bal || link)
//   3. Hardware PoW Verifier (12 cycles, runs in parallel with block hash!):
//        root = (previous != 0) ? previous : account
//        Blake2b-64(bswap64(work_be) || root) >= pow_threshold
//   4. On-Chip SRAM Bloom / NetworkFilter Deduplicator:
//        2-hash 16,384-bit SRAM Bloom filter (drops duplicate blocks at line rate)
//   5. Hardware 2-Way Set-Associative `ShortHashCache` (exact `barely-nano`
//        `short_vote_cache.rs` indexing: `u64_le(prefix) & SET_MASK`, 8B prefix
//        -> full 32B BlockHash resolution in 1 cycle for Confirm V3 votes!)
// =============================================================================

module nano_ingress_filter #(
    parameter int SHC_SET_BITS   = 8,   // 256 sets x 2 ways (default sim; 13 = 8192 sets = 512 KiB ASIC)
    parameter int BLOOM_ADDR_BITS = 14  // 16,384-bit SRAM Bloom filter
) (
    input  logic         clk,
    input  logic         rst_n,

    // 216-byte StateBlock ingress load port (valid when !busy)
    input  logic         blk_we,
    input  logic [7:0]   blk_addr,      // 0..215
    input  logic [7:0]   blk_wdata,

    // Process loaded StateBlock
    input  logic         start_block,
    input  logic [63:0]  pow_threshold,
    input  logic         bloom_clear,   // 1-cycle clear pulse for Bloom epoch rotation

    output logic         busy,
    output logic         block_done,
    output logic [255:0] block_hash,    // Computed 32-byte Blake2b-256 block hash
    output logic [63:0]  pow_difficulty,
    output logic         pow_valid,
    output logic         is_duplicate,  // 1 if already seen in SRAM Bloom filter
    output logic         forward_to_cpu,// 1 iff pow_valid && !is_duplicate

    // 1-cycle ShortHashCache lookup port (for Confirm V3 8-byte short-hash votes)
    input  logic         shc_lookup_en,
    input  logic [63:0]  shc_prefix,    // 8-byte LE prefix of BlockHash (bytes 0..7)
    output logic         shc_hit,
    output logic [255:0] shc_hash_out
);

    localparam int SHC_NUM_SETS = (1 << SHC_SET_BITS);
    localparam int BLOOM_BITS   = (1 << BLOOM_ADDR_BITS);

    // 216-byte StateBlock wire buffer
    logic [7:0] blk_mem [0:215];

    // SRAM Bloom Filter (2 independent hash probes from block_hash)
    logic [BLOOM_BITS-1:0] bloom_mem;

    // 2-Way Set-Associative ShortHashCache (exact `barely-nano` replacement policy)
    logic [255:0]            shc_way0     [0:SHC_NUM_SETS-1];
    logic [255:0]            shc_way1     [0:SHC_NUM_SETS-1];
    logic [SHC_NUM_SETS-1:0] shc_valid0;
    logic [SHC_NUM_SETS-1:0] shc_valid1;
    logic [SHC_NUM_SETS-1:0] shc_next_way;

    // -------------------------------------------------------------------------
    // Combinational StateBlock Field Extraction
    // -------------------------------------------------------------------------
    logic [255:0] f_account;
    logic [255:0] f_previous;
    logic [255:0] f_rep;
    logic [127:0] f_balance;
    logic [255:0] f_link;
    logic [63:0]  f_work_le;
    logic [255:0] f_root;

    always_comb begin
        for (int i = 0; i < 32; i++) begin
            f_account[i*8 +: 8]  = blk_mem[i];
            f_previous[i*8 +: 8] = blk_mem[32 + i];
            f_rep[i*8 +: 8]      = blk_mem[64 + i];
            f_link[i*8 +: 8]     = blk_mem[112 + i];
        end
        for (int i = 0; i < 16; i++) begin
            f_balance[i*8 +: 8]  = blk_mem[96 + i];
        end
        // StateBlock wire format stores work big-endian at bytes 208..215 -> byte-swap to u64 LE
        f_work_le = {blk_mem[208], blk_mem[209], blk_mem[210], blk_mem[211],
                     blk_mem[212], blk_mem[213], blk_mem[214], blk_mem[215]};
        f_root    = (f_previous != 256'd0) ? f_previous : f_account;
    end

    // -------------------------------------------------------------------------
    // Submodule 1: Blake2b-256 Block Hasher (2 blocks: 128B + 48B = 24 cycles)
    //   Block 0 (128B): preamble(32B, byte 31 = 6) || account(32) || previous(32) || rep(32)
    //   Block 1 (48B) : balance(16) || link(32)
    // -------------------------------------------------------------------------
    logic          b2b_start;
    logic          b2b_init_iv;
    logic          b2b_use_prev;
    logic          b2b_is_last;
    logic [127:0]  b2b_t_len;
    logic [1023:0] b2b_m_block;
    logic          b2b_busy;
    logic          b2b_done;
    /* verilator lint_off UNUSEDSIGNAL */
    logic [511:0]  b2b_h_out;
    /* verilator lint_on UNUSEDSIGNAL */

    localparam logic [255:0] STATE_PREAMBLE = {8'h06, 248'd0}; // byte 31 = 0x06 (BlockType::State)

    blake2b_core u_hasher (
        .clk        (clk),
        .rst_n      (rst_n),
        .start      (b2b_start),
        .init_iv    (b2b_init_iv),
        .use_prev_h (b2b_use_prev),
        .digest_len (7'd32),
        .is_last    (b2b_is_last),
        .t_len      (b2b_t_len),
        .h_in       (512'd0),
        .m_block    (b2b_m_block),
        .busy       (b2b_busy),
        .done       (b2b_done),
        .h_out      (b2b_h_out)
    );

    // -------------------------------------------------------------------------
    // Submodule 2: Parallel Hardware PoW Verifier (12 cycles)
    // -------------------------------------------------------------------------
    logic        pow_start;
    logic        pow_busy;
    logic        pow_done;
    logic [63:0] pow_diff_w;
    logic        pow_valid_w;

    blake2b_pow u_pow (
        .clk             (clk),
        .rst_n           (rst_n),
        .start           (pow_start),
        .work_nonce      (f_work_le),
        .root            (f_root),
        .has_recent_hash (1'b0),
        .recent_hash     (256'd0),
        .threshold       (pow_threshold),
        .busy            (pow_busy),
        .done            (pow_done),
        .difficulty_out  (pow_diff_w),
        .pow_valid       (pow_valid_w)
    );

    /* verilator lint_off UNUSEDSIGNAL */
    logic unused_sub;
    assign unused_sub = b2b_busy ^ pow_busy;
    /* verilator lint_on UNUSEDSIGNAL */

    // -------------------------------------------------------------------------
    // Main Ingress Pipeline FSM
    // -------------------------------------------------------------------------
    typedef enum logic [1:0] {
        ST_IDLE,
        ST_HASH_BLK0,
        ST_HASH_BLK1,
        ST_FILTER_INSERT
    } state_t;

    state_t state;
    logic   pow_done_q;
    logic   pow_valid_q;
    logic [63:0] pow_diff_q;

    assign busy = (state != ST_IDLE);

    // Combinational ShortHashCache 1-cycle lookup
    logic [SHC_SET_BITS-1:0] shc_rd_idx;
    assign shc_rd_idx = shc_prefix[SHC_SET_BITS-1:0];

    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            state          <= ST_IDLE;
            block_done     <= 1'b0;
            block_hash     <= 256'd0;
            pow_difficulty <= 64'd0;
            pow_valid      <= 1'b0;
            is_duplicate   <= 1'b0;
            forward_to_cpu <= 1'b0;
            b2b_start      <= 1'b0;
            b2b_init_iv    <= 1'b0;
            b2b_use_prev   <= 1'b0;
            b2b_is_last    <= 1'b0;
            b2b_t_len      <= 128'd0;
            b2b_m_block    <= 1024'd0;
            pow_start      <= 1'b0;
            pow_done_q     <= 1'b0;
            pow_valid_q    <= 1'b0;
            pow_diff_q     <= 64'd0;
            /* verilator lint_off WIDTHCONCAT */
            bloom_mem      <= '0;
            /* verilator lint_on WIDTHCONCAT */
            shc_hit        <= 1'b0;
            shc_hash_out   <= 256'd0;
            shc_valid0     <= '0;
            shc_valid1     <= '0;
            shc_next_way   <= '0;
        end else begin
            block_done <= 1'b0;
            b2b_start  <= 1'b0;
            pow_start  <= 1'b0;

            if (bloom_clear) begin
                /* verilator lint_off WIDTHCONCAT */
                bloom_mem <= '0;
                /* verilator lint_on WIDTHCONCAT */
            end

            // Latch parallel PoW result whenever it completes
            if (pow_done) begin
                pow_done_q  <= 1'b1;
                pow_valid_q <= pow_valid_w;
                pow_diff_q  <= pow_diff_w;
            end

            // Independent 1-cycle ShortHashCache lookup
            if (shc_lookup_en) begin
                if (shc_valid0[shc_rd_idx] &&
                    shc_way0[shc_rd_idx][63:0] == shc_prefix) begin
                    shc_hit      <= 1'b1;
                    shc_hash_out <= shc_way0[shc_rd_idx];
                end else if (shc_valid1[shc_rd_idx] &&
                             shc_way1[shc_rd_idx][63:0] == shc_prefix) begin
                    shc_hit      <= 1'b1;
                    shc_hash_out <= shc_way1[shc_rd_idx];
                end else begin
                    shc_hit      <= 1'b0;
                    shc_hash_out <= 256'd0;
                end
            end else begin
                shc_hit <= 1'b0;
            end

            case (state)
                ST_IDLE: begin
                    if (blk_we && blk_addr < 8'd216) begin
                        blk_mem[blk_addr] <= blk_wdata;
                    end
                    if (start_block) begin
                        // Launch Block 0 hash AND parallel PoW simultaneously!
                        b2b_m_block  <= {f_rep, f_previous, f_account, STATE_PREAMBLE};
                        b2b_t_len    <= 128'd128;
                        b2b_init_iv  <= 1'b1;
                        b2b_use_prev <= 1'b0;
                        b2b_is_last  <= 1'b0;
                        b2b_start    <= 1'b1;

                        pow_start    <= 1'b1;
                        pow_done_q   <= 1'b0;
                        state        <= ST_HASH_BLK0;
                    end
                end

                ST_HASH_BLK0: begin
                    if (b2b_done) begin
                        // Launch Block 1 hash (balance || link, 48B, total 176B)
                        b2b_m_block  <= {640'd0, f_link, f_balance};
                        b2b_t_len    <= 128'd176;
                        b2b_init_iv  <= 1'b0;
                        b2b_use_prev <= 1'b1;
                        b2b_is_last  <= 1'b1;
                        b2b_start    <= 1'b1;
                        state        <= ST_HASH_BLK1;
                    end
                end

                ST_HASH_BLK1: begin
                    if (b2b_done) begin
                        block_hash <= b2b_h_out[255:0];
                        state      <= ST_FILTER_INSERT;
                    end
                end

                ST_FILTER_INSERT: begin
                    if (pow_done_q) begin
                        logic [BLOOM_ADDR_BITS-1:0] b_idx0, b_idx1;
                        logic                       dup;
                        logic [SHC_SET_BITS-1:0]    s_idx;

                        b_idx0 = block_hash[BLOOM_ADDR_BITS-1:0];
                        b_idx1 = block_hash[64 + BLOOM_ADDR_BITS - 1 : 64];
                        dup    = bloom_mem[b_idx0] && bloom_mem[b_idx1];

                        pow_difficulty <= pow_diff_q;
                        pow_valid      <= pow_valid_q;
                        is_duplicate   <= dup;
                        forward_to_cpu <= pow_valid_q && !dup;

                        // Insert valid non-duplicate hashes into Bloom filter & ShortHashCache
                        if (pow_valid_q && !dup) begin
                            bloom_mem[b_idx0] <= 1'b1;
                            bloom_mem[b_idx1] <= 1'b1;

                            s_idx = block_hash[SHC_SET_BITS-1:0];
                            if (block_hash != 256'd0 &&
                                !(shc_valid0[s_idx] && shc_way0[s_idx] == block_hash) &&
                                !(shc_valid1[s_idx] && shc_way1[s_idx] == block_hash)) begin
                                if (!shc_next_way[s_idx]) begin
                                    shc_way0[s_idx]   <= block_hash;
                                    shc_valid0[s_idx] <= 1'b1;
                                end else begin
                                    shc_way1[s_idx]   <= block_hash;
                                    shc_valid1[s_idx] <= 1'b1;
                                end
                                shc_next_way[s_idx] <= ~shc_next_way[s_idx];
                            end
                        end

                        block_done <= 1'b1;
                        state      <= ST_IDLE;
                    end
                end

                default: state <= ST_IDLE;
            endcase
        end
    end

endmodule
