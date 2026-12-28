// =============================================================================
// rino_ingress_filter.sv — Pure Post-Quantum Rino v1 Ingress Filter
// =============================================================================
// Bit-exact match to `rino/core/src/falcon512.rs` and `confirm_v3.rs`:
//   1. Streams RinoStateBlock (864 B, type 0x01) & RinoOpenBlock (1,768 B, 0x02):
//        - Enforces magic "RNO1", version 1, reserved byte 7 == 0
//        - Enforces previous != 0 for StateBlock and previous == 0 for OpenBlock
//        - Validates zero padding on wire signature [858..863] and pubkey [1761..1767]
//   2. Single-core unified FIPS 202 SHAKE256 engine (reuses keccak_f1600.sv):
//        - BlockHash = SHAKE256(buf[0..183])[0..31]      (2 permutations = 48 cyc)
//        - PoW       = u64_le(SHAKE256(work_be[184..191] || root || recent_hash)[0..7])
//                      (1 permutation = 24 cyc; anti-stockpiling gate)
//   3. 16,384-bit SRAM Bloom deduplicator (2 independent hash probes).
//   4. 1-cycle Confirm V3 Link-ID (2 B -> 32 B BlockHash) SRAM resolver ring.
//
// Total latency: ~75 cycles/block (~3.3M blocks/s @ 250 MHz, 0 DSP, 0 BRAM).
// =============================================================================

module rino_ingress_filter #(
    parameter int BLOOM_ADDR_BITS = 14, // 16,384-bit SRAM Bloom filter
    parameter int LID_BITS        = 8   // 256-entry Link-ID ring (parameterizable)
) (
    input  logic         clk,
    input  logic         rst_n,

    // Streaming wire byte input (0..863 StateBlock, 0..1767 OpenBlock)
    input  logic         pkt_we,
    input  logic [10:0]  pkt_addr,
    input  logic [7:0]   pkt_wdata,

    // Process loaded block
    input  logic         start_block,
    input  logic [63:0]  pow_threshold,
    input  logic         bloom_clear,

    output logic         busy,
    output logic         block_done,
    output logic         header_valid,
    output logic         is_open_block,
    output logic [255:0] block_hash,
    output logic [63:0]  pow_difficulty,
    output logic         pow_valid,
    output logic         is_duplicate,
    output logic         forward_to_cpu,

    // Confirm V3 Link-ID (2 B -> 32 B BlockHash) SRAM table
    input  logic                  lid_we,
    input  logic [LID_BITS-1:0]   lid_waddr,
    input  logic [255:0]          lid_wdata,
    input  logic                  lid_lookup_en,
    input  logic [LID_BITS-1:0]   lid_query,
    output logic                  lid_hit,
    output logic [255:0]          lid_hash_out
);

    localparam int BLOOM_BITS  = (1 << BLOOM_ADDR_BITS);
    localparam int LID_ENTRIES = (1 << LID_BITS);

    // Store only the 192-byte signed payload + work nonce (saves >1.5 KB of FFs)
    logic [7:0] hdr_mem [0:191];
    logic       pad_err_q;

    // SRAM Bloom filter
    logic [BLOOM_BITS-1:0] bloom_mem;

    // Confirm V3 Link-ID table
    logic [255:0]           lid_mem   [0:LID_ENTRIES-1];
    logic [LID_ENTRIES-1:0] lid_valid;

    // -------------------------------------------------------------------------
    // Shared Keccak-f[1600] Permutation Core (FIPS 202 SHAKE256)
    // -------------------------------------------------------------------------
    logic          k_start;
    logic [1599:0] k_state_in;
    logic          k_busy;
    logic          k_done;
    logic [1599:0] k_state_out;

    /* verilator lint_off UNUSEDSIGNAL */
    logic unused_k_busy;
    assign unused_k_busy = k_busy;
    /* verilator lint_on UNUSEDSIGNAL */

    keccak_f1600 u_keccak (
        .clk       (clk),
        .rst_n     (rst_n),
        .start     (k_start),
        .scrub     (1'b0),
        .state_in  (k_state_in),
        .busy      (k_busy),
        .done      (k_done),
        .state_out (k_state_out)
    );

    // -------------------------------------------------------------------------
    // Combinational Header Extraction & Validation
    // -------------------------------------------------------------------------
    logic [31:0]  f_magic;
    logic [7:0]   f_ver, f_type, f_resv;
    logic [255:0] f_account, f_previous, f_recent, f_root;
    logic [63:0]  f_work_be;
    logic         hdr_ok, hdr_is_open;

    always_comb begin
        f_magic = {hdr_mem[0], hdr_mem[1], hdr_mem[2], hdr_mem[3]}; // "RNO1"
        f_ver   = hdr_mem[4];
        f_type  = hdr_mem[5];
        f_resv  = hdr_mem[7];

        for (int i = 0; i < 32; i++) begin
            f_account[i*8 +: 8]  = hdr_mem[8 + i];
            f_previous[i*8 +: 8] = hdr_mem[40 + i];
            f_recent[i*8 +: 8]   = hdr_mem[152 + i];
        end
        for (int i = 0; i < 8; i++) begin
            f_work_be[i*8 +: 8]  = hdr_mem[184 + i];
        end

        hdr_is_open = (f_type == 8'h02);
        hdr_ok      = (f_magic == 32'h524E_4F31) && (f_ver == 8'h01) && (f_resv == 8'h00) &&
                      !pad_err_q &&
                      (((f_type == 8'h01) && (f_previous != 256'd0)) ||
                       ((f_type == 8'h02) && (f_previous == 256'd0)));
        f_root      = hdr_is_open ? f_account : f_previous;
    end

    // -------------------------------------------------------------------------
    // Main FSM: Validate -> SHAKE256 Hash (2 perms) -> SHAKE256 PoW (1 perm) -> Bloom
    // -------------------------------------------------------------------------
    typedef enum logic [2:0] {
        ST_IDLE,
        ST_HASH_BLK0,
        ST_HASH_BLK1,
        ST_POW_WAIT,
        ST_FILTER
    } state_t;

    state_t      state;
    logic [63:0] pow_thresh_q;
    logic [1599:0] k_mid_state;

    assign busy = (state != ST_IDLE);

    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            state          <= ST_IDLE;
            block_done     <= 1'b0;
            header_valid   <= 1'b0;
            is_open_block  <= 1'b0;
            block_hash     <= 256'd0;
            pow_difficulty <= 64'd0;
            pow_valid      <= 1'b0;
            is_duplicate   <= 1'b0;
            forward_to_cpu <= 1'b0;
            pad_err_q      <= 1'b0;
            pow_thresh_q   <= 64'd0;
            k_start        <= 1'b0;
            k_state_in     <= 1600'd0;
            k_mid_state    <= 1600'd0;
            /* verilator lint_off WIDTHCONCAT */
            bloom_mem      <= '0;
            /* verilator lint_on WIDTHCONCAT */
            lid_valid      <= '0;
            lid_hit        <= 1'b0;
            lid_hash_out   <= 256'd0;
        end else begin
            block_done <= 1'b0;
            k_start    <= 1'b0;

            if (bloom_clear) begin
                /* verilator lint_off WIDTHCONCAT */
                bloom_mem <= '0;
                /* verilator lint_on WIDTHCONCAT */
            end

            // Independent Confirm V3 Link-ID write & 1-cycle lookup
            if (lid_we) begin
                lid_mem[lid_waddr]   <= lid_wdata;
                lid_valid[lid_waddr] <= 1'b1;
            end
            if (lid_lookup_en) begin
                if (lid_valid[lid_query]) begin
                    lid_hit      <= 1'b1;
                    lid_hash_out <= lid_mem[lid_query];
                end else begin
                    lid_hit      <= 1'b0;
                    lid_hash_out <= 256'd0;
                end
            end else begin
                lid_hit <= 1'b0;
            end

            case (state)
                ST_IDLE: begin
                    if (pkt_we) begin
                        if (pkt_addr == 11'd0) begin
                            pad_err_q <= 1'b0;
                        end
                        if (pkt_addr < 11'd192) begin
                            hdr_mem[pkt_addr[7:0]] <= pkt_wdata;
                        end
                        // Enforce zero padding on signature [858..863] and OpenBlock pubkey [1761..1767]
                        if ((pkt_addr >= 11'd858 && pkt_addr <= 11'd863 && pkt_wdata != 8'd0) ||
                            (pkt_addr >= 11'd1761 && pkt_addr <= 11'd1767 && pkt_wdata != 8'd0)) begin
                            pad_err_q <= 1'b1;
                        end
                    end

                    if (start_block) begin
                        pow_thresh_q  <= pow_threshold;
                        is_open_block <= hdr_is_open;

                        if (!hdr_ok) begin
                            header_valid   <= 1'b0;
                            pow_valid      <= 1'b0;
                            is_duplicate   <= 1'b0;
                            forward_to_cpu <= 1'b0;
                            block_hash     <= 256'd0;
                            pow_difficulty <= 64'd0;
                            block_done     <= 1'b1;
                        end else begin
                            // Absorb SHAKE256 Block 0: bytes 0..135 of signing_bytes
                            logic [1599:0] st0;
                            st0 = 1600'd0;
                            for (int i = 0; i < 136; i++) begin
                                st0[i*8 +: 8] = hdr_mem[i];
                            end
                            header_valid <= 1'b1;
                            k_state_in   <= st0;
                            k_start      <= 1'b1;
                            state        <= ST_HASH_BLK0;
                        end
                    end
                end

                ST_HASH_BLK0: begin
                    if (k_done) begin
                        // Absorb SHAKE256 Block 1: bytes 136..183 (48 B) + 0x1F @48 + 0x80 @135
                        logic [1599:0] st1;
                        st1 = k_state_out;
                        for (int i = 0; i < 48; i++) begin
                            st1[i*8 +: 8] = st1[i*8 +: 8] ^ hdr_mem[136 + i];
                        end
                        st1[391:384]   = st1[391:384] ^ 8'h1F;
                        st1[1087:1080] = st1[1087:1080] ^ 8'h80;

                        k_mid_state <= k_state_out;
                        k_state_in  <= st1;
                        k_start     <= 1'b1;
                        state       <= ST_HASH_BLK1;
                    end
                end

                ST_HASH_BLK1: begin
                    if (k_done) begin
                        // Capture BlockHash[255:0] and launch anti-stockpiling SHAKE256 PoW:
                        //   input = work_be(8B) || root(32B) || recent_hash(32B) = 72 B
                        logic [1599:0] stp;
                        block_hash <= k_state_out[255:0];

                        stp = 1600'd0;
                        stp[63:0]      = f_work_be;
                        stp[319:64]    = f_root;
                        stp[575:320]   = f_recent;
                        stp[583:576]   = 8'h1F;
                        stp[1087:1080] = 8'h80;

                        k_state_in <= stp;
                        k_start    <= 1'b1;
                        state      <= ST_POW_WAIT;
                    end
                end

                ST_POW_WAIT: begin
                    if (k_done) begin
                        pow_difficulty <= k_state_out[63:0];
                        pow_valid      <= (k_state_out[63:0] >= pow_thresh_q);
                        state          <= ST_FILTER;
                    end
                end

                ST_FILTER: begin
                    logic [BLOOM_ADDR_BITS-1:0] b_idx0, b_idx1;
                    logic                       dup;

                    b_idx0 = block_hash[BLOOM_ADDR_BITS-1:0];
                    b_idx1 = block_hash[64 + BLOOM_ADDR_BITS - 1 : 64];
                    dup    = bloom_mem[b_idx0] && bloom_mem[b_idx1];

                    is_duplicate   <= dup;
                    forward_to_cpu <= pow_valid && !dup;

                    if (pow_valid && !dup) begin
                        bloom_mem[b_idx0] <= 1'b1;
                        bloom_mem[b_idx1] <= 1'b1;
                    end

                    block_done <= 1'b1;
                    state      <= ST_IDLE;
                end

                default: state <= ST_IDLE;
            endcase
        end
    end

    /* verilator lint_off UNUSEDSIGNAL */
    logic unused_mid;
    assign unused_mid = ^k_mid_state;
    /* verilator lint_on UNUSEDSIGNAL */

endmodule
