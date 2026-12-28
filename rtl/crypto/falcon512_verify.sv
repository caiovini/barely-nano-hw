// =============================================================================
// falcon512_verify.sv — Post-Quantum FN-DSA (Falcon-512) Signature Verifier
// =============================================================================
// Implements exact Falcon-512 / NIST FN-DSA-512 verification:
//   1. SHAKE256 Hash-to-Point: salt(40B) || msg_hash(32B) -> c in Z_12289[x]
//      with exact < 61445 rejection sampling
//   2. Hardware Golomb-Rice Decoder: unpacks compressed s2 (up to 666B) with
//      strict canonical checks (no -0, mag < 2048, zero trailing padding)
//   3. Negacyclic NTT(s2) * h_ntt -> INTT -> s2*h mod (x^512 + 1, 12289)
//      using on-chip pre-NTT'd pubkey SRAM (TABLE_PUBKEYS accelerator)
//   4. Centered s1 = c - s2*h mod 12289 and exact L2-norm bound:
//      ||s1||^2 + ||s2||^2 <= 34034726 (beta^2 for Falcon-512)
// =============================================================================

module falcon512_verify (
    input  logic         clk,
    input  logic         rst_n,

    // Pre-NTT'd public key SRAM load port (512 x 14-bit, valid when !busy)
    input  logic         pk_we,
    input  logic [8:0]   pk_addr,
    input  logic [13:0]  pk_wdata,

    // Compressed signature s2 byte buffer load port (up to 666B, valid when !busy)
    input  logic         sig_we,
    input  logic [9:0]   sig_addr,
    input  logic [7:0]   sig_wdata,

    // Control & message inputs
    input  logic         start,
    input  logic [9:0]   sig_len,    // Byte length of compressed s2 payload (<= 666)
    input  logic [319:0] salt,       // 40-byte Falcon salt (byte 0 in [7:0])
    input  logic [255:0] msg_hash,   // 32-byte Nano block/vote hash (byte 0 in [7:0])

    output logic         busy,
    output logic         done,
    output logic         sig_valid
);

    localparam logic [35:0] BETA_SQ = 36'd34034726;

    // -------------------------------------------------------------------------
    // On-Chip SRAMs (all <= 1 KB each)
    // -------------------------------------------------------------------------
    logic [13:0] h_ntt_mem [0:511];  // Pre-NTT'd public key h_ntt (1 KB)
    logic [13:0] c_mem     [0:511];  // Hash-to-point challenge polynomial c (1 KB)
    logic [7:0]  sig_mem   [0:1023]; // Compressed signature s2 buffer (<= 666B)

    // -------------------------------------------------------------------------
    // Submodule 1: Keccak-f[1600] Permutation Core
    // -------------------------------------------------------------------------
    logic          k_start;
    logic [1599:0] k_state_in;
    logic          k_busy;
    logic          k_done;
    logic [1599:0] k_state_out;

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
    // Submodule 2: Mod-12289 NTT / INTT Engine
    // -------------------------------------------------------------------------
    logic        ntt_start;
    logic        ntt_is_intt;
    logic        ntt_busy;
    logic        ntt_done;
    logic        ntt_mem_we;
    logic [8:0]  ntt_mem_addr;
    logic [13:0] ntt_mem_wdata;
    logic [13:0] ntt_mem_rdata;

    ntt_12289 u_ntt (
        .clk       (clk),
        .rst_n     (rst_n),
        .start     (ntt_start),
        .is_intt   (ntt_is_intt),
        .busy      (ntt_busy),
        .done      (ntt_done),
        .mem_we    (ntt_mem_we),
        .mem_addr  (ntt_mem_addr),
        .mem_wdata (ntt_mem_wdata),
        .mem_rdata (ntt_mem_rdata)
    );

    /* verilator lint_off UNUSEDSIGNAL */
    logic unused_busy;
    assign unused_busy = k_busy ^ ntt_busy;
    /* verilator lint_on UNUSEDSIGNAL */

    // -------------------------------------------------------------------------
    // Mod-12289 Arithmetic Helpers
    // -------------------------------------------------------------------------
    function automatic logic [13:0] mod_mul_q(input logic [13:0] a, input logic [13:0] b);
        logic [27:0] prod;
        /* verilator lint_off UNUSEDSIGNAL */
        logic [47:0] q_prod;
        /* verilator lint_on UNUSEDSIGNAL */
        logic [15:0] q_hat;
        logic [27:0] rem;
        logic [13:0] rem_sub;
        prod    = {14'd0, a} * {14'd0, b};
        q_prod  = {20'd0, prod} * 48'd349496;
        q_hat   = q_prod[47:32];
        rem     = prod - ({12'd0, q_hat} * 28'd12289);
        rem_sub   = rem[13:0] - 14'd12289;
        mod_mul_q = (rem >= 28'd12289) ? rem_sub : rem[13:0];
    endfunction

    function automatic logic [13:0] mod_sub_q(input logic [13:0] a, input logic [13:0] b);
        if (a >= b) mod_sub_q = a - b;
        else        mod_sub_q = a + 14'd12289 - b;
    endfunction

    // Fast 1-cycle reduction for rejection-sampled 16-bit t < 61445 (5 * 12289)
    function automatic logic [13:0] reduce_lt_5q(input logic [15:0] t);
        /* verilator lint_off UNUSEDSIGNAL */
        logic [15:0] r;
        /* verilator lint_on UNUSEDSIGNAL */
        if      (t >= 16'd49156) r = t - 16'd49156;
        else if (t >= 16'd36867) r = t - 16'd36867;
        else if (t >= 16'd24578) r = t - 16'd24578;
        else if (t >= 16'd12289) r = t - 16'd12289;
        else                     r = t;
        reduce_lt_5q = r[13:0];
    endfunction

    // -------------------------------------------------------------------------
    // Main Verification FSM
    // -------------------------------------------------------------------------
    typedef enum logic [3:0] {
        ST_IDLE,
        // Stage A: SHAKE256 Hash-to-Point
        ST_H2P_PERM_WAIT,
        ST_H2P_SAMPLE,
        // Stage B: Barrel-Shifted Golomb-Rice Decoder (1 coeff/cyc + 1B/cyc refill)
        ST_DEC_COEFF,
        ST_DEC_TRAIL,
        // Stage C: NTT(s2) -> Pointwise Mul(h_ntt) -> INTT
        ST_NTT_WAIT,
        ST_PWMUL_RD,
        ST_PWMUL_WR,
        ST_INTT_START,
        ST_INTT_WAIT,
        // Stage D: s1 = c - s2*h & L2 Norm Check
        ST_NORM_RD,
        ST_NORM_ACC,
        ST_FINISH
    } state_t;

    state_t state;
    assign busy = (state != ST_IDLE);

    // Latched inputs
    logic [9:0] sig_len_q;

    // Hash-to-point registers
    logic [1599:0] k_buf;
    logic [6:0]    h2p_word_idx; // 0..67 (68 x 2B samples per 136B rate block)
    logic [9:0]    c_idx;        // 0..512

    // Golomb-Rice 32-bit MSB-first barrel-shifter decoder registers
    logic [9:0]    dec_byte_idx;
    logic [9:0]    dec_coeff_idx;
    logic [31:0]   bit_buf;
    logic [5:0]    bit_cnt;

    // Combinational LZC over bit_buf[23:8] (unary quotient: 0..15 zeroes + '1')
    logic          unary_found;
    logic [3:0]    unary_lzc;

    always_comb begin
        unary_found = 1'b0;
        unary_lzc   = 4'd0;
        for (int i = 0; i < 16; i++) begin
            if (!unary_found && bit_buf[23 - i]) begin
                unary_found = 1'b1;
                unary_lzc   = i[3:0];
            end
        end
    end

    // Pointwise mul & norm registers
    logic [8:0]    poly_idx;
    logic [35:0]   norm2_acc;

    // Combinational SRAM port mux for ntt_12289 (zero address/write-enable race)
    logic        dec_ntt_we;
    logic [8:0]  dec_ntt_addr;
    logic [13:0] dec_ntt_wdata;

    always_comb begin
        if (state == ST_PWMUL_RD || state == ST_NORM_RD) begin
            ntt_mem_we    = 1'b0;
            ntt_mem_addr  = poly_idx;
            ntt_mem_wdata = 14'd0;
        end else if (state == ST_PWMUL_WR) begin
            ntt_mem_we    = 1'b1;
            ntt_mem_addr  = poly_idx;
            ntt_mem_wdata = mod_mul_q(ntt_mem_rdata, h_ntt_mem[poly_idx]);
        end else begin
            ntt_mem_we    = dec_ntt_we;
            ntt_mem_addr  = dec_ntt_addr;
            ntt_mem_wdata = dec_ntt_wdata;
        end
    end

    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            state         <= ST_IDLE;
            done          <= 1'b0;
            sig_valid     <= 1'b0;
            k_start       <= 1'b0;
            k_state_in    <= 1600'd0;
            k_buf         <= 1600'd0;
            ntt_start     <= 1'b0;
            ntt_is_intt   <= 1'b0;
            dec_ntt_we    <= 1'b0;
            dec_ntt_addr  <= 9'd0;
            dec_ntt_wdata <= 14'd0;
            sig_len_q     <= 10'd0;
            h2p_word_idx  <= 7'd0;
            c_idx         <= 10'd0;
            dec_byte_idx  <= 10'd0;
            dec_coeff_idx <= 10'd0;
            bit_buf       <= 32'd0;
            bit_cnt       <= 6'd0;
            poly_idx      <= 9'd0;
            norm2_acc     <= 36'd0;
        end else begin
            done       <= 1'b0;
            k_start    <= 1'b0;
            ntt_start  <= 1'b0;
            dec_ntt_we <= 1'b0;

            case (state)
                // -------------------------------------------------------------
                ST_IDLE: begin
                    if (pk_we)  h_ntt_mem[pk_addr] <= pk_wdata;
                    if (sig_we) sig_mem[sig_addr]  <= sig_wdata;

                    if (start) begin
                        if (sig_len == 10'd0 || sig_len > 10'd666) begin
                            sig_valid <= 1'b0;
                            done      <= 1'b1;
                        end else begin
                            // Build SHAKE256 initial state: salt(40B) || msg_hash(32B) || 0x1F ... 0x80@135
                            logic [1599:0] init_st;
                            init_st = 1600'd0;
                            init_st[319:0]     = salt;
                            init_st[575:320]   = msg_hash;
                            init_st[583:576]   = 8'h1F; // SHAKE256 domain suffix at byte 72
                            init_st[1087:1080] = 8'h80; // pad10*1 final bit at byte 135

                            sig_len_q    <= sig_len;
                            k_state_in   <= init_st;
                            k_start      <= 1'b1;
                            c_idx        <= 10'd0;
                            h2p_word_idx <= 7'd0;
                            norm2_acc    <= 36'd0;
                            state        <= ST_H2P_PERM_WAIT;
                        end
                    end
                end

                // -------------------------------------------------------------
                // Stage A: SHAKE256 Hash-to-Point (16-bit BE < 61445 rejection)
                // -------------------------------------------------------------
                ST_H2P_PERM_WAIT: begin
                    if (k_done) begin
                        k_buf        <= k_state_out;
                        h2p_word_idx <= 7'd0;
                        state        <= ST_H2P_SAMPLE;
                    end
                end

                ST_H2P_SAMPLE: begin
                    if (c_idx == 10'd512) begin
                        // Start Stage B: Barrel-shift Golomb-Rice decode
                        dec_byte_idx  <= 10'd0;
                        dec_coeff_idx <= 10'd0;
                        bit_buf       <= 32'd0;
                        bit_cnt       <= 6'd0;
                        state         <= ST_DEC_COEFF;
                    end else if (h2p_word_idx == 7'd68) begin
                        // Need next 136-byte SHAKE256 squeeze block
                        k_state_in <= k_buf;
                        k_start    <= 1'b1;
                        state      <= ST_H2P_PERM_WAIT;
                    end else begin
                        logic [7:0]  b_hi, b_lo;
                        logic [15:0] sample;
                        b_hi   = k_buf[(h2p_word_idx * 16)     +: 8];
                        b_lo   = k_buf[(h2p_word_idx * 16 + 8) +: 8];
                        sample = {b_hi, b_lo}; // Big-endian 16-bit sample per Falcon spec
                        if (sample < 16'd61445) begin
                            c_mem[c_idx[8:0]] <= reduce_lt_5q(sample);
                            c_idx             <= c_idx + 10'd1;
                        end
                        h2p_word_idx <= h2p_word_idx + 7'd1;
                    end
                end

                // -------------------------------------------------------------
                // Stage B: Barrel-Shift + LZC Golomb-Rice Decoder (1 coeff/cyc)
                // -------------------------------------------------------------
                ST_DEC_COEFF: begin
                    if (dec_coeff_idx == 10'd512) begin
                        state <= ST_DEC_TRAIL;
                    end else if (bit_cnt <= 6'd24 && dec_byte_idx < sig_len_q) begin
                        logic [5:0] sh;
                        sh           = 6'd24 - bit_cnt;
                        bit_buf      <= bit_buf | ({24'd0, sig_mem[dec_byte_idx]} << sh);
                        bit_cnt      <= bit_cnt + 6'd8;
                        dec_byte_idx <= dec_byte_idx + 10'd1;
                    end else begin
                        logic        s_bit;
                        logic [6:0]  low7;
                        logic [5:0]  consumed;
                        logic [10:0] mag;
                        logic [21:0] mag_sq;
                        logic [13:0] s2_mod;

                        s_bit    = bit_buf[31];
                        low7     = bit_buf[30:24];
                        consumed = 6'd9 + {2'd0, unary_lzc};
                        mag      = {unary_lzc, low7};

                        if (!unary_found || (consumed > bit_cnt) || (s_bit && mag == 11'd0)) begin
                            // Truncated, magnitude >= 2048, or illegal -0
                            sig_valid <= 1'b0;
                            done      <= 1'b1;
                            state     <= ST_IDLE;
                        end else begin
                            mag_sq        = mag * mag;
                            norm2_acc     <= norm2_acc + {14'd0, mag_sq};
                            s2_mod        = s_bit ? (14'd12289 - {3'd0, mag}) : {3'd0, mag};
                            bit_buf       <= bit_buf << consumed;
                            bit_cnt       <= bit_cnt - consumed;
                            dec_ntt_we    <= 1'b1;
                            dec_ntt_addr  <= dec_coeff_idx[8:0];
                            dec_ntt_wdata <= s2_mod;
                            dec_coeff_idx <= dec_coeff_idx + 10'd1;
                        end
                    end
                end

                ST_DEC_TRAIL: begin
                    if (bit_buf != 32'd0) begin
                        // Non-zero trailing padding bit -> reject
                        sig_valid <= 1'b0;
                        done      <= 1'b1;
                        state     <= ST_IDLE;
                    end else if (dec_byte_idx < sig_len_q) begin
                        if (sig_mem[dec_byte_idx] != 8'd0) begin
                            sig_valid <= 1'b0;
                            done      <= 1'b1;
                            state     <= ST_IDLE;
                        end else begin
                            dec_byte_idx <= dec_byte_idx + 10'd1;
                        end
                    end else begin
                        ntt_is_intt <= 1'b0;
                        ntt_start   <= 1'b1;
                        state       <= ST_NTT_WAIT;
                    end
                end

                // -------------------------------------------------------------
                // Stage C: Forward NTT -> Pointwise Mul(h_ntt) -> Inverse NTT
                // -------------------------------------------------------------
                ST_NTT_WAIT: begin
                    if (ntt_done) begin
                        poly_idx <= 9'd0;
                        state    <= ST_PWMUL_RD;
                    end
                end

                ST_PWMUL_RD: begin
                    state <= ST_PWMUL_WR;
                end

                ST_PWMUL_WR: begin
                    if (poly_idx == 9'd511) begin
                        state <= ST_INTT_START;
                    end else begin
                        poly_idx <= poly_idx + 9'd1;
                        state    <= ST_PWMUL_RD;
                    end
                end

                ST_INTT_START: begin
                    ntt_is_intt <= 1'b1;
                    ntt_start   <= 1'b1;
                    state       <= ST_INTT_WAIT;
                end

                ST_INTT_WAIT: begin
                    if (ntt_done) begin
                        poly_idx <= 9'd0;
                        state    <= ST_NORM_RD;
                    end
                end

                // -------------------------------------------------------------
                // Stage D: s1 = c - s2*h mod q, center to [-6144, 6144], L2 norm
                // -------------------------------------------------------------
                ST_NORM_RD: begin
                    state <= ST_NORM_ACC;
                end

                ST_NORM_ACC: begin
                    logic [13:0] s1_mod;
                    logic [13:0] s1_abs;
                    logic [27:0] s1_sq;

                    s1_mod = mod_sub_q(c_mem[poly_idx], ntt_mem_rdata);
                    s1_abs = (s1_mod > 14'd6144) ? (14'd12289 - s1_mod) : s1_mod;
                    s1_sq  = {14'd0, s1_abs} * {14'd0, s1_abs};

                    norm2_acc <= norm2_acc + {8'd0, s1_sq};

                    if (poly_idx == 9'd511) begin
                        state <= ST_FINISH;
                    end else begin
                        poly_idx <= poly_idx + 9'd1;
                        state    <= ST_NORM_RD;
                    end
                end

                ST_FINISH: begin
                    sig_valid <= (norm2_acc <= BETA_SQ);
                    done      <= 1'b1;
                    state     <= ST_IDLE;
                end

                default: state <= ST_IDLE;
            endcase
        end
    end

endmodule
