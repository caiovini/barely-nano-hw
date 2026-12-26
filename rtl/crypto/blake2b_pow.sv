// =============================================================================
// blake2b_pow.sv — Hardware Nano Proof-of-Work Verifier
// =============================================================================
// Computes Nano DifficultyV1:
//   difficulty = u64_le(Blake2b-64(work_nonce_le || root [|| recent_hash]))
//   pow_valid  = (difficulty >= threshold)
//
// Latency: 12 clock cycles (single-block Blake2b-64 compression).
// =============================================================================

module blake2b_pow (
    input  logic         clk,
    input  logic         rst_n,

    input  logic         start,
    input  logic [63:0]  work_nonce,      // Little-endian 64-bit nonce
    input  logic [255:0] root,            // 32-byte block root (byte 0 in [7:0])
    input  logic         has_recent_hash, // 0 = 40B (Nano V1), 1 = 72B (Epoch PQ/recent)
    input  logic [255:0] recent_hash,     // Optional 32-byte recent cemented hash
    input  logic [63:0]  threshold,       // Minimum required difficulty

    output logic         busy,
    output logic         done,
    output logic [63:0]  difficulty_out,
    output logic         pow_valid
);

    logic [1023:0] m_block;
    logic [127:0]  t_len;
    /* verilator lint_off UNUSEDSIGNAL */
    logic [511:0]  h_out; // Only low 64 bits used for 8-byte PoW digest
    /* verilator lint_on UNUSEDSIGNAL */
    logic [63:0]   threshold_q;

    always_comb begin
        m_block = 1024'd0;
        m_block[63:0]   = work_nonce;
        m_block[319:64] = root;
        if (has_recent_hash) begin
            m_block[575:320] = recent_hash;
            t_len = 128'd72;
        end else begin
            t_len = 128'd40;
        end
    end

    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            threshold_q <= 64'd0;
        end else if (start && !busy) begin
            threshold_q <= threshold;
        end
    end

    blake2b_core u_blake2b (
        .clk        (clk),
        .rst_n      (rst_n),
        .start      (start),
        .init_iv    (1'b1),
        .use_prev_h (1'b0),
        .digest_len (7'd8),
        .is_last    (1'b1),
        .t_len      (t_len),
        .h_in       (512'd0),
        .m_block    (m_block),
        .busy       (busy),
        .done       (done),
        .h_out      (h_out)
    );

    assign difficulty_out = h_out[63:0];
    assign pow_valid      = (h_out[63:0] >= threshold_q);

endmodule
