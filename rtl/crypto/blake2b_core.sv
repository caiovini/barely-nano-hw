// =============================================================================
// blake2b_core.sv — 12-Cycle Pipelined/Iterative Blake2b-512 Compression Core
// =============================================================================
// Implements RFC 7693 Blake2b compression (1 full round = 8 G-functions/cycle).
// Bit-exact match to `barely-nano/nullables/sha/src/blake2b.rs` & `rsnano-node`.
//
// Supported Nano protocol modes:
//   - digest_len = 8  : Proof-of-Work (Blake2b-64(work_le || root))
//   - digest_len = 32 : Block hashing, Vote hashing, Account checksums (5B)
//   - digest_len = 64 : Ed25519 signature hashing H(R || A || M)
//
// Latency: 12 clock cycles per 128-byte block.
// =============================================================================

module blake2b_core (
    input  logic          clk,
    input  logic          rst_n,

    // Control handshake
    input  logic          start,        // Pulse for 1 cycle when !busy
    input  logic          init_iv,      // 1 = initialize h from RFC 7693 IV ^ param
    input  logic          use_prev_h,   // When init_iv==0: 1 = chain internal h_reg, 0 = use h_in
    input  logic [6:0]    digest_len,   // Output length in bytes (1..64)
    input  logic          is_last,      // Final block flag (f0 = ~0)
    input  logic [127:0]  t_len,        // Cumulative message byte offset

    // Data inputs
    input  logic [511:0]  h_in,         // External chaining state (8 x 64b LE words)
    input  logic [1023:0] m_block,      // 128-byte message block (16 x 64b LE words)

    // Outputs
    output logic          busy,
    output logic          done,         // 1-cycle pulse when h_out is valid
    output logic [511:0]  h_out         // Resulting state (8 x 64b LE words)
);

    // -------------------------------------------------------------------------
    // RFC 7693 Initialization Vector (IV)
    // -------------------------------------------------------------------------
    localparam logic [63:0] IV0 = 64'h6a09e667f3bcc908;
    localparam logic [63:0] IV1 = 64'hbb67ae8584caa73b;
    localparam logic [63:0] IV2 = 64'h3c6ef372fe94f82b;
    localparam logic [63:0] IV3 = 64'ha54ff53a5f1d36f1;
    localparam logic [63:0] IV4 = 64'h510e527fade682d1;
    localparam logic [63:0] IV5 = 64'h9b05688c2b3e6c1f;
    localparam logic [63:0] IV6 = 64'h1f83d9abfb41bd6b;
    localparam logic [63:0] IV7 = 64'h5be0cd19137e2179;

    // -------------------------------------------------------------------------
    // RFC 7693 SIGMA permutation table (12 rounds x 16 indices)
    // -------------------------------------------------------------------------
    function automatic logic [3:0] sigma_idx(input logic [3:0] r, input logic [3:0] k);
        case (r)
            4'd0, 4'd10: begin
                case (k)
                    4'd0:  sigma_idx = 4'd0;  4'd1:  sigma_idx = 4'd1;  4'd2:  sigma_idx = 4'd2;  4'd3:  sigma_idx = 4'd3;
                    4'd4:  sigma_idx = 4'd4;  4'd5:  sigma_idx = 4'd5;  4'd6:  sigma_idx = 4'd6;  4'd7:  sigma_idx = 4'd7;
                    4'd8:  sigma_idx = 4'd8;  4'd9:  sigma_idx = 4'd9;  4'd10: sigma_idx = 4'd10; 4'd11: sigma_idx = 4'd11;
                    4'd12: sigma_idx = 4'd12; 4'd13: sigma_idx = 4'd13; 4'd14: sigma_idx = 4'd14; 4'd15: sigma_idx = 4'd15;
                endcase
            end
            4'd1, 4'd11: begin
                case (k)
                    4'd0:  sigma_idx = 4'd14; 4'd1:  sigma_idx = 4'd10; 4'd2:  sigma_idx = 4'd4;  4'd3:  sigma_idx = 4'd8;
                    4'd4:  sigma_idx = 4'd9;  4'd5:  sigma_idx = 4'd15; 4'd6:  sigma_idx = 4'd13; 4'd7:  sigma_idx = 4'd6;
                    4'd8:  sigma_idx = 4'd1;  4'd9:  sigma_idx = 4'd12; 4'd10: sigma_idx = 4'd0;  4'd11: sigma_idx = 4'd2;
                    4'd12: sigma_idx = 4'd11; 4'd13: sigma_idx = 4'd7;  4'd14: sigma_idx = 4'd5;  4'd15: sigma_idx = 4'd3;
                endcase
            end
            4'd2: begin
                case (k)
                    4'd0:  sigma_idx = 4'd11; 4'd1:  sigma_idx = 4'd8;  4'd2:  sigma_idx = 4'd12; 4'd3:  sigma_idx = 4'd0;
                    4'd4:  sigma_idx = 4'd5;  4'd5:  sigma_idx = 4'd2;  4'd6:  sigma_idx = 4'd15; 4'd7:  sigma_idx = 4'd13;
                    4'd8:  sigma_idx = 4'd10; 4'd9:  sigma_idx = 4'd14; 4'd10: sigma_idx = 4'd3;  4'd11: sigma_idx = 4'd6;
                    4'd12: sigma_idx = 4'd7;  4'd13: sigma_idx = 4'd1;  4'd14: sigma_idx = 4'd9;  4'd15: sigma_idx = 4'd4;
                endcase
            end
            4'd3: begin
                case (k)
                    4'd0:  sigma_idx = 4'd7;  4'd1:  sigma_idx = 4'd9;  4'd2:  sigma_idx = 4'd3;  4'd3:  sigma_idx = 4'd1;
                    4'd4:  sigma_idx = 4'd13; 4'd5:  sigma_idx = 4'd12; 4'd6:  sigma_idx = 4'd11; 4'd7:  sigma_idx = 4'd14;
                    4'd8:  sigma_idx = 4'd2;  4'd9:  sigma_idx = 4'd6;  4'd10: sigma_idx = 4'd5;  4'd11: sigma_idx = 4'd10;
                    4'd12: sigma_idx = 4'd4;  4'd13: sigma_idx = 4'd0;  4'd14: sigma_idx = 4'd15; 4'd15: sigma_idx = 4'd8;
                endcase
            end
            4'd4: begin
                case (k)
                    4'd0:  sigma_idx = 4'd9;  4'd1:  sigma_idx = 4'd0;  4'd2:  sigma_idx = 4'd5;  4'd3:  sigma_idx = 4'd7;
                    4'd4:  sigma_idx = 4'd2;  4'd5:  sigma_idx = 4'd4;  4'd6:  sigma_idx = 4'd10; 4'd7:  sigma_idx = 4'd15;
                    4'd8:  sigma_idx = 4'd14; 4'd9:  sigma_idx = 4'd1;  4'd10: sigma_idx = 4'd11; 4'd11: sigma_idx = 4'd12;
                    4'd12: sigma_idx = 4'd6;  4'd13: sigma_idx = 4'd8;  4'd14: sigma_idx = 4'd3;  4'd15: sigma_idx = 4'd13;
                endcase
            end
            4'd5: begin
                case (k)
                    4'd0:  sigma_idx = 4'd2;  4'd1:  sigma_idx = 4'd12; 4'd2:  sigma_idx = 4'd6;  4'd3:  sigma_idx = 4'd10;
                    4'd4:  sigma_idx = 4'd0;  4'd5:  sigma_idx = 4'd11; 4'd6:  sigma_idx = 4'd8;  4'd7:  sigma_idx = 4'd3;
                    4'd8:  sigma_idx = 4'd4;  4'd9:  sigma_idx = 4'd13; 4'd10: sigma_idx = 4'd7;  4'd11: sigma_idx = 4'd5;
                    4'd12: sigma_idx = 4'd15; 4'd13: sigma_idx = 4'd14; 4'd14: sigma_idx = 4'd1;  4'd15: sigma_idx = 4'd9;
                endcase
            end
            4'd6: begin
                case (k)
                    4'd0:  sigma_idx = 4'd12; 4'd1:  sigma_idx = 4'd5;  4'd2:  sigma_idx = 4'd1;  4'd3:  sigma_idx = 4'd15;
                    4'd4:  sigma_idx = 4'd14; 4'd5:  sigma_idx = 4'd13; 4'd6:  sigma_idx = 4'd4;  4'd7:  sigma_idx = 4'd10;
                    4'd8:  sigma_idx = 4'd0;  4'd9:  sigma_idx = 4'd7;  4'd10: sigma_idx = 4'd6;  4'd11: sigma_idx = 4'd3;
                    4'd12: sigma_idx = 4'd9;  4'd13: sigma_idx = 4'd2;  4'd14: sigma_idx = 4'd8;  4'd15: sigma_idx = 4'd11;
                endcase
            end
            4'd7: begin
                case (k)
                    4'd0:  sigma_idx = 4'd13; 4'd1:  sigma_idx = 4'd11; 4'd2:  sigma_idx = 4'd7;  4'd3:  sigma_idx = 4'd14;
                    4'd4:  sigma_idx = 4'd12; 4'd5:  sigma_idx = 4'd1;  4'd6:  sigma_idx = 4'd3;  4'd7:  sigma_idx = 4'd9;
                    4'd8:  sigma_idx = 4'd5;  4'd9:  sigma_idx = 4'd0;  4'd10: sigma_idx = 4'd15; 4'd11: sigma_idx = 4'd4;
                    4'd12: sigma_idx = 4'd8;  4'd13: sigma_idx = 4'd6;  4'd14: sigma_idx = 4'd2;  4'd15: sigma_idx = 4'd10;
                endcase
            end
            4'd8: begin
                case (k)
                    4'd0:  sigma_idx = 4'd6;  4'd1:  sigma_idx = 4'd15; 4'd2:  sigma_idx = 4'd14; 4'd3:  sigma_idx = 4'd9;
                    4'd4:  sigma_idx = 4'd11; 4'd5:  sigma_idx = 4'd3;  4'd6:  sigma_idx = 4'd0;  4'd7:  sigma_idx = 4'd8;
                    4'd8:  sigma_idx = 4'd12; 4'd9:  sigma_idx = 4'd2;  4'd10: sigma_idx = 4'd13; 4'd11: sigma_idx = 4'd7;
                    4'd12: sigma_idx = 4'd1;  4'd13: sigma_idx = 4'd4;  4'd14: sigma_idx = 4'd10; 4'd15: sigma_idx = 4'd5;
                endcase
            end
            4'd9: begin
                case (k)
                    4'd0:  sigma_idx = 4'd10; 4'd1:  sigma_idx = 4'd2;  4'd2:  sigma_idx = 4'd8;  4'd3:  sigma_idx = 4'd4;
                    4'd4:  sigma_idx = 4'd7;  4'd5:  sigma_idx = 4'd6;  4'd6:  sigma_idx = 4'd1;  4'd7:  sigma_idx = 4'd5;
                    4'd8:  sigma_idx = 4'd15; 4'd9:  sigma_idx = 4'd11; 4'd10: sigma_idx = 4'd9;  4'd11: sigma_idx = 4'd14;
                    4'd12: sigma_idx = 4'd3;  4'd13: sigma_idx = 4'd12; 4'd14: sigma_idx = 4'd13; 4'd15: sigma_idx = 4'd0;
                endcase
            end
            default: sigma_idx = 4'd0;
        endcase
    endfunction

    // -------------------------------------------------------------------------
    // Blake2b G mixing function (combinational, single-cycle)
    // -------------------------------------------------------------------------
    function automatic logic [255:0] blake2b_g(
        input logic [63:0] a_in,
        input logic [63:0] b_in,
        input logic [63:0] c_in,
        input logic [63:0] d_in,
        input logic [63:0] x,
        input logic [63:0] y
    );
        logic [63:0] a1, b1, c1, d1;
        logic [63:0] a2, b2, c2, d2;
        logic [63:0] tmp;

        a1  = a_in + b_in + x;
        tmp = d_in ^ a1;
        d1  = {tmp[31:0], tmp[63:32]};              // ROR 32
        c1  = c_in + d1;
        tmp = b_in ^ c1;
        b1  = {tmp[23:0], tmp[63:24]};              // ROR 24

        a2  = a1 + b1 + y;
        tmp = d1 ^ a2;
        d2  = {tmp[15:0], tmp[63:16]};              // ROR 16
        c2  = c1 + d2;
        tmp = b1 ^ c2;
        b2  = {tmp[62:0], tmp[63]};                 // ROR 63

        blake2b_g = {d2, c2, b2, a2};
    endfunction

    // -------------------------------------------------------------------------
    // Internal registers
    // -------------------------------------------------------------------------
    logic [63:0] h_reg   [0:7];   // Chained output state
    logic [63:0] h_init  [0:7];   // Saved h at start of current compression
    logic [63:0] v_reg   [0:15];  // 16-word working vector
    logic [63:0] m_reg   [0:15];  // Latched message block
    logic [3:0]  round_cnt;
    logic        active;

    assign busy = active;

    genvar gi;
    generate
        for (gi = 0; gi < 8; gi++) begin : gen_h_out
            assign h_out[gi*64 +: 64] = h_reg[gi];
        end
    endgenerate

    // -------------------------------------------------------------------------
    // Combinational round logic: 4 column G + 4 diagonal G
    // -------------------------------------------------------------------------
    logic [63:0] vc [0:15];  // After column step
    logic [63:0] vd [0:15];  // After diagonal step

    always_comb begin
        logic [255:0] g0, g1, g2, g3;
        logic [255:0] g4, g5, g6, g7;

        // Column step
        g0 = blake2b_g(v_reg[0], v_reg[4], v_reg[8],  v_reg[12],
                       m_reg[sigma_idx(round_cnt, 4'd0)], m_reg[sigma_idx(round_cnt, 4'd1)]);
        g1 = blake2b_g(v_reg[1], v_reg[5], v_reg[9],  v_reg[13],
                       m_reg[sigma_idx(round_cnt, 4'd2)], m_reg[sigma_idx(round_cnt, 4'd3)]);
        g2 = blake2b_g(v_reg[2], v_reg[6], v_reg[10], v_reg[14],
                       m_reg[sigma_idx(round_cnt, 4'd4)], m_reg[sigma_idx(round_cnt, 4'd5)]);
        g3 = blake2b_g(v_reg[3], v_reg[7], v_reg[11], v_reg[15],
                       m_reg[sigma_idx(round_cnt, 4'd6)], m_reg[sigma_idx(round_cnt, 4'd7)]);

        {vc[12], vc[8],  vc[4], vc[0]} = g0;
        {vc[13], vc[9],  vc[5], vc[1]} = g1;
        {vc[14], vc[10], vc[6], vc[2]} = g2;
        {vc[15], vc[11], vc[7], vc[3]} = g3;

        // Diagonal step
        g4 = blake2b_g(vc[0], vc[5], vc[10], vc[15],
                       m_reg[sigma_idx(round_cnt, 4'd8)],  m_reg[sigma_idx(round_cnt, 4'd9)]);
        g5 = blake2b_g(vc[1], vc[6], vc[11], vc[12],
                       m_reg[sigma_idx(round_cnt, 4'd10)], m_reg[sigma_idx(round_cnt, 4'd11)]);
        g6 = blake2b_g(vc[2], vc[7], vc[8],  vc[13],
                       m_reg[sigma_idx(round_cnt, 4'd12)], m_reg[sigma_idx(round_cnt, 4'd13)]);
        g7 = blake2b_g(vc[3], vc[4], vc[9],  vc[14],
                       m_reg[sigma_idx(round_cnt, 4'd14)], m_reg[sigma_idx(round_cnt, 4'd15)]);

        {vd[15], vd[10], vd[5], vd[0]} = g4;
        {vd[12], vd[11], vd[6], vd[1]} = g5;
        {vd[13], vd[8],  vd[7], vd[2]} = g6;
        {vd[14], vd[9],  vd[4], vd[3]} = g7;
    end

    // -------------------------------------------------------------------------
    // Sequential FSM
    // -------------------------------------------------------------------------
    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            active    <= 1'b0;
            done      <= 1'b0;
            round_cnt <= 4'd0;
            for (int i = 0; i < 8; i++) begin
                h_reg[i]  <= 64'd0;
                h_init[i] <= 64'd0;
            end
            for (int i = 0; i < 16; i++) begin
                v_reg[i] <= 64'd0;
                m_reg[i] <= 64'd0;
            end
        end else begin
            done <= 1'b0;

            if (!active) begin
                if (start) begin
                    logic [63:0] h0_sel [0:7];

                    if (init_iv) begin
                        h0_sel[0] = IV0 ^ (64'h0000_0000_0101_0000 ^ {57'd0, digest_len});
                        h0_sel[1] = IV1;
                        h0_sel[2] = IV2;
                        h0_sel[3] = IV3;
                        h0_sel[4] = IV4;
                        h0_sel[5] = IV5;
                        h0_sel[6] = IV6;
                        h0_sel[7] = IV7;
                    end else if (use_prev_h) begin
                        for (int i = 0; i < 8; i++) begin
                            h0_sel[i] = h_reg[i];
                        end
                    end else begin
                        for (int i = 0; i < 8; i++) begin
                            h0_sel[i] = h_in[i*64 +: 64];
                        end
                    end

                    for (int i = 0; i < 8; i++) begin
                        h_init[i] <= h0_sel[i];
                        v_reg[i]  <= h0_sel[i];
                    end

                    v_reg[8]  <= IV0;
                    v_reg[9]  <= IV1;
                    v_reg[10] <= IV2;
                    v_reg[11] <= IV3;
                    v_reg[12] <= IV4 ^ t_len[63:0];
                    v_reg[13] <= IV5 ^ t_len[127:64];
                    v_reg[14] <= is_last ? ~IV6 : IV6;
                    v_reg[15] <= IV7;

                    for (int i = 0; i < 16; i++) begin
                        m_reg[i] <= m_block[i*64 +: 64];
                    end

                    round_cnt <= 4'd0;
                    active    <= 1'b1;
                end
            end else begin
                if (round_cnt == 4'd11) begin
                    for (int i = 0; i < 8; i++) begin
                        h_reg[i] <= h_init[i] ^ vd[i] ^ vd[i + 8];
                    end
                    active <= 1'b0;
                    done   <= 1'b1;
                end else begin
                    for (int i = 0; i < 16; i++) begin
                        v_reg[i] <= vd[i];
                    end
                    round_cnt <= round_cnt + 4'd1;
                end
            end
        end
    end

endmodule
