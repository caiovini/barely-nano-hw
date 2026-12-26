// =============================================================================
// ed25519_verify.sv — RSNano-Compatible Ed25519 (Blake2b-512) Signature Verifier
// =============================================================================
// Implements exact Nano / RSNano / `barely-nano` Ed25519 verification:
//   1. Malleability check: sig_s[255:253] == 3'b000 (`s[31] & 0xE0 == 0`)
//   2. k = Blake2b-512(sig_r || pub_key || msg_hash) mod L
//   3. Decompress pub_key -> A, negate to -A = (-Ax, Ay, 1, -Ax*Ay)
//   4. Shamir's double-scalar mul: R' = s*B + k*(-A) in extended coordinates
//   5. Compress R' -> (y', x'[0]) and check R'_enc == sig_r
//
// Zero software comb tables (eliminates 48.5 MiB HeapCombArena).
// =============================================================================

module ed25519_verify (
    input  logic         clk,
    input  logic         rst_n,

    input  logic         start,
    input  logic [255:0] pub_key,    // 32-byte compressed Ed25519 public key A
    input  logic [255:0] sig_r,      // 32-byte signature R (bytes 0..31)
    input  logic [255:0] sig_s,      // 32-byte signature S (bytes 32..63)
    input  logic [255:0] msg_hash,   // 32-byte Nano block/vote hash

    output logic         busy,
    output logic         done,
    output logic         sig_valid
);

    // -------------------------------------------------------------------------
    // Curve25519 & Ed25519 Constants
    // -------------------------------------------------------------------------
    localparam logic [255:0] L       = 256'h1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed;
    localparam logic [255:0] D       = 256'h52036cee2b6ffe738cc740797779e89800700a4d4141d8ab75eb4dca135978a3;
    localparam logic [255:0] D2      = 256'h2406d9dc56dffce7198e80f2eef3d13000e0149a8283b156ebd69b9426b2f159;
    localparam logic [255:0] SQRT_M1 = 256'h2b8324804fc1df0b2b4d00993dfbd7a72f431806ad2fe478c4ee1b274a0ea0b0;
    localparam logic [255:0] BX      = 256'h216936d3cd6e53fec0a4e231fdd6dc5c692cc7609525a7b2c9562d608f25d51a;
    localparam logic [255:0] BY      = 256'h6666666666666666666666666666666666666666666666666666666666666658;
    localparam logic [255:0] BT      = 256'h67875f0fd78b766566ea4e8e64abe37d20f09f80775152f56dde8ab3a5b7dda3;
    localparam logic [255:0] P_M2    = 256'h7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeb;
    localparam logic [255:0] P_M5_D8 = 256'h0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffd;

    localparam logic [2:0] OP_ADD   = 3'd0;
    localparam logic [2:0] OP_SUB   = 3'd1;
    localparam logic [2:0] OP_MUL   = 3'd2;
    localparam logic [2:0] OP_SQR   = 3'd3;
    localparam logic [2:0] OP_NEG   = 3'd4;
    localparam logic [2:0] OP_CANON = 3'd5;

    // -------------------------------------------------------------------------
    // Submodule 1: Blake2b-512 Core for H(R || A || M)
    // -------------------------------------------------------------------------
    logic          b2b_start;
    logic          b2b_busy;
    logic          b2b_done;
    logic [511:0]  b2b_h_out;
    logic [1023:0] b2b_m_block;

    logic [255:0]  pk_q, r_q, s_q, msg_q;

    assign b2b_m_block = {256'd0, msg_q, pk_q, r_q};

    blake2b_core u_blake2b (
        .clk        (clk),
        .rst_n      (rst_n),
        .start      (b2b_start),
        .init_iv    (1'b1),
        .use_prev_h (1'b0),
        .digest_len (7'd64),
        .is_last    (1'b1),
        .t_len      (128'd96),
        .h_in       (512'd0),
        .m_block    (b2b_m_block),
        .busy       (b2b_busy),
        .done       (b2b_done),
        .h_out      (b2b_h_out)
    );

    // -------------------------------------------------------------------------
    // Submodule 2: Mod-(2^255 - 19) Field ALU
    // -------------------------------------------------------------------------
    logic         fe_start;
    logic [2:0]   fe_op;
    logic [255:0] fe_a;
    logic [255:0] fe_b;
    logic         fe_busy;
    logic         fe_done;
    logic [255:0] fe_res;

    ed25519_fe25519 u_fe (
        .clk   (clk),
        .rst_n (rst_n),
        .start (fe_start),
        .op    (fe_op),
        .a     (fe_a),
        .b     (fe_b),
        .busy  (fe_busy),
        .done  (fe_done),
        .res   (fe_res)
    );

    // -------------------------------------------------------------------------
    // Main FSM & Shared Subroutines (MODEXP + PT_ADD)
    // -------------------------------------------------------------------------
    typedef enum logic [5:0] {
        ST_IDLE,
        // Phase 1: Hash & Scalar Reduce mod L
        ST_HASH_WAIT,
        ST_SC_RED,
        // Phase 2: Decompress Public Key A -> -A
        ST_DEC_Y_CANON,
        ST_DEC_Y2,
        ST_DEC_U,
        ST_DEC_DY2,
        ST_DEC_V,
        ST_DEC_V2,
        ST_DEC_V3,
        ST_DEC_V6,
        ST_DEC_V7,
        ST_DEC_UV3,
        ST_DEC_UV7,
        ST_DEC_EXP_CALL,
        ST_DEC_X_CAND,
        ST_DEC_X2,
        ST_DEC_VX2,
        ST_DEC_NEG_U,
        ST_DEC_CHECK,
        ST_DEC_MUL_SQRT,
        ST_DEC_SIGN_CHK,
        ST_DEC_NEG_X,
        ST_DEC_NEG_A_X,
        ST_DEC_NEG_A_T,
        // Phase 3: Precompute P11 = B + (-A)
        ST_PRECOMP_P11,
        // Phase 4: Shamir's Double-Scalar Multiplication Loop (254..0)
        ST_MUL_DBL,
        ST_MUL_ADD,
        // Phase 5: Compress R' = (Qx/Qz, Qy/Qz) and Compare
        ST_INV_Z_CALL,
        ST_COMP_Y,
        ST_COMP_X,
        ST_COMPARE,
        // Shared Subroutine: Modular Exponentiation (base^exp mod p)
        ST_EXP_SQR,
        ST_EXP_MUL,
        // Shared Subroutine: Complete Extended Edwards Point Addition
        // Computes P_out = P1 + P2 (handles doubling and identity seamlessly)
        ST_ADD_S0,  // t0 = Y1 - X1
        ST_ADD_S1,  // t1 = Y2 - X2
        ST_ADD_S2,  // A  = t0 * t1
        ST_ADD_S3,  // t0 = Y1 + X1
        ST_ADD_S4,  // t1 = Y2 + X2
        ST_ADD_S5,  // B  = t0 * t1
        ST_ADD_S6,  // t0 = T1 * T2
        ST_ADD_S7,  // C  = D2 * t0
        ST_ADD_S8,  // t0 = Z1 * Z2
        ST_ADD_S9,  // D  = t0 + t0
        ST_ADD_S10, // E  = B - A
        ST_ADD_S11, // F  = D - C
        ST_ADD_S12, // G  = D + C
        ST_ADD_S13, // H  = B + A
        ST_ADD_S14, // X3 = E * F
        ST_ADD_S15, // Y3 = G * H
        ST_ADD_S16, // T3 = E * H
        ST_ADD_S17  // Z3 = F * G
    } state_t;

    state_t state, ret_state;
    logic   fe_issued;

    // Scalar reduction shift-and-subtract registers (512-bit mod 253-bit L)
    logic [511:0] sc_num;
    logic [255:0] sc_rem;
    logic [9:0]   sc_cnt;
    logic [255:0] k_scalar;

    // Decompression working registers
    logic [255:0] ay, y2, u_val, neg_u_val, v_val, v3_val, uv3_val, x_cand, vx2_val;
    logic         a_x_sign;

    // Modular exponentiation subroutine registers
    logic [255:0] exp_base;
    logic [255:0] exp_val;
    logic [255:0] exp_acc;
    logic [8:0]   exp_bit;

    // Extended Edwards points: (X, Y, Z, T)
    // -A (negated pubkey), P11 = B + (-A), Q (accumulator)
    logic [255:0] na_x, na_y, na_z, na_t;
    logic [255:0] p11_x, p11_y, p11_z, p11_t;
    logic [255:0] q_x, q_y, q_z, q_t;

    // Point-add subroutine operands & temporaries
    logic [255:0] p1_x, p1_y, p1_z, p1_t;
    logic [255:0] p2_x, p2_y, p2_z, p2_t;
    logic [255:0] p3_x, p3_y, p3_t;
    logic [255:0] t0, t1, a_tmp, b_tmp, c_tmp, d_tmp, e_tmp, f_tmp, g_tmp, h_tmp;
    logic         add_dst_p11; // 1 = store P3 to P11, 0 = store P3 to Q

    // Shamir loop counter (254 down to 0)
    logic [7:0]   loop_bit;

    // Final compressed coordinates
    logic [255:0] z_inv;
    logic [254:0] out_y;
    logic         out_x_lsb;

    assign busy = (state != ST_IDLE);

    // Unused busy signals from submodules (tracked via FSM)
    /* verilator lint_off UNUSEDSIGNAL */
    logic unused_busy;
    assign unused_busy = b2b_busy ^ fe_busy;
    /* verilator lint_on UNUSEDSIGNAL */

    // Helper task to issue a single FE op and wait for fe_done
    task automatic run_fe(
        input logic [2:0]   op_i,
        input logic [255:0] a_i,
        input logic [255:0] b_i
    );
        fe_start  <= 1'b1;
        fe_op     <= op_i;
        fe_a      <= a_i;
        fe_b      <= b_i;
        fe_issued <= 1'b1;
    endtask

    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            state       <= ST_IDLE;
            ret_state   <= ST_IDLE;
            done        <= 1'b0;
            sig_valid   <= 1'b0;
            b2b_start   <= 1'b0;
            fe_start    <= 1'b0;
            fe_op       <= 3'd0;
            fe_a        <= 256'd0;
            fe_b        <= 256'd0;
            fe_issued   <= 1'b0;
            pk_q        <= 256'd0;
            r_q         <= 256'd0;
            s_q         <= 256'd0;
            msg_q       <= 256'd0;
            sc_num      <= 512'd0;
            sc_rem      <= 256'd0;
            sc_cnt      <= 10'd0;
            k_scalar    <= 256'd0;
            ay          <= 256'd0;
            y2          <= 256'd0;
            u_val       <= 256'd0;
            neg_u_val   <= 256'd0;
            v_val       <= 256'd0;
            v3_val      <= 256'd0;
            uv3_val     <= 256'd0;
            x_cand      <= 256'd0;
            vx2_val     <= 256'd0;
            a_x_sign    <= 1'b0;
            exp_base    <= 256'd0;
            exp_val     <= 256'd0;
            exp_acc     <= 256'd0;
            exp_bit     <= 9'd0;
            na_x        <= 256'd0; na_y <= 256'd0; na_z <= 256'd0; na_t <= 256'd0;
            p11_x       <= 256'd0; p11_y <= 256'd0; p11_z <= 256'd0; p11_t <= 256'd0;
            q_x         <= 256'd0; q_y <= 256'd0; q_z <= 256'd0; q_t <= 256'd0;
            p1_x        <= 256'd0; p1_y <= 256'd0; p1_z <= 256'd0; p1_t <= 256'd0;
            p2_x        <= 256'd0; p2_y <= 256'd0; p2_z <= 256'd0; p2_t <= 256'd0;
            p3_x        <= 256'd0; p3_y <= 256'd0; p3_t <= 256'd0;
            t0          <= 256'd0; t1 <= 256'd0;
            a_tmp       <= 256'd0; b_tmp <= 256'd0; c_tmp <= 256'd0; d_tmp <= 256'd0;
            e_tmp       <= 256'd0; f_tmp <= 256'd0; g_tmp <= 256'd0; h_tmp <= 256'd0;
            add_dst_p11 <= 1'b0;
            loop_bit    <= 8'd0;
            z_inv       <= 256'd0;
            out_y       <= 255'd0;
            out_x_lsb   <= 1'b0;
        end else begin
            done      <= 1'b0;
            b2b_start <= 1'b0;
            fe_start  <= 1'b0;

            case (state)
                // -------------------------------------------------------------
                ST_IDLE: begin
                    fe_issued <= 1'b0;
                    if (start) begin
                        // RSNano malleability rule: s[31] & 0xE0 == 0
                        if (sig_s[255:253] != 3'b000) begin
                            sig_valid <= 1'b0;
                            done      <= 1'b1;
                        end else begin
                            pk_q      <= pub_key;
                            r_q       <= sig_r;
                            s_q       <= sig_s;
                            msg_q     <= msg_hash;
                            a_x_sign  <= pub_key[255];
                            b2b_start <= 1'b1;
                            state     <= ST_HASH_WAIT;
                        end
                    end
                end

                // -------------------------------------------------------------
                // Phase 1: Blake2b-512(R || A || M) and reduce mod L
                // -------------------------------------------------------------
                ST_HASH_WAIT: begin
                    if (b2b_done) begin
                        sc_num <= b2b_h_out;
                        sc_rem <= 256'd0;
                        sc_cnt <= 10'd512;
                        state  <= ST_SC_RED;
                    end
                end

                ST_SC_RED: begin
                    if (sc_cnt == 10'd0) begin
                        k_scalar <= sc_rem;
                        state    <= ST_DEC_Y_CANON;
                    end else begin
                        logic [256:0] next_rem;
                        logic [255:0] sub_rem;
                        next_rem = {sc_rem, sc_num[511]};
                        sub_rem  = next_rem[255:0] - L;
                        if (next_rem >= {1'b0, L}) begin
                            sc_rem <= sub_rem;
                        end else begin
                            sc_rem <= next_rem[255:0];
                        end
                        sc_num <= {sc_num[510:0], 1'b0};
                        sc_cnt <= sc_cnt - 10'd1;
                    end
                end

                // -------------------------------------------------------------
                // Phase 2: Decompress Public Key A -> -A
                // -------------------------------------------------------------
                ST_DEC_Y_CANON: begin
                    if (!fe_issued) run_fe(OP_CANON, pk_q, 256'd0);
                    else if (fe_done) begin
                        ay        <= fe_res;
                        fe_issued <= 1'b0;
                        state     <= ST_DEC_Y2;
                    end
                end

                ST_DEC_Y2: begin
                    if (!fe_issued) run_fe(OP_SQR, ay, 256'd0);
                    else if (fe_done) begin
                        y2        <= fe_res;
                        fe_issued <= 1'b0;
                        state     <= ST_DEC_U;
                    end
                end

                ST_DEC_U: begin
                    if (!fe_issued) run_fe(OP_SUB, y2, 256'd1);
                    else if (fe_done) begin
                        u_val     <= fe_res;
                        fe_issued <= 1'b0;
                        state     <= ST_DEC_DY2;
                    end
                end

                ST_DEC_DY2: begin
                    if (!fe_issued) run_fe(OP_MUL, D, y2);
                    else if (fe_done) begin
                        v_val     <= fe_res; // temp d*y^2
                        fe_issued <= 1'b0;
                        state     <= ST_DEC_V;
                    end
                end

                ST_DEC_V: begin
                    if (!fe_issued) run_fe(OP_ADD, v_val, 256'd1);
                    else if (fe_done) begin
                        v_val     <= fe_res; // v = d*y^2 + 1
                        fe_issued <= 1'b0;
                        state     <= ST_DEC_V2;
                    end
                end

                ST_DEC_V2: begin
                    if (!fe_issued) run_fe(OP_SQR, v_val, 256'd0);
                    else if (fe_done) begin
                        v3_val    <= fe_res; // temp v^2
                        fe_issued <= 1'b0;
                        state     <= ST_DEC_V3;
                    end
                end

                ST_DEC_V3: begin
                    if (!fe_issued) run_fe(OP_MUL, v3_val, v_val);
                    else if (fe_done) begin
                        v3_val    <= fe_res; // v^3
                        fe_issued <= 1'b0;
                        state     <= ST_DEC_V6;
                    end
                end

                ST_DEC_V6: begin
                    if (!fe_issued) run_fe(OP_SQR, v3_val, 256'd0);
                    else if (fe_done) begin
                        t0        <= fe_res; // v^6
                        fe_issued <= 1'b0;
                        state     <= ST_DEC_V7;
                    end
                end

                ST_DEC_V7: begin
                    if (!fe_issued) run_fe(OP_MUL, t0, v_val);
                    else if (fe_done) begin
                        t0        <= fe_res; // v^7
                        fe_issued <= 1'b0;
                        state     <= ST_DEC_UV3;
                    end
                end

                ST_DEC_UV3: begin
                    if (!fe_issued) run_fe(OP_MUL, u_val, v3_val);
                    else if (fe_done) begin
                        uv3_val   <= fe_res; // u*v^3
                        fe_issued <= 1'b0;
                        state     <= ST_DEC_UV7;
                    end
                end

                ST_DEC_UV7: begin
                    if (!fe_issued) run_fe(OP_MUL, u_val, t0);
                    else if (fe_done) begin
                        exp_base  <= fe_res; // u*v^7
                        exp_val   <= P_M5_D8;
                        exp_acc   <= 256'd1;
                        exp_bit   <= 9'd252; // MSB of (p-5)/8 is bit 251
                        ret_state <= ST_DEC_X_CAND;
                        fe_issued <= 1'b0;
                        state     <= ST_DEC_EXP_CALL;
                    end
                end

                ST_DEC_EXP_CALL: begin
                    state <= ST_EXP_SQR;
                end

                ST_DEC_X_CAND: begin
                    if (!fe_issued) run_fe(OP_MUL, uv3_val, exp_acc);
                    else if (fe_done) begin
                        x_cand    <= fe_res;
                        fe_issued <= 1'b0;
                        state     <= ST_DEC_X2;
                    end
                end

                ST_DEC_X2: begin
                    if (!fe_issued) run_fe(OP_SQR, x_cand, 256'd0);
                    else if (fe_done) begin
                        vx2_val   <= fe_res; // x^2
                        fe_issued <= 1'b0;
                        state     <= ST_DEC_VX2;
                    end
                end

                ST_DEC_VX2: begin
                    if (!fe_issued) run_fe(OP_MUL, v_val, vx2_val);
                    else if (fe_done) begin
                        vx2_val   <= fe_res; // v * x^2
                        fe_issued <= 1'b0;
                        state     <= ST_DEC_NEG_U;
                    end
                end

                ST_DEC_NEG_U: begin
                    if (!fe_issued) run_fe(OP_NEG, u_val, 256'd0);
                    else if (fe_done) begin
                        neg_u_val <= fe_res;
                        fe_issued <= 1'b0;
                        state     <= ST_DEC_CHECK;
                    end
                end

                ST_DEC_CHECK: begin
                    if (vx2_val == u_val) begin
                        state <= ST_DEC_SIGN_CHK;
                    end else if (vx2_val == neg_u_val) begin
                        state <= ST_DEC_MUL_SQRT;
                    end else begin
                        // Invalid public key (not on curve)
                        sig_valid <= 1'b0;
                        done      <= 1'b1;
                        state     <= ST_IDLE;
                    end
                end

                ST_DEC_MUL_SQRT: begin
                    if (!fe_issued) run_fe(OP_MUL, x_cand, SQRT_M1);
                    else if (fe_done) begin
                        x_cand    <= fe_res;
                        fe_issued <= 1'b0;
                        state     <= ST_DEC_SIGN_CHK;
                    end
                end

                ST_DEC_SIGN_CHK: begin
                    if (x_cand[0] != a_x_sign) begin
                        state <= ST_DEC_NEG_X;
                    end else begin
                        state <= ST_DEC_NEG_A_X;
                    end
                end

                ST_DEC_NEG_X: begin
                    if (!fe_issued) run_fe(OP_NEG, x_cand, 256'd0);
                    else if (fe_done) begin
                        x_cand    <= fe_res;
                        fe_issued <= 1'b0;
                        state     <= ST_DEC_NEG_A_X;
                    end
                end

                // Negate A -> -A = (-Ax, Ay, 1, -Ax*Ay)
                ST_DEC_NEG_A_X: begin
                    if (!fe_issued) run_fe(OP_NEG, x_cand, 256'd0);
                    else if (fe_done) begin
                        na_x      <= fe_res;
                        na_y      <= ay;
                        na_z      <= 256'd1;
                        fe_issued <= 1'b0;
                        state     <= ST_DEC_NEG_A_T;
                    end
                end

                ST_DEC_NEG_A_T: begin
                    if (!fe_issued) run_fe(OP_MUL, na_x, na_y);
                    else if (fe_done) begin
                        na_t        <= fe_res;
                        fe_issued   <= 1'b0;
                        // Precompute P11 = B + (-A)
                        p1_x        <= BX;   p1_y <= BY;   p1_z <= 256'd1; p1_t <= BT;
                        p2_x        <= na_x; p2_y <= na_y; p2_z <= na_z;   p2_t <= fe_res;
                        add_dst_p11 <= 1'b1;
                        ret_state   <= ST_PRECOMP_P11;
                        state       <= ST_ADD_S0;
                    end
                end

                // -------------------------------------------------------------
                // Phase 3 -> 4: Initialize Q = Identity and run Shamir's loop
                // -------------------------------------------------------------
                ST_PRECOMP_P11: begin
                    q_x         <= 256'd0;
                    q_y         <= 256'd1;
                    q_z         <= 256'd1;
                    q_t         <= 256'd0;
                    add_dst_p11 <= 1'b0;
                    loop_bit    <= 8'd254;
                    state       <= ST_MUL_DBL;
                end

                ST_MUL_DBL: begin
                    // Q = Q + Q (complete unified addition handles identity & doubling)
                    p1_x      <= q_x; p1_y <= q_y; p1_z <= q_z; p1_t <= q_t;
                    p2_x      <= q_x; p2_y <= q_y; p2_z <= q_z; p2_t <= q_t;
                    ret_state <= ST_MUL_ADD;
                    state     <= ST_ADD_S0;
                end

                ST_MUL_ADD: begin
                    logic [1:0] bits;
                    bits = {k_scalar[loop_bit], s_q[loop_bit]};
                    if (bits != 2'b00) begin
                        p1_x <= q_x; p1_y <= q_y; p1_z <= q_z; p1_t <= q_t;
                        case (bits)
                            2'b01: begin // + B
                                p2_x <= BX;    p2_y <= BY;    p2_z <= 256'd1; p2_t <= BT;
                            end
                            2'b10: begin // + (-A)
                                p2_x <= na_x;  p2_y <= na_y;  p2_z <= na_z;   p2_t <= na_t;
                            end
                            default: begin // 2'b11: + (B - A)
                                p2_x <= p11_x; p2_y <= p11_y; p2_z <= p11_z;  p2_t <= p11_t;
                            end
                        endcase
                        if (loop_bit == 8'd0) begin
                            ret_state <= ST_INV_Z_CALL;
                        end else begin
                            loop_bit  <= loop_bit - 8'd1;
                            ret_state <= ST_MUL_DBL;
                        end
                        state <= ST_ADD_S0;
                    end else begin
                        if (loop_bit == 8'd0) begin
                            state <= ST_INV_Z_CALL;
                        end else begin
                            loop_bit <= loop_bit - 8'd1;
                            state    <= ST_MUL_DBL;
                        end
                    end
                end

                // -------------------------------------------------------------
                // Phase 5: Invert Z (Z^(p-2) mod p), compress R', compare sig_r
                // -------------------------------------------------------------
                ST_INV_Z_CALL: begin
                    exp_base  <= q_z;
                    exp_val   <= P_M2;
                    exp_acc   <= 256'd1;
                    exp_bit   <= 9'd255; // MSB of p-2 is bit 254
                    ret_state <= ST_COMP_Y;
                    state     <= ST_EXP_SQR;
                end

                ST_COMP_Y: begin
                    if (!fe_issued) begin
                        z_inv <= exp_acc;
                        run_fe(OP_MUL, q_y, exp_acc);
                    end else if (fe_done) begin
                        out_y     <= fe_res[254:0];
                        fe_issued <= 1'b0;
                        state     <= ST_COMP_X;
                    end
                end

                ST_COMP_X: begin
                    if (!fe_issued) run_fe(OP_MUL, q_x, z_inv);
                    else if (fe_done) begin
                        out_x_lsb <= fe_res[0];
                        fe_issued <= 1'b0;
                        state     <= ST_COMPARE;
                    end
                end

                ST_COMPARE: begin
                    logic [255:0] encoded_r;
                    encoded_r = {out_x_lsb, out_y};
                    sig_valid <= (encoded_r == r_q);
                    done      <= 1'b1;
                    state     <= ST_IDLE;
                end

                // -------------------------------------------------------------
                // Shared Subroutine: Binary Modular Exponentiation (Square & Mul)
                // Computes exp_acc = exp_base ^ exp_val mod p
                // -------------------------------------------------------------
                ST_EXP_SQR: begin
                    if (exp_bit == 9'd0) begin
                        state <= ret_state;
                    end else begin
                        if (!fe_issued) run_fe(OP_SQR, exp_acc, 256'd0);
                        else if (fe_done) begin
                            logic [7:0] bit_idx;
                            bit_idx   = exp_bit[7:0] - 8'd1;
                            exp_acc   <= fe_res;
                            fe_issued <= 1'b0;
                            if (exp_val[bit_idx]) begin
                                state <= ST_EXP_MUL;
                            end else begin
                                exp_bit <= exp_bit - 9'd1;
                                state   <= ST_EXP_SQR;
                            end
                        end
                    end
                end

                ST_EXP_MUL: begin
                    if (!fe_issued) run_fe(OP_MUL, exp_acc, exp_base);
                    else if (fe_done) begin
                        exp_acc   <= fe_res;
                        fe_issued <= 1'b0;
                        exp_bit   <= exp_bit - 9'd1;
                        state     <= ST_EXP_SQR;
                    end
                end

                // -------------------------------------------------------------
                // Shared Subroutine: Complete Extended Edwards Addition (a = -1)
                // -------------------------------------------------------------
                ST_ADD_S0: begin
                    if (!fe_issued) run_fe(OP_SUB, p1_y, p1_x);
                    else if (fe_done) begin t0 <= fe_res; fe_issued <= 1'b0; state <= ST_ADD_S1; end
                end
                ST_ADD_S1: begin
                    if (!fe_issued) run_fe(OP_SUB, p2_y, p2_x);
                    else if (fe_done) begin t1 <= fe_res; fe_issued <= 1'b0; state <= ST_ADD_S2; end
                end
                ST_ADD_S2: begin
                    if (!fe_issued) run_fe(OP_MUL, t0, t1);
                    else if (fe_done) begin a_tmp <= fe_res; fe_issued <= 1'b0; state <= ST_ADD_S3; end
                end
                ST_ADD_S3: begin
                    if (!fe_issued) run_fe(OP_ADD, p1_y, p1_x);
                    else if (fe_done) begin t0 <= fe_res; fe_issued <= 1'b0; state <= ST_ADD_S4; end
                end
                ST_ADD_S4: begin
                    if (!fe_issued) run_fe(OP_ADD, p2_y, p2_x);
                    else if (fe_done) begin t1 <= fe_res; fe_issued <= 1'b0; state <= ST_ADD_S5; end
                end
                ST_ADD_S5: begin
                    if (!fe_issued) run_fe(OP_MUL, t0, t1);
                    else if (fe_done) begin b_tmp <= fe_res; fe_issued <= 1'b0; state <= ST_ADD_S6; end
                end
                ST_ADD_S6: begin
                    if (!fe_issued) run_fe(OP_MUL, p1_t, p2_t);
                    else if (fe_done) begin t0 <= fe_res; fe_issued <= 1'b0; state <= ST_ADD_S7; end
                end
                ST_ADD_S7: begin
                    if (!fe_issued) run_fe(OP_MUL, D2, t0);
                    else if (fe_done) begin c_tmp <= fe_res; fe_issued <= 1'b0; state <= ST_ADD_S8; end
                end
                ST_ADD_S8: begin
                    if (!fe_issued) run_fe(OP_MUL, p1_z, p2_z);
                    else if (fe_done) begin t0 <= fe_res; fe_issued <= 1'b0; state <= ST_ADD_S9; end
                end
                ST_ADD_S9: begin
                    if (!fe_issued) run_fe(OP_ADD, t0, t0);
                    else if (fe_done) begin d_tmp <= fe_res; fe_issued <= 1'b0; state <= ST_ADD_S10; end
                end
                ST_ADD_S10: begin
                    if (!fe_issued) run_fe(OP_SUB, b_tmp, a_tmp);
                    else if (fe_done) begin e_tmp <= fe_res; fe_issued <= 1'b0; state <= ST_ADD_S11; end
                end
                ST_ADD_S11: begin
                    if (!fe_issued) run_fe(OP_SUB, d_tmp, c_tmp);
                    else if (fe_done) begin f_tmp <= fe_res; fe_issued <= 1'b0; state <= ST_ADD_S12; end
                end
                ST_ADD_S12: begin
                    if (!fe_issued) run_fe(OP_ADD, d_tmp, c_tmp);
                    else if (fe_done) begin g_tmp <= fe_res; fe_issued <= 1'b0; state <= ST_ADD_S13; end
                end
                ST_ADD_S13: begin
                    if (!fe_issued) run_fe(OP_ADD, b_tmp, a_tmp);
                    else if (fe_done) begin h_tmp <= fe_res; fe_issued <= 1'b0; state <= ST_ADD_S14; end
                end
                ST_ADD_S14: begin
                    if (!fe_issued) run_fe(OP_MUL, e_tmp, f_tmp);
                    else if (fe_done) begin p3_x <= fe_res; fe_issued <= 1'b0; state <= ST_ADD_S15; end
                end
                ST_ADD_S15: begin
                    if (!fe_issued) run_fe(OP_MUL, g_tmp, h_tmp);
                    else if (fe_done) begin p3_y <= fe_res; fe_issued <= 1'b0; state <= ST_ADD_S16; end
                end
                ST_ADD_S16: begin
                    if (!fe_issued) run_fe(OP_MUL, e_tmp, h_tmp);
                    else if (fe_done) begin p3_t <= fe_res; fe_issued <= 1'b0; state <= ST_ADD_S17; end
                end
                ST_ADD_S17: begin
                    if (!fe_issued) run_fe(OP_MUL, f_tmp, g_tmp);
                    else if (fe_done) begin
                        fe_issued <= 1'b0;
                        if (add_dst_p11) begin
                            p11_x <= p3_x; p11_y <= p3_y; p11_z <= fe_res; p11_t <= p3_t;
                        end else begin
                            q_x   <= p3_x; q_y   <= p3_y; q_z   <= fe_res; q_t   <= p3_t;
                        end
                        state <= ret_state;
                    end
                end

                default: state <= ST_IDLE;
            endcase
        end
    end

endmodule
