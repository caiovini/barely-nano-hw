// =============================================================================
// ed25519_fe25519.sv — FPGA-Optimized Mod-(2^255 - 19) Field Arithmetic Unit
// =============================================================================
// Implements canonical GF(2^255 - 19) arithmetic for Ed25519 verification:
//   - OP_ADD   (3'd0): (a + b) mod p          [1 cycle]
//   - OP_SUB   (3'd1): (a - b) mod p          [1 cycle]
//   - OP_MUL   (3'd2): (a * b) mod p          [17 cycles: 16x 64x64 MAC + x19 fold]
//   - OP_SQR   (3'd3): (a * a) mod p          [17 cycles]
//   - OP_NEG   (3'd4): (-a)    mod p          [1 cycle]
//   - OP_CANON (3'd5): a       mod p          [1 cycle]
//
// Uses a single narrow 64x64->128-bit multiplier (~16 DSP48E2 on UltraScale+)
// instead of a wide 256x256/320x320 array, enabling 16+ parallel verifier cores
// on a single mid-size FPGA.
// All outputs are strictly canonical in [0, 2^255 - 20].
// =============================================================================

module ed25519_fe25519 (
    input  logic         clk,
    input  logic         rst_n,

    input  logic         start,
    input  logic [2:0]   op,
    input  logic [255:0] a,
    input  logic [255:0] b,

    output logic         busy,
    output logic         done,
    output logic [255:0] res
);

    localparam logic [2:0] OP_ADD   = 3'd0;
    localparam logic [2:0] OP_SUB   = 3'd1;
    localparam logic [2:0] OP_MUL   = 3'd2;
    localparam logic [2:0] OP_SQR   = 3'd3;
    localparam logic [2:0] OP_NEG   = 3'd4;
    localparam logic [2:0] OP_CANON = 3'd5;

    localparam logic [255:0] P = 256'h7fff_ffff_ffff_ffff_ffff_ffff_ffff_ffff_ffff_ffff_ffff_ffff_ffff_ffff_ffff_ffed;

    // Multiplier sequential state
    logic         mul_active;
    logic [4:0]   mul_step;      // 0..15: 64x64 partial products (i=step[3:2], j=step[1:0]), 16: x19 fold
    logic [255:0] mul_a_reg;
    logic [255:0] mul_b_reg;
    logic [511:0] mul_acc;

    assign busy = mul_active;

    // -------------------------------------------------------------------------
    // Narrow 64x64 -> 128-bit Partial Product (infers ~16 DSP48E2)
    // -------------------------------------------------------------------------
    logic [63:0]  limb_a, limb_b;
    logic [127:0] prod_128;
    logic [2:0]   limb_shift;
    logic [511:0] shifted_prod;

    always_comb begin
        case (mul_step[3:2])
            2'd0: limb_a = mul_a_reg[63:0];
            2'd1: limb_a = mul_a_reg[127:64];
            2'd2: limb_a = mul_a_reg[191:128];
            2'd3: limb_a = mul_a_reg[255:192];
        endcase
        case (mul_step[1:0])
            2'd0: limb_b = mul_b_reg[63:0];
            2'd1: limb_b = mul_b_reg[127:64];
            2'd2: limb_b = mul_b_reg[191:128];
            2'd3: limb_b = mul_b_reg[255:192];
        endcase

        prod_128   = limb_a * limb_b;
        limb_shift = {1'b0, mul_step[3:2]} + {1'b0, mul_step[1:0]};

        case (limb_shift)
            3'd0: shifted_prod = {384'd0, prod_128};
            3'd1: shifted_prod = {320'd0, prod_128, 64'd0};
            3'd2: shifted_prod = {256'd0, prod_128, 128'd0};
            3'd3: shifted_prod = {192'd0, prod_128, 192'd0};
            3'd4: shifted_prod = {128'd0, prod_128, 256'd0};
            3'd5: shifted_prod = {64'd0,  prod_128, 320'd0};
            3'd6: shifted_prod = {prod_128, 384'd0};
            default: shifted_prod = 512'd0;
        endcase
    end

    // -------------------------------------------------------------------------
    // Combinational x19 fold & canonical reduction mod (2^255 - 19)
    // -------------------------------------------------------------------------
    function automatic logic [255:0] reduce_512_mod_p(input logic [511:0] prod);
        logic [254:0] lo1;
        logic [256:0] hi1;
        logic [264:0] s1;
        logic [254:0] lo2;
        logic [9:0]   hi2;
        logic [256:0] s2;
        logic [255:0] diff;

        lo1 = prod[254:0];
        hi1 = prod[511:255];
        // 19 * hi1 = (hi1 << 4) + (hi1 << 1) + hi1
        s1  = {10'd0, lo1}
            + {4'd0, hi1, 4'd0}
            + {7'd0, hi1, 1'd0}
            + {8'd0, hi1};

        lo2 = s1[254:0];
        hi2 = s1[264:255];
        s2  = {2'd0, lo2}
            + {243'd0, hi2, 4'd0}
            + {246'd0, hi2, 1'd0}
            + {247'd0, hi2};

        diff = s2[255:0] - P;
        if (s2 >= {1'b0, P}) begin
            reduce_512_mod_p = diff;
        end else begin
            reduce_512_mod_p = s2[255:0];
        end
    endfunction

    // -------------------------------------------------------------------------
    // Single-cycle add/sub/neg/canon combinational helpers
    // -------------------------------------------------------------------------
    function automatic logic [255:0] fe_add(input logic [255:0] x, input logic [255:0] y);
        logic [256:0] sum;
        logic [255:0] sub;
        sum = {1'b0, x} + {1'b0, y};
        sub = sum[255:0] - P;
        fe_add = (sum >= {1'b0, P}) ? sub : sum[255:0];
    endfunction

    function automatic logic [255:0] fe_sub(input logic [255:0] x, input logic [255:0] y);
        if (x >= y) begin
            fe_sub = x - y;
        end else begin
            fe_sub = x + P - y;
        end
    endfunction

    function automatic logic [255:0] fe_neg(input logic [255:0] x);
        fe_neg = (x == 256'd0) ? 256'd0 : (P - x);
    endfunction

    function automatic logic [255:0] fe_canon(input logic [254:0] x);
        logic [255:0] x255;
        x255 = {1'b0, x};
        fe_canon = (x255 >= P) ? (x255 - P) : x255;
    endfunction

    // -------------------------------------------------------------------------
    // Sequential FSM
    // -------------------------------------------------------------------------
    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            mul_active <= 1'b0;
            mul_step   <= 5'd0;
            mul_a_reg  <= 256'd0;
            mul_b_reg  <= 256'd0;
            mul_acc    <= 512'd0;
            done       <= 1'b0;
            res        <= 256'd0;
        end else begin
            done <= 1'b0;

            if (!mul_active) begin
                if (start) begin
                    case (op)
                        OP_ADD: begin
                            res  <= fe_add(a, b);
                            done <= 1'b1;
                        end
                        OP_SUB: begin
                            res  <= fe_sub(a, b);
                            done <= 1'b1;
                        end
                        OP_NEG: begin
                            res  <= fe_neg(a);
                            done <= 1'b1;
                        end
                        OP_CANON: begin
                            res  <= fe_canon(a[254:0]);
                            done <= 1'b1;
                        end
                        OP_MUL: begin
                            mul_a_reg  <= a;
                            mul_b_reg  <= b;
                            mul_acc    <= 512'd0;
                            mul_step   <= 5'd0;
                            mul_active <= 1'b1;
                        end
                        OP_SQR: begin
                            mul_a_reg  <= a;
                            mul_b_reg  <= a;
                            mul_acc    <= 512'd0;
                            mul_step   <= 5'd0;
                            mul_active <= 1'b1;
                        end
                        default: begin
                            res  <= 256'd0;
                            done <= 1'b1;
                        end
                    endcase
                end
            end else begin
                if (mul_step < 5'd16) begin
                    mul_acc  <= mul_acc + shifted_prod;
                    mul_step <= mul_step + 5'd1;
                end else begin
                    res        <= reduce_512_mod_p(mul_acc);
                    mul_active <= 1'b0;
                    done       <= 1'b1;
                end
            end
        end
    end

endmodule
