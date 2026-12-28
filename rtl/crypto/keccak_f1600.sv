// =============================================================================
// keccak_f1600.sv — 1-Round/Cycle Keccak-f[1600] Permutation Core (FIPS 202)
// =============================================================================
// Serves Post-Quantum FN-DSA (Falcon-512) SHAKE256 hash-to-point:
//   salt (40B) || msg -> c in Z_12289[x] / (x^512 + 1)
//
// Latency: 24 clock cycles per Keccak-f[1600] permutation.
// State layout: state[1599:0], lane (x, y) is lane_idx = x + 5*y,
//               bits [lane_idx*64 +: 64], little-endian byte order.
// =============================================================================

module keccak_f1600 (
    input  logic          clk,
    input  logic          rst_n,

    input  logic          start,      // 1-cycle pulse when !busy
    input  logic          scrub,      // 1-cycle zeroize pulse (clears a_reg to 0)
    input  logic [1599:0] state_in,   // 25 x 64-bit lanes

    output logic          busy,
    output logic          done,       // 1-cycle pulse when state_out is valid
    output logic [1599:0] state_out
);

    // -------------------------------------------------------------------------
    // FIPS 202 Round Constants (RC[0..23])
    // -------------------------------------------------------------------------
    function automatic logic [63:0] get_rc(input logic [4:0] r);
        case (r)
            5'd0:  get_rc = 64'h0000000000000001; 5'd1:  get_rc = 64'h0000000000008082;
            5'd2:  get_rc = 64'h800000000000808a; 5'd3:  get_rc = 64'h8000000080008000;
            5'd4:  get_rc = 64'h000000000000808b; 5'd5:  get_rc = 64'h0000000080000001;
            5'd6:  get_rc = 64'h8000000080008081; 5'd7:  get_rc = 64'h8000000000008009;
            5'd8:  get_rc = 64'h000000000000008a; 5'd9:  get_rc = 64'h0000000000000088;
            5'd10: get_rc = 64'h0000000080008009; 5'd11: get_rc = 64'h000000008000000a;
            5'd12: get_rc = 64'h000000008000808b; 5'd13: get_rc = 64'h800000000000008b;
            5'd14: get_rc = 64'h8000000000008089; 5'd15: get_rc = 64'h8000000000008003;
            5'd16: get_rc = 64'h8000000000008002; 5'd17: get_rc = 64'h8000000000000080;
            5'd18: get_rc = 64'h000000000000800a; 5'd19: get_rc = 64'h800000008000000a;
            5'd20: get_rc = 64'h8000000080008081; 5'd21: get_rc = 64'h8000000000008080;
            5'd22: get_rc = 64'h0000000080000001; 5'd23: get_rc = 64'h8000000080008008;
            default: get_rc = 64'd0;
        endcase
    endfunction

    // Standard FIPS 202 rho rotation offsets indexed by (x, y)
    function automatic int unsigned get_rho(input int x, input int y);
        case (x)
            0: case (y) 0: get_rho =  0; 1: get_rho = 36; 2: get_rho =  3; 3: get_rho = 41; default: get_rho = 18; endcase
            1: case (y) 0: get_rho =  1; 1: get_rho = 44; 2: get_rho = 10; 3: get_rho = 45; default: get_rho =  2; endcase
            2: case (y) 0: get_rho = 62; 1: get_rho =  6; 2: get_rho = 43; 3: get_rho = 15; default: get_rho = 61; endcase
            3: case (y) 0: get_rho = 28; 1: get_rho = 55; 2: get_rho = 25; 3: get_rho = 21; default: get_rho = 56; endcase
            default: case (y) 0: get_rho = 27; 1: get_rho = 20; 2: get_rho = 39; 3: get_rho = 8; default: get_rho = 14; endcase
        endcase
    endfunction

    // Rotate-left helper
    function automatic logic [63:0] rol64(input logic [63:0] v, input int unsigned sh);
        if (sh == 0) rol64 = v;
        else         rol64 = (v << sh) | (v >> (64 - sh));
    endfunction

    // Internal 5x5 lane array: a[x][y] where lane index = x + 5*y
    logic [63:0] a_reg [0:4][0:4];
    logic [4:0]  round_cnt;
    logic        active;

    assign busy = active;

    genvar gx, gy;
    generate
        for (gy = 0; gy < 5; gy++) begin : gen_out_y
            for (gx = 0; gx < 5; gx++) begin : gen_out_x
                assign state_out[(gx + 5*gy)*64 +: 64] = a_reg[gx][gy];
            end
        end
    endgenerate

    // -------------------------------------------------------------------------
    // Combinational Keccak-f[1600] Round: Theta -> Rho/Pi -> Chi -> Iota
    // -------------------------------------------------------------------------
    logic [63:0] c_col [0:4];
    logic [63:0] d_col [0:4];
    logic [63:0] b_st  [0:4][0:4];
    logic [63:0] a_nxt [0:4][0:4];

    always_comb begin
        // 1. Theta
        for (int x = 0; x < 5; x++) begin
            c_col[x] = a_reg[x][0] ^ a_reg[x][1] ^ a_reg[x][2] ^ a_reg[x][3] ^ a_reg[x][4];
        end
        for (int x = 0; x < 5; x++) begin
            d_col[x] = c_col[(x + 4) % 5] ^ rol64(c_col[(x + 1) % 5], 1);
        end

        // 2. Rho & Pi
        for (int x = 0; x < 5; x++) begin
            for (int y = 0; y < 5; y++) begin
                b_st[y][(2*x + 3*y) % 5] = rol64(a_reg[x][y] ^ d_col[x], get_rho(x, y));
            end
        end

        // 3. Chi
        for (int x = 0; x < 5; x++) begin
            for (int y = 0; y < 5; y++) begin
                a_nxt[x][y] = b_st[x][y] ^ ((~b_st[(x + 1) % 5][y]) & b_st[(x + 2) % 5][y]);
            end
        end

        // 4. Iota
        a_nxt[0][0] = a_nxt[0][0] ^ get_rc(round_cnt);
    end

    // -------------------------------------------------------------------------
    // Sequential FSM (24 cycles)
    // -------------------------------------------------------------------------
    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            active    <= 1'b0;
            done      <= 1'b0;
            round_cnt <= 5'd0;
            for (int x = 0; x < 5; x++) begin
                for (int y = 0; y < 5; y++) begin
                    a_reg[x][y] <= 64'd0;
                end
            end
        end else begin
            done <= 1'b0;
            if (scrub) begin
                active    <= 1'b0;
                round_cnt <= 5'd0;
                for (int x = 0; x < 5; x++) begin
                    for (int y = 0; y < 5; y++) begin
                        a_reg[x][y] <= 64'd0;
                    end
                end
            end else if (!active) begin
                if (start) begin
                    for (int x = 0; x < 5; x++) begin
                        for (int y = 0; y < 5; y++) begin
                            a_reg[x][y] <= state_in[(x + 5*y)*64 +: 64];
                        end
                    end
                    round_cnt <= 5'd0;
                    active    <= 1'b1;
                end
            end else begin
                for (int x = 0; x < 5; x++) begin
                    for (int y = 0; y < 5; y++) begin
                        a_reg[x][y] <= a_nxt[x][y];
                    end
                end
                if (round_cnt == 5'd23) begin
                    active <= 1'b0;
                    done   <= 1'b1;
                end else begin
                    round_cnt <= round_cnt + 5'd1;
                end
            end
        end
    end

endmodule
