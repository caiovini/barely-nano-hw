// =============================================================================
// btree_search_128.sv — 128-Way Parallel 32-Bit Key-Head Comparator
// =============================================================================
// Accelerates `barely-nano` slotted-page B-Tree lookup (`heads[0..num_keys-1]`):
//   - Compares `target_head` (32-bit big-endian key prefix) against up to 128
//     sorted 32-bit key heads in parallel in 1 clock cycle.
//   - Returns:
//       * `lower_bound_idx [7:0]`: first index i in [0, num_keys) where
//         heads[i] >= target_head (or `num_keys` if all heads < target_head).
//       * `match_mask [127:0]`: bit i is 1 iff i < num_keys && heads[i] == target_head.
//       * `exact_head_hit`: 1 iff at least one active lane equals `target_head`.
//       * `collision_cnt [7:0]`: number of lanes matching `target_head` (for
//         resolving 32-bit prefix collisions via full-key compare).
// =============================================================================

module btree_search_128 (
    input  logic          clk,
    input  logic          rst_n,

    // Scratchpad key-head load port (write 1..128 sorted u32 key heads)
    input  logic          head_we,
    input  logic [6:0]    head_addr,
    input  logic [31:0]   head_wdata,

    // Search request
    input  logic          valid_in,
    input  logic [7:0]    num_keys,      // Active sorted key count (0..128)
    input  logic [31:0]   target_head,   // Big-endian 32-bit target key head

    // 1-cycle registered search result
    output logic          valid_out,
    output logic [7:0]    lower_bound_idx,
    output logic [127:0]  match_mask,
    output logic          exact_head_hit,
    output logic [7:0]    collision_cnt
);

    // 128 x 32-bit Key-Head Register File (512 bytes)
    logic [31:0] heads [0:127];

    // Combinational 128-way parallel comparators
    logic [127:0] ge_mask;
    logic [127:0] eq_mask;
    logic [7:0]   first_ge;
    logic [7:0]   eq_popcnt;

    always_comb begin
        for (int i = 0; i < 128; i++) begin
            logic active;
            active     = (i < {24'd0, num_keys});
            ge_mask[i] = active && (heads[i] >= target_head);
            eq_mask[i] = active && (heads[i] == target_head);
        end

        // Priority encoder: lowest index i with ge_mask[i] == 1, else num_keys
        first_ge = num_keys;
        for (int i = 127; i >= 0; i--) begin
            if (ge_mask[i]) begin
                first_ge = i[7:0];
            end
        end

        // Popcount of exact 32-bit prefix matches
        eq_popcnt = 8'd0;
        for (int i = 0; i < 128; i++) begin
            eq_popcnt = eq_popcnt + {7'd0, eq_mask[i]};
        end
    end

    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            valid_out       <= 1'b0;
            lower_bound_idx <= 8'd0;
            match_mask      <= 128'd0;
            exact_head_hit  <= 1'b0;
            collision_cnt   <= 8'd0;
        end else begin
            if (head_we) begin
                heads[head_addr] <= head_wdata;
            end

            valid_out       <= valid_in;
            lower_bound_idx <= first_ge;
            match_mask      <= eq_mask;
            exact_head_hit  <= (|eq_mask);
            collision_cnt   <= eq_popcnt;
        end
    end

endmodule
