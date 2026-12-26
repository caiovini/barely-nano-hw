// =============================================================================
// hw_work_queue.sv — Hardware Inter-Core FIFO / Work Queue (Module 5)
// =============================================================================
// Replaces cross-cluster atomic CAS / L2 cache-line bouncing (`BatchCommitSlot`,
// DAG handoff rings) with a deterministic single-cycle hardware FIFO queue.
// =============================================================================

module hw_work_queue #(
    parameter int DATA_W = 64,
    parameter int DEPTH_BITS = 6  // 64 entries default
) (
    input  logic              clk,
    input  logic              rst_n,

    // Push port
    input  logic              push_valid,
    input  logic [DATA_W-1:0] push_data,
    output logic              full,

    // Pop port
    input  logic              pop_en,
    output logic [DATA_W-1:0] pop_data,
    output logic              empty,

    // Status
    output logic [DEPTH_BITS:0] count
);

    localparam int DEPTH = (1 << DEPTH_BITS);

    logic [DATA_W-1:0] mem [0:DEPTH-1];
    logic [DEPTH_BITS-1:0] wr_ptr, rd_ptr;
    logic [DEPTH_BITS:0]   cnt_q;

    assign full     = (cnt_q == DEPTH[DEPTH_BITS:0]);
    assign empty    = (cnt_q == '0);
    assign count    = cnt_q;
    assign pop_data = mem[rd_ptr];

    logic do_push, do_pop;
    assign do_push = push_valid && !full;
    assign do_pop  = pop_en && !empty;

    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            wr_ptr <= '0;
            rd_ptr <= '0;
            cnt_q  <= '0;
        end else begin
            if (do_push) begin
                mem[wr_ptr] <= push_data;
                wr_ptr      <= wr_ptr + {{(DEPTH_BITS-1){1'b0}}, 1'b1};
            end
            if (do_pop) begin
                rd_ptr <= rd_ptr + {{(DEPTH_BITS-1){1'b0}}, 1'b1};
            end

            case ({do_push, do_pop})
                2'b10:   cnt_q <= cnt_q + {{DEPTH_BITS{1'b0}}, 1'b1};
                2'b01:   cnt_q <= cnt_q - {{DEPTH_BITS{1'b0}}, 1'b1};
                default: cnt_q <= cnt_q;
            endcase
        end
    end

endmodule
