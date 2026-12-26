// =============================================================================
// nano_rocc_accel.sv — RISC-V RoCC (Rocket Custom Coprocessor) Accelerator
// =============================================================================
// Standard RISC-V custom-0 (opcode 0x0B) RoCC interface tightly coupling the
// RV64 control cluster to low-latency hardware execution units:
//
//   funct7 = 7'd0 : POW_LOAD_ROOT (rs1 = root_word_lo/hi, rs2 = word_pair_idx 0..1)
//                   Loads 128 bits of 256-bit PoW root per instruction (rs1=even, rs2=odd
//                   when funct7=0 -> words[0..1], funct7=1 -> words[2..3]).
//   funct7 = 7'd1 : POW_LOAD_ROOT_HI (rs1 = root[191:128], rs2 = root[255:192])
//   funct7 = 7'd2 : POW_CHECK (rs1 = work_nonce, rs2 = threshold)
//                   Executes 12-cycle blake2b_pow; returns difficulty_out in rd
//                   (or if xd=1, returns difficulty_out; bit-exact Nano DifficultyV1).
//   funct7 = 7'd3 : BTREE_LOAD_HEAD (rs1 = {head_hi[31:0], head_lo[31:0]}, rs2 = base_idx[6:0])
//                   Loads 1 key head (rs1[31:0]) at index rs2[6:0].
//   funct7 = 7'd4 : BTREE_SEARCH (rs1 = target_head[31:0], rs2 = num_keys[7:0])
//                   Executes 1-cycle 128-way parallel search; returns:
//                   rd = {39'd0, exact_head_hit, collision_cnt[7:0], 8'd0, lower_bound_idx[7:0]}
//   funct7 = 7'd5 : QUEUE_PUSH (rs1 = work_item[63:0])
//                   Pushes 64-bit descriptor into hardware inter-core work queue;
//                   returns {63'd0, !was_full} in rd.
//   funct7 = 7'd6 : QUEUE_POP ()
//                   Pops 64-bit descriptor from hardware inter-core work queue;
//                   returns popped data (or 0 if empty) in rd.
//   funct7 = 7'd7 : QUEUE_STATUS ()
//                   Returns {48'd0, 7'd0, empty, full, count[6:0]} in rd.
// =============================================================================

module nano_rocc_accel (
    input  logic        clk,
    input  logic        rst_n,

    // Standard RISC-V RoCC Command Channel
    input  logic        cmd_valid,
    output logic        cmd_ready,
    /* verilator lint_off UNUSEDSIGNAL */
    input  logic [31:0] cmd_inst,
    /* verilator lint_on UNUSEDSIGNAL */
    input  logic [63:0] cmd_rs1,
    input  logic [63:0] cmd_rs2,

    // Standard RISC-V RoCC Response Channel
    output logic        resp_valid,
    input  logic        resp_ready,
    output logic [4:0]  resp_rd,
    output logic [63:0] resp_data,

    // Status
    output logic        busy,
    output logic        rocc_irq
);

    // Decode RISC-V R-type custom instruction fields
    /* verilator lint_off UNUSEDSIGNAL */
    logic [6:0] funct7;
    logic [4:0] rd_idx;
    logic       xd_bit;
    /* verilator lint_on UNUSEDSIGNAL */

    assign funct7 = cmd_inst[31:25];
    assign xd_bit = cmd_inst[14]; // RoCC standard: bit 14 = xd (destination reg writeback)
    assign rd_idx = cmd_inst[11:7];

    localparam logic [6:0] FUNCT_POW_ROOT_LO = 7'd0;
    localparam logic [6:0] FUNCT_POW_ROOT_HI = 7'd1;
    localparam logic [6:0] FUNCT_POW_CHECK   = 7'd2;
    localparam logic [6:0] FUNCT_BTREE_LOAD  = 7'd3;
    localparam logic [6:0] FUNCT_BTREE_SRCH  = 7'd4;
    localparam logic [6:0] FUNCT_QUEUE_PUSH  = 7'd5;
    localparam logic [6:0] FUNCT_QUEUE_POP   = 7'd6;
    localparam logic [6:0] FUNCT_QUEUE_STAT  = 7'd7;

    // -------------------------------------------------------------------------
    // Submodule 1: 12-Cycle Blake2b PoW Unit
    // -------------------------------------------------------------------------
    logic [255:0] pow_root_reg;
    logic         pow_start;
    logic [63:0]  pow_nonce_q, pow_thresh_q;
    logic         pow_busy, pow_done, pow_valid_w;
    logic [63:0]  pow_diff_w;

    blake2b_pow u_pow (
        .clk             (clk),
        .rst_n           (rst_n),
        .start           (pow_start),
        .work_nonce      (pow_nonce_q),
        .root            (pow_root_reg),
        .has_recent_hash (1'b0),
        .recent_hash     (256'd0),
        .threshold       (pow_thresh_q),
        .busy            (pow_busy),
        .done            (pow_done),
        .difficulty_out  (pow_diff_w),
        .pow_valid       (pow_valid_w)
    );

    // -------------------------------------------------------------------------
    // Submodule 2: 1-Cycle 128-Way B-Tree Key-Head Search Unit
    // -------------------------------------------------------------------------
    logic         bt_head_we;
    logic [6:0]   bt_head_addr;
    logic [31:0]  bt_head_wdata;
    logic         bt_valid_in;
    logic [7:0]   bt_num_keys;
    logic [31:0]  bt_target_head;
    logic         bt_valid_out;
    logic [7:0]   bt_lb_idx;
    /* verilator lint_off UNUSEDSIGNAL */
    logic [127:0] bt_match_mask;
    /* verilator lint_on UNUSEDSIGNAL */
    logic         bt_exact_hit;
    logic [7:0]   bt_coll_cnt;

    btree_search_128 u_btree_search (
        .clk             (clk),
        .rst_n           (rst_n),
        .head_we         (bt_head_we),
        .head_addr       (bt_head_addr),
        .head_wdata      (bt_head_wdata),
        .valid_in        (bt_valid_in),
        .num_keys        (bt_num_keys),
        .target_head     (bt_target_head),
        .valid_out       (bt_valid_out),
        .lower_bound_idx (bt_lb_idx),
        .match_mask      (bt_match_mask),
        .exact_head_hit  (bt_exact_hit),
        .collision_cnt   (bt_coll_cnt)
    );

    // -------------------------------------------------------------------------
    // Submodule 3: Hardware Inter-Core Work Queue (64 x 64-bit)
    // -------------------------------------------------------------------------
    logic        q_push_valid;
    logic [63:0] q_push_data;
    logic        q_full;
    logic        q_pop_en;
    logic [63:0] q_pop_data;
    logic        q_empty;
    logic [6:0]  q_count;

    hw_work_queue #(.DATA_W(64), .DEPTH_BITS(6)) u_queue (
        .clk        (clk),
        .rst_n      (rst_n),
        .push_valid (q_push_valid),
        .push_data  (q_push_data),
        .full       (q_full),
        .pop_en     (q_pop_en),
        .pop_data   (q_pop_data),
        .empty      (q_empty),
        .count      (q_count)
    );

    /* verilator lint_off UNUSEDSIGNAL */
    logic unused_rocc;
    assign unused_rocc = pow_busy ^ pow_valid_w;
    /* verilator lint_on UNUSEDSIGNAL */

    // -------------------------------------------------------------------------
    // RoCC Execution FSM
    // -------------------------------------------------------------------------
    typedef enum logic [1:0] {
        ST_IDLE,
        ST_WAIT_POW,
        ST_WAIT_BTREE,
        ST_RESP_HOLD
    } state_t;

    state_t      state;
    logic [4:0]  pending_rd;
    logic        pending_xd;
    logic [63:0] resp_data_q;

    assign cmd_ready  = (state == ST_IDLE);
    assign busy       = (state != ST_IDLE);
    assign rocc_irq   = 1'b0;
    assign resp_valid = (state == ST_RESP_HOLD);
    assign resp_rd    = pending_rd;
    assign resp_data  = resp_data_q;

    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            state          <= ST_IDLE;
            pending_rd     <= 5'd0;
            pending_xd     <= 1'b0;
            resp_data_q    <= 64'd0;
            pow_root_reg   <= 256'd0;
            pow_start      <= 1'b0;
            pow_nonce_q    <= 64'd0;
            pow_thresh_q   <= 64'd0;
            bt_head_we     <= 1'b0;
            bt_head_addr   <= 7'd0;
            bt_head_wdata  <= 32'd0;
            bt_valid_in    <= 1'b0;
            bt_num_keys    <= 8'd0;
            bt_target_head <= 32'd0;
            q_push_valid   <= 1'b0;
            q_push_data    <= 64'd0;
            q_pop_en       <= 1'b0;
        end else begin
            pow_start    <= 1'b0;
            bt_head_we   <= 1'b0;
            bt_valid_in  <= 1'b0;
            q_push_valid <= 1'b0;
            q_pop_en     <= 1'b0;

            case (state)
                ST_IDLE: begin
                    if (cmd_valid) begin
                        pending_rd <= rd_idx;
                        pending_xd <= xd_bit;

                        case (funct7)
                            FUNCT_POW_ROOT_LO: begin
                                pow_root_reg[63:0]   <= cmd_rs1;
                                pow_root_reg[127:64] <= cmd_rs2;
                                if (xd_bit) begin
                                    resp_data_q <= 64'd0;
                                    state       <= ST_RESP_HOLD;
                                end
                            end

                            FUNCT_POW_ROOT_HI: begin
                                pow_root_reg[191:128] <= cmd_rs1;
                                pow_root_reg[255:192] <= cmd_rs2;
                                if (xd_bit) begin
                                    resp_data_q <= 64'd0;
                                    state       <= ST_RESP_HOLD;
                                end
                            end

                            FUNCT_POW_CHECK: begin
                                pow_nonce_q  <= cmd_rs1;
                                pow_thresh_q <= cmd_rs2;
                                pow_start    <= 1'b1;
                                state        <= ST_WAIT_POW;
                            end

                            FUNCT_BTREE_LOAD: begin
                                bt_head_we    <= 1'b1;
                                bt_head_addr  <= cmd_rs2[6:0];
                                bt_head_wdata <= cmd_rs1[31:0];
                                if (xd_bit) begin
                                    resp_data_q <= 64'd0;
                                    state       <= ST_RESP_HOLD;
                                end
                            end

                            FUNCT_BTREE_SRCH: begin
                                bt_target_head <= cmd_rs1[31:0];
                                bt_num_keys    <= cmd_rs2[7:0];
                                bt_valid_in    <= 1'b1;
                                state          <= ST_WAIT_BTREE;
                            end

                            FUNCT_QUEUE_PUSH: begin
                                q_push_valid <= 1'b1;
                                q_push_data  <= cmd_rs1;
                                if (xd_bit) begin
                                    resp_data_q <= {63'd0, !q_full};
                                    state       <= ST_RESP_HOLD;
                                end
                            end

                            FUNCT_QUEUE_POP: begin
                                q_pop_en <= 1'b1;
                                if (xd_bit) begin
                                    resp_data_q <= q_empty ? 64'd0 : q_pop_data;
                                    state       <= ST_RESP_HOLD;
                                end
                            end

                            FUNCT_QUEUE_STAT: begin
                                if (xd_bit) begin
                                    resp_data_q <= {55'd0, q_empty, q_full, q_count};
                                    state       <= ST_RESP_HOLD;
                                end
                            end

                            default: begin
                                if (xd_bit) begin
                                    resp_data_q <= 64'd0;
                                    state       <= ST_RESP_HOLD;
                                end
                            end
                        endcase
                    end
                end

                ST_WAIT_POW: begin
                    if (pow_done) begin
                        if (pending_xd) begin
                            resp_data_q <= pow_diff_w;
                            state       <= ST_RESP_HOLD;
                        end else begin
                            state <= ST_IDLE;
                        end
                    end
                end

                ST_WAIT_BTREE: begin
                    if (bt_valid_out) begin
                        if (pending_xd) begin
                            resp_data_q <= {39'd0, bt_exact_hit, bt_coll_cnt, 8'd0, bt_lb_idx};
                            state       <= ST_RESP_HOLD;
                        end else begin
                            state <= ST_IDLE;
                        end
                    end
                end

                ST_RESP_HOLD: begin
                    if (resp_ready) begin
                        state <= ST_IDLE;
                    end
                end

                default: state <= ST_IDLE;
            endcase
        end
    end

endmodule
