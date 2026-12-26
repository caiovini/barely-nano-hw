// =============================================================================
// btree_shift_dma.sv — 4 KB Slotted-Page Slot-Shift & Compaction DMA Engine
// =============================================================================
// Matches `barely-nano/common/src/storage/btree.rs` 4096-byte leaf slotted-page
// layout (PAGE_FLAG_SOA = 1):
//   - page[0]     : is_leaf (1)
//   - page[1..2]  : num_keys (u16 LE)
//   - page[3..4]  : free_end (u16 LE, downward-growing cell heap start)
//   - page[5..6]  : dead_bytes (u16 LE)
//   - page[7]     : flags (1 = PAGE_FLAG_SOA)
//   - page[8 .. 8 + 2*num_keys - 1]: slot[i] (u16 LE cell offsets)
//   - page[heads_base .. heads_base + 4*num_keys - 1]: heads[i] (u32 LE key heads)
//     where heads_base = ((8 + num_keys * 2 + 3) & ~3)
//   - Cell at slot[i]:
//     * cell[0]     : key_len (u8: 33 or 65)
//     * cell[1..2]  : val_len (u16 LE)
//     * cell[3 .. 3 + key_len + val_len - 1]: key || value bytes
//
// Supported hardware DMA operations:
//   - OP_SHIFT_INSERT (2'd0): Shifts slot[insert_idx..num_keys-1] right by 1,
//       inserts new_slot_off at insert_idx, shifts & rebuilds 4B-aligned
//       heads[0..num_keys] with new_head at insert_idx, and updates header
//       num_keys = num_keys + 1 and free_end = new_free_end.
//   - OP_COMPACT (2'd1): Compacts all live cells referenced by slot[0..num_keys-1]
//       contiguously from byte 4096 downward into a scratch buffer and copies
//       back, updating all slot[i], free_end, and setting dead_bytes = 0.
// =============================================================================

module btree_shift_dma (
    input  logic        clk,
    input  logic        rst_n,

    // Host 4 KB page SRAM port (valid when !busy)
    input  logic        page_we,
    input  logic [11:0] page_addr,
    input  logic [7:0]  page_wdata,
    output logic [7:0]  page_rdata,

    // DMA command interface
    input  logic        start,
    input  logic [1:0]  op,            // 0 = OP_SHIFT_INSERT, 1 = OP_COMPACT
    input  logic [7:0]  insert_idx,    // Target insertion index (0..num_keys)
    input  logic [15:0] new_slot_off,  // Byte offset of newly written cell
    input  logic [15:0] new_free_end,  // Updated free_end after cell allocation
    input  logic [31:0] new_head,      // New 32-bit key head (big-endian value stored LE)

    output logic        busy,
    output logic        done
);

    localparam logic [1:0] OP_SHIFT_INSERT = 2'd0;
    localparam logic [1:0] OP_COMPACT      = 2'd1;

    // 4 KB primary page SRAM + 4 KB compaction scratchpad SRAM
    logic [7:0] page_mem    [0:4095];
    logic [7:0] scratch_mem [0:4095];

    assign page_rdata = page_mem[page_addr];

    // Temporary register copies of slot[] and heads[] (up to 128 keys)
    logic [15:0] slot_buf [0:127];
    logic [31:0] head_buf [0:127];

    typedef enum logic [3:0] {
        ST_IDLE,
        // OP_SHIFT_INSERT states
        ST_INS_READ_SLOTS,
        ST_INS_READ_HEADS,
        ST_INS_WRITE_SLOTS,
        ST_INS_WRITE_HEADS,
        ST_INS_HDR,
        // OP_COMPACT states
        ST_CMP_READ_SLOTS,
        ST_CMP_CELL_HDR,
        ST_CMP_COPY_CELL,
        ST_CMP_WRITEBACK,
        ST_CMP_WRITE_SLOTS,
        ST_CMP_HDR
    } state_t;

    state_t      state;
    logic [15:0] num_keys_q;
    logic [15:0] new_num_keys;
    logic [11:0] old_heads_base;
    logic [11:0] new_heads_base;

    logic [7:0]  ins_idx_q;
    logic [15:0] new_slot_q;
    logic [15:0] new_free_q;
    logic [31:0] new_head_q;

    logic [7:0]  idx;
    logic [11:0] src_off;
    logic [11:0] dst_cursor;
    logic [11:0] cell_len;
    logic [11:0] copy_cnt;
    logic [11:0] wb_addr;

    assign busy = (state != ST_IDLE);

    // Helper: 4-byte-aligned heads_base = ((8 + n*2 + 3) & ~3)
    function automatic logic [11:0] calc_heads_base(input logic [10:0] n);
        /* verilator lint_off UNUSEDSIGNAL */
        logic [11:0] raw;
        /* verilator lint_on UNUSEDSIGNAL */
        raw = 12'd8 + {n, 1'b0} + 12'd3;
        calc_heads_base = {raw[11:2], 2'b00};
    endfunction

    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            state          <= ST_IDLE;
            done           <= 1'b0;
            num_keys_q     <= 16'd0;
            new_num_keys   <= 16'd0;
            old_heads_base <= 12'd0;
            new_heads_base <= 12'd0;
            ins_idx_q      <= 8'd0;
            new_slot_q     <= 16'd0;
            new_free_q     <= 16'd0;
            new_head_q     <= 32'd0;
            idx            <= 8'd0;
            src_off        <= 12'd0;
            dst_cursor     <= 12'd0;
            cell_len       <= 12'd0;
            copy_cnt       <= 12'd0;
            wb_addr        <= 12'd0;
        end else begin
            done <= 1'b0;

            case (state)
                ST_IDLE: begin
                    if (page_we) begin
                        page_mem[page_addr] <= page_wdata;
                    end
                    if (start) begin
                        logic [15:0] nk;
                        nk             = {page_mem[2], page_mem[1]};
                        num_keys_q     <= nk;
                        new_num_keys   <= nk + 16'd1;
                        old_heads_base <= calc_heads_base(nk[10:0]);
                        new_heads_base <= calc_heads_base(nk[10:0] + 11'd1);
                        ins_idx_q      <= insert_idx;
                        new_slot_q     <= new_slot_off;
                        new_free_q     <= new_free_end;
                        new_head_q     <= new_head;
                        idx            <= 8'd0;

                        if (op == OP_SHIFT_INSERT) begin
                            if (nk == 16'd0) begin
                                slot_buf[0] <= new_slot_off;
                                head_buf[0] <= new_head;
                                state       <= ST_INS_WRITE_SLOTS;
                            end else begin
                                state <= ST_INS_READ_SLOTS;
                            end
                        end else if (op == OP_COMPACT) begin
                            if (nk == 16'd0) begin
                                // Empty page: free_end = 4096, dead_bytes = 0
                                page_mem[3] <= 8'h00;
                                page_mem[4] <= 8'h10; // 4096
                                page_mem[5] <= 8'h00;
                                page_mem[6] <= 8'h00;
                                done        <= 1'b1;
                            end else begin
                                dst_cursor <= 12'd0; // tracks 4096 - used_bytes; 0 means 4096
                                state      <= ST_CMP_READ_SLOTS;
                            end
                        end
                    end
                end

                // -------------------------------------------------------------
                // OP_SHIFT_INSERT: Read existing slots & heads into shifted buf
                // -------------------------------------------------------------
                ST_INS_READ_SLOTS: begin
                    logic [11:0] s_addr;
                    logic [15:0] s_val;
                    s_addr = 12'd8 + {3'd0, idx, 1'b0};
                    s_val  = {page_mem[s_addr + 12'd1], page_mem[s_addr]};

                    if (idx < ins_idx_q) begin
                        slot_buf[idx[6:0]] <= s_val;
                    end else begin
                        slot_buf[idx[6:0] + 7'd1] <= s_val;
                    end

                    if ({8'd0, idx} + 16'd1 == num_keys_q) begin
                        slot_buf[ins_idx_q[6:0]] <= new_slot_q;
                        idx                      <= 8'd0;
                        state                    <= ST_INS_READ_HEADS;
                    end else begin
                        idx <= idx + 8'd1;
                    end
                end

                ST_INS_READ_HEADS: begin
                    logic [11:0] h_addr;
                    logic [31:0] h_val;
                    h_addr = old_heads_base + {2'd0, idx, 2'b00};
                    h_val  = {page_mem[h_addr + 12'd3], page_mem[h_addr + 12'd2],
                              page_mem[h_addr + 12'd1], page_mem[h_addr]};

                    if (idx < ins_idx_q) begin
                        head_buf[idx[6:0]] <= h_val;
                    end else begin
                        head_buf[idx[6:0] + 7'd1] <= h_val;
                    end

                    if ({8'd0, idx} + 16'd1 == num_keys_q) begin
                        head_buf[ins_idx_q[6:0]] <= new_head_q;
                        idx                      <= 8'd0;
                        state                    <= ST_INS_WRITE_SLOTS;
                    end else begin
                        idx <= idx + 8'd1;
                    end
                end

                ST_INS_WRITE_SLOTS: begin
                    logic [11:0] s_addr;
                    s_addr               = 12'd8 + {3'd0, idx, 1'b0};
                    page_mem[s_addr]     <= slot_buf[idx[6:0]][7:0];
                    page_mem[s_addr + 1] <= slot_buf[idx[6:0]][15:8];

                    if ({8'd0, idx} + 16'd1 == new_num_keys) begin
                        idx   <= 8'd0;
                        state <= ST_INS_WRITE_HEADS;
                    end else begin
                        idx <= idx + 8'd1;
                    end
                end

                ST_INS_WRITE_HEADS: begin
                    logic [11:0] h_addr;
                    h_addr               = new_heads_base + {2'd0, idx, 2'b00};
                    page_mem[h_addr]     <= head_buf[idx[6:0]][7:0];
                    page_mem[h_addr + 1] <= head_buf[idx[6:0]][15:8];
                    page_mem[h_addr + 2] <= head_buf[idx[6:0]][23:16];
                    page_mem[h_addr + 3] <= head_buf[idx[6:0]][31:24];

                    if ({8'd0, idx} + 16'd1 == new_num_keys) begin
                        state <= ST_INS_HDR;
                    end else begin
                        idx <= idx + 8'd1;
                    end
                end

                ST_INS_HDR: begin
                    page_mem[1] <= new_num_keys[7:0];
                    page_mem[2] <= new_num_keys[15:8];
                    page_mem[3] <= new_free_q[7:0];
                    page_mem[4] <= new_free_q[15:8];
                    page_mem[7] <= 8'd1; // PAGE_FLAG_SOA
                    done        <= 1'b1;
                    state       <= ST_IDLE;
                end

                // -------------------------------------------------------------
                // OP_COMPACT: Pack all live cells contiguously from 4096 down
                // -------------------------------------------------------------
                ST_CMP_READ_SLOTS: begin
                    logic [11:0] s_addr;
                    s_addr              = 12'd8 + {3'd0, idx, 1'b0};
                    slot_buf[idx[6:0]] <= {page_mem[s_addr + 12'd1], page_mem[s_addr]};

                    if ({8'd0, idx} + 16'd1 == num_keys_q) begin
                        idx        <= 8'd0;
                        dst_cursor <= 12'd0; // 0 represents offset 4096 (wraps modulo 4096)
                        state      <= ST_CMP_CELL_HDR;
                    end else begin
                        idx <= idx + 8'd1;
                    end
                end

                ST_CMP_CELL_HDR: begin
                    logic [11:0] off;
                    logic [7:0]  klen;
                    logic [11:0] vlen;
                    logic [11:0] total_len;
                    logic [11:0] new_off;

                    off       = slot_buf[idx[6:0]][11:0];
                    klen      = page_mem[off];
                    vlen      = {page_mem[off + 12'd2][3:0], page_mem[off + 12'd1]};
                    total_len = 12'd3 + {4'd0, klen} + vlen;
                    new_off   = dst_cursor - total_len; // mod 4096: 0 - len = 4096 - len

                    src_off            <= off;
                    dst_cursor         <= new_off;
                    cell_len           <= total_len;
                    copy_cnt           <= 12'd0;
                    slot_buf[idx[6:0]] <= {4'd0, new_off};
                    state              <= ST_CMP_COPY_CELL;
                end

                ST_CMP_COPY_CELL: begin
                    scratch_mem[dst_cursor + copy_cnt] <= page_mem[src_off + copy_cnt];
                    if (copy_cnt + 12'd1 == cell_len) begin
                        if ({8'd0, idx} + 16'd1 == num_keys_q) begin
                            wb_addr <= dst_cursor;
                            state   <= ST_CMP_WRITEBACK;
                        end else begin
                            idx   <= idx + 8'd1;
                            state <= ST_CMP_CELL_HDR;
                        end
                    end else begin
                        copy_cnt <= copy_cnt + 12'd1;
                    end
                end

                ST_CMP_WRITEBACK: begin
                    page_mem[wb_addr] <= scratch_mem[wb_addr];
                    if (wb_addr == 12'hFFF) begin
                        idx   <= 8'd0;
                        state <= ST_CMP_WRITE_SLOTS;
                    end else begin
                        wb_addr <= wb_addr + 12'd1;
                    end
                end

                ST_CMP_WRITE_SLOTS: begin
                    logic [11:0] s_addr;
                    s_addr               = 12'd8 + {3'd0, idx, 1'b0};
                    page_mem[s_addr]     <= slot_buf[idx[6:0]][7:0];
                    page_mem[s_addr + 1] <= slot_buf[idx[6:0]][15:8];

                    if ({8'd0, idx} + 16'd1 == num_keys_q) begin
                        state <= ST_CMP_HDR;
                    end else begin
                        idx <= idx + 8'd1;
                    end
                end

                ST_CMP_HDR: begin
                    page_mem[3] <= dst_cursor[7:0];
                    page_mem[4] <= {4'd0, dst_cursor[11:8]};
                    page_mem[5] <= 8'd0; // dead_bytes = 0
                    page_mem[6] <= 8'd0;
                    done        <= 1'b1;
                    state       <= ST_IDLE;
                end

                default: state <= ST_IDLE;
            endcase
        end
    end

endmodule
