// =============================================================================
// tb_btree_shift_dma.cpp — Golden Vector Testbench for btree_shift_dma.sv
// =============================================================================
// Verifies:
//   1. OP_SHIFT_INSERT: shifts u16 slots and 4B-aligned u32 SoA key heads on a
//      4 KB slotted B-Tree leaf page, inserting in the middle while preserving
//      exact `barely-nano/common/src/storage/btree.rs` layout.
//   2. OP_COMPACT: compacts a fragmented 4 KB slotted page with dead gaps,
//      repacking all live cells contiguously at the top of the 4 KB page,
//      rewriting slot offsets, updating free_end, and zeroing dead_bytes.
// =============================================================================

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "Vbtree_shift_dma.h"
#include "verilated.h"

static void tick(Vbtree_shift_dma *dut) {
    dut->clk = 0;
    dut->eval();
    dut->clk = 1;
    dut->eval();
}

static void write_page(Vbtree_shift_dma *dut, const uint8_t page[4096]) {
    dut->page_we = 1;
    for (int i = 0; i < 4096; i++) {
        dut->page_addr = i;
        dut->page_wdata = page[i];
        tick(dut);
    }
    dut->page_we = 0;
}

static void read_page(Vbtree_shift_dma *dut, uint8_t page[4096]) {
    dut->page_we = 0;
    for (int i = 0; i < 4096; i++) {
        dut->page_addr = i;
        dut->eval();
        page[i] = dut->page_rdata;
    }
}

static inline uint16_t rd_u16(const uint8_t *p, int off) {
    return uint16_t(p[off]) | (uint16_t(p[off + 1]) << 8);
}
static inline void wr_u16(uint8_t *p, int off, uint16_t v) {
    p[off] = uint8_t(v & 0xFF);
    p[off + 1] = uint8_t(v >> 8);
}
static inline uint32_t rd_u32(const uint8_t *p, int off) {
    return uint32_t(p[off]) | (uint32_t(p[off + 1]) << 8) |
           (uint32_t(p[off + 2]) << 16) | (uint32_t(p[off + 3]) << 24);
}
static inline void wr_u32(uint8_t *p, int off, uint32_t v) {
    p[off] = uint8_t(v & 0xFF);
    p[off + 1] = uint8_t((v >> 8) & 0xFF);
    p[off + 2] = uint8_t((v >> 16) & 0xFF);
    p[off + 3] = uint8_t((v >> 24) & 0xFF);
}

static int run_dma(Vbtree_shift_dma *dut, uint8_t op, uint8_t ins_idx,
                   uint16_t new_slot, uint16_t new_free, uint32_t new_head) {
    dut->op = op;
    dut->insert_idx = ins_idx;
    dut->new_slot_off = new_slot;
    dut->new_free_end = new_free;
    dut->new_head = new_head;
    dut->start = 1;
    tick(dut);
    dut->start = 0;
    int cyc = 1;
    while (!dut->done) {
        tick(dut);
        cyc++;
        if (cyc > 20000) {
            std::fprintf(stderr, "ERROR: btree_shift_dma timeout!\n");
            std::exit(1);
        }
    }
    return cyc;
}

int main(int argc, char **argv) {
    Verilated::commandArgs(argc, argv);
    Vbtree_shift_dma *dut = new Vbtree_shift_dma;

    dut->rst_n = 0;
    dut->start = 0;
    dut->page_we = 0;
    tick(dut);
    tick(dut);
    dut->rst_n = 1;
    tick(dut);

    // -------------------------------------------------------------------------
    // Build a 4 KB slotted leaf page with 3 live cells + a 100-byte dead gap
    // -------------------------------------------------------------------------
    uint8_t page[4096];
    std::memset(page, 0, sizeof(page));
    page[0] = 1; // is_leaf
    wr_u16(page, 1, 3); // num_keys = 3
    page[7] = 1; // PAGE_FLAG_SOA

    // Cell 0: 33B key + 16B val = 52B at offset 4044
    // Dead gap: 100B at 3944..4043
    // Cell 1: 33B key + 20B val = 56B at offset 3888
    // Cell 2: 33B key + 10B val = 46B at offset 3842
    auto write_cell = [&](int off, uint8_t tag, uint16_t vlen) {
        page[off] = 33;
        wr_u16(page, off + 1, vlen);
        for (int i = 0; i < 33; i++) page[off + 3 + i] = uint8_t(tag + i);
        for (int i = 0; i < vlen; i++) page[off + 3 + 33 + i] = uint8_t(0xA0 + tag + i);
    };
    write_cell(4044, 0x10, 16);
    write_cell(3888, 0x30, 20);
    write_cell(3842, 0x50, 10);

    wr_u16(page, 3, 3842); // free_end
    wr_u16(page, 5, 100);  // dead_bytes = 100

    // Slots for 3 keys: [4044, 3888, 3842]
    wr_u16(page, 8,  4044);
    wr_u16(page, 10, 3888);
    wr_u16(page, 12, 3842);
    // heads_base for 3 keys = ((8 + 6 + 3) & ~3) = 16
    wr_u32(page, 16, 0x10111213U);
    wr_u32(page, 20, 0x30313233U);
    wr_u32(page, 24, 0x50515253U);

    // Pre-write new cell #3 at offset 3790 (33B key + 16B val = 52B) to insert at idx 1
    write_cell(3790, 0x20, 16);

    write_page(dut, page);

    // Test 1: OP_SHIFT_INSERT at index 1
    int cyc_ins = run_dma(dut, 0, 1, 3790, 3790, 0x20212223U);
    uint8_t out[4096];
    read_page(dut, out);

    // Expected: num_keys=4, free_end=3790, slots=[4044, 3790, 3888, 3842]
    // heads_base for 4 keys = ((8 + 8 + 3) & ~3) = 16
    // heads = [0x10111213, 0x20212223, 0x30313233, 0x50515253]
    if (rd_u16(out, 1) != 4 || rd_u16(out, 3) != 3790 ||
        rd_u16(out, 8) != 4044 || rd_u16(out, 10) != 3790 ||
        rd_u16(out, 12) != 3888 || rd_u16(out, 14) != 3842 ||
        rd_u32(out, 16) != 0x10111213U || rd_u32(out, 20) != 0x20212223U ||
        rd_u32(out, 24) != 0x30313233U || rd_u32(out, 28) != 0x50515253U) {
        std::fprintf(stderr, "[FAIL] OP_SHIFT_INSERT directory mismatch!\n");
        return 1;
    }
    std::printf("[PASS] OP_SHIFT_INSERT (4 keys + SoA heads)    (%d cycles)\n", cyc_ins);

    // Test 2: OP_COMPACT on the same 4-key fragmented page (100B dead gap)
    // Total live cell bytes = 52 + 52 + 56 + 46 = 206B -> new free_end = 4096 - 206 = 3890
    int cyc_cmp = run_dma(dut, 1, 0, 0, 0, 0);
    read_page(dut, out);

    uint16_t exp_free = 4096 - (52 + 52 + 56 + 46); // 3890
    if (rd_u16(out, 3) != exp_free || rd_u16(out, 5) != 0) {
        std::fprintf(stderr, "[FAIL] OP_COMPACT header: free_end=%u(exp %u) dead=%u(exp 0)\n",
                     rd_u16(out, 3), exp_free, rd_u16(out, 5));
        return 1;
    }
    // Verify every compacted cell's tag byte and payload intact
    uint8_t exp_tags[4] = {0x10, 0x20, 0x30, 0x50};
    uint16_t exp_vlens[4] = {16, 16, 20, 10};
    for (int i = 0; i < 4; i++) {
        uint16_t off = rd_u16(out, 8 + 2 * i);
        if (out[off] != 33 || rd_u16(out, off + 1) != exp_vlens[i] ||
            out[off + 3] != exp_tags[i] ||
            out[off + 3 + 33] != uint8_t(0xA0 + exp_tags[i])) {
            std::fprintf(stderr, "[FAIL] OP_COMPACT cell %d corrupted at off=%u!\n", i, off);
            return 1;
        }
    }
    std::printf("[PASS] OP_COMPACT (4 KB page, 100B reclaimed)  (%d cycles)\n", cyc_cmp);

    delete dut;
    std::printf("All btree_shift_dma tests PASSED.\n");
    return 0;
}
