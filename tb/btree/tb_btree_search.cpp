// =============================================================================
// tb_btree_search.cpp — Golden Vector Testbench for btree_search_128.sv
// =============================================================================
// Verifies 1-cycle 128-way parallel 32-bit key-head search:
//   - Exact match, lower-bound insertion between keys, before-first, after-last
//   - Prefix collision detection (multiple identical 32-bit key heads)
//   - Partial page (num_keys < 128) ignoring inactive tail lanes
// =============================================================================

#include <cstdint>
#include <cstdio>
#include <cstdlib>

#include "Vbtree_search_128.h"
#include "verilated.h"

static void tick(Vbtree_search_128 *dut) {
    dut->clk = 0;
    dut->eval();
    dut->clk = 1;
    dut->eval();
}

static void check_query(Vbtree_search_128 *dut,
                        const char *name,
                        uint8_t num_keys,
                        uint32_t target,
                        uint8_t exp_lb,
                        bool exp_hit,
                        uint8_t exp_cnt) {
    dut->valid_in = 1;
    dut->num_keys = num_keys;
    dut->target_head = target;
    tick(dut);
    dut->valid_in = 0;

    if (!dut->valid_out ||
        dut->lower_bound_idx != exp_lb ||
        (dut->exact_head_hit != 0) != exp_hit ||
        dut->collision_cnt != exp_cnt) {
        std::fprintf(stderr,
                     "[FAIL] %s: lb=%u(exp %u) hit=%d(exp %d) cnt=%u(exp %u)\n",
                     name, dut->lower_bound_idx, exp_lb,
                     dut->exact_head_hit, exp_hit ? 1 : 0,
                     dut->collision_cnt, exp_cnt);
        std::exit(1);
    }
    std::printf("[PASS] %-38s lb=%3u hit=%d cnt=%u (1 cycle)\n",
                name, dut->lower_bound_idx, dut->exact_head_hit, dut->collision_cnt);
}

int main(int argc, char **argv) {
    Verilated::commandArgs(argc, argv);
    Vbtree_search_128 *dut = new Vbtree_search_128;

    dut->rst_n = 0;
    dut->head_we = 0;
    dut->valid_in = 0;
    tick(dut);
    tick(dut);
    dut->rst_n = 1;
    tick(dut);

    // Load 128 sorted 32-bit key heads with a 3-way collision at indices 40, 41, 42
    dut->head_we = 1;
    for (int i = 0; i < 128; i++) {
        uint32_t h = uint32_t((i + 1) * 0x01000000U);
        if (i == 40 || i == 41 || i == 42) h = 0x29000000U;
        dut->head_addr = i;
        dut->head_wdata = h;
        tick(dut);
    }
    dut->head_we = 0;

    check_query(dut, "Before first key",            128, 0x00500000U,   0, false, 0);
    check_query(dut, "Exact match at lane 0",       128, 0x01000000U,   0, true,  1);
    check_query(dut, "Between lanes 9 and 10",      128, 0x0A800000U,  10, false, 0);
    check_query(dut, "3-way prefix collision @40",  128, 0x29000000U,  40, true,  3);
    check_query(dut, "Exact match at lane 127",     128, 0x80000000U, 127, true,  1);
    check_query(dut, "After last key (128)",        128, 0xFF000000U, 128, false, 0);
    check_query(dut, "Partial page (num_keys=32)",   32, 0x29000000U,  32, false, 0);

    delete dut;
    std::printf("All btree_search_128 tests PASSED.\n");
    return 0;
}
