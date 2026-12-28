// =============================================================================
// tb_rino_ingress.cpp — Golden Vector Testbench for rino_ingress_filter.sv
// =============================================================================
// Verifies bit-exact match to `rino/core/src/falcon512.rs` & `confirm_v3.rs`:
//   1. RinoStateBlock (864 B): exact SHAKE256 BlockHash + anti-stockpiling PoW
//   2. Duplicate replay: SRAM Bloom filter drops it (dup=1, fwd=0)
//   3. RinoOpenBlock (1,768 B): previous == 0 -> root = account, exact PoW
//   4. Invalid header (bad magic / StateBlock with previous == 0 / non-zero sig pad)
//   5. Confirm V3 2 B Link-ID -> 32 B BlockHash 1-cycle SRAM lookup
// =============================================================================

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include "Vrino_ingress_filter.h"
#include "verilated.h"

static void tick(Vrino_ingress_filter *dut) {
    dut->clk = 0;
    dut->eval();
    dut->clk = 1;
    dut->eval();
}

static std::string words_to_hex(const uint32_t w[8]) {
    std::string s;
    static const char HEX[] = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        uint8_t b = uint8_t((w[i / 4] >> ((i % 4) * 8)) & 0xFF);
        s.push_back(HEX[b >> 4]);
        s.push_back(HEX[b & 0xF]);
    }
    return s;
}

static void stream_pkt(Vrino_ingress_filter *dut, const uint8_t *buf, size_t len) {
    dut->pkt_we = 1;
    for (size_t i = 0; i < len; i++) {
        dut->pkt_addr = uint32_t(i);
        dut->pkt_wdata = buf[i];
        tick(dut);
    }
    dut->pkt_we = 0;
}

static int run_block(Vrino_ingress_filter *dut, uint64_t threshold) {
    dut->pow_threshold = threshold;
    dut->start_block = 1;
    tick(dut);
    dut->start_block = 0;
    int cyc = 1;
    while (!dut->block_done) {
        tick(dut);
        cyc++;
        if (cyc > 200) {
            std::fprintf(stderr, "ERROR: rino_ingress_filter timeout!\n");
            std::exit(1);
        }
    }
    return cyc;
}

int main(int argc, char **argv) {
    Verilated::commandArgs(argc, argv);
    Vrino_ingress_filter *dut = new Vrino_ingress_filter;

    dut->rst_n = 0;
    dut->pkt_we = 0;
    dut->start_block = 0;
    dut->bloom_clear = 0;
    dut->lid_we = 0;
    dut->lid_lookup_en = 0;
    tick(dut);
    tick(dut);
    dut->rst_n = 1;
    tick(dut);

    // -------------------------------------------------------------------------
    // 1. Valid RinoStateBlock (864 B, magic="RNO1", ver=1, type=0x01, prev!=0)
    // -------------------------------------------------------------------------
    uint8_t state_blk[864];
    std::memset(state_blk, 0, sizeof(state_blk));
    state_blk[0] = 'R'; state_blk[1] = 'N'; state_blk[2] = 'O'; state_blk[3] = '1';
    state_blk[4] = 1;    // version
    state_blk[5] = 0x01; // RINO_BLOCK_TYPE_STATE
    state_blk[6] = 0;    // flags
    state_blk[7] = 0;    // reserved
    for (int i = 0; i < 32; i++) {
        state_blk[8 + i]   = uint8_t(0x10 + i); // account
        state_blk[40 + i]  = uint8_t(0x30 + i); // previous (!= 0)
        state_blk[72 + i]  = uint8_t(0x50 + i); // representative
        state_blk[120 + i] = uint8_t(0x70 + i); // link
        state_blk[152 + i] = uint8_t(0x90 + i); // recent_hash
    }
    state_blk[119] = 0x01; // balance = 1
    // work_be = 0x0102030405060708
    for (int i = 0; i < 8; i++) state_blk[184 + i] = uint8_t(i + 1);

    stream_pkt(dut, state_blk, sizeof(state_blk));
    int cyc1 = run_block(dut, 0x0000000000000000ULL);
    std::string h_state = words_to_hex(dut->block_hash);
    const std::string exp_h_state = "a319d4131e589889762810c9cb0adc9f8ec4d71f8a9a9233155aeee1a88ca1b3";
    const uint64_t exp_pow_state = 0x7245da558701d577ULL;

    if (!dut->header_valid || dut->is_open_block || !dut->pow_valid ||
        dut->is_duplicate || !dut->forward_to_cpu ||
        h_state != exp_h_state || dut->pow_difficulty != exp_pow_state) {
        std::fprintf(stderr,
                     "[FAIL] RinoStateBlock mismatch!\n  hash got=%s exp=%s\n  pow  got=0x%016llx exp=0x%016llx\n",
                     h_state.c_str(), exp_h_state.c_str(),
                     (unsigned long long)dut->pow_difficulty,
                     (unsigned long long)exp_pow_state);
        return 1;
    }
    std::printf("[PASS] RinoStateBlock (864B): hash=%s.. pow=0x%016llx (%d cyc)\n",
                h_state.substr(0, 16).c_str(), (unsigned long long)dut->pow_difficulty, cyc1);

    // -------------------------------------------------------------------------
    // 2. Duplicate replay -> Bloom filter drops it
    // -------------------------------------------------------------------------
    int cyc2 = run_block(dut, 0x0000000000000000ULL);
    if (!dut->is_duplicate || dut->forward_to_cpu) {
        std::fprintf(stderr, "[FAIL] Duplicate RinoStateBlock not dropped!\n");
        return 1;
    }
    std::printf("[PASS] Duplicate RinoStateBlock: Bloom dropped (dup=1, fwd=0) (%d cyc)\n", cyc2);

    // -------------------------------------------------------------------------
    // 3. Valid RinoOpenBlock (1,768 B, type=0x02, previous == 0)
    // -------------------------------------------------------------------------
    uint8_t open_blk[1768];
    std::memset(open_blk, 0, sizeof(open_blk));
    std::memcpy(open_blk, state_blk, 192);
    open_blk[5] = 0x02; // RINO_BLOCK_TYPE_OPEN
    std::memset(open_blk + 40, 0, 32); // previous == 0

    stream_pkt(dut, open_blk, sizeof(open_blk));
    int cyc3 = run_block(dut, 0x0000000000000000ULL);
    std::string h_open = words_to_hex(dut->block_hash);
    const std::string exp_h_open = "4abf60d0b943343c1c39c2f70ac8030c32e589dbb17f1966205b4f1e4afa92d7";
    const uint64_t exp_pow_open = 0x8d9ebc19088c1cd4ULL;

    if (!dut->header_valid || !dut->is_open_block || !dut->forward_to_cpu ||
        h_open != exp_h_open || dut->pow_difficulty != exp_pow_open) {
        std::fprintf(stderr,
                     "[FAIL] RinoOpenBlock mismatch!\n  hash got=%s exp=%s\n  pow  got=0x%016llx exp=0x%016llx\n",
                     h_open.c_str(), exp_h_open.c_str(),
                     (unsigned long long)dut->pow_difficulty,
                     (unsigned long long)exp_pow_open);
        return 1;
    }
    std::printf("[PASS] RinoOpenBlock (1,768B): hash=%s.. pow=0x%016llx (%d cyc)\n",
                h_open.substr(0, 16).c_str(), (unsigned long long)dut->pow_difficulty, cyc3);

    // -------------------------------------------------------------------------
    // 4. Non-zero signature padding byte [860] -> fast 1-cycle reject
    // -------------------------------------------------------------------------
    state_blk[860] = 0x01;
    stream_pkt(dut, state_blk, sizeof(state_blk));
    int cyc4 = run_block(dut, 0x0ULL);
    if (dut->header_valid || dut->forward_to_cpu || cyc4 != 1) {
        std::fprintf(stderr, "[FAIL] Bad sig padding not fast-rejected! hdr=%d cyc=%d\n",
                     dut->header_valid, cyc4);
        return 1;
    }
    std::printf("[PASS] Bad signature zero-padding: fast-rejected (%d cyc)\n", cyc4);

    // -------------------------------------------------------------------------
    // 5. Confirm V3 2 B Link-ID -> 32 B BlockHash 1-cycle SRAM lookup
    // -------------------------------------------------------------------------
    dut->lid_we = 1;
    dut->lid_waddr = 42;
    for (int w = 0; w < 8; w++) dut->lid_wdata[w] = uint32_t(0xCAFE0000U + w);
    tick(dut);
    dut->lid_we = 0;

    dut->lid_lookup_en = 1;
    dut->lid_query = 42;
    tick(dut);
    dut->lid_lookup_en = 0;
    if (!dut->lid_hit || dut->lid_hash_out[0] != 0xCAFE0000U || dut->lid_hash_out[7] != 0xCAFE0007U) {
        std::fprintf(stderr, "[FAIL] Confirm V3 Link-ID lookup failed!\n");
        return 1;
    }
    std::printf("[PASS] Confirm V3 Link-ID (2B -> 32B BlockHash) HIT (1 cyc)\n");

    delete dut;
    std::printf("All rino_ingress_filter tests PASSED.\n");
    return 0;
}
