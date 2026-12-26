// =============================================================================
// tb_nano_ingress.cpp — Golden Vector Testbench for nano_ingress_filter.sv
// =============================================================================
// Verifies:
//   1. Exact 216-byte Nano StateBlock wire parsing & Blake2b-256 hashing
//   2. Parallel PoW verification (valid work -> forward_to_cpu=1; bad work -> 0)
//   3. SRAM Bloom deduplication (replaying the same block -> is_duplicate=1, drop)
//   4. 1-cycle ShortHashCache resolution (8-byte prefix -> full 32-byte BlockHash)
// =============================================================================

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "Vnano_ingress_filter.h"
#include "verilated.h"

static void tick(Vnano_ingress_filter *dut) {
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

static void load_block(Vnano_ingress_filter *dut, const uint8_t blk[216]) {
    dut->blk_we = 1;
    for (int i = 0; i < 216; i++) {
        dut->blk_addr = i;
        dut->blk_wdata = blk[i];
        tick(dut);
    }
    dut->blk_we = 0;
}

static int run_block(Vnano_ingress_filter *dut, uint64_t threshold) {
    dut->pow_threshold = threshold;
    dut->start_block = 1;
    tick(dut);
    dut->start_block = 0;
    int cyc = 1;
    while (!dut->block_done) {
        tick(dut);
        cyc++;
        if (cyc > 200) {
            std::fprintf(stderr, "ERROR: nano_ingress_filter timeout!\n");
            std::exit(1);
        }
    }
    return cyc;
}

int main(int argc, char **argv) {
    Verilated::commandArgs(argc, argv);
    Vnano_ingress_filter *dut = new Vnano_ingress_filter;

    dut->rst_n = 0;
    dut->blk_we = 0;
    dut->start_block = 0;
    dut->bloom_clear = 0;
    dut->shc_lookup_en = 0;
    dut->shc_prefix = 0;
    tick(dut);
    tick(dut);
    dut->rst_n = 1;
    tick(dut);

    // Construct a 216-byte Nano StateBlock (open block: previous == 0 -> root == account)
    // Use Nano Live Genesis account + its known valid PoW nonce 0x62F05417DD3FB691!
    uint8_t blk[216];
    std::memset(blk, 0, sizeof(blk));
    const uint8_t gen_acct[32] = {
        0xE8, 0x92, 0x08, 0xDD, 0x03, 0x8F, 0xBB, 0x26,
        0x99, 0x87, 0x68, 0x96, 0x21, 0xD5, 0x22, 0x92,
        0xAE, 0x9C, 0x35, 0x94, 0x1A, 0x74, 0x84, 0x75,
        0x6E, 0xCC, 0xED, 0x92, 0xA6, 0x50, 0x93, 0xBA
    };
    std::memcpy(blk + 0,  gen_acct, 32); // account
    // previous [32..63] = 0 -> root = account
    std::memcpy(blk + 64, gen_acct, 32); // representative
    blk[111] = 0x01;                     // balance = 1 raw (big-endian)
    std::memcpy(blk + 112, gen_acct, 32);// link
    // work (big-endian on wire): 0x62F05417DD3FB691
    const uint8_t work_be[8] = {0x62, 0xF0, 0x54, 0x17, 0xDD, 0x3F, 0xB6, 0x91};
    std::memcpy(blk + 208, work_be, 8);

    // 1. Valid fresh StateBlock -> pow_valid=1, is_duplicate=0, forward_to_cpu=1
    load_block(dut, blk);
    int cyc1 = run_block(dut, 0xFFFFFFC000000000ULL);
    std::string h1 = words_to_hex(dut->block_hash);
    const std::string exp_h1 = "d0b38732a0b13a1b890ef6c065f3859f7096489705b72090c2b671b0b3da78f4";
    if (!dut->pow_valid || dut->is_duplicate || !dut->forward_to_cpu || h1 != exp_h1) {
        std::fprintf(stderr, "[FAIL] Fresh valid StateBlock! pow=%d dup=%d fwd=%d hash=%s exp=%s\n",
                     dut->pow_valid, dut->is_duplicate, dut->forward_to_cpu,
                     h1.c_str(), exp_h1.c_str());
        return 1;
    }
    std::printf("[PASS] Fresh StateBlock: hash=%s.. pow=1 dup=0 fwd=1 (%d cycles)\n",
                h1.substr(0, 16).c_str(), cyc1);

    // 2. Replay same StateBlock -> Bloom filter drops it (is_duplicate=1, forward_to_cpu=0)
    int cyc2 = run_block(dut, 0xFFFFFFC000000000ULL);
    if (!dut->pow_valid || !dut->is_duplicate || dut->forward_to_cpu) {
        std::fprintf(stderr, "[FAIL] Duplicate StateBlock not dropped! pow=%d dup=%d fwd=%d\n",
                     dut->pow_valid, dut->is_duplicate, dut->forward_to_cpu);
        return 1;
    }
    std::printf("[PASS] Duplicate StateBlock: Bloom dropped (dup=1, fwd=0) (%d cycles)\n", cyc2);

    // 3. 1-cycle ShortHashCache lookup using first 8 bytes (LE u64) of block_hash
    uint64_t prefix = uint64_t(dut->block_hash[0]) | (uint64_t(dut->block_hash[1]) << 32);
    dut->shc_lookup_en = 1;
    dut->shc_prefix = prefix;
    tick(dut);
    dut->shc_lookup_en = 0;
    std::string resolved = words_to_hex(dut->shc_hash_out);
    if (!dut->shc_hit || resolved != h1) {
        std::fprintf(stderr, "[FAIL] ShortHashCache miss or mismatch! hit=%d got=%s exp=%s\n",
                     dut->shc_hit, resolved.c_str(), h1.c_str());
        return 1;
    }
    std::printf("[PASS] ShortHashCache 8B prefix -> 32B BlockHash HIT (1 cycle)\n");

    // 4. ShortHashCache miss on unknown prefix
    dut->shc_lookup_en = 1;
    dut->shc_prefix = prefix ^ 0x123456789ABCDEF0ULL;
    tick(dut);
    dut->shc_lookup_en = 0;
    if (dut->shc_hit) {
        std::fprintf(stderr, "[FAIL] Unexpected ShortHashCache hit on unknown prefix!\n");
        return 1;
    }
    std::printf("[PASS] ShortHashCache unknown prefix -> MISS (1 cycle)\n");

    // 5. Invalid PoW on a fresh block -> dropped before CPU & NOT inserted into Bloom/SHC
    blk[111] = 0x02; // different balance -> new hash
    blk[215] ^= 0x01; // corrupt PoW work
    load_block(dut, blk);
    int cyc5 = run_block(dut, 0xFFFFFFC000000000ULL);
    if (dut->pow_valid || dut->forward_to_cpu) {
        std::fprintf(stderr, "[FAIL] Bad PoW block not dropped!\n");
        return 1;
    }
    std::printf("[PASS] Invalid PoW StateBlock: dropped at line rate (pow=0, fwd=0) (%d cycles)\n", cyc5);

    delete dut;
    std::printf("All nano_ingress_filter tests PASSED.\n");
    return 0;
}
