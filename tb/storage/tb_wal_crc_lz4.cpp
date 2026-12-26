// =============================================================================
// tb_wal_crc_lz4.cpp — Golden Vector Testbench for wal_crc_lz4_dma.sv
// =============================================================================
// Verifies:
//   1. Exact bit-for-bit `barely-nano/common/src/storage/wal.rs` WAL_CMT2
//      checksum across single-page and multi-page chained streams
//   2. Standard LZ4 block decompression round-trip on:
//      a) Sparse 4 KB slotted B-Tree page (verifies > 3x compression ratio)
//      b) Dense pseudo-random 4 KB page (verifies lossless incompressible path)
// =============================================================================

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "Vwal_crc_lz4_dma.h"
#include "verilated.h"

static void tick(Vwal_crc_lz4_dma *dut) {
    dut->clk = 0;
    dut->eval();
    dut->clk = 1;
    dut->eval();
}

static uint64_t sw_wal_checksum(const uint8_t page[4096], uint64_t h) {
    for (int i = 0; i < 4096; i += 8) {
        uint64_t v = 0;
        for (int b = 0; b < 8; b++) v |= uint64_t(page[i + b]) << (8 * b);
        h = (h ^ v) * 0x9E3779B97F4A7C15ULL;
        h ^= (h >> 32);
    }
    return h;
}

// Standard LZ4 block decompressor
static std::vector<uint8_t> lz4_decompress(const uint8_t *src, size_t src_len) {
    std::vector<uint8_t> out;
    size_t p = 0;
    while (p < src_len) {
        uint8_t token = src[p++];
        size_t lit_len = token >> 4;
        if (lit_len == 15) {
            uint8_t s;
            do {
                if (p >= src_len) { std::fprintf(stderr, "LZ4 truncated lit_len\n"); std::exit(1); }
                s = src[p++];
                lit_len += s;
            } while (s == 255);
        }
        if (p + lit_len > src_len) {
            std::fprintf(stderr, "LZ4 truncated literals\n");
            std::exit(1);
        }
        for (size_t i = 0; i < lit_len; i++) out.push_back(src[p++]);
        if (p == src_len) break; // End of LZ4 block

        if (p + 2 > src_len) { std::fprintf(stderr, "LZ4 truncated offset\n"); std::exit(1); }
        uint16_t off = uint16_t(src[p]) | (uint16_t(src[p + 1]) << 8);
        p += 2;
        if (off == 0 || off > out.size()) {
            std::fprintf(stderr, "LZ4 invalid offset %u at out.size=%zu\n", off, out.size());
            std::exit(1);
        }
        size_t match_len = (token & 0x0F) + 4;
        if ((token & 0x0F) == 15) {
            uint8_t s;
            do {
                if (p >= src_len) { std::fprintf(stderr, "LZ4 truncated ml\n"); std::exit(1); }
                s = src[p++];
                match_len += s;
            } while (s == 255);
        }
        for (size_t i = 0; i < match_len; i++) {
            out.push_back(out[out.size() - off]);
        }
    }
    return out;
}

static void load_page(Vwal_crc_lz4_dma *dut, const uint8_t page[4096]) {
    dut->in_we = 1;
    for (int i = 0; i < 4096; i++) {
        dut->in_addr = i;
        dut->in_wdata = page[i];
        tick(dut);
    }
    dut->in_we = 0;
}

static int run_dma(Vwal_crc_lz4_dma *dut, bool init_seed, uint64_t seed_in, bool en_lz4) {
    dut->init_seed = init_seed ? 1 : 0;
    dut->seed_in = seed_in;
    dut->enable_lz4 = en_lz4 ? 1 : 0;
    dut->start = 1;
    tick(dut);
    dut->start = 0;
    int cyc = 1;
    while (!dut->done) {
        tick(dut);
        cyc++;
        if (cyc > 120000) {
            std::fprintf(stderr, "ERROR: wal_crc_lz4_dma timeout!\n");
            std::exit(1);
        }
    }
    return cyc;
}

int main(int argc, char **argv) {
    Verilated::commandArgs(argc, argv);
    Vwal_crc_lz4_dma *dut = new Vwal_crc_lz4_dma;

    dut->rst_n = 0;
    dut->start = 0;
    dut->in_we = 0;
    tick(dut);
    tick(dut);
    dut->rst_n = 1;
    tick(dut);

    // -------------------------------------------------------------------------
    // Test 1: Sparse 4 KB slotted B-Tree page (header + 10 cells + zero gap)
    // -------------------------------------------------------------------------
    uint8_t sparse[4096];
    std::memset(sparse, 0, sizeof(sparse));
    sparse[0] = 1;
    sparse[1] = 10;
    sparse[7] = 1;
    for (int c = 0; c < 10; c++) {
        int off = 4096 - (c + 1) * 80;
        sparse[off] = 33;
        sparse[off + 1] = 44;
        for (int k = 0; k < 33; k++) sparse[off + 3 + k] = uint8_t((c * 7 + k) & 0xFF);
        for (int v = 0; v < 44; v++) sparse[off + 36 + v] = uint8_t((0x50 + v) & 0xFF);
    }

    uint64_t exp_chk1 = sw_wal_checksum(sparse, 0x243F6A8885A308D3ULL);
    load_page(dut, sparse);
    int cyc1 = run_dma(dut, true, 0, true);

    if (dut->wal_checksum != exp_chk1) {
        std::fprintf(stderr, "[FAIL] Sparse WAL_CMT2 checksum mismatch: got=0x%016llx exp=0x%016llx\n",
                     (unsigned long long)dut->wal_checksum, (unsigned long long)exp_chk1);
        return 1;
    }

    std::vector<uint8_t> comp1(dut->comp_len);
    for (size_t i = 0; i < comp1.size(); i++) {
        dut->out_addr = uint32_t(i);
        tick(dut); // 1-cycle synchronous BRAM read
        comp1[i] = dut->out_rdata;
    }
    auto decomp1 = lz4_decompress(comp1.data(), comp1.size());
    if (decomp1.size() != 4096 || std::memcmp(decomp1.data(), sparse, 4096) != 0) {
        std::fprintf(stderr, "[FAIL] Sparse LZ4 round-trip mismatch! decomp_len=%zu\n", decomp1.size());
        return 1;
    }
    if (!dut->comp_saved || comp1.size() > 1200) {
        std::fprintf(stderr, "[FAIL] Expected strong compression on sparse page, got %zu B\n", comp1.size());
        return 1;
    }
    std::printf("[PASS] Sparse B-Tree Page: WAL_CMT2 exact + LZ4 4096B -> %zuB (%.2fx) (%d cycles)\n",
                comp1.size(), 4096.0 / double(comp1.size()), cyc1);

    // -------------------------------------------------------------------------
    // Test 2: Multi-page chained WAL_CMT2 checksum + dense pseudo-random page
    // -------------------------------------------------------------------------
    uint8_t dense[4096];
    uint32_t lfsr = 0xDEADBEEFU;
    for (int i = 0; i < 4096; i++) {
        lfsr ^= lfsr << 13;
        lfsr ^= lfsr >> 17;
        lfsr ^= lfsr << 5;
        dense[i] = uint8_t(lfsr & 0xFF);
    }

    uint64_t exp_chk2 = sw_wal_checksum(dense, exp_chk1);
    load_page(dut, dense);
    int cyc2 = run_dma(dut, false, exp_chk1, true);

    if (dut->wal_checksum != exp_chk2) {
        std::fprintf(stderr, "[FAIL] Chained WAL_CMT2 checksum mismatch!\n");
        return 1;
    }

    std::vector<uint8_t> comp2(dut->comp_len);
    for (size_t i = 0; i < comp2.size(); i++) {
        dut->out_addr = uint32_t(i);
        tick(dut); // 1-cycle synchronous BRAM read
        comp2[i] = dut->out_rdata;
    }
    auto decomp2 = lz4_decompress(comp2.data(), comp2.size());
    if (decomp2.size() != 4096 || std::memcmp(decomp2.data(), dense, 4096) != 0) {
        std::fprintf(stderr, "[FAIL] Dense LZ4 round-trip mismatch! decomp_len=%zu\n", decomp2.size());
        return 1;
    }
    std::printf("[PASS] Dense Page: Chained WAL_CMT2 exact + LZ4 lossless (%zuB) (%d cycles)\n",
                comp2.size(), cyc2);

    delete dut;
    std::printf("All wal_crc_lz4_dma tests PASSED.\n");
    return 0;
}
