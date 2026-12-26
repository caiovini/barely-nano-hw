// =============================================================================
// tb_blake2b_pow.cpp — Golden Vector Testbench for blake2b_pow.sv
// =============================================================================
// Verifies Nano Live Genesis block Proof-of-Work:
//   root       = E89208DD038FBB269987689621D52292AE9C35941A7484756ECCED92A65093BA
//   work_nonce = 0x62F05417DD3FB691
//   threshold  = 0xFFFFFFC000000000 (Nano V1 base threshold)
// =============================================================================

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "Vblake2b_pow.h"
#include "verilated.h"

static void tick(Vblake2b_pow *dut) {
    dut->clk = 0;
    dut->eval();
    dut->clk = 1;
    dut->eval();
}

static std::vector<uint8_t> hex_to_bytes(const char *hex) {
    size_t len = std::strlen(hex);
    std::vector<uint8_t> out(len / 2);
    for (size_t i = 0; i < out.size(); i++) {
        unsigned int v = 0;
        std::sscanf(hex + 2 * i, "%2x", &v);
        out[i] = static_cast<uint8_t>(v);
    }
    return out;
}

static void run_pow(Vblake2b_pow *dut,
                    uint64_t work_nonce,
                    const char *root_hex,
                    uint64_t threshold,
                    bool expect_valid,
                    const char *name) {
    auto root = hex_to_bytes(root_hex);
    for (int w = 0; w < 8; w++) {
        dut->root[w] = static_cast<uint32_t>(root[4 * w + 0]) |
                       (static_cast<uint32_t>(root[4 * w + 1]) << 8) |
                       (static_cast<uint32_t>(root[4 * w + 2]) << 16) |
                       (static_cast<uint32_t>(root[4 * w + 3]) << 24);
    }
    dut->work_nonce = work_nonce;
    dut->has_recent_hash = 0;
    for (int w = 0; w < 8; w++) dut->recent_hash[w] = 0;
    dut->threshold = threshold;

    dut->start = 1;
    tick(dut);
    dut->start = 0;

    int cyc = 0;
    while (!dut->done) {
        tick(dut);
        cyc++;
        if (cyc > 50) {
            std::fprintf(stderr, "ERROR: blake2b_pow timeout!\n");
            std::exit(1);
        }
    }

    bool valid = (dut->pow_valid != 0);
    if (valid != expect_valid) {
        std::fprintf(stderr,
                     "[FAIL] %s: diff=0x%016llx valid=%d expected=%d\n",
                     name,
                     static_cast<unsigned long long>(dut->difficulty_out),
                     valid ? 1 : 0,
                     expect_valid ? 1 : 0);
        std::exit(1);
    }
    std::printf("[PASS] %-38s diff=0x%016llx valid=%d (%d cycles)\n",
                name,
                static_cast<unsigned long long>(dut->difficulty_out),
                valid ? 1 : 0,
                cyc);
}

int main(int argc, char **argv) {
    Verilated::commandArgs(argc, argv);
    Vblake2b_pow *dut = new Vblake2b_pow;

    dut->rst_n = 0;
    dut->start = 0;
    tick(dut);
    tick(dut);
    dut->rst_n = 1;
    tick(dut);

    // Nano Live Genesis OpenBlock PoW (valid against 0xFFFFFFC000000000)
    run_pow(dut,
            0x62F05417DD3FB691ULL,
            "E89208DD038FBB269987689621D52292AE9C35941A7484756ECCED92A65093BA",
            0xFFFFFFC000000000ULL,
            true,
            "Nano Live Genesis PoW (valid)");

    // Invalid nonce (flipped LSB) should fail threshold
    run_pow(dut,
            0x62F05417DD3FB690ULL,
            "E89208DD038FBB269987689621D52292AE9C35941A7484756ECCED92A65093BA",
            0xFFFFFFC000000000ULL,
            false,
            "Nano Live Genesis PoW (bad nonce)");

    delete dut;
    std::printf("All blake2b_pow tests PASSED.\n");
    return 0;
}
