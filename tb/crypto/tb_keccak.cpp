// =============================================================================
// tb_keccak.cpp — FIPS 202 Golden Vector Testbench for keccak_f1600.sv
// =============================================================================
// Verifies SHAKE256("") and SHAKE256("abc") (32-byte XOF outputs) using
// hardware Keccak-f[1600] (rate = 136 bytes, domain suffix = 0x1F, pad = 0x80).
// =============================================================================

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "Vkeccak_f1600.h"
#include "verilated.h"

static void tick(Vkeccak_f1600 *dut) {
    dut->clk = 0;
    dut->eval();
    dut->clk = 1;
    dut->eval();
}

static std::string bytes_to_hex(const uint8_t *data, size_t len) {
    std::string s;
    static const char HEX[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        s.push_back(HEX[data[i] >> 4]);
        s.push_back(HEX[data[i] & 0xF]);
    }
    return s;
}

static std::vector<uint8_t> hw_shake256(Vkeccak_f1600 *dut,
                                        const uint8_t *msg,
                                        size_t len,
                                        size_t out_len,
                                        int *out_cycles) {
    uint8_t state[200];
    std::memset(state, 0, sizeof(state));

    // Absorb (single block for len < 136)
    for (size_t i = 0; i < len; i++) {
        state[i] ^= msg[i];
    }
    state[len] ^= 0x1F;
    state[135] ^= 0x80;

    for (int w = 0; w < 50; w++) {
        dut->state_in[w] = static_cast<uint32_t>(state[4 * w + 0]) |
                           (static_cast<uint32_t>(state[4 * w + 1]) << 8) |
                           (static_cast<uint32_t>(state[4 * w + 2]) << 16) |
                           (static_cast<uint32_t>(state[4 * w + 3]) << 24);
    }

    dut->start = 1;
    tick(dut);
    dut->start = 0;

    int cyc = 0;
    while (!dut->done) {
        tick(dut);
        cyc++;
        if (cyc > 100) {
            std::fprintf(stderr, "ERROR: keccak_f1600 timeout!\n");
            std::exit(1);
        }
    }
    *out_cycles = cyc;

    std::vector<uint8_t> out(out_len);
    for (size_t i = 0; i < out_len; i++) {
        uint32_t w = dut->state_out[i / 4];
        out[i] = static_cast<uint8_t>((w >> ((i % 4) * 8)) & 0xFF);
    }
    return out;
}

static void check_shake256(Vkeccak_f1600 *dut,
                           const char *name,
                           const char *msg,
                           const char *expected_hex) {
    int cycles = 0;
    auto got = hw_shake256(dut,
                           reinterpret_cast<const uint8_t *>(msg),
                           std::strlen(msg),
                           32,
                           &cycles);
    std::string got_hex = bytes_to_hex(got.data(), got.size());
    if (got_hex != expected_hex) {
        std::fprintf(stderr, "[FAIL] %s\n  got: %s\n  exp: %s\n",
                     name, got_hex.c_str(), expected_hex);
        std::exit(1);
    }
    std::printf("[PASS] %-30s (%d cycles)\n", name, cycles);
}

int main(int argc, char **argv) {
    Verilated::commandArgs(argc, argv);
    Vkeccak_f1600 *dut = new Vkeccak_f1600;

    dut->rst_n = 0;
    dut->start = 0;
    dut->scrub = 0;
    tick(dut);
    tick(dut);
    dut->rst_n = 1;
    tick(dut);

    // FIPS 202 SHAKE256("", 256 bits)
    check_shake256(
        dut, "FIPS202 SHAKE256(\"\")", "",
        "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f");

    // FIPS 202 SHAKE256("abc", 256 bits)
    check_shake256(
        dut, "FIPS202 SHAKE256(\"abc\")", "abc",
        "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739");

    // Verify 1-cycle state scrub clears all 1600 state bits
    dut->scrub = 1;
    tick(dut);
    dut->scrub = 0;
    for (int w = 0; w < 50; w++) {
        if (dut->state_out[w] != 0) {
            std::fprintf(stderr, "[FAIL] State scrub failed at word %d: 0x%08x\n",
                         w, dut->state_out[w]);
            return 1;
        }
    }
    std::printf("[PASS] %-30s (1 cycle)\n", "State scrub zeroize (1600b)");

    delete dut;
    std::printf("All keccak_f1600 tests PASSED.\n");
    return 0;
}
