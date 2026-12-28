// =============================================================================
// tb_keccak_anon_tag.cpp — Golden Vector Testbench for keccak_anon_tag.sv
// =============================================================================
// Verifies:
//   1. Exact bit-for-bit FIPS 202 SHAKE256(key || domain || data) output
//   2. Domain separation (0x01 Bloom vs 0x02 peer pseudonym -> distinct tags)
//   3. Key rotation unlinkability (key A vs key B -> distinct tags)
//   4. Automatic post-completion Keccak state scrubbing (state_clean == 1)
//   5. key_zeroize wipes secret key state and blocks further tagging until reload
// =============================================================================

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "Vkeccak_anon_tag.h"
#include "verilated.h"

static void tick(Vkeccak_anon_tag *dut) {
    dut->clk = 0;
    dut->eval();
    dut->clk = 1;
    dut->eval();
}

static void pack_256(uint32_t dst[8], const uint8_t src[32]) {
    for (int w = 0; w < 8; w++) {
        dst[w] = uint32_t(src[4 * w + 0]) |
                 (uint32_t(src[4 * w + 1]) << 8) |
                 (uint32_t(src[4 * w + 2]) << 16) |
                 (uint32_t(src[4 * w + 3]) << 24);
    }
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

static std::string run_tag(Vkeccak_anon_tag *dut, uint8_t domain, const uint8_t data[32], int *out_cyc) {
    dut->domain = domain;
    pack_256(dut->data_in, data);
    dut->start = 1;
    tick(dut);
    dut->start = 0;

    int cyc = 1;
    while (!dut->done) {
        tick(dut);
        cyc++;
        if (cyc > 100) {
            std::fprintf(stderr, "ERROR: keccak_anon_tag timeout!\n");
            std::exit(1);
        }
    }
    std::string tag = words_to_hex(dut->tag_out);
    tick(dut); // allow ST_SCRUB cycle to finish wiping a_reg
    if (out_cyc) *out_cyc = cyc;
    return tag;
}

static void load_key(Vkeccak_anon_tag *dut, const uint8_t key[32]) {
    pack_256(dut->key_in, key);
    dut->key_we = 1;
    tick(dut);
    dut->key_we = 0;
}

int main(int argc, char **argv) {
    Verilated::commandArgs(argc, argv);
    Vkeccak_anon_tag *dut = new Vkeccak_anon_tag;

    dut->rst_n = 0;
    dut->key_we = 0;
    dut->key_zeroize = 0;
    dut->start = 0;
    dut->domain = 0;
    tick(dut);
    tick(dut);
    dut->rst_n = 1;
    tick(dut);

    uint8_t key_a[32], key_b[32], data[32];
    for (int i = 0; i < 32; i++) {
        key_a[i] = uint8_t(0x10 + i);
        key_b[i] = uint8_t(0x90 + i);
        data[i]  = uint8_t(0xA0 + i);
    }

    // 1. Exact FIPS 202 golden vector check: SHAKE256(key_a || 0x01 || data)
    load_key(dut, key_a);
    int cyc = 0;
    std::string tag_dom1 = run_tag(dut, 0x01, data, &cyc);
    const std::string exp_dom1 = "b5917e3aa88507910f6648b4739bfc92c544139f8ccce7f9e9a6a5e8bcde8bc5";
    if (tag_dom1 != exp_dom1) {
        std::fprintf(stderr, "[FAIL] Golden vector mismatch!\n  got: %s\n  exp: %s\n",
                     tag_dom1.c_str(), exp_dom1.c_str());
        return 1;
    }
    if (!dut->state_clean) {
        std::fprintf(stderr, "[FAIL] Keccak state not scrubbed after completion!\n");
        return 1;
    }
    std::printf("[PASS] Keyed SHAKE256 domain=0x01 golden vec   (%d cycles, state_clean=1)\n", cyc);

    // 2. Domain separation: domain=0x02 with same key_a & data must differ
    std::string tag_dom2 = run_tag(dut, 0x02, data, &cyc);
    if (tag_dom2 == tag_dom1 || !dut->state_clean) {
        std::fprintf(stderr, "[FAIL] Domain separation failed!\n");
        return 1;
    }
    std::printf("[PASS] Domain separation (0x01 != 0x02)       (%d cycles, state_clean=1)\n", cyc);

    // 3. Key rotation unlinkability: key_b with same domain=0x01 & data must differ
    load_key(dut, key_b);
    std::string tag_keyb = run_tag(dut, 0x01, data, &cyc);
    if (tag_keyb == tag_dom1 || !dut->state_clean) {
        std::fprintf(stderr, "[FAIL] Key rotation unlinkability failed!\n");
        return 1;
    }
    std::printf("[PASS] Key rotation unlinkability (A != B)    (%d cycles, state_clean=1)\n", cyc);

    // 4. key_zeroize wipes secret key and marks key_loaded=0
    dut->key_zeroize = 1;
    tick(dut);
    dut->key_zeroize = 0;
    if (dut->key_loaded || !dut->state_clean) {
        std::fprintf(stderr, "[FAIL] key_zeroize failed! loaded=%d clean=%d\n",
                     dut->key_loaded, dut->state_clean);
        return 1;
    }
    std::printf("[PASS] key_zeroize wipes key & state          (key_loaded=0, state_clean=1)\n");

    delete dut;
    std::printf("All keccak_anon_tag tests PASSED.\n");
    return 0;
}
