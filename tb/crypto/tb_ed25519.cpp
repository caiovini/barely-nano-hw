// =============================================================================
// tb_ed25519.cpp — Golden Vector Testbench for ed25519_verify.sv
// =============================================================================
// Verifies RSNano / barely-nano Ed25519 (Blake2b-512) signature verification:
//   1. Nano Dev/Test Genesis block signature (from barely-nano/core/src/crypto_tests.rs)
//   2. Nano Live Mainnet Genesis block signature
//   3. Tampered message hash (must reject)
//   4. Malleable signature with s[31] & 0xE0 != 0 (must reject immediately in 1 cycle)
//   5. Tampered signature R (must reject)
// =============================================================================

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "Ved25519_verify.h"
#include "verilated.h"

static void tick(Ved25519_verify *dut) {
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

static void pack_256(uint32_t dst[8], const uint8_t src[32]) {
    for (int w = 0; w < 8; w++) {
        dst[w] = static_cast<uint32_t>(src[4 * w + 0]) |
                 (static_cast<uint32_t>(src[4 * w + 1]) << 8) |
                 (static_cast<uint32_t>(src[4 * w + 2]) << 16) |
                 (static_cast<uint32_t>(src[4 * w + 3]) << 24);
    }
}

static void run_verify(Ved25519_verify *dut,
                       const char *name,
                       const char *pk_hex,
                       const char *msg_hex,
                       const char *sig_hex,
                       bool expect_valid) {
    auto pk  = hex_to_bytes(pk_hex);
    auto msg = hex_to_bytes(msg_hex);
    auto sig = hex_to_bytes(sig_hex);

    pack_256(dut->pub_key, pk.data());
    pack_256(dut->msg_hash, msg.data());
    pack_256(dut->sig_r, sig.data());
    pack_256(dut->sig_s, sig.data() + 32);

    dut->start = 1;
    tick(dut);
    dut->start = 0;

    int cyc = 1;
    while (!dut->done) {
        tick(dut);
        cyc++;
        if (cyc > 200000) {
            std::fprintf(stderr, "[FAIL] %s: timeout after %d cycles!\n", name, cyc);
            std::exit(1);
        }
    }

    bool valid = (dut->sig_valid != 0);
    if (valid != expect_valid) {
        std::fprintf(stderr, "[FAIL] %s: valid=%d expected=%d (%d cycles)\n",
                     name, valid ? 1 : 0, expect_valid ? 1 : 0, cyc);
        std::exit(1);
    }
    std::printf("[PASS] %-42s valid=%d (%d cycles)\n",
                name, valid ? 1 : 0, cyc);
}

int main(int argc, char **argv) {
    Verilated::commandArgs(argc, argv);
    Ved25519_verify *dut = new Ved25519_verify;

    dut->rst_n = 0;
    dut->start = 0;
    tick(dut);
    tick(dut);
    dut->rst_n = 1;
    tick(dut);

    // 1. Nano Dev Genesis OpenBlock Signature
    // Account: B0311EA55708D6A53C75CDBF88300259C6D018522FE3D4D0A242E431F9E8B6D0
    // Hash:    Blake2b-256(pk || pk || pk) = 04270D7F11C4B2B472F2854C5A59F2A7E84226CE9ED799DE75744BD7D85FC9D9
    run_verify(
        dut,
        "Nano Dev Genesis OpenBlock Signature",
        "B0311EA55708D6A53C75CDBF88300259C6D018522FE3D4D0A242E431F9E8B6D0",
        "04270D7F11C4B2B472F2854C5A59F2A7E84226CE9ED799DE75744BD7D85FC9D9",
        "ECDA914373A2F0CA1296475BAEE40500A7F0A7AD72A5A80C81D7FAB7F6C802B2"
        "CC7DB50F5DD0FB25B2EF11761FA7344A158DD5A700B21BD47DE5BD0F63153A02",
        true);

    // 2. Nano Live Mainnet Genesis OpenBlock Signature
    // Account: E89208DD038FBB269987689621D52292AE9C35941A7484756ECCED92A65093BA
    // Hash:    991CF190094C00F0B68E2E5F75F6BEE95A2E0BD93CEAA4A6734DB9F19B728948
    run_verify(
        dut,
        "Nano Live Mainnet Genesis Signature",
        "E89208DD038FBB269987689621D52292AE9C35941A7484756ECCED92A65093BA",
        "991CF190094C00F0B68E2E5F75F6BEE95A2E0BD93CEAA4A6734DB9F19B728948",
        "9F0C933C8ADE004D808EA1985FA746A7E95BA2A38F867640F53EC8F180BDFE9E"
        "2C1268DEAD7C2664F356E37ABA362BC58E46DBA03E523A7B5A19E4B6EB12BB02",
        true);

    // 3. Tampered message hash (1 bit flipped) -> must reject
    run_verify(
        dut,
        "Tampered Message Hash (reject)",
        "E89208DD038FBB269987689621D52292AE9C35941A7484756ECCED92A65093BA",
        "991CF190094C00F0B68E2E5F75F6BEE95A2E0BD93CEAA4A6734DB9F19B728949",
        "9F0C933C8ADE004D808EA1985FA746A7E95BA2A38F867640F53EC8F180BDFE9E"
        "2C1268DEAD7C2664F356E37ABA362BC58E46DBA03E523A7B5A19E4B6EB12BB02",
        false);

    // 4. Malleable signature: s[31] = 0x22 (s[31] & 0xE0 != 0) -> fast 1-cycle reject
    run_verify(
        dut,
        "Malleable S scalar s[31]&0xE0!=0 (reject)",
        "E89208DD038FBB269987689621D52292AE9C35941A7484756ECCED92A65093BA",
        "991CF190094C00F0B68E2E5F75F6BEE95A2E0BD93CEAA4A6734DB9F19B728948",
        "9F0C933C8ADE004D808EA1985FA746A7E95BA2A38F867640F53EC8F180BDFE9E"
        "2C1268DEAD7C2664F356E37ABA362BC58E46DBA03E523A7B5A19E4B6EB12BB22",
        false);

    // 5. Tampered signature R (1 bit flipped) -> must reject
    run_verify(
        dut,
        "Tampered Signature R (reject)",
        "E89208DD038FBB269987689621D52292AE9C35941A7484756ECCED92A65093BA",
        "991CF190094C00F0B68E2E5F75F6BEE95A2E0BD93CEAA4A6734DB9F19B728948",
        "9E0C933C8ADE004D808EA1985FA746A7E95BA2A38F867640F53EC8F180BDFE9E"
        "2C1268DEAD7C2664F356E37ABA362BC58E46DBA03E523A7B5A19E4B6EB12BB02",
        false);

    delete dut;
    std::printf("All ed25519_verify tests PASSED.\n");
    return 0;
}
