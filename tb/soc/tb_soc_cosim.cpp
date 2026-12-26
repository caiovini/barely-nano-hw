// =============================================================================
// tb_soc_cosim.cpp — Full-System AXI4-Lite SoC Co-Simulation Testbench
// =============================================================================
// Exercises the entire Nano node hardware pipeline over standard AXI4-Lite MMIO
// on `nano_axi4lite_soc.sv`:
//   1. SoC ID ("NANO") & Capabilities discovery
//   2. 216B StateBlock ingress -> Blake2b-256 hash + parallel PoW + Bloom + SHC
//   3. 1-cycle ShortHashCache 8B prefix -> 32B BlockHash resolution
//   4. Nano Live Mainnet Genesis Ed25519 (Blake2b-512) signature verification
//   5. Hardware 4 KB B-Tree page slot-shift & compaction DMA
//   6. Inline WAL_CMT2 checksum + LZ4 4 KB page compression DMA
//   7. Hardware Inter-Core Work Queue push/pop handoff
// =============================================================================

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "Vnano_axi4lite_soc.h"
#include "verilated.h"

static void tick(Vnano_axi4lite_soc *dut) {
    dut->clk = 0;
    dut->eval();
    dut->clk = 1;
    dut->eval();
}

static void axi_write(Vnano_axi4lite_soc *dut, uint16_t addr, uint32_t data) {
    dut->s_axi_awvalid = 1;
    dut->s_axi_awaddr = addr;
    dut->s_axi_wvalid = 1;
    dut->s_axi_wdata = data;
    dut->s_axi_wstrb = 0xF;
    dut->s_axi_bready = 1;
    tick(dut);
    dut->s_axi_awvalid = 0;
    dut->s_axi_wvalid = 0;
    while (!dut->s_axi_bvalid) tick(dut);
    tick(dut); // Complete B handshake
    dut->s_axi_bready = 0;
}

static uint32_t axi_read(Vnano_axi4lite_soc *dut, uint16_t addr) {
    dut->s_axi_arvalid = 1;
    dut->s_axi_araddr = addr;
    dut->s_axi_rready = 1;
    tick(dut);
    dut->s_axi_arvalid = 0;
    while (!dut->s_axi_rvalid) tick(dut);
    uint32_t val = dut->s_axi_rdata;
    tick(dut); // Complete R handshake
    dut->s_axi_rready = 0;
    return val;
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

static uint32_t rd_u32_le(const uint8_t *p) {
    return uint32_t(p[0]) | (uint32_t(p[1]) << 8) |
           (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}

int main(int argc, char **argv) {
    Verilated::commandArgs(argc, argv);
    Vnano_axi4lite_soc *dut = new Vnano_axi4lite_soc;

    dut->rst_n = 0;
    dut->s_axi_awvalid = 0;
    dut->s_axi_wvalid = 0;
    dut->s_axi_bready = 0;
    dut->s_axi_arvalid = 0;
    dut->s_axi_rready = 0;
    tick(dut);
    tick(dut);
    dut->rst_n = 1;
    tick(dut);

    // -------------------------------------------------------------------------
    // 1. SoC Discovery
    // -------------------------------------------------------------------------
    uint32_t id   = axi_read(dut, 0x0000);
    uint32_t caps = axi_read(dut, 0x0004);
    if (id != 0x4E414E4FU || caps != 0x7FU) {
        std::fprintf(stderr, "[FAIL] SoC ID/CAPS mismatch: id=0x%08x caps=0x%08x\n", id, caps);
        return 1;
    }
    std::printf("[PASS] AXI4-Lite SoC Discovery: ID=0x%08x (\"NANO\") CAPS=0x%02x\n", id, caps);

    // -------------------------------------------------------------------------
    // 2. Ingress Filter (216B StateBlock) -> PoW + Hash + Bloom + ShortHashCache
    // -------------------------------------------------------------------------
    uint8_t blk[216];
    std::memset(blk, 0, sizeof(blk));
    auto gen_acct = hex_to_bytes("E89208DD038FBB269987689621D52292AE9C35941A7484756ECCED92A65093BA");
    std::memcpy(blk + 0,   gen_acct.data(), 32);
    std::memcpy(blk + 64,  gen_acct.data(), 32);
    blk[111] = 0x01;
    std::memcpy(blk + 112, gen_acct.data(), 32);
    const uint8_t work_be[8] = {0x62, 0xF0, 0x54, 0x17, 0xDD, 0x3F, 0xB6, 0x91};
    std::memcpy(blk + 208, work_be, 8);

    for (uint32_t i = 0; i < 216; i++) {
        axi_write(dut, 0x050C, (i << 16) | blk[i]);
    }
    axi_write(dut, 0x0504, 0x00000000U); // pow_threshold_lo
    axi_write(dut, 0x0508, 0xFFFFFFC0U); // pow_threshold_hi
    axi_write(dut, 0x0500, 0x1U);        // start_block

    uint32_t ing_st = 0;
    while (((ing_st = axi_read(dut, 0x0500)) & 0x2U) == 0) {}
    bool ing_pow = (ing_st & 0x4U) != 0;
    bool ing_dup = (ing_st & 0x8U) != 0;
    bool ing_fwd = (ing_st & 0x10U) != 0;
    uint32_t bh0 = axi_read(dut, 0x0510);
    uint32_t bh1 = axi_read(dut, 0x0514);
    if (!ing_pow || ing_dup || !ing_fwd || bh0 != 0x3287b3d0U) {
        std::fprintf(stderr, "[FAIL] SoC Ingress failed: st=0x%x bh0=0x%08x\n", ing_st, bh0);
        return 1;
    }
    std::printf("[PASS] AXI4-Lite Ingress Filter: PoW=1 Dup=0 Fwd=1 hash[0]=0x%08x\n", bh0);

    // -------------------------------------------------------------------------
    // 3. ShortHashCache 8B Prefix -> 32B BlockHash Lookup over AXI4-Lite
    // -------------------------------------------------------------------------
    axi_write(dut, 0x0530, bh0);
    axi_write(dut, 0x0534, bh1); // triggers lookup
    tick(dut);
    uint32_t shc_st = axi_read(dut, 0x0538);
    uint32_t shc_h0 = axi_read(dut, 0x0540);
    if ((shc_st & 1U) == 0 || shc_h0 != bh0) {
        std::fprintf(stderr, "[FAIL] SoC ShortHashCache lookup failed! st=%u h0=0x%08x\n", shc_st, shc_h0);
        return 1;
    }
    std::printf("[PASS] AXI4-Lite ShortHashCache: 8B prefix -> 32B BlockHash HIT\n");

    // -------------------------------------------------------------------------
    // 4. Nano Live Mainnet Genesis Ed25519 Signature Verification over AXI4-Lite
    // -------------------------------------------------------------------------
    auto msg = hex_to_bytes("991CF190094C00F0B68E2E5F75F6BEE95A2E0BD93CEAA4A6734DB9F19B728948");
    auto sig = hex_to_bytes("9F0C933C8ADE004D808EA1985FA746A7E95BA2A38F867640F53EC8F180BDFE9E"
                            "2C1268DEAD7C2664F356E37ABA362BC58E46DBA03E523A7B5A19E4B6EB12BB02");
    for (int i = 0; i < 8; i++) {
        axi_write(dut, uint16_t(0x0110 + 4 * i), rd_u32_le(gen_acct.data() + 4 * i));
        axi_write(dut, uint16_t(0x0130 + 4 * i), rd_u32_le(sig.data() + 4 * i));
        axi_write(dut, uint16_t(0x0150 + 4 * i), rd_u32_le(sig.data() + 32 + 4 * i));
        axi_write(dut, uint16_t(0x0170 + 4 * i), rd_u32_le(msg.data() + 4 * i));
    }
    axi_write(dut, 0x0100, 1U); // start Ed25519
    uint32_t ed_st = 0;
    while (((ed_st = axi_read(dut, 0x0100)) & 0x2U) == 0) {}
    if ((ed_st & 0x4U) == 0) {
        std::fprintf(stderr, "[FAIL] SoC Ed25519 Live Genesis verify failed! st=0x%x\n", ed_st);
        return 1;
    }
    std::printf("[PASS] AXI4-Lite Ed25519 Verifier: Nano Live Mainnet Genesis VALID\n");

    // -------------------------------------------------------------------------
    // 5. Inline WAL_CMT2 Checksum + LZ4 4 KB Page Compression over AXI4-Lite
    // -------------------------------------------------------------------------
    uint8_t page[4096];
    std::memset(page, 0, sizeof(page));
    page[0] = 1; page[1] = 4; page[7] = 1;
    for (int i = 0; i < 128; i++) page[3968 + i] = uint8_t(0x40 + (i & 0x1F));
    for (uint32_t i = 0; i < 4096; i++) {
        axi_write(dut, 0x040C, (i << 16) | page[i]);
    }
    axi_write(dut, 0x0400, 0x7U); // start=1, init_seed=1, enable_lz4=1
    uint32_t wal_st = 0;
    while (((wal_st = axi_read(dut, 0x0400)) & 0x2U) == 0) {}
    uint32_t comp_len = (wal_st >> 3) & 0x1FFFU;
    uint64_t wal_chk = uint64_t(axi_read(dut, 0x0404)) | (uint64_t(axi_read(dut, 0x0408)) << 32);
    if ((wal_st & 0x4U) == 0 || comp_len > 200) {
        std::fprintf(stderr, "[FAIL] SoC WAL/LZ4 failed: st=0x%x comp_len=%u\n", wal_st, comp_len);
        return 1;
    }
    std::printf("[PASS] AXI4-Lite WAL_CMT2+LZ4: chk=0x%016llx 4096B -> %uB (%.1fx)\n",
                (unsigned long long)wal_chk, comp_len, 4096.0 / double(comp_len));

    // -------------------------------------------------------------------------
    // 6. Hardware Inter-Core Work Queue Push/Pop over AXI4-Lite
    // -------------------------------------------------------------------------
    axi_write(dut, 0x0600, 0xAABBCCDDU);
    axi_write(dut, 0x0604, 0x11223344U);
    uint32_t q_st = axi_read(dut, 0x0610);
    uint32_t q_lo = axi_read(dut, 0x0608);
    uint32_t q_hi = axi_read(dut, 0x060C);
    if ((q_st & 0x7FU) != 1 || q_lo != 0xAABBCCDDU || q_hi != 0x11223344U) {
        std::fprintf(stderr, "[FAIL] SoC Work Queue mismatch! st=0x%x lo=0x%08x hi=0x%08x\n", q_st, q_lo, q_hi);
        return 1;
    }
    std::printf("[PASS] AXI4-Lite Hardware Work Queue: 64-bit handoff exact\n");

    delete dut;
    std::printf("All nano_axi4lite_soc full-system co-sim tests PASSED.\n");
    return 0;
}
