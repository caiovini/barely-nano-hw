// =============================================================================
// tb_rocc.cpp — RISC-V RoCC Custom-0 Coprocessor Testbench
// =============================================================================
// Verifies all custom-0 (opcode 0x0B) RoCC instructions on `nano_rocc_accel.sv`:
//   1. POW_LOAD_ROOT_LO / HI + POW_CHECK (Nano Live Genesis PoW in 12 cycles)
//   2. BTREE_LOAD + BTREE_SEARCH (1-cycle 128-way parallel key-head search)
//   3. QUEUE_PUSH / QUEUE_POP / QUEUE_STATUS (hardware inter-core work queue)
// =============================================================================

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "Vnano_rocc_accel.h"
#include "verilated.h"

static void tick(Vnano_rocc_accel *dut) {
    dut->clk = 0;
    dut->eval();
    dut->clk = 1;
    dut->eval();
}

static uint32_t encode_rocc(uint8_t funct7, uint8_t rd, bool xd) {
    // R-type custom-0 (0x0B): [31:25]=funct7, [14]=xd, [13]=xs1, [12]=xs2, [11:7]=rd, [6:0]=0x0B
    uint32_t funct3 = (xd ? 4u : 0u) | 3u;
    return (uint32_t(funct7) << 25) | (funct3 << 12) | (uint32_t(rd & 0x1F) << 7) | 0x0Bu;
}

static uint64_t exec_rocc(Vnano_rocc_accel *dut, uint8_t funct7, uint8_t rd, bool xd,
                          uint64_t rs1, uint64_t rs2, int *out_cycles = nullptr) {
    while (!dut->cmd_ready) tick(dut);
    dut->cmd_valid = 1;
    dut->cmd_inst = encode_rocc(funct7, rd, xd);
    dut->cmd_rs1 = rs1;
    dut->cmd_rs2 = rs2;
    dut->resp_ready = 1;
    tick(dut);
    dut->cmd_valid = 0;

    int cyc = 1;
    if (!xd) {
        if (out_cycles) *out_cycles = cyc;
        return 0;
    }
    while (!dut->resp_valid) {
        tick(dut);
        cyc++;
        if (cyc > 100) {
            std::fprintf(stderr, "ERROR: RoCC timeout on funct7=%u!\n", funct7);
            std::exit(1);
        }
    }
    uint64_t res = dut->resp_data;
    if (dut->resp_rd != rd) {
        std::fprintf(stderr, "ERROR: RoCC resp_rd mismatch: got %u exp %u\n", dut->resp_rd, rd);
        std::exit(1);
    }
    tick(dut); // Complete resp_valid && resp_ready handshake
    if (out_cycles) *out_cycles = cyc;
    return res;
}

int main(int argc, char **argv) {
    Verilated::commandArgs(argc, argv);
    Vnano_rocc_accel *dut = new Vnano_rocc_accel;

    dut->rst_n = 0;
    dut->cmd_valid = 0;
    dut->resp_ready = 1;
    tick(dut);
    tick(dut);
    dut->rst_n = 1;
    tick(dut);

    // -------------------------------------------------------------------------
    // Test 1: RoCC Nano Live Genesis PoW Check
    // -------------------------------------------------------------------------
    const uint8_t root_bytes[32] = {
        0xE8, 0x92, 0x08, 0xDD, 0x03, 0x8F, 0xBB, 0x26,
        0x99, 0x87, 0x68, 0x96, 0x21, 0xD5, 0x22, 0x92,
        0xAE, 0x9C, 0x35, 0x94, 0x1A, 0x74, 0x84, 0x75,
        0x6E, 0xCC, 0xED, 0x92, 0xA6, 0x50, 0x93, 0xBA
    };
    uint64_t r[4];
    std::memcpy(r, root_bytes, 32);

    exec_rocc(dut, 0, 0, false, r[0], r[1]); // FUNCT_POW_ROOT_LO
    exec_rocc(dut, 1, 0, false, r[2], r[3]); // FUNCT_POW_ROOT_HI
    int cyc_pow = 0;
    uint64_t diff = exec_rocc(dut, 2, 10, true, 0x62F05417DD3FB691ULL, 0xFFFFFFC000000000ULL, &cyc_pow);
    if (diff != 0xFFFFFFF4000D3DACULL) {
        std::fprintf(stderr, "[FAIL] RoCC POW_CHECK: got 0x%016llx exp 0xfffffff4000d3dac\n",
                     (unsigned long long)diff);
        return 1;
    }
    std::printf("[PASS] RoCC POW_CHECK (Nano Live Genesis)     diff=0x%016llx (%d cycles)\n",
                (unsigned long long)diff, cyc_pow);

    // -------------------------------------------------------------------------
    // Test 2: RoCC 128-Way B-Tree Key-Head Search
    // -------------------------------------------------------------------------
    for (uint64_t i = 0; i < 16; i++) {
        exec_rocc(dut, 3, 0, false, (i + 1) * 0x10000000ULL, i);
    }
    int cyc_bt = 0;
    uint64_t srch = exec_rocc(dut, 4, 11, true, 0x50000000ULL, 16, &cyc_bt);
    uint8_t lb = uint8_t(srch & 0xFF);
    uint8_t cnt = uint8_t((srch >> 16) & 0xFF);
    bool hit = ((srch >> 24) & 1) != 0;
    if (lb != 4 || cnt != 1 || !hit) {
        std::fprintf(stderr, "[FAIL] RoCC BTREE_SEARCH: lb=%u cnt=%u hit=%d\n", lb, cnt, hit);
        return 1;
    }
    std::printf("[PASS] RoCC BTREE_SEARCH (128-way parallel)   lb=%u hit=%d cnt=%u (%d cycles)\n",
                lb, hit, cnt, cyc_bt);

    // -------------------------------------------------------------------------
    // Test 3: RoCC Hardware Inter-Core Work Queue Push/Pop/Status
    // -------------------------------------------------------------------------
    uint64_t ok1 = exec_rocc(dut, 5, 12, true, 0xCAFEBABE11223344ULL, 0);
    uint64_t ok2 = exec_rocc(dut, 5, 12, true, 0xDEADBEEF55667788ULL, 0);
    uint64_t st  = exec_rocc(dut, 7, 13, true, 0, 0);
    uint64_t p1  = exec_rocc(dut, 6, 14, true, 0, 0);
    uint64_t p2  = exec_rocc(dut, 6, 14, true, 0, 0);
    if (ok1 != 1 || ok2 != 1 || (st & 0x7F) != 2 ||
        p1 != 0xCAFEBABE11223344ULL || p2 != 0xDEADBEEF55667788ULL) {
        std::fprintf(stderr, "[FAIL] RoCC Work Queue mismatch!\n");
        return 1;
    }
    std::printf("[PASS] RoCC Hardware Work Queue Push/Pop/Stat (FIFO order exact)\n");

    delete dut;
    std::printf("All nano_rocc_accel tests PASSED.\n");
    return 0;
}
