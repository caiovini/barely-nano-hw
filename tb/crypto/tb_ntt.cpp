// =============================================================================
// tb_ntt.cpp — Golden Vector Testbench for ntt_12289.sv
// =============================================================================
// Verifies:
//   1. Forward NTT -> Inverse NTT round-trip identity on 512-coeff polynomial
//   2. Negacyclic polynomial multiplication mod (x^512 + 1, 12289) via
//      INTT(NTT(A) * NTT(B)) matches exact schoolbook negacyclic convolution
// =============================================================================

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <vector>

#include "Vntt_12289.h"
#include "verilated.h"

static constexpr uint32_t Q = 12289;
static constexpr int N = 512;

static void tick(Vntt_12289 *dut) {
    dut->clk = 0;
    dut->eval();
    dut->clk = 1;
    dut->eval();
}

static void load_poly(Vntt_12289 *dut, const std::vector<uint16_t> &a) {
    dut->mem_we = 1;
    for (int i = 0; i < N; i++) {
        dut->mem_addr = i;
        dut->mem_wdata = a[i];
        tick(dut);
    }
    dut->mem_we = 0;
}

static std::vector<uint16_t> read_poly(Vntt_12289 *dut) {
    std::vector<uint16_t> out(N);
    dut->mem_we = 0;
    for (int i = 0; i < N; i++) {
        dut->mem_addr = i;
        tick(dut); // 1-cycle synchronous BRAM read
        out[i] = dut->mem_rdata;
    }
    return out;
}

static int run_op(Vntt_12289 *dut, bool is_intt) {
    dut->is_intt = is_intt ? 1 : 0;
    dut->start = 1;
    tick(dut);
    dut->start = 0;
    int cyc = 0;
    while (!dut->done) {
        tick(dut);
        cyc++;
        if (cyc > 10000) {
            std::fprintf(stderr, "ERROR: ntt_12289 timeout!\n");
            std::exit(1);
        }
    }
    return cyc;
}

int main(int argc, char **argv) {
    Verilated::commandArgs(argc, argv);
    Vntt_12289 *dut = new Vntt_12289;

    dut->rst_n = 0;
    dut->start = 0;
    dut->mem_we = 0;
    tick(dut);
    tick(dut);
    dut->rst_n = 1;
    tick(dut);

    std::vector<uint16_t> A(N), B(N);
    for (int i = 0; i < N; i++) {
        A[i] = static_cast<uint16_t>((i * 17 + 3) % Q);
        B[i] = static_cast<uint16_t>((i * 31 + 5) % Q);
    }

    // Test 1: NTT(A) -> INTT -> A
    load_poly(dut, A);
    int cyc_ntt = run_op(dut, false);
    auto A_ntt = read_poly(dut);
    int cyc_intt = run_op(dut, true);
    auto A_rt = read_poly(dut);
    for (int i = 0; i < N; i++) {
        if (A_rt[i] != A[i]) {
            std::fprintf(stderr, "[FAIL] Round-trip mismatch at %d: got %u exp %u\n",
                         i, A_rt[i], A[i]);
            return 1;
        }
    }
    std::printf("[PASS] Forward NTT + Inverse NTT round-trip (NTT=%d, INTT=%d cycles)\n",
                cyc_ntt, cyc_intt);

    // Test 2: Negacyclic convolution A * B mod (x^512 + 1, 12289)
    load_poly(dut, B);
    run_op(dut, false);
    auto B_ntt = read_poly(dut);

    std::vector<uint16_t> C_ntt(N);
    for (int i = 0; i < N; i++) {
        C_ntt[i] = static_cast<uint16_t>((static_cast<uint32_t>(A_ntt[i]) * B_ntt[i]) % Q);
    }
    load_poly(dut, C_ntt);
    run_op(dut, true);
    auto C_hw = read_poly(dut);

    // Schoolbook negacyclic reference
    std::vector<uint32_t> C_ref(N, 0);
    for (int i = 0; i < N; i++) {
        for (int j = 0; j < N; j++) {
            uint32_t prod = (static_cast<uint32_t>(A[i]) * B[j]) % Q;
            if (i + j < N) {
                C_ref[i + j] = (C_ref[i + j] + prod) % Q;
            } else {
                C_ref[i + j - N] = (C_ref[i + j - N] + Q - prod) % Q;
            }
        }
    }

    for (int i = 0; i < N; i++) {
        if (C_hw[i] != C_ref[i]) {
            std::fprintf(stderr, "[FAIL] Negacyclic mul mismatch at %d: got %u exp %u\n",
                         i, C_hw[i], C_ref[i]);
            return 1;
        }
    }
    std::printf("[PASS] Negacyclic Polynomial Mul mod (x^512+1, 12289) EXACT MATCH\n");

    delete dut;
    std::printf("All ntt_12289 tests PASSED.\n");
    return 0;
}
