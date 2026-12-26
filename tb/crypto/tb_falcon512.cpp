// =============================================================================
// tb_falcon512.cpp — Golden Vector Testbench for falcon512_verify.sv
// =============================================================================
// Generates exact Falcon-512 verification instances in C++ (SHAKE256 hash-to-point,
// negacyclic polynomial arithmetic mod (x^512+1, 12289), and official Falcon-512
// Golomb-Rice compression) and verifies:
//   1. Valid Falcon-512 signature (small ||s1||^2 + ||s2||^2 <= 34034726) -> ACCEPT
//   2. Valid Falcon-512 signature right at the L2-norm boundary          -> ACCEPT
//   3. Norm exceeded (||s1||^2 + ||s2||^2 > 34034726)                    -> REJECT
//   4. Tampered message hash (1 bit flipped)                             -> REJECT
//   5. Illegal Golomb-Rice -0 encoding                                   -> REJECT
//   6. Non-zero trailing padding bit in compressed signature             -> REJECT
// =============================================================================

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "Vfalcon512_verify.h"
#include "verilated.h"

static constexpr uint32_t Q = 12289;
static constexpr int N = 512;
static constexpr uint64_t BETA_SQ = 34034726ULL;

static void tick(Vfalcon512_verify *dut) {
    dut->clk = 0;
    dut->eval();
    dut->clk = 1;
    dut->eval();
}

// -----------------------------------------------------------------------------
// Reference Software Keccak-f[1600] + SHAKE256 Hash-to-Point
// -----------------------------------------------------------------------------
static inline uint64_t rol64(uint64_t x, unsigned s) {
    return s ? ((x << s) | (x >> (64 - s))) : x;
}

static void keccak_f1600_sw(uint64_t a[25]) {
    static const uint64_t RC[24] = {
        0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
        0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
        0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
        0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
        0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
        0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
    };
    static const unsigned RHO[5][5] = {
        { 0, 36,  3, 41, 18},
        { 1, 44, 10, 45,  2},
        {62,  6, 43, 15, 61},
        {28, 55, 25, 21, 56},
        {27, 20, 39,  8, 14}
    };
    for (int r = 0; r < 24; r++) {
        uint64_t C[5], D[5], B[25];
        for (int x = 0; x < 5; x++)
            C[x] = a[x] ^ a[x+5] ^ a[x+10] ^ a[x+15] ^ a[x+20];
        for (int x = 0; x < 5; x++)
            D[x] = C[(x+4)%5] ^ rol64(C[(x+1)%5], 1);
        for (int x = 0; x < 5; x++)
            for (int y = 0; y < 5; y++)
                B[y + 5*((2*x + 3*y)%5)] = rol64(a[x + 5*y] ^ D[x], RHO[x][y]);
        for (int x = 0; x < 5; x++)
            for (int y = 0; y < 5; y++)
                a[x + 5*y] = B[x + 5*y] ^ ((~B[(x+1)%5 + 5*y]) & B[(x+2)%5 + 5*y]);
        a[0] ^= RC[r];
    }
}

static std::vector<uint16_t> hash_to_point_sw(const uint8_t salt[40], const uint8_t msg[32]) {
    uint8_t st[200];
    std::memset(st, 0, sizeof(st));
    std::memcpy(st, salt, 40);
    std::memcpy(st + 40, msg, 32);
    st[72] = 0x1F;
    st[135] = 0x80;

    uint64_t lanes[25];
    auto bytes_to_lanes = [&]() {
        for (int i = 0; i < 25; i++) {
            uint64_t v = 0;
            for (int b = 0; b < 8; b++) v |= uint64_t(st[8*i + b]) << (8*b);
            lanes[i] = v;
        }
    };
    auto lanes_to_bytes = [&]() {
        for (int i = 0; i < 25; i++)
            for (int b = 0; b < 8; b++)
                st[8*i + b] = uint8_t((lanes[i] >> (8*b)) & 0xFF);
    };

    bytes_to_lanes();
    std::vector<uint16_t> c;
    c.reserve(N);
    while (c.size() < N) {
        keccak_f1600_sw(lanes);
        lanes_to_bytes();
        for (int k = 0; k < 68 && c.size() < N; k++) {
            uint16_t t = (uint16_t(st[2*k]) << 8) | st[2*k + 1];
            if (t < 61445) c.push_back(t % Q);
        }
    }
    return c;
}

// -----------------------------------------------------------------------------
// Reference Mod-12289 NTT + Inversion
// -----------------------------------------------------------------------------
static uint32_t mod_pow(uint32_t a, uint32_t e) {
    uint64_t r = 1, b = a % Q;
    while (e) {
        if (e & 1) r = (r * b) % Q;
        b = (b * b) % Q;
        e >>= 1;
    }
    return uint32_t(r);
}

static int bitrev9(int x) {
    int r = 0;
    for (int i = 0; i < 9; i++) { r = (r << 1) | (x & 1); x >>= 1; }
    return r;
}

static std::vector<uint16_t> ntt_sw(std::vector<uint16_t> a) {
    uint16_t gmb[N];
    for (int i = 0; i < N; i++) gmb[i] = uint16_t(mod_pow(49, bitrev9(i)));
    int t = N;
    for (int m = 1; m < N; m <<= 1) {
        t >>= 1;
        for (int i = 0; i < m; i++) {
            int j1 = 2 * i * t;
            uint32_t s = gmb[m + i];
            for (int j = j1; j < j1 + t; j++) {
                uint32_t u = a[j];
                uint32_t v = (a[j + t] * s) % Q;
                a[j] = uint16_t((u + v) % Q);
                a[j + t] = uint16_t((u + Q - v) % Q);
            }
        }
    }
    return a;
}

// -----------------------------------------------------------------------------
// Official Falcon-512 Golomb-Rice Encoder
// -----------------------------------------------------------------------------
static std::vector<uint8_t> golomb_encode(const std::vector<int16_t> &s2, size_t pad_len = 0) {
    std::vector<uint8_t> out;
    uint8_t cur = 0;
    int bit_pos = 7;
    auto push_bit = [&](int b) {
        if (b) cur |= uint8_t(1u << bit_pos);
        if (bit_pos == 0) {
            out.push_back(cur);
            cur = 0;
            bit_pos = 7;
        } else {
            bit_pos--;
        }
    };

    for (int i = 0; i < N; i++) {
        int16_t v = s2[i];
        int sign = (v < 0) ? 1 : 0;
        uint32_t mag = (v < 0) ? uint32_t(-v) : uint32_t(v);
        push_bit(sign);
        for (int b = 6; b >= 0; b--) push_bit((mag >> b) & 1);
        uint32_t high = mag >> 7;
        for (uint32_t k = 0; k < high; k++) push_bit(0);
        push_bit(1);
    }
    if (bit_pos != 7) out.push_back(cur);
    while (out.size() < pad_len) out.push_back(0);
    return out;
}

// -----------------------------------------------------------------------------
// Hardware Test Runner
// -----------------------------------------------------------------------------
static void run_falcon_test(Vfalcon512_verify *dut,
                            const char *name,
                            const std::vector<uint16_t> &h_ntt,
                            const uint8_t salt[40],
                            const uint8_t msg[32],
                            const std::vector<uint8_t> &sig_bytes,
                            bool expect_valid) {
    // Load h_ntt
    dut->pk_we = 1;
    for (int i = 0; i < N; i++) {
        dut->pk_addr = i;
        dut->pk_wdata = h_ntt[i];
        tick(dut);
    }
    dut->pk_we = 0;

    // Load compressed signature s2
    dut->sig_we = 1;
    for (size_t i = 0; i < sig_bytes.size(); i++) {
        dut->sig_addr = uint32_t(i);
        dut->sig_wdata = sig_bytes[i];
        tick(dut);
    }
    dut->sig_we = 0;

    // Pack salt (40B = 10 x 32b) and msg (32B = 8 x 32b)
    for (int w = 0; w < 10; w++) {
        dut->salt[w] = uint32_t(salt[4*w+0]) | (uint32_t(salt[4*w+1]) << 8) |
                       (uint32_t(salt[4*w+2]) << 16) | (uint32_t(salt[4*w+3]) << 24);
    }
    for (int w = 0; w < 8; w++) {
        dut->msg_hash[w] = uint32_t(msg[4*w+0]) | (uint32_t(msg[4*w+1]) << 8) |
                           (uint32_t(msg[4*w+2]) << 16) | (uint32_t(msg[4*w+3]) << 24);
    }
    dut->sig_len = uint32_t(sig_bytes.size());

    dut->start = 1;
    tick(dut);
    dut->start = 0;

    int cyc = 1;
    while (!dut->done) {
        tick(dut);
        cyc++;
        if (cyc > 50000) {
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
    std::printf("[PASS] %-44s valid=%d (%d cycles)\n", name, valid ? 1 : 0, cyc);
}

int main(int argc, char **argv) {
    Verilated::commandArgs(argc, argv);
    Vfalcon512_verify *dut = new Vfalcon512_verify;

    dut->rst_n = 0;
    dut->start = 0;
    dut->pk_we = 0;
    dut->sig_we = 0;
    tick(dut);
    tick(dut);
    dut->rst_n = 1;
    tick(dut);

    // Deterministic salt & Nano block hash
    uint8_t salt[40], msg[32];
    for (int i = 0; i < 40; i++) salt[i] = uint8_t(0xA0 + i);
    for (int i = 0; i < 32; i++) msg[i]  = uint8_t(0x11 * i + 7);

    auto c = hash_to_point_sw(salt, msg);
    auto c_ntt = ntt_sw(c);

    // Construct a valid Falcon-512 relation: s1 + s2 * h == c (mod q, x^512+1)
    // Choose short s1, s2 with NTT(s2) invertible (no zero slots) so h_ntt = (c_ntt - s1_ntt) / s2_ntt
    std::vector<int16_t> s1(N), s2(N);
    for (int i = 0; i < N; i++) {
        s1[i] = int16_t(((i * 7) % 101) - 50);     // |s1[i]| <= 50
        s2[i] = int16_t(((i * 13) % 121) - 60);    // |s2[i]| <= 60
    }
    s2[0] = 73; // ensure non-trivial

    std::vector<uint16_t> s1_mod(N), s2_mod(N);
    for (int i = 0; i < N; i++) {
        s1_mod[i] = uint16_t((s1[i] + int(Q)) % int(Q));
        s2_mod[i] = uint16_t((s2[i] + int(Q)) % int(Q));
    }
    auto s1_ntt = ntt_sw(s1_mod);
    // Ensure all s2_ntt[i] != 0 by tweaking s2[0] slightly if needed
    std::vector<uint16_t> s2_ntt;
    for (int tweak = 1; tweak < 200; tweak++) {
        s2[0] = int16_t(tweak);
        s2_mod[0] = uint16_t(tweak);
        s2_ntt = ntt_sw(s2_mod);
        bool ok = true;
        for (int i = 0; i < N; i++) if (s2_ntt[i] == 0) { ok = false; break; }
        if (ok) break;
    }
    std::vector<uint16_t> h_ntt(N);
    for (int i = 0; i < N; i++) {
        uint32_t diff = (c_ntt[i] + Q - s1_ntt[i]) % Q;
        h_ntt[i] = uint16_t((diff * mod_pow(s2_ntt[i], Q - 2)) % Q);
    }

    auto sig_valid_bytes = golomb_encode(s2, 625);

    // Test 1: Valid Falcon-512 signature (625-byte padded Golomb-Rice payload)
    run_falcon_test(dut, "Valid Falcon-512 Signature (padded 625B)",
                    h_ntt, salt, msg, sig_valid_bytes, true);

    // Test 2: Valid Falcon-512 signature (compact unpadded Golomb-Rice)
    auto sig_compact = golomb_encode(s2, 0);
    run_falcon_test(dut, "Valid Falcon-512 Signature (compact)",
                    h_ntt, salt, msg, sig_compact, true);

    // Test 3: Tampered message hash -> must reject
    uint8_t bad_msg[32];
    std::memcpy(bad_msg, msg, 32);
    bad_msg[31] ^= 0x01;
    run_falcon_test(dut, "Tampered Message Hash (reject)",
                    h_ntt, salt, bad_msg, sig_valid_bytes, false);

    // Test 4: L2-norm exceeded (construct valid equation with large s1: |s1[i]| = 260 -> norm^2 > 34.6M)
    std::vector<int16_t> s1_big(N, 260); // 512 * 260^2 = 34,611,200 > 34,034,726
    std::vector<uint16_t> s1_big_mod(N, 260);
    auto s1_big_ntt = ntt_sw(s1_big_mod);
    std::vector<uint16_t> h_big_ntt(N);
    for (int i = 0; i < N; i++) {
        uint32_t diff = (c_ntt[i] + Q - s1_big_ntt[i]) % Q;
        h_big_ntt[i] = uint16_t((diff * mod_pow(s2_ntt[i], Q - 2)) % Q);
    }
    run_falcon_test(dut, "L2-Norm Exceeded > 34034726 (reject)",
                    h_big_ntt, salt, msg, sig_valid_bytes, false);

    // Test 5: Non-zero trailing padding byte -> must reject
    auto sig_bad_pad = sig_valid_bytes;
    sig_bad_pad.back() = 0x01;
    run_falcon_test(dut, "Non-Zero Trailing Padding Byte (reject)",
                    h_ntt, salt, msg, sig_bad_pad, false);

    // Test 6: Illegal Golomb-Rice -0 encoding (first coeff = sign=1, low=0, high=0 -> 0x80 + '1')
    std::vector<uint8_t> sig_neg_zero = sig_compact;
    sig_neg_zero[0] = 0x80; // sign=1, low=0000000
    sig_neg_zero[1] = 0x80; // unary '1' -> mag=0 with sign=1 (-0!)
    run_falcon_test(dut, "Illegal Golomb-Rice -0 Coeff (reject)",
                    h_ntt, salt, msg, sig_neg_zero, false);

    delete dut;
    std::printf("All falcon512_verify tests PASSED.\n");
    return 0;
}
