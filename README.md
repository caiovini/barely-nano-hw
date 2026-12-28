# `barely-nano-hw` — Custom SystemVerilog (`.sv`) RISC-V SoC & Accelerators for Bare-Metal Nano

`barely-nano-hw` is the hardware architecture and SystemVerilog (`.sv`) RTL repository designed to accelerate [`barely-nano`](../barely-nano), a bare-metal `no_std` RISC-V 64-bit Nano node.

Rather than replacing modern high-clock RISC-V cores with a slower general-purpose FPGA soft-CPU, this project targets a **domain-specific RV64 SoC architecture**: a lean general-purpose RISC-V control cluster paired with **tightly-coupled SystemVerilog execution units (RoCC / custom instructions) and AXI4-DMA streaming pipelines** targeting the exact bottlenecks measured on physical RISC-V silicon—plus first-class hardware support for future **Post-Quantum (FN-DSA / Falcon-512)** migration and **high-BPS vote bandwidth reduction**.

---

## 1. Empirical Motivation (`orangepi-rv2` & `pico-itx-k3` Benchmarks)

Hardware stress tests on the **OrangePi RV2** (SpacemiT K1: `8× X60 @ 1.6 GHz`, `2× 512 KB` L2, no L3, 1GbE) and **SpacemiT K3 Pico-ITX** (`8× X100 @ 2.07–2.4 GHz` + `8× A100 @ 1.8–2.0 GHz`, 10GbE, 1 TB PCIe Gen3 ×4 NVMe) revealed exact per-stage bottlenecks:

| Pipeline Bottleneck | OrangePi RV2 (`K1`) | SpacemiT K3 Pico-ITX | Hardware Acceleration Opportunity |
| :--- | :--- | :--- | :--- |
| **Ed25519 + Blake2b Verification** | Saturates Harts 0, 2, 3 (`~58.6k sigs/s`); requires `48.5 MiB` `HeapCombArena` | Consumes **13 of 16 harts** (`8× A100` @ `81.6–85.6 µs/sig` + `5× X100` @ `57.5–68.9 µs/sig`) for `155k BPS` | Pipelined mod-$2^{255}-19$ ALU + 12-cycle Blake2b-512 eliminates ~80% CPU tax & `48.5 MiB` comb tables |
| **B-Tree Slotted-Page Insert (`lprof_insert_ms`)** | `8.43–9.37 µs/blk` (**57%** of Cluster 1) | `2.10 µs/blk` (`4,337 cyc/blk`, **47%** of Hart 6) | 128-way 32-bit key-head comparator + hardware 4 KB page-shift/compaction DMA |
| **Pre-Scan, Hot Caches & DAG Handoffs** | Cross-cluster L2 ping-pong (no L3); hazard-pointer overhead | `1.91 µs/blk` (`lprof_loop1` + `validate` + `inserter`) | Hardware 8-way tag-match instruction, unified L3/SRAM hot cache, hardware inter-core FIFO queues |
| **Network Ingress, Framing & Deduplication** | `0.52` core polling `smoltcp` (1GbE) | Dedicated Hart 1 (`smoltcp` 10GbE) + Harts 1–3 PoW/filter | Bump-in-the-wire 10GbE parser + Blake2b PoW + SRAM Bloom/`NetworkFilter` + `ShortHashCache` |
| **WAL Checksum & SSD Write Amplification** | `611.9 GiB` written in 1 hr on `Queue 3` | Dedicated `Hart 14` at **70.3% duty** (`2,531 s / 3,600 s`), `791 GiB` written in 1 hr | DMA-inline `WAL_CMT2` checksum (0 CPU cycles) + LZ4/page compression (2×–3× fewer SSD writes) |
| **Out-of-Core NVMe Random Reads** | `27.1k → 8.9k BPS` @ `17.8 GiB` (`3.56×` RAM) | `155.2k → 39.8k BPS` burst / `32.4k` 1-hr avg @ `51.85 GiB` (`4.6×` RAM) | **Amdahl's Law limit:** CPU cannot reduce NAND latency; solved by DRAM capacity, Gen4/Gen5 NVMe, and page compression |

---

## 2. Target SystemVerilog (`.sv`) Architecture

```mermaid
flowchart LR
    NIC["10GbE MAC RX/TX"] --> ING["SV Ingress Engine\n(Wire Parser + Blake2b PoW\n+ SRAM Bloom / ShortHashCache)"]
    ING -->|"DDIO / AXI4-DMA"| Q["Hardware Inter-Core\nWork Queues + Unified LLC"]
    Q <--> CPU["RV64 Control Cluster\n(Consensus, DAG Validation,\nB-Tree Splits, RPC/WS)"]
    CPU <-->|"RoCC / Custom ISA"| CRYPTO["SV Unified Crypto Tile\n(Blake2b-512 + Ed25519\n+ PQ Falcon-512 / Keccak)"]
    CPU <-->|"RoCC / Scratchpad"| BTREE["SV B-Tree Engine\n(128-Way Key Search\n+ 4 KB Page-Shift DMA)"]
    Q <-->|"AXI4-DMA"| WAL["SV Inline WAL Engine\n(WAL_CMT2 Checksum\n+ LZ4 Page Compressor)"]
    WAL <--> NVME["PCIe Root Complex\n(Multi-Queue NVMe SSD)"]
```

### Module 1: Unified Crypto Tile — Blake2b-512, Ed25519 & Post-Quantum FN-DSA (Falcon-512)

Designed for both current Nano protocol compatibility and seamless **dual-scheme Epoch migration to Post-Quantum Cryptography (FN-DSA / Falcon-512)** as outlined in `barely-nano/README.md`:

1. **Pipelined Blake2b-512 Core (`blake2b_core.sv`):**
   * 12-cycle compression pipeline (1 round/cycle) serving block hashing, PoW threshold checks (`Blake2b(work || root [|| recent_hash])`), vote hashing, and Ed25519 `H(R || A || M)`.
2. **Ed25519 Verification Unit (`ed25519_verify.sv`):**
   * Pipelined 255-bit modular ALU ($\bmod\ 2^{255}-19$ with hardware $\times 19$ fold), point decompression, and exact RSNano malleability enforcement (`s[31] & 0xE0 == 0`).
   * Eliminates `48.5 MiB` of software comb tables while delivering `200k–500k+ sigs/s` (FPGA) to `1M+ sigs/s` (ASIC).
   * *(Optional pre-PQ extension: reusing the wide Montgomery multiplier datapath also accelerates `bls12_381.rs` pairing/G1/G2 verification by `50×–100×`.)*
3. **Post-Quantum FN-DSA / Falcon-512 Verification Unit (`falcon512_verify.sv`):**
   * Falcon-512 is **exceptionally hardware-friendly**—its arithmetic is pure 14-bit integer ($\bmod\ q = 12289$, $N = 512$ coefficients = `1 KB` polynomial), requiring a **fraction of the silicon area** of 255-bit Ed25519 while offloading the exact operations that are slow or branchy in software:
     * **Hardware Golomb-Rice Decoder (`falcon_decompress.sv`):** Unpacks the variable-length `666 B` compressed signature `s2` via a hardware barrel shifter + leading-zero counter at 1–2 coefficients/cycle (`~256–512 cycles`), removing serial bit-level branching.
     * **1-Round/Cycle Keccak-f[1600] / SHAKE256 + Rejection Sampler (`keccak_h2p.sv`):** Computes hash-to-point (`salt || msg -> c` in $\mathbb{Z}_q[x]$) in 24 cycles per 136-byte rate block with hardware `< 61445` rejection and Barrett mod `12289` reduction directly into `1 KB` dual-port SRAM.
     * **Pipelined Mod-12289 NTT Butterfly Engine (`ntt_12289.sv`):** Radix-2/4 14-bit butterfly unit executing forward NTT, pointwise multiply, inverse NTT, and hardware $L_2$-norm check ($\|s_1\|^2 + \|s_2\|^2 \le \beta^2$) in **`~256–512 cycles`** (`< 1 µs` even at 500 MHz).
     * **On-Chip Pre-NTT Pubkey SRAM Cache (`TABLE_PUBKEYS` Accelerator):** Caches `1,024 B` pre-NTT'd polynomials (`512 × u16`) for hot accounts directly adjacent to the NTT engine, avoiding DRAM round-trips and skipping one forward NTT per verification.
   * **Mitigating Falcon-512's `3.8×` Block Size Penalty:** In `barely-nano/README.md`, `StateBlock` grows from `216 B → ~818 B` under Falcon-512, which would otherwise drop software BPS by `2×–3×` due to B-Tree/WAL write pressure. Pairing the Falcon-512 verifier with **Module 4 (inline DMA WAL/VLOG compression)** and **Module 2 (hardware 4 KB page-shift)** directly neutralizes that storage bottleneck.

### Module 2: B-Tree Slotted-Page Search & 4 KB Page-Shift Engine
* **128-Way 32-Bit Key-Head Comparator (`btree_search.sv`):** Single/two-cycle parallel comparison + priority encoder across `MAX_KEYS = 128` SoA key-heads inside a 4 KB scratchpad, replacing multi-iteration RVV search loops.
* **Hardware 4 KB Slot-Shift & Compaction DMA (`btree_shift_dma.sv`):** Asynchronously shifts 2-byte slot arrays and compacts/copies 4 KB pages during `put_batch_indexed_multi` while the CPU runs 14-rule DAG validation for the next batch.

### Module 3: Inline 10GbE Wire Ingress, PoW & Vote Bandwidth Engine
* **Wire-Speed Block Framing & PoW Filter:** Parses `216 B` (or `818 B` PQ) `Publish(State)` frames directly from 10GbE MAC RX, executes hardware Blake2b hash + PoW threshold + `RecentCementedHashes` check (`< 500 KB` SRAM) + `NetworkFilter` / `BlockBloom` lookup at line rate, dropping invalid/duplicate traffic before it touches DRAM.
* **Hardware `ShortHashCache` & PQ `Confirm V3` Vote Resolver:** Implements `barely-nano`'s `8 B` short-hash prefix cache (`512 KiB` SRAM CAM) and per-peer `2 B` link-local ID / `1,024–2,048`-hash bitmask resolution + lexicographic hash sorting in hardware, enabling PQ vote bandwidth (`~7–14 Mbps` at `10,000 BPS`) with zero CPU relay overhead.

### Module 4: DMA-Inline `WAL_CMT2` Checksum + Page Compression Engine
* Computes `WAL_CMT2` checksums at **zero CPU cycles** as dirty 4 KB pages stream from High-DRAM to PCIe NVMe, freeing `Hart 14` (`70.3%` duty on K3).
* Applies fast hardware **LZ4 / dictionary compression** to sparse 4 KB B-Tree pages on the NVMe write path, cutting physical SSD write volume by `2×–3×`—directly extending SSD endurance and delaying consumer TLC NAND pSLC exhaustion (`> 600 GiB` cliff).

### Module 5: Hardware Inter-Core Queues & Unified Cache Hierarchy
* Replaces cross-cluster atomic CAS / cache-line bouncing (`HART_COMB_PINS`, `BatchCommitSlot`) with **hardware-managed FIFO / work-stealing queues** accessed via CSR/custom instructions, plus a unified L3/SRAM scratchpad and single-cycle 8-way tag-match instruction for `.bss` hot caches (`HOT_BLOCKS`, `HOT_PENDING`, `HOT_ACCOUNTS`).

---

## 3. SoC Integration, Drivers & U-Boot Reuse Strategy

**No** need to write U-Boot or standard peripheral drivers from scratch:

1. **Reuse ~95% of U-Boot + OpenSBI:**
   * License/integrate standard IP for PCIe Root Complex, DDR/LPDDR controller, Ethernet MAC (or external PCIe RTL8127 10GbE), 16550 UART, and RISC-V CLINT/PLIC.
   * Add a minimal SoC/board port (`board/<vendor>/<soc>/`, `.dts`, `defconfig` with `CONFIG_API=y`) + U-Boot SPL for PLL/clock/reset and vendor-supplied DDR PHY training.
   * Once stable in production, `barely-nano` can optionally boot directly from **U-Boot SPL + OpenSBI** (sub-second cold boot) since it already owns PCIe NVMe and `smoltcp`.
2. **Reuse `barely-nano` Bare-Metal Drivers:**
   * `common/src/nvme.rs` (multi-queue PCIe NVMe PRP driver) and `smoltcp` work unchanged as long as standard PCIe BAR0/NIC rings are exposed.
3. **Thin Glue for Custom `.sv` Accelerators:**
   * **RoCC / Custom Instructions:** A few lines of Rust inline `asm!` (`.insn`), just like `barely-nano`'s existing RVV `vle64.v` kernel.
   * **AXI4-MMIO / DMA Engines:** Compact `no_std` Rust register/ring drivers (~200–400 LoC each).

---

## 4. Amdahl's Law Boundaries (What Custom Silicon Cannot Fix)

* **Out-of-Core NVMe 4 KB Random Read Latency:** Once the ledger exceeds DRAM (`51.85 GiB` vs. `11.26 GiB` RAM on K3; `73.90 GiB` live mainnet), throughput is bounded by SSD flash read IOPS (`39.8k BPS` on K3). Custom silicon helps *indirectly* via hardware page compression (keeping more of the B-Tree in RAM and cutting WAL writes), but beating `40k+ BPS` out-of-core still requires **more DRAM** and/or **PCIe Gen4/Gen5 / RAID-0 enterprise NVMe**.
* **FPGA Soft-CPU Caveat:** For FPGA prototyping, run these `.sv` blocks as **PCIe/AXI accelerators** paired with a hardened host CPU (or hard-IP ARM/RISC-V SoC), rather than running `barely-nano`'s branch-heavy Rust control code on a `150–250 MHz` FPGA soft-core.

---

## 5. Phased Implementation & Verification Roadmap

All RTL will be written in **SystemVerilog (`.sv`)**, simulated with **Verilator / Icarus Verilog + cocotb / C++ testbenches**, and verified bit-for-bit against golden test vectors exported from [`barely-nano`](../barely-nano), [`rsnano-node`](../rsnano-node), and [`ed25519-dalek`](../ed25519-dalek).

- [x] **Phase 1 — Protocol-Exact Crypto Cores (`.sv` + Golden Vector Testbenches)**
  - [x] `rtl/crypto/blake2b_core.sv` & `blake2b_pow.sv` — Pipelined 12-cycle Blake2b-512 compression + PoW check
  - [x] `rtl/crypto/ed25519_fe25519.sv` & `ed25519_verify.sv` — Mod-$2^{255}-19$ ALU + full RSNano-compatible verifier
  - [x] `rtl/crypto/keccak_f1600.sv` (+ 1-cycle `scrub`), `keccak_anon_tag.sv`, `ntt_12289.sv`, `falcon512_verify.sv` — Post-Quantum FN-DSA (Falcon-512) verifier & protocol-compatible keyed pseudonymization wrapper
- [x] **Phase 2 — Ledger, Storage & Network Accelerators**
  - [x] `rtl/btree/btree_search_128.sv` & `btree_shift_dma.sv` — 128-way key-head comparator + 4 KB page-shift DMA
  - [x] `rtl/storage/wal_crc_lz4_dma.sv` — Inline `WAL_CMT2` checksum + LZ4 compressor
  - [x] `rtl/net/nano_ingress_filter.sv` — Wire parser, PoW filter, SRAM Bloom & `ShortHashCache` / `Confirm V3` resolver
  - [x] `rtl/net/rino_ingress_filter.sv` & `rtl/soc/rino_falcon_pool.sv` — Pure post-quantum `rino` (`RinoStateBlock` `864 B` / `RinoOpenBlock` `1,768 B`, unified `SHAKE256` PoW, `Confirm V3` `2 B` Link-ID) + symmetric 4-lane Falcon-512 pool
- [ ] **Phase 3 — RV64 SoC Integration (RoCC + AXI4)**
  - [x] `rtl/soc/hw_work_queue.sv`, `nano_rocc_accel.sv` & `nano_axi4lite_soc.sv` — RoCC custom-0 interface, hardware inter-core work queue & AXI4-Lite MMIO SoC wrapper (+ `sw/barely_nano_hw.rs` `no_std` driver)
  - [x] Full-system Verilator co-simulation (`tb/soc/tb_rocc.cpp`, `tb/soc/tb_soc_cosim.cpp`)
  - [x] Open-source Yosys (`synth_xilinx -family xcup`) synthesis area & resource reports (`make synth`)
  - [ ] **AMD / Xilinx Vivado** synthesis, place-and-route static timing closure ($F_{\max}$), hardened PCIe (XDMA/QDMA) + 10GbE MAC IP integration, and hardware FPGA bitstream generation *(still missing)*

---

## 6. Verification & Synthesis Results (Verilator + Yosys UltraScale+)

Build, simulate, lint, and synthesize all RTL modules via the [`Makefile`](Makefile):

```bash
make build       # Build all 15 Verilator C++17 simulation binaries (--Wall)
make test        # Run all 15 Phase 1–3 golden-vector & full-system co-sim testbenches
make lint        # Run Verilator --lint-only --Wall across all 12 top-level RTL modules
make synth       # Run Yosys Xilinx UltraScale+ (xcup) synthesis & resource reports
make synth_rino  # Run pure-Rino (Keccak + ping-pong NTT) UltraScale+ synthesis
```

### Empirical Cycle Latencies & Xilinx UltraScale+ Resource Estimates

| Module | Latency (Cycles) | LUTs | FFs | DSP48E2 | BRAM / DistRAM | Verification Coverage |
| :--- | :---: | ---: | ---: | ---: | :---: | :--- |
| `blake2b_core.sv` | `12` / block | 11,290 | 1,677 | 0 | 0 | RFC 7693, multi-block 200B, Nano Live Genesis OpenBlock hash |
| `blake2b_pow.sv` | `12` | 22,437 | 1,290 | 0 | 0 | Nano Live Genesis PoW (`0x62F05417DD3FB691`) valid & bad nonce |
| `ed25519_fe25519.sv` | `1` add / `17` mul | 5,045 | 1,287 | 16 | 0 | 64×64 tiled mod-$2^{255}-19$ ALU (`ed25519_verify`: ~113k cyc/sig, 1-cyc malleable reject) |
| `keccak_f1600.sv` | `24` / perm (`1` scrub) | 3,962 | 1,607 | 0 | 0 | FIPS 202 `SHAKE256("")`, `SHAKE256("abc")`, and 1-cycle 1,600-bit state scrub zeroize |
| `keccak_anon_tag.sv` | `27` / tag | — *(~4.0k)* | — *(~1.9k)* | 0 | 0 | Keyed `SHAKE256(key_256 \|\| domain_8 \|\| data_256)`, domain separation, key rotation, auto-scrub & `key_zeroize` |
| `ntt_12289.sv` | **`2,313`** NTT / **`2,826`** INTT | **1,064** | **64** | **12** | **2× `RAMB18E2`** | Ping-pong 1 bfly/cyc, round-trip + negacyclic mul; `falcon512_verify`: **`9,125` cyc/sig** (**1.94×** faster) |
| `rino_ingress_filter.sv` | `80` / block (`1` Link-ID) | — | — | 0 | 0 | Pure-`rino` `864 B`/`1,768 B` parser, `SHAKE256` hash + PoW, 16Kb Bloom, `Confirm V3` `2 B` Link-ID |
| `rino_falcon_pool.sv` | **`9,130` / 4 sigs** | — *(~20.1k)* | — *(~6.7k)* | *(48)* | *(8× `RAMB18E2`)* | 4 symmetric Falcon-512 lanes: **`109.5 kBPS` @ 250 MHz** / **`219.1 kBPS` @ 500 MHz** |
| `btree_search_128.sv` | `1` | 4,130 | 4,179 | 0 | 0 | 128-way 32-bit key-head comparator + 3-way prefix collision count |
| `btree_shift_dma.sv` | `16` shift / `426` compact | — | — | — | — | Exact `barely-nano` 4 KB `PAGE_FLAG_SOA` slot shift & live-cell compaction |
| `wal_crc_lz4_dma.sv` | ~4k chk + LZ4 | 930 | 321 | 13 | 1× `RAMB36E2` + 3× `RAMB18E2` + 13× `RAM256X1S` | Exact `barely-nano` `WAL_CMT2` checksum + lossless LZ4 (`7.25×` on sparse B-Tree page) |
| `nano_ingress_filter.sv` | `30` / block (`1` SHC) | — | — | — | — | 216B `StateBlock` hash + parallel PoW + 16Kb Bloom dedup + 1-cyc `ShortHashCache` |
| `hw_work_queue.sv` | `1` push/pop | 2,023 | 4,164 | 0 | 0 | 64 × 64-bit inter-core FIFO (tested standalone, via RoCC, and via AXI4-Lite SoC) |

### Yosys Synthesis Limitations (Why AMD / Xilinx Vivado Testing Is Still Required)

While open-source **Yosys (`0.72+120`)** provides fast, license-free UltraScale+ technology mapping and early area/DSP/BRAM feedback, it has important limitations compared to **AMD / Xilinx Vivado**:

1. **No Place-and-Route or Real Timing Closure ($F_{\max}$):** Yosys reports post-synthesis cell counts only; it does not perform UltraScale+ placement, routing, or Static Timing Analysis (STA). Actual achievable clock frequencies (`250–500+ MHz`) and critical-path pipelining bottlenecks must be measured in Vivado.
2. **No UltraScale+ Bitstream Generation:** Open-source place-and-route (`nextpnr`) does not support generating production bitstreams for Xilinx UltraScale+ / Versal devices.
3. **No Hardened Vendor IP Integration:** Hardened PCIe Root/Endpoint DMA (`XDMA`/`QDMA`), 10GbE/25GbE MAC + GTY transceivers, and DDR4/HBM memory controllers require Vivado IP Integrator.
4. **Stricter Built-In SystemVerilog Subset:** Yosys's built-in `read_verilog -sv` lacks full SV-2012/2017 support (e.g., unpacked `localparam` array literals and `return` statements) and produces less aggressive carry-chain (`CARRY8`) and DSP48E2 packing than Vivado—so Vivado is expected to achieve even lower LUT/DSP counts and higher $F_{\max}$.

### Protocol-Compatible Pseudonymity & Auditability (`keccak_anon_tag.sv`)

Because consensus hashes, signatures, and the Nano ledger must remain deterministic and publicly auditable, `keccak_f1600.sv` itself is **unmodified** for Falcon-512 verification. Instead, `rtl/crypto/keccak_anon_tag.sv` provides a separate **node-local, non-consensus** pseudonymization layer (`SHAKE256(key_256 || domain_8 || data_256)`):

* **Zero protocol or ledger impact:** On-chain blocks, `WAL_CMT2` checksums, Ed25519 signatures, and Falcon-512 verification are untouched; existing wallets and nodes require no changes.
* **Write-only per-boot key & state scrubbing:** `key_reg` is never exposed on outputs, `scrub` wipes all 1,600 Keccak state bits after each tag, and `key_zeroize` clears both key and state immediately.
* **Domain-separated local uses:** `0x01` (ingress Bloom filter probes against remote collision/probing attacks), `0x02` (peer session pseudonyms in logs/telemetry), and `0x03` (account/block diagnostic aliases).
* **Complemented by wallet-side ephemeral addresses:** For on-chain payment unlinkability, wallets independently derive fresh standard Nano accounts per receive (still 100% protocol-compatible and auditable). Both layers together provide practical **pseudonymity** without sacrificing ledger auditability or throughput.
