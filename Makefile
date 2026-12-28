# barely-nano-hw — SystemVerilog RTL Simulation & Verification Makefile
# Toolchain: Verilator 5.x + C++17 testbenches

VERILATOR ?= verilator
YOSYS     ?= $(HOME)/oss-cad-suite/bin/yosys
VERILATOR_FLAGS := --cc --exe --build -j 0 --Wall --Wno-DECLFILENAME \
                   --timing --x-assign unique --x-initial unique \
                   -CFLAGS "-O2 -std=c++17"

BUILD_DIR := build

.PHONY: all build test clean lint synth synth_rino \
        test_blake2b test_ed25519 test_keccak test_keccak_anon test_ntt test_falcon512 \
        test_btree test_wal_lz4 test_ingress test_rino_ingress test_rino_pool test_rocc test_soc

all: test

build: $(BUILD_DIR)/tb_blake2b/Vblake2b_core \
       $(BUILD_DIR)/tb_blake2b_pow/Vblake2b_pow \
       $(BUILD_DIR)/tb_ed25519/Ved25519_verify \
       $(BUILD_DIR)/tb_keccak/Vkeccak_f1600 \
       $(BUILD_DIR)/tb_keccak_anon/Vkeccak_anon_tag \
       $(BUILD_DIR)/tb_ntt/Vntt_12289 \
       $(BUILD_DIR)/tb_falcon512/Vfalcon512_verify \
       $(BUILD_DIR)/tb_btree_search/Vbtree_search_128 \
       $(BUILD_DIR)/tb_btree_shift_dma/Vbtree_shift_dma \
       $(BUILD_DIR)/tb_wal_lz4/Vwal_crc_lz4_dma \
       $(BUILD_DIR)/tb_ingress/Vnano_ingress_filter \
       $(BUILD_DIR)/tb_rino_ingress/Vrino_ingress_filter \
       $(BUILD_DIR)/tb_rino_pool/Vrino_falcon_pool \
       $(BUILD_DIR)/tb_rocc/Vnano_rocc_accel \
       $(BUILD_DIR)/tb_soc/Vnano_axi4lite_soc

# ----------------------------------------------------------------------------
# Phase 1.1: Blake2b-512 Core + PoW Accelerator
# ----------------------------------------------------------------------------
$(BUILD_DIR)/tb_blake2b/Vblake2b_core: rtl/crypto/blake2b_core.sv rtl/crypto/blake2b_pow.sv tb/crypto/tb_blake2b.cpp
	@mkdir -p $(BUILD_DIR)/tb_blake2b
	$(VERILATOR) $(VERILATOR_FLAGS) --Mdir $(BUILD_DIR)/tb_blake2b \
		--top-module blake2b_core \
		rtl/crypto/blake2b_core.sv $(CURDIR)/tb/crypto/tb_blake2b.cpp

$(BUILD_DIR)/tb_blake2b_pow/Vblake2b_pow: rtl/crypto/blake2b_core.sv rtl/crypto/blake2b_pow.sv tb/crypto/tb_blake2b_pow.cpp
	@mkdir -p $(BUILD_DIR)/tb_blake2b_pow
	$(VERILATOR) $(VERILATOR_FLAGS) --Mdir $(BUILD_DIR)/tb_blake2b_pow \
		--top-module blake2b_pow \
		rtl/crypto/blake2b_core.sv rtl/crypto/blake2b_pow.sv $(CURDIR)/tb/crypto/tb_blake2b_pow.cpp

test_blake2b: $(BUILD_DIR)/tb_blake2b/Vblake2b_core $(BUILD_DIR)/tb_blake2b_pow/Vblake2b_pow
	@echo "=== Running Blake2b-512 Core Testbench ==="
	./$(BUILD_DIR)/tb_blake2b/Vblake2b_core
	@echo "=== Running Blake2b PoW Testbench ==="
	./$(BUILD_DIR)/tb_blake2b_pow/Vblake2b_pow

# ----------------------------------------------------------------------------
# Phase 1.2: Ed25519 Field ALU & RSNano-Compatible Verifier
# ----------------------------------------------------------------------------
ED25519_SRCS := rtl/crypto/blake2b_core.sv \
                rtl/crypto/ed25519_fe25519.sv \
                rtl/crypto/ed25519_verify.sv

$(BUILD_DIR)/tb_ed25519/Ved25519_verify: $(ED25519_SRCS) tb/crypto/tb_ed25519.cpp
	@mkdir -p $(BUILD_DIR)/tb_ed25519
	$(VERILATOR) $(VERILATOR_FLAGS) --Mdir $(BUILD_DIR)/tb_ed25519 \
		--top-module ed25519_verify \
		$(ED25519_SRCS) $(CURDIR)/tb/crypto/tb_ed25519.cpp

test_ed25519: $(BUILD_DIR)/tb_ed25519/Ved25519_verify
	@echo "=== Running Ed25519 Verifier Testbench ==="
	./$(BUILD_DIR)/tb_ed25519/Ved25519_verify

# ----------------------------------------------------------------------------
# Phase 1.3: Post-Quantum FN-DSA (Falcon-512) Verifier
# ----------------------------------------------------------------------------
$(BUILD_DIR)/tb_keccak/Vkeccak_f1600: rtl/crypto/keccak_f1600.sv tb/crypto/tb_keccak.cpp
	@mkdir -p $(BUILD_DIR)/tb_keccak
	$(VERILATOR) $(VERILATOR_FLAGS) --Mdir $(BUILD_DIR)/tb_keccak \
		--top-module keccak_f1600 \
		rtl/crypto/keccak_f1600.sv $(CURDIR)/tb/crypto/tb_keccak.cpp

test_keccak: $(BUILD_DIR)/tb_keccak/Vkeccak_f1600
	@echo "=== Running Keccak-f[1600] Testbench ==="
	./$(BUILD_DIR)/tb_keccak/Vkeccak_f1600

$(BUILD_DIR)/tb_keccak_anon/Vkeccak_anon_tag: rtl/crypto/keccak_f1600.sv rtl/crypto/keccak_anon_tag.sv tb/crypto/tb_keccak_anon_tag.cpp
	@mkdir -p $(BUILD_DIR)/tb_keccak_anon
	$(VERILATOR) $(VERILATOR_FLAGS) --Mdir $(BUILD_DIR)/tb_keccak_anon \
		--top-module keccak_anon_tag \
		rtl/crypto/keccak_f1600.sv rtl/crypto/keccak_anon_tag.sv $(CURDIR)/tb/crypto/tb_keccak_anon_tag.cpp

test_keccak_anon: $(BUILD_DIR)/tb_keccak_anon/Vkeccak_anon_tag
	@echo "=== Running Keccak Keyed Pseudonymization Testbench ==="
	./$(BUILD_DIR)/tb_keccak_anon/Vkeccak_anon_tag

$(BUILD_DIR)/tb_ntt/Vntt_12289: rtl/crypto/ntt_12289.sv tb/crypto/tb_ntt.cpp
	@mkdir -p $(BUILD_DIR)/tb_ntt
	$(VERILATOR) $(VERILATOR_FLAGS) --Mdir $(BUILD_DIR)/tb_ntt \
		--top-module ntt_12289 \
		rtl/crypto/ntt_12289.sv $(CURDIR)/tb/crypto/tb_ntt.cpp

test_ntt: $(BUILD_DIR)/tb_ntt/Vntt_12289
	@echo "=== Running Mod-12289 NTT Testbench ==="
	./$(BUILD_DIR)/tb_ntt/Vntt_12289

FALCON_SRCS := rtl/crypto/keccak_f1600.sv \
               rtl/crypto/ntt_12289.sv \
               rtl/crypto/falcon512_verify.sv

$(BUILD_DIR)/tb_falcon512/Vfalcon512_verify: $(FALCON_SRCS) tb/crypto/tb_falcon512.cpp
	@mkdir -p $(BUILD_DIR)/tb_falcon512
	$(VERILATOR) $(VERILATOR_FLAGS) --Mdir $(BUILD_DIR)/tb_falcon512 \
		--top-module falcon512_verify \
		$(FALCON_SRCS) $(CURDIR)/tb/crypto/tb_falcon512.cpp

test_falcon512: $(BUILD_DIR)/tb_falcon512/Vfalcon512_verify
	@echo "=== Running Falcon-512 Verifier Testbench ==="
	./$(BUILD_DIR)/tb_falcon512/Vfalcon512_verify

# ----------------------------------------------------------------------------
# Phase 2.1: B-Tree Slotted-Page Search & 4 KB Page-Shift / Compaction DMA
# ----------------------------------------------------------------------------
$(BUILD_DIR)/tb_btree_search/Vbtree_search_128: rtl/btree/btree_search_128.sv tb/btree/tb_btree_search.cpp
	@mkdir -p $(BUILD_DIR)/tb_btree_search
	$(VERILATOR) $(VERILATOR_FLAGS) --Mdir $(BUILD_DIR)/tb_btree_search \
		--top-module btree_search_128 \
		rtl/btree/btree_search_128.sv $(CURDIR)/tb/btree/tb_btree_search.cpp

$(BUILD_DIR)/tb_btree_shift_dma/Vbtree_shift_dma: rtl/btree/btree_shift_dma.sv tb/btree/tb_btree_shift_dma.cpp
	@mkdir -p $(BUILD_DIR)/tb_btree_shift_dma
	$(VERILATOR) $(VERILATOR_FLAGS) --Mdir $(BUILD_DIR)/tb_btree_shift_dma \
		--top-module btree_shift_dma \
		rtl/btree/btree_shift_dma.sv $(CURDIR)/tb/btree/tb_btree_shift_dma.cpp

test_btree: $(BUILD_DIR)/tb_btree_search/Vbtree_search_128 $(BUILD_DIR)/tb_btree_shift_dma/Vbtree_shift_dma
	@echo "=== Running B-Tree 128-Way Search Testbench ==="
	./$(BUILD_DIR)/tb_btree_search/Vbtree_search_128
	@echo "=== Running B-Tree 4 KB Shift/Compact DMA Testbench ==="
	./$(BUILD_DIR)/tb_btree_shift_dma/Vbtree_shift_dma

# ----------------------------------------------------------------------------
# Phase 2.2: Inline WAL_CMT2 Checksum + LZ4 Page Compressor DMA
# ----------------------------------------------------------------------------
$(BUILD_DIR)/tb_wal_lz4/Vwal_crc_lz4_dma: rtl/storage/wal_crc_lz4_dma.sv tb/storage/tb_wal_crc_lz4.cpp
	@mkdir -p $(BUILD_DIR)/tb_wal_lz4
	$(VERILATOR) $(VERILATOR_FLAGS) --Mdir $(BUILD_DIR)/tb_wal_lz4 \
		--top-module wal_crc_lz4_dma \
		rtl/storage/wal_crc_lz4_dma.sv $(CURDIR)/tb/storage/tb_wal_crc_lz4.cpp

test_wal_lz4: $(BUILD_DIR)/tb_wal_lz4/Vwal_crc_lz4_dma
	@echo "=== Running WAL_CMT2 Checksum + LZ4 DMA Testbench ==="
	./$(BUILD_DIR)/tb_wal_lz4/Vwal_crc_lz4_dma

# ----------------------------------------------------------------------------
# Phase 2.3: Inline 10GbE Nano Ingress Filter, PoW, Bloom & ShortHashCache
# ----------------------------------------------------------------------------
INGRESS_SRCS := rtl/crypto/blake2b_core.sv \
                rtl/crypto/blake2b_pow.sv \
                rtl/net/nano_ingress_filter.sv

$(BUILD_DIR)/tb_ingress/Vnano_ingress_filter: $(INGRESS_SRCS) tb/net/tb_nano_ingress.cpp
	@mkdir -p $(BUILD_DIR)/tb_ingress
	$(VERILATOR) $(VERILATOR_FLAGS) --Mdir $(BUILD_DIR)/tb_ingress \
		--top-module nano_ingress_filter \
		$(INGRESS_SRCS) $(CURDIR)/tb/net/tb_nano_ingress.cpp

test_ingress: $(BUILD_DIR)/tb_ingress/Vnano_ingress_filter
	@echo "=== Running Nano Ingress Filter Testbench ==="
	./$(BUILD_DIR)/tb_ingress/Vnano_ingress_filter

RINO_INGRESS_SRCS := rtl/crypto/keccak_f1600.sv \
                     rtl/net/rino_ingress_filter.sv

$(BUILD_DIR)/tb_rino_ingress/Vrino_ingress_filter: $(RINO_INGRESS_SRCS) tb/net/tb_rino_ingress.cpp
	@mkdir -p $(BUILD_DIR)/tb_rino_ingress
	$(VERILATOR) $(VERILATOR_FLAGS) --Mdir $(BUILD_DIR)/tb_rino_ingress \
		--top-module rino_ingress_filter \
		$(RINO_INGRESS_SRCS) $(CURDIR)/tb/net/tb_rino_ingress.cpp

test_rino_ingress: $(BUILD_DIR)/tb_rino_ingress/Vrino_ingress_filter
	@echo "=== Running Pure-Rino Ingress Filter Testbench ==="
	./$(BUILD_DIR)/tb_rino_ingress/Vrino_ingress_filter

RINO_POOL_SRCS := rtl/crypto/keccak_f1600.sv \
                  rtl/crypto/ntt_12289.sv \
                  rtl/crypto/falcon512_verify.sv \
                  rtl/soc/rino_falcon_pool.sv

$(BUILD_DIR)/tb_rino_pool/Vrino_falcon_pool: $(RINO_POOL_SRCS) tb/soc/tb_rino_falcon_pool.cpp
	@mkdir -p $(BUILD_DIR)/tb_rino_pool
	$(VERILATOR) $(VERILATOR_FLAGS) --Mdir $(BUILD_DIR)/tb_rino_pool \
		--top-module rino_falcon_pool \
		$(RINO_POOL_SRCS) $(CURDIR)/tb/soc/tb_rino_falcon_pool.cpp

test_rino_pool: $(BUILD_DIR)/tb_rino_pool/Vrino_falcon_pool
	@echo "=== Running 4-Lane Falcon-512 Verification Pool Testbench ==="
	./$(BUILD_DIR)/tb_rino_pool/Vrino_falcon_pool

# ----------------------------------------------------------------------------
# Phase 3.1: RISC-V RoCC Custom-0 Coprocessor Wrapper
# ----------------------------------------------------------------------------
ROCC_SRCS := rtl/crypto/blake2b_core.sv \
             rtl/crypto/blake2b_pow.sv \
             rtl/btree/btree_search_128.sv \
             rtl/soc/hw_work_queue.sv \
             rtl/soc/nano_rocc_accel.sv

$(BUILD_DIR)/tb_rocc/Vnano_rocc_accel: $(ROCC_SRCS) tb/soc/tb_rocc.cpp
	@mkdir -p $(BUILD_DIR)/tb_rocc
	$(VERILATOR) $(VERILATOR_FLAGS) --Mdir $(BUILD_DIR)/tb_rocc \
		--top-module nano_rocc_accel \
		$(ROCC_SRCS) $(CURDIR)/tb/soc/tb_rocc.cpp

test_rocc: $(BUILD_DIR)/tb_rocc/Vnano_rocc_accel
	@echo "=== Running RISC-V RoCC Custom-0 Testbench ==="
	./$(BUILD_DIR)/tb_rocc/Vnano_rocc_accel

# ----------------------------------------------------------------------------
# Phase 3.2: Full-System AXI4-Lite SoC Co-Simulation
# ----------------------------------------------------------------------------
SOC_SRCS := rtl/crypto/blake2b_core.sv \
            rtl/crypto/blake2b_pow.sv \
            rtl/crypto/ed25519_fe25519.sv \
            rtl/crypto/ed25519_verify.sv \
            rtl/crypto/keccak_f1600.sv \
            rtl/crypto/ntt_12289.sv \
            rtl/crypto/falcon512_verify.sv \
            rtl/btree/btree_shift_dma.sv \
            rtl/storage/wal_crc_lz4_dma.sv \
            rtl/net/nano_ingress_filter.sv \
            rtl/soc/hw_work_queue.sv \
            rtl/soc/nano_axi4lite_soc.sv

$(BUILD_DIR)/tb_soc/Vnano_axi4lite_soc: $(SOC_SRCS) tb/soc/tb_soc_cosim.cpp
	@mkdir -p $(BUILD_DIR)/tb_soc
	$(VERILATOR) $(VERILATOR_FLAGS) --Mdir $(BUILD_DIR)/tb_soc \
		--top-module nano_axi4lite_soc \
		$(SOC_SRCS) $(CURDIR)/tb/soc/tb_soc_cosim.cpp

test_soc: $(BUILD_DIR)/tb_soc/Vnano_axi4lite_soc
	@echo "=== Running Full-System AXI4-Lite SoC Co-Simulation ==="
	./$(BUILD_DIR)/tb_soc/Vnano_axi4lite_soc

# ----------------------------------------------------------------------------
# Aggregate Targets
# ----------------------------------------------------------------------------
test: test_blake2b test_ed25519 test_keccak test_keccak_anon test_ntt test_falcon512 \
      test_btree test_wal_lz4 test_ingress test_rino_ingress test_rino_pool test_rocc test_soc
	@echo "=== ALL PHASE 1, 2 & 3 TESTS PASSED ==="

lint:
	$(VERILATOR) --lint-only --Wall --Wno-DECLFILENAME --top-module blake2b_pow rtl/crypto/blake2b_core.sv rtl/crypto/blake2b_pow.sv
	$(VERILATOR) --lint-only --Wall --Wno-DECLFILENAME --top-module ed25519_verify $(ED25519_SRCS)
	$(VERILATOR) --lint-only --Wall --Wno-DECLFILENAME --top-module keccak_anon_tag rtl/crypto/keccak_f1600.sv rtl/crypto/keccak_anon_tag.sv
	$(VERILATOR) --lint-only --Wall --Wno-DECLFILENAME --top-module falcon512_verify $(FALCON_SRCS)
	$(VERILATOR) --lint-only --Wall --Wno-DECLFILENAME --top-module btree_search_128 rtl/btree/btree_search_128.sv
	$(VERILATOR) --lint-only --Wall --Wno-DECLFILENAME --top-module btree_shift_dma rtl/btree/btree_shift_dma.sv
	$(VERILATOR) --lint-only --Wall --Wno-DECLFILENAME --top-module wal_crc_lz4_dma rtl/storage/wal_crc_lz4_dma.sv
	$(VERILATOR) --lint-only --Wall --Wno-DECLFILENAME --top-module nano_ingress_filter $(INGRESS_SRCS)
	$(VERILATOR) --lint-only --Wall --Wno-DECLFILENAME --top-module rino_ingress_filter $(RINO_INGRESS_SRCS)
	$(VERILATOR) --lint-only --Wall --Wno-DECLFILENAME --top-module rino_falcon_pool $(RINO_POOL_SRCS)
	$(VERILATOR) --lint-only --Wall --Wno-DECLFILENAME --top-module nano_rocc_accel $(ROCC_SRCS)
	$(VERILATOR) --lint-only --Wall --Wno-DECLFILENAME --top-module nano_axi4lite_soc $(SOC_SRCS)

# ----------------------------------------------------------------------------
# Open-Source Yosys Synthesis Area / Resource Reports (Xilinx UltraScale+)
# ----------------------------------------------------------------------------
synth:
	@mkdir -p $(BUILD_DIR)/synth
	@echo "=== Synthesizing blake2b_core (UltraScale+) ==="
	$(YOSYS) -q -l $(BUILD_DIR)/synth/blake2b_core.log -p "read_verilog -sv rtl/crypto/blake2b_core.sv; synth_xilinx -family xcup -top blake2b_core; stat"
	@echo "=== Synthesizing blake2b_pow (UltraScale+) ==="
	$(YOSYS) -q -l $(BUILD_DIR)/synth/blake2b_pow.log -p "read_verilog -sv rtl/crypto/blake2b_core.sv rtl/crypto/blake2b_pow.sv; synth_xilinx -family xcup -top blake2b_pow; stat"
	@echo "=== Synthesizing keccak_f1600 (UltraScale+) ==="
	$(YOSYS) -q -l $(BUILD_DIR)/synth/keccak_f1600.log -p "read_verilog -sv rtl/crypto/keccak_f1600.sv; synth_xilinx -family xcup -top keccak_f1600; stat"
	@echo "=== Synthesizing ntt_12289 (UltraScale+) ==="
	$(YOSYS) -q -l $(BUILD_DIR)/synth/ntt_12289.log -p "read_verilog -sv rtl/crypto/ntt_12289.sv; synth_xilinx -family xcup -top ntt_12289; stat"
	@echo "=== Synthesizing btree_search_128 (UltraScale+) ==="
	$(YOSYS) -q -l $(BUILD_DIR)/synth/btree_search_128.log -p "read_verilog -sv rtl/btree/btree_search_128.sv; synth_xilinx -family xcup -top btree_search_128; stat"
	@echo "=== Synthesizing ed25519_fe25519 (UltraScale+) ==="
	$(YOSYS) -q -l $(BUILD_DIR)/synth/ed25519_fe25519.log -p "read_verilog -sv rtl/crypto/ed25519_fe25519.sv; synth_xilinx -family xcup -top ed25519_fe25519; stat"
	@echo "=== Synthesizing wal_crc_lz4_dma (UltraScale+) ==="
	$(YOSYS) -q -l $(BUILD_DIR)/synth/wal_crc_lz4_dma.log -p "read_verilog -sv rtl/storage/wal_crc_lz4_dma.sv; synth_xilinx -family xcup -top wal_crc_lz4_dma; stat"
	@echo "=== Synthesizing hw_work_queue (UltraScale+) ==="
	$(YOSYS) -q -l $(BUILD_DIR)/synth/hw_work_queue.log -p "read_verilog -sv rtl/soc/hw_work_queue.sv; synth_xilinx -family xcup -top hw_work_queue; stat"
	@echo "=== Synthesis reports written to $(BUILD_DIR)/synth/*.log ==="

# Pure-Rino (Falcon-512 + SHAKE256, no Blake2b/Ed25519) UltraScale+ synthesis
synth_rino:
	@mkdir -p $(BUILD_DIR)/synth
	@echo "=== Synthesizing rino keccak_f1600 (UltraScale+) ==="
	$(YOSYS) -q -l $(BUILD_DIR)/synth/rino_keccak_f1600.log -p "read_verilog -sv rtl/crypto/keccak_f1600.sv; synth_xilinx -family xcup -top keccak_f1600; stat"
	@echo "=== Synthesizing rino ping-pong ntt_12289 (UltraScale+) ==="
	$(YOSYS) -q -l $(BUILD_DIR)/synth/rino_ntt_12289.log -p "read_verilog -sv rtl/crypto/ntt_12289.sv; synth_xilinx -family xcup -top ntt_12289; stat"
	@echo "=== Rino synthesis reports written to $(BUILD_DIR)/synth/rino_*.log ==="

clean:
	rm -rf $(BUILD_DIR)
