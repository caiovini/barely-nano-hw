//! Bare-metal `no_std` RV64 Driver for `barely-nano-hw` SoC Accelerators
//!
//! Provides thin zero-allocation wrappers matching:
//! - `rtl/soc/nano_rocc_accel.sv` (RISC-V RoCC custom-0 opcode `0x0B`)
//! - `rtl/soc/nano_axi4lite_soc.sv` (AXI4-Lite MMIO register map)

#![no_std]

use core::ptr::{read_volatile, write_volatile};

/// Expected SoC ID (`"NANO"`).
pub const SOC_ID_EXPECTED: u32 = 0x4E41_4E4F;

/// RoCC custom-0 (`0x0B`) inline-assembly wrappers for RV64 targets.
#[cfg(target_arch = "riscv64")]
pub mod rocc {
    use core::arch::asm;

    /// Loads the 32-byte PoW root and executes hardware 12-cycle `blake2b_pow`,
    /// returning the 64-bit Nano `DifficultyV1` value.
    #[inline(always)]
    pub fn pow_difficulty(root: &[u8; 32], work_nonce: u64, threshold: u64) -> u64 {
        let r0 = u64::from_le_bytes([root[0], root[1], root[2], root[3], root[4], root[5], root[6], root[7]]);
        let r1 = u64::from_le_bytes([root[8], root[9], root[10], root[11], root[12], root[13], root[14], root[15]]);
        let r2 = u64::from_le_bytes([root[16], root[17], root[18], root[19], root[20], root[21], root[22], root[23]]);
        let r3 = u64::from_le_bytes([root[24], root[25], root[26], root[27], root[28], root[29], root[30], root[31]]);
        let diff: u64;
        // SAFETY: Custom-0 (0x0B) RoCC instructions target `nano_rocc_accel.sv` with no memory side effects.
        unsafe {
            asm!(
                ".insn r 0x0b, 0x3, 0x00, zero, {r0}, {r1}", // FUNCT_POW_ROOT_LO (xs1=1,xs2=1,xd=0 -> funct3=3)
                ".insn r 0x0b, 0x3, 0x01, zero, {r2}, {r3}", // FUNCT_POW_ROOT_HI
                ".insn r 0x0b, 0x7, 0x02, {diff}, {nonce}, {thresh}", // FUNCT_POW_CHECK (xd=1 -> funct3=7)
                r0 = in(reg) r0,
                r1 = in(reg) r1,
                r2 = in(reg) r2,
                r3 = in(reg) r3,
                nonce = in(reg) work_nonce,
                thresh = in(reg) threshold,
                diff = lateout(reg) diff,
                options(nomem, nostack)
            );
        }
        diff
    }

    /// Loads one 32-bit key head into `btree_search_128` at `idx` (`0..128`).
    #[inline(always)]
    pub fn btree_load_head(idx: u8, head: u32) {
        // SAFETY: RoCC custom-0 funct7=3 writes only accelerator scratchpad lane `idx`.
        unsafe {
            asm!(
                ".insn r 0x0b, 0x3, 0x03, zero, {head}, {idx}",
                head = in(reg) head as u64,
                idx = in(reg) idx as u64,
                options(nomem, nostack)
            );
        }
    }

    /// Executes 1-cycle 128-way parallel key-head search.
    /// Returns `(lower_bound_idx, collision_cnt, exact_head_hit)`.
    #[inline(always)]
    pub fn btree_search(target_head: u32, num_keys: u8) -> (u8, u8, bool) {
        let raw: u64;
        // SAFETY: RoCC custom-0 funct7=4 reads accelerator scratchpad and returns packed result.
        unsafe {
            asm!(
                ".insn r 0x0b, 0x7, 0x04, {raw}, {target}, {nk}",
                target = in(reg) target_head as u64,
                nk = in(reg) num_keys as u64,
                raw = lateout(reg) raw,
                options(nomem, nostack)
            );
        }
        let lb = (raw & 0xFF) as u8;
        let cnt = ((raw >> 16) & 0xFF) as u8;
        let hit = ((raw >> 24) & 1) != 0;
        (lb, cnt, hit)
    }

    /// Pushes a 64-bit work descriptor into `hw_work_queue`; returns `true` if accepted.
    #[inline(always)]
    pub fn queue_push(item: u64) -> bool {
        let ok: u64;
        // SAFETY: RoCC custom-0 funct7=5 pushes to hardware FIFO.
        unsafe {
            asm!(
                ".insn r 0x0b, 0x6, 0x05, {ok}, {item}, zero",
                item = in(reg) item,
                ok = lateout(reg) ok,
                options(nomem, nostack)
            );
        }
        ok != 0
    }

    /// Pops a 64-bit work descriptor from `hw_work_queue`.
    #[inline(always)]
    pub fn queue_pop() -> u64 {
        let item: u64;
        // SAFETY: RoCC custom-0 funct7=6 pops from hardware FIFO.
        unsafe {
            asm!(
                ".insn r 0x0b, 0x4, 0x06, {item}, zero, zero",
                item = lateout(reg) item,
                options(nomem, nostack)
            );
        }
        item
    }
}

/// AXI4-Lite MMIO Driver for `nano_axi4lite_soc.sv`.
pub struct NanoSocMmio {
    base: usize,
}

impl NanoSocMmio {
    /// Creates a new driver instance mapped at `base` (must be 4-byte aligned MMIO region).
    ///
    /// # Safety
    /// Caller must ensure `base` points to a valid mapped `nano_axi4lite_soc` MMIO window.
    pub const unsafe fn new(base: usize) -> Self {
        Self { base }
    }

    #[inline(always)]
    fn rd32(&self, off: usize) -> u32 {
        // SAFETY: `self.base + off` is within the validated AXI4-Lite MMIO window.
        unsafe { read_volatile((self.base + off) as *const u32) }
    }

    #[inline(always)]
    fn wr32(&self, off: usize, val: u32) {
        // SAFETY: `self.base + off` is within the validated AXI4-Lite MMIO window.
        unsafe { write_volatile((self.base + off) as *mut u32, val) }
    }

    pub fn soc_id(&self) -> u32 {
        self.rd32(0x0000)
    }

    pub fn soc_caps(&self) -> u32 {
        self.rd32(0x0004)
    }

    /// Verifies a Nano Ed25519 (Blake2b-512) signature in hardware (`ed25519_verify.sv`).
    pub fn verify_ed25519(&self, pub_key: &[u8; 32], msg_hash: &[u8; 32], sig: &[u8; 64]) -> bool {
        for i in 0..8 {
            let pk_w = u32::from_le_bytes([pub_key[4*i], pub_key[4*i+1], pub_key[4*i+2], pub_key[4*i+3]]);
            let r_w  = u32::from_le_bytes([sig[4*i], sig[4*i+1], sig[4*i+2], sig[4*i+3]]);
            let s_w  = u32::from_le_bytes([sig[32+4*i], sig[32+4*i+1], sig[32+4*i+2], sig[32+4*i+3]]);
            let m_w  = u32::from_le_bytes([msg_hash[4*i], msg_hash[4*i+1], msg_hash[4*i+2], msg_hash[4*i+3]]);
            self.wr32(0x0110 + 4 * i, pk_w);
            self.wr32(0x0130 + 4 * i, r_w);
            self.wr32(0x0150 + 4 * i, s_w);
            self.wr32(0x0170 + 4 * i, m_w);
        }
        self.wr32(0x0100, 1); // start
        loop {
            let st = self.rd32(0x0100);
            if (st & 0x2) != 0 {
                return (st & 0x4) != 0;
            }
        }
    }

    /// Computes exact `WAL_CMT2` checksum and optional LZ4 compression over a 4 KB page.
    /// Returns `(wal_checksum, comp_len, comp_saved)`.
    pub fn wal_checksum_and_lz4(
        &self,
        page: &[u8; 4096],
        init_seed: bool,
        seed_in: u64,
        enable_lz4: bool,
    ) -> (u64, u16, bool) {
        for (i, &b) in page.iter().enumerate() {
            self.wr32(0x040C, ((i as u32) << 16) | (b as u32));
        }
        self.wr32(0x0404, seed_in as u32);
        self.wr32(0x0408, (seed_in >> 32) as u32);
        let ctrl = 1u32 | ((init_seed as u32) << 1) | ((enable_lz4 as u32) << 2);
        self.wr32(0x0400, ctrl);
        loop {
            let st = self.rd32(0x0400);
            if (st & 0x2) != 0 {
                let lo = self.rd32(0x0404) as u64;
                let hi = self.rd32(0x0408) as u64;
                let comp_len = ((st >> 3) & 0x1FFF) as u16;
                let saved = (st & 0x4) != 0;
                return (lo | (hi << 32), comp_len, saved);
            }
        }
    }

    /// Pushes a 64-bit work descriptor into the hardware inter-core FIFO.
    pub fn queue_push(&self, item: u64) {
        self.wr32(0x0600, item as u32);
        self.wr32(0x0604, (item >> 32) as u32);
    }

    /// Pops a 64-bit work descriptor from the hardware inter-core FIFO.
    pub fn queue_pop(&self) -> u64 {
        let lo = self.rd32(0x0608) as u64;
        let hi = self.rd32(0x060C) as u64;
        lo | (hi << 32)
    }
}
