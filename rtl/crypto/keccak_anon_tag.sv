// =============================================================================
// keccak_anon_tag.sv — Protocol-Compatible Keyed Pseudonymization Wrapper
// =============================================================================
// Reuses the unmodified FIPS 202 `keccak_f1600.sv` permutation core to provide
// node-local, non-consensus privacy & anti-probing tags while preserving 100%
// Nano/RSNano protocol compatibility and full public ledger auditability:
//
//   tag_256 = SHAKE256(key_256 || domain_8 || data_256)
//
// Recommended domain tags (node-local only, never written to ledger):
//   - 8'h01 : Ingress Bloom filter probes (prevents remote hash-collision probing)
//   - 8'h02 : Peer session pseudonym (telemetry/logs without exposing raw peer IP)
//   - 8'h03 : Account/block diagnostic alias (profiling/metrics pseudonymization)
//
// Security hygiene:
//   - Per-boot `key_256` is write-only inside this module (never exposed on outputs).
//   - Automatically asserts `scrub` on `keccak_f1600` after latching `tag_out`,
//     wiping all 1600 state bits to zero.
//   - `key_zeroize` wipes the internal key register and active Keccak state.
//
// Latency: 25 clock cycles (24 permutation cycles + 1 latch/scrub cycle).
// =============================================================================

module keccak_anon_tag (
    input  logic         clk,
    input  logic         rst_n,

    // Write-only per-boot secret key management
    input  logic         key_we,       // Latch key_in into internal secret key reg
    input  logic         key_zeroize,  // Wipe secret key reg and Keccak state
    input  logic [255:0] key_in,       // 32-byte per-boot TRNG / firmware key

    // Tag generation request
    input  logic         start,        // 1-cycle pulse when !busy
    input  logic [7:0]   domain,       // Domain separator (e.g. 0x01..0x03)
    input  logic [255:0] data_in,      // 32-byte identifier/hash/IP-padded input

    // Outputs
    output logic         busy,
    output logic         done,         // 1-cycle pulse when tag_out is valid
    output logic         state_clean,  // 1 when Keccak internal state is zeroized
    output logic         key_loaded,   // 1 when a key has been written since reset/zeroize
    output logic [255:0] tag_out       // 256-bit keyed SHAKE256 tag
);

    logic [255:0]  key_reg;
    logic          key_loaded_q;

    logic          k_start;
    logic          k_scrub;
    logic [1599:0] k_state_in;
    logic          k_busy;
    logic          k_done;
    /* verilator lint_off UNUSEDSIGNAL */
    logic [1599:0] k_state_out;
    /* verilator lint_on UNUSEDSIGNAL */

    /* verilator lint_off UNUSEDSIGNAL */
    logic unused_k_busy;
    assign unused_k_busy = k_busy;
    /* verilator lint_on UNUSEDSIGNAL */

    keccak_f1600 u_keccak (
        .clk       (clk),
        .rst_n     (rst_n),
        .start     (k_start),
        .scrub     (k_scrub),
        .state_in  (k_state_in),
        .busy      (k_busy),
        .done      (k_done),
        .state_out (k_state_out)
    );

    typedef enum logic [1:0] {
        ST_IDLE,
        ST_RUN,
        ST_SCRUB
    } state_t;

    state_t state;
    assign busy        = (state != ST_IDLE);
    assign key_loaded  = key_loaded_q;
    assign state_clean = (k_state_out == 1600'd0) && !k_busy;

    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            state        <= ST_IDLE;
            key_reg      <= 256'd0;
            key_loaded_q <= 1'b0;
            k_start      <= 1'b0;
            k_scrub      <= 1'b0;
            k_state_in   <= 1600'd0;
            done         <= 1'b0;
            tag_out      <= 256'd0;
        end else begin
            done    <= 1'b0;
            k_start <= 1'b0;
            k_scrub <= 1'b0;

            if (key_zeroize) begin
                key_reg      <= 256'd0;
                key_loaded_q <= 1'b0;
                k_state_in   <= 1600'd0;
                k_scrub      <= 1'b1;
                tag_out      <= 256'd0;
                state        <= ST_IDLE;
            end else begin
                case (state)
                    ST_IDLE: begin
                        if (key_we) begin
                            key_reg      <= key_in;
                            key_loaded_q <= 1'b1;
                        end
                        if (start && key_loaded_q) begin
                            // Single-block FIPS 202 SHAKE256 absorb:
                            //   bytes  0..31 : key_reg (32B)
                            //   byte      32 : domain  (1B)
                            //   bytes 33..64 : data_in (32B)
                            //   byte      65 : 8'h1F   (SHAKE256 domain suffix)
                            //   byte     135 : 8'h80   (pad10*1 final bit)
                            k_state_in              <= 1600'd0;
                            k_state_in[255:0]       <= key_reg;
                            k_state_in[263:256]     <= domain;
                            k_state_in[519:264]     <= data_in;
                            k_state_in[527:520]     <= 8'h1F;
                            k_state_in[1087:1080]   <= 8'h80;
                            k_start                 <= 1'b1;
                            state                   <= ST_RUN;
                        end
                    end

                    ST_RUN: begin
                        if (k_done) begin
                            tag_out    <= k_state_out[255:0];
                            k_state_in <= 1600'd0;
                            k_scrub    <= 1'b1;
                            done       <= 1'b1;
                            state      <= ST_SCRUB;
                        end
                    end

                    ST_SCRUB: begin
                        // One settle cycle for scrub to wipe a_reg in keccak_f1600
                        state <= ST_IDLE;
                    end

                    default: state <= ST_IDLE;
                endcase
            end
        end
    end

endmodule
