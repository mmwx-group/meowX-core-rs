// Rust translation of internal/quiche/quic/core/qpack/qpack_instructions_test.go (naiveproxy-go e610e492).

use super::*;

/// Check the invariants from ValidateLangague, including the 0xff opcode.
#[test]
fn test_qpack_languages() {
    for (name, language) in [
        ("encoder", ENCODER_STREAM_LANGUAGE),
        ("decoder", DECODER_STREAM_LANGUAGE),
        ("prefix", PREFIX_LANGUAGE),
        ("request", REQUEST_STREAM_LANGUAGE),
    ] {
        for instruction in language {
            assert!(
                instruction.opcode.value & !instruction.opcode.mask == 0,
                "{name}: invalid opcode {:?}",
                instruction.opcode
            );
        }
        let decoder = InstructionDecoder::new(language);
        for b in 0..=0xffu8 {
            let mut match_count = 0;
            for instruction in language {
                if b & instruction.opcode.mask == instruction.opcode.value {
                    match_count += 1;
                    assert_eq!(
                        decoder.lookup_opcode(b),
                        Some(*instruction),
                        "{name}: opcode {b:#x} selected another instruction"
                    );
                }
            }
            assert_eq!(match_count, 1, "{name}: opcode {b:#x} matched {match_count} instructions");
        }
    }
}

#[test]
fn test_qpack_option_values() {
    assert!(
        HuffmanEncoding::Enabled as i32 == 0
            && HuffmanEncoding::Disabled as i32 == 1
            && CookieCrumbling::Enabled as i32 == 0
            && CookieCrumbling::Disabled as i32 == 1,
        "option numbers differ from the QUICHE enum declarations"
    );
}
