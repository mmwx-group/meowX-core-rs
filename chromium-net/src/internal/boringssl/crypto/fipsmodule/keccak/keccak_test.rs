// Rust translation of internal/boringssl/crypto/fipsmodule/keccak/keccak_test.go (naiveproxy-go e610e492).

use super::*;
use sha2::{Digest, Sha256};
use std::panic::{catch_unwind, AssertUnwindSafe};

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn test_squeeze_x2_reference() {
    // Generated with BORINGSSL_keccak_squeeze_x2 at
    // ac39ea6853833c1f18fd23614091d11855e71752. Include the state metadata
    // after each input and output so a later call cannot hide an offset error.
    let mut trace: Vec<u8> = Vec::new();
    let dump = |trace: &mut Vec<u8>, s: &State| {
        trace.extend_from_slice(&[
            s.config as u8,
            s.phase as u8,
            s.required_out_len as u8,
            s.rate_bytes as u8,
            s.absorb_offset as u8,
            s.squeeze_offset as u8,
        ]);
    };
    let mut ctx = [State::new(), State::new()];
    for config in [Config::SHA3_256, Config::SHA3_512, Config::SHAKE128, Config::SHAKE256] {
        ctx[0].init(config);
        let (rate, fixed) = (ctx[0].rate_bytes, ctx[0].required_out_len);
        for n in [
            0,
            1,
            rate - 1,
            rate,
            rate + 1,
            2 * rate - 1,
            2 * rate,
            2 * rate + 1,
            3 * rate + 17,
            2048,
        ] {
            for k in 0..ctx.len() {
                ctx[k].init(config);
                let input: Vec<u8> = (0..n).map(|i| (19 * i + 5 + 7 * k) as u8).collect();
                let mut input = &input[..];
                while !input.is_empty() {
                    let mut part = 29 + 41 * k;
                    if part > input.len() {
                        part = input.len();
                    }
                    ctx[k].absorb(&input[..part]);
                    input = &input[part..];
                }
                ctx[k].absorb(&[]);
                dump(&mut trace, &ctx[k]);
            }
            let mut single = ctx.clone();
            let mut sizes = vec![0, 1, rate - 1, rate, rate + 1, 2 * rate + 17];
            if fixed != 0 {
                sizes = vec![fixed];
            }
            for m in sizes {
                let (mut out0, mut out1) = (vec![0u8; m], vec![0u8; m]);
                squeeze_x2(&mut ctx, [&mut out0, &mut out1]);
                let outs = [out0, out1];
                for k in 0..ctx.len() {
                    trace.extend_from_slice(&outs[k]);
                    dump(&mut trace, &ctx[k]);
                    let mut want = vec![0u8; m];
                    single[k].squeeze(&mut want);
                    assert!(
                        outs[k] == want && ctx[k] == single[k],
                        "config {config:?}, in {n}, out {m}, lane {k} differs from scalar"
                    );
                }
            }
        }
    }
    let got = hex(&Sha256::digest(&trace));
    assert_eq!(
        got, "484866d0d386785d8a85c9a63597126d7da72b6dc0b0798ca522800839d4749e",
        "reference digest {got}"
    );
}

#[test]
fn test_squeeze_x2_checks() {
    fn init_pair(pair: &mut [State; 2], config: Config) {
        for s in pair.iter_mut() {
            s.init(config);
        }
    }
    fn check(pair: &mut [State; 2], name: &str, n: usize, m: usize) {
        let before = pair.clone();
        let result = catch_unwind(AssertUnwindSafe(|| {
            squeeze_x2(pair, [&mut vec![0; n], &mut vec![0; m]]);
        }));
        assert!(result.is_err(), "{name} accepted");
        assert!(before == *pair, "{name} changed state");
    }
    let mut pair = [State::new(), State::new()];
    init_pair(&mut pair, Config::SHAKE128);
    check(&mut pair, "different output sizes", 0, 1);
    pair[1].absorb(&[1]);
    check(&mut pair, "different absorbed counts", 1, 1);
    init_pair(&mut pair, Config::SHAKE128);
    pair[1].squeeze(&mut []);
    check(&mut pair, "different phases", 1, 1);
    pair[0].squeeze(&mut [0]);
    check(&mut pair, "different output offsets", 1, 1);
    init_pair(&mut pair, Config::SHAKE128);
    pair[1].init(Config::SHAKE256);
    check(&mut pair, "different configurations", 1, 1);
    init_pair(&mut pair, Config::SHA3_256);
    check(&mut pair, "short fixed output", 31, 31);
    squeeze_x2(&mut pair, [&mut [0; 32], &mut [0; 32]]);
    check(&mut pair, "repeated fixed output", 32, 32);
}

#[test]
fn test_short_x2() {
    for config in [Config::SHA3_256, Config::SHA3_512, Config::SHAKE128, Config::SHAKE256] {
        let mut state = State::new();
        state.init(config);
        let mut size = state.required_out_len;
        if size == 0 {
            size = 2 * state.rate_bytes + 1;
        }
        for n in [0, 1, 33, state.rate_bytes - 1] {
            let ins = [vec![0x55u8; n], vec![0xaau8; n]];
            let (mut out0, mut out1) = (vec![0u8; size], vec![0u8; size]);
            short_x2([&mut out0, &mut out1], [&ins[0], &ins[1]], config);
            let outs = [out0, out1];
            for k in 0..outs.len() {
                let mut want = vec![0u8; size];
                keccak(&mut want, &ins[k], config);
                assert!(outs[k] == want, "config {config:?}, length {n}, lane {k}");
            }
        }
    }
}

#[test]
fn test_short_x2_checks() {
    fn check(name: &str, config: Config, n: usize, m: usize, size: usize) {
        let result = catch_unwind(|| {
            short_x2([&mut vec![0; size], &mut vec![0; size]], [&vec![0; n], &vec![0; m]], config);
        });
        assert!(result.is_err(), "{name} accepted");
    }
    check("different input sizes", Config::SHAKE256, 32, 33, 128);
    check("full block", Config::SHAKE256, 136, 136, 128);
    check("overlong input", Config::SHAKE128, 169, 169, 1);
    check("short fixed output", Config::SHA3_256, 33, 33, 31);
    check("TurboSHAKE", Config::TurboSHAKE128, 33, 33, 1);
}

// The tests below are Rust-only (Rust 侧新增).

fn digest(input: &[u8], out_len: usize, config: Config) -> String {
    let mut out = vec![0u8; out_len];
    keccak(&mut out, input, config);
    hex(&out)
}

// Known answers for SHA3-256, SHA3-512, SHAKE128 and SHAKE256 (FIPS 202). The empty message and
// the 1600-bit message (200 bytes of 0xa3, longer than every rate) are the messages of the NIST
// CSRC "Examples with Intermediate Values" for FIPS 202; "abc" is the usual short SHA message. The
// expected values were produced offline with CPython 3.9's hashlib, an implementation unrelated to
// BoringSSL. (The BoringSSL checkout does not contain keccak_test.cc or its vectors.)
#[test]
fn test_known_answers() {
    let long = [0xa3u8; 200];
    let tests: &[(Config, &[u8], &str)] = &[
        (Config::SHA3_256, b"", "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"),
        (Config::SHA3_256, b"abc", "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"),
        (Config::SHA3_256, &long, "79f38adec5c20307a98ef76e8324afbfd46cfd81b22e3973c65fa1bd9de31787"),
        (
            Config::SHA3_512,
            b"",
            "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6\
             15b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26",
        ),
        (
            Config::SHA3_512,
            b"abc",
            "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e\
             10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0",
        ),
        (
            Config::SHA3_512,
            &long,
            "e76dfad22084a8b1467fcf2ffa58361bec7628edf5f3fdc0e4805dc48caeeca8\
             1b7c13c30adf52a3659584739a2df46be589c51ca1a4a8416df6545a1ce8ba00",
        ),
        (Config::SHAKE128, b"", "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"),
        (Config::SHAKE128, b"abc", "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8"),
        (Config::SHAKE128, &long, "131ab8d2b594946b9c81333f9bb6e0ce75c3b93104fa3469d3917457385da037"),
        (
            Config::SHAKE256,
            b"",
            "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f\
             d75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be",
        ),
        (
            Config::SHAKE256,
            b"abc",
            "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739\
             d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e4",
        ),
        (
            Config::SHAKE256,
            &long,
            "cd8a920ed141aa0407a22d59288652e9d9f1a7ee0c1e7c1ca699424da84a904d\
             2d700caae7396ece96604440577da4f3aa22aeb8857f961c4cd8e06f0ae6610b",
        ),
    ];
    for &(config, input, want) in tests {
        assert_eq!(digest(input, want.len() / 2, config), want, "{config:?}, length {}", input.len());
    }

    // A million repetitions of "a", from the same source.
    let million = vec![b'a'; 1_000_000];
    assert_eq!(
        digest(&million, 32, Config::SHA3_256),
        "5c8875ae474a3634ba4fd55ec85bffd661f32aca75c6d699d0cdcb6c115891c1"
    );

    // 512 bytes of output, which is several blocks: SHA-256 of the output, from the same source.
    for (config, input, want) in [
        (Config::SHAKE128, &b""[..], "1a9a03b0b34ed0fcea4158f40a766b270a71c653e23ab5baa8ad1efe12870e7b"),
        (Config::SHAKE128, &long, "c1134ff48c4e5e770824f32bdcc5b4f80376fa3d2a957297ce5728780bb8551c"),
        (Config::SHAKE256, b"", "d018698fef76d90be13ccff752556ac41ebe9152d0820b6a49da74a5e63e0e02"),
        (Config::SHAKE256, &long, "5324d170930075b539d5b2752dfe21dca1a2172f5fc7f48ab6f468162ab458ea"),
    ] {
        let mut out = [0u8; 512];
        keccak(&mut out, input, config);
        assert_eq!(hex(&Sha256::digest(out)), want, "{config:?}, length {}", input.len());
    }
}

// Known answers for the 12-round variants. No client code uses them, but `Config` has them. The
// expected values come from a separate offline Python implementation, checked against hashlib's
// SHAKE128 and SHAKE256 with 24 rounds.
#[test]
fn test_turboshake_known_answers() {
    let long = [0xa3u8; 200];
    let tests: &[(Config, &[u8], &str)] = &[
        (Config::TurboSHAKE128, b"", "1e415f1c5983aff2169217277d17bb538cd945a397ddec541f1ce41af2c1b74c"),
        (Config::TurboSHAKE128, &long, "40f38a83e7775c58aee67c0c9ea6300c9f35c82716f82d5a3f742bee24c6bc7a"),
        (
            Config::TurboSHAKE256,
            b"",
            "367a329dafea871c7802ec67f905ae13c57695dc2c6663c61035f59a18f8e7db\
             11edc0e12e91ea60eb6b32df06dd7f002fbafabb6e13ec1cc20d995547600db0",
        ),
        (
            Config::TurboSHAKE256,
            &long,
            "0da608fdb62a44db28b68a4dbc1ff4622b3b64b878a3fdae5bf8e7ba7e00c67a\
             b47e2642403618cd29c59850107c8ceddea12b73a9e269c05179d444aeef50a7",
        ),
    ];
    for &(config, input, want) in tests {
        assert_eq!(digest(input, want.len() / 2, config), want, "{config:?}, length {}", input.len());
    }
}

// Splitting the input over several `absorb` calls, or the output over several `squeeze` calls,
// gives the one-shot result.
#[test]
fn test_incremental() {
    for config in [
        Config::SHA3_256,
        Config::SHA3_512,
        Config::SHAKE128,
        Config::SHAKE256,
        Config::TurboSHAKE128,
        Config::TurboSHAKE256,
    ] {
        let mut ctx = State::new();
        ctx.init(config);
        let (rate, fixed) = (ctx.rate_bytes, ctx.required_out_len);
        let input: Vec<u8> = (0..3 * rate + 5).map(|i| (31 * i + 7) as u8).collect();
        let mut want = vec![0u8; if fixed != 0 { fixed } else { 3 * rate + 5 }];
        keccak(&mut want, &input, config);

        // Absorb in two pieces, at every split.
        for split in 0..=input.len() {
            ctx.init(config);
            ctx.absorb(&input[..split]);
            ctx.absorb(&input[split..]);
            let mut out = vec![0u8; want.len()];
            ctx.squeeze(&mut out);
            assert!(out == want, "{config:?}, absorb split {split}");
        }
        // Absorb in pieces of the same size.
        for part in [1, 7, 8, rate - 1, rate, rate + 1] {
            ctx.init(config);
            for piece in input.chunks(part) {
                ctx.absorb(piece);
            }
            let mut out = vec![0u8; want.len()];
            ctx.squeeze(&mut out);
            assert!(out == want, "{config:?}, absorb by {part}");
        }
        // The SHA-3 variants must be squeezed in a single call.
        if fixed != 0 {
            continue;
        }
        for part in [1, 7, 8, rate - 1, rate, rate + 1] {
            ctx.init(config);
            ctx.absorb(&input);
            let mut out = vec![0u8; want.len()];
            for piece in out.chunks_mut(part) {
                ctx.squeeze(piece);
            }
            assert!(out == want, "{config:?}, squeeze by {part}");
        }
    }
}

// Misuse of a single state panics (BSSL_CHECK in C).
#[test]
fn test_state_checks() {
    fn check(name: &str, f: impl FnOnce()) {
        assert!(catch_unwind(AssertUnwindSafe(f)).is_err(), "{name} accepted");
    }
    let mut s = State::new();
    check("absorb before init", || s.absorb(&[]));
    check("squeeze before init", || s.squeeze(&mut []));
    s.init(Config::SHAKE128);
    s.squeeze(&mut [0]);
    check("absorb after squeeze", || s.absorb(&[]));
    s.init(Config::SHA3_256);
    check("wrong SHA3 output length", || s.squeeze(&mut [0; 31]));
    s.squeeze(&mut [0; 32]);
    check("repeated SHA3 squeeze", || s.squeeze(&mut [0; 32]));
    check("wrong one-shot SHA3 output length", || keccak(&mut [0; 32], &[], Config::SHA3_512));
}
