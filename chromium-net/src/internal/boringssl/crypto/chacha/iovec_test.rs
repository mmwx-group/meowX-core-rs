// Rust translation of internal/boringssl/crypto/chacha/iovec_test.go (naiveproxy-go e610e492).

use super::*;

#[test]
fn test_block_ranges() {
    let c = AeadChaCha20Poly1305::new(&[0x37; 32]).unwrap();
    let ad = b"additional data";
    let cases: [&[usize]; 8] = [
        &[],
        &[0, 0],
        &[0, 17, 0],
        &[1, 63],
        &[65, 0, 63],
        &[128, 1],
        &[3, 0, 17, 44, 0, 136, 0],
        &[129, 135, 0, 2],
    ];
    for (i, parts) in cases.into_iter().enumerate() {
        let mut nonce = [0u8; 12];
        nonce[0] = i as u8;
        let mut ins: Vec<Vec<u8>> = Vec::new();
        let mut outs: Vec<Vec<u8>> = Vec::new();
        let mut input: Vec<u8> = Vec::new();
        for &n in parts {
            let mut in_ = vec![0u8; n];
            for b in in_.iter_mut() {
                *b = input.len() as u8;
                input.push(*b);
            }
            ins.push(in_);
            outs.push(vec![0u8; n]);
        }
        let mut vecs: Vec<IoVec> =
            outs.iter_mut().zip(&ins).map(|(out, in_)| IoVec { out, in_: Some(in_) }).collect();
        assert!(is_valid(&vecs) && total_length(&vecs) == input.len(), "{parts:?}: vector size");
        let mut want = Vec::new();
        c.seal(&mut want, &nonce, &input, ad);
        let mut tag = [0u8; 16];
        let n = c.seal_v(&mut vecs, &mut tag, &nonce, ad);
        assert_eq!(n, Ok(tag.len()), "{parts:?}: seal");
        let mut actual = outs.concat();
        actual.extend_from_slice(&tag);
        assert_eq!(actual, want, "{parts:?}: reassembly");
        // Go: vecs[i].in = v.out
        let mut vecs: Vec<IoVec> = outs.iter_mut().map(|out| IoVec { out, in_: None }).collect();
        assert!(c.open_v_detached(&mut vecs, &nonce, &tag, ad), "{parts:?}: open");
        assert_eq!(outs.concat(), input, "{parts:?}: in-place decryption");
    }
    assert!(
        !is_valid(&[IoVec { out: &mut [], in_: Some(&[1]) }]),
        "accepted different input and output lengths"
    );
}

#[test]
fn test_seal_clears_failed_output() {
    let c = AeadChaCha20Poly1305::new(&[0; 32]).unwrap();
    let (nonce, in_, extra) = ([0u8; 12], [0u8; 17], [23u8]);
    for n in [0, in_.len() - 1, in_.len(), in_.len() + 15] {
        for scatter in [false, true] {
            let mut buf = vec![0xaa; n + 2];
            let out = &mut buf[1..n + 1];
            let got = if scatter {
                c.seal_scatter(out, &nonce, &in_, &extra, &[])
            } else {
                c.seal_into(out, &nonce, &in_, &[])
            };
            assert!(
                got.is_err() && buf[0] == 0xaa && buf[n + 1] == 0xaa && buf[1..n + 1] == vec![0; n],
                "wrong cleared range, size {n} scatter {scatter}"
            );
        }
    }
}
