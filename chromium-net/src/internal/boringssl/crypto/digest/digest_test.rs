// Rust translation of internal/boringssl/crypto/digest/digest_test.go (naiveproxy-go e610e492).
//
// Go also passes nil contexts and copies a context onto itself; neither can be written in Rust.

use super::*;

#[test]
fn test_digest_context() {
    let mut ctx = Context::default();
    let mut out = [0u8; MAX_MD_SIZE + 1];
    assert!(
        !ctx.update(&[]) && !ctx.final_ex(&mut out, None) && !ctx.init_ex(NID::UNDEF) && size(NID::UNDEF) == 0,
        "uninitialized or invalid digest accepted"
    );
    for md in [NID::SHA1, NID::SHA256, NID::SHA256, NID::SHA512, NID::SHA512_256, NID::SHA224, NID::SHA384] {
        let data = [md.0 as u8, 2, 3];
        let mut want = [0u8; MAX_MD_SIZE];
        let mut n = 0;
        assert!(digest(&data, &mut want, Some(&mut n), md) && n == size(md), "digest size for {md:?}");
        out[n] = 0xa5;
        assert!(
            ctx.init_ex(md)
                && ctx.update(&data)
                && !ctx.final_ex(&mut out[..n - 1], None)
                && ctx.final_ex(&mut out[..n], None)
                && out[..n] == want[..n]
                && out[n] == 0xa5,
            "short output or reset at {md:?}"
        );
        assert!(
            !ctx.update(&[]) && !ctx.final_ex(&mut out, None),
            "reused a finalized digest before reinitializing"
        );
    }
    assert!(
        ctx.init(NID::SHA256)
            && ctx.final_(&mut out, None)
            && ctx.md.is_none()
            && ctx.hash.is_none()
            && !ctx.active,
        "EVP_DigestFinal retained the context"
    );
}

#[test]
fn test_digest_copy_ex() {
    let mut src = Context::default();
    let mut dst = Context::default();
    assert!(!dst.copy_ex(&src), "uninitialized input accepted");
    let prefix = [0xa5u8; 157];
    for md in [NID::SHA1, NID::SHA224, NID::SHA256, NID::SHA384, NID::SHA512, NID::SHA512_256] {
        assert!(
            src.init_ex(md)
                && src.update(&prefix)
                && dst.copy_ex(&src)
                && dst.get0_md() == md
                && dst.update(&[1])
                && src.update(&[2]),
            "copy for {md:?}"
        );
        for (i, ctx) in [&mut dst, &mut src].into_iter().enumerate() {
            let mut want = md.hash_func().unwrap()();
            want.write(&prefix);
            want.write(&[i as u8 + 1]);
            let mut out = vec![0u8; size(md)];
            assert!(
                ctx.final_ex(&mut out, None) && out == want.sum(Vec::new()) && ctx.get0_md() == md,
                "shared state for {md:?}"
            );
        }
    }
}

#[test]
fn test_method_table() {
    for md in [NID::SHA1, NID::SHA224, NID::SHA256, NID::SHA384, NID::SHA512, NID::SHA512_256] {
        let m = method_for_nid(md).unwrap();
        assert!(
            m.nid == md
                && size(md) == m.init.unwrap()().size()
                && get_digest_by_nid(md) == md
                && md.hash_func().unwrap()().size() == m.md_size,
            "digest method for {md:?}"
        );
        let mut ctx = Context::default();
        let mut copied = Context::default();
        assert!(
            ctx.init_ex(md)
                && std::ptr::eq(ctx.md.unwrap(), m)
                && ctx.update(b"prefix")
                && copied.copy_ex(&ctx)
                && std::ptr::eq(copied.md.unwrap(), m),
            "digest method or state copy for {md:?}"
        );
        let mut out = [0u8; MAX_MD_SIZE];
        assert!(
            copied.final_ex(&mut out, None)
                && copied.get0_md() == md
                && ctx.update(b"suffix")
                && ctx.final_ex(&mut out, None),
            "digest finalization for {md:?}"
        );
        let mut want = md.hash_func().unwrap()();
        want.write(b"prefixsuffix");
        assert_eq!(
            want.sum(Vec::new()),
            out[..m.md_size],
            "finalizing a copy changed original state for {md:?}"
        );
    }
    for md in [NID::MD4, NID::MD5, NID::MD5SHA1] {
        assert!(
            get_digest_by_nid(md) == md
                && size(md) == 0
                && md.hash_func().is_none()
                && !Context::default().init_ex(md),
            "legacy digest {md:?}"
        );
    }
    for md in [NID::UNDEF, NID(-1), NID(123456)] {
        assert!(
            method_for_nid(md).is_none()
                && get_digest_by_nid(md) == NID::UNDEF
                && size(md) == 0
                && md.hash_func().is_none(),
            "unknown digest {md:?}"
        );
    }
}

#[test]
fn test_copy_and_final() {
    let mut ctx = Context::default();
    let mut out = [0u8; MAX_MD_SIZE];
    let mut n = usize::MAX;
    assert!(
        !ctx.copy_and_final(&mut out, Some(&mut n)) && n == usize::MAX,
        "uninitialized digest produced a snapshot"
    );
    for md in [NID::SHA1, NID::SHA224, NID::SHA256, NID::SHA384, NID::SHA512, NID::SHA512_256] {
        assert!(
            ctx.init_ex(md) && !ctx.copy_and_final(&mut out[..size(md) - 1], None),
            "initialization or short output for {md:?}"
        );
        let mut want = md.hash_func().unwrap()();
        for text in ["first", "second"] {
            want.write(text.as_bytes());
            assert!(ctx.update(text.as_bytes()), "snapshot consumed digest {md:?}");
            for _ in 0..2 {
                assert!(
                    ctx.copy_and_final(&mut out, Some(&mut n))
                        && n == size(md)
                        && out[..n] == want.sum(Vec::new()),
                    "wrong snapshot for {md:?}"
                );
            }
        }
        assert!(
            ctx.final_ex(&mut out, None) && !ctx.copy_and_final(&mut out, None),
            "snapshot after finalization for {md:?}"
        );
    }
}
