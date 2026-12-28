//! GF(256)，多项式 0x11d：加就是异或，乘查表。解码的时间几乎都花在 [`add`] 上，所以用 SIMD，没有时逐字节查表。

const LOG_EXP: ([u8; 256], [u8; 512]) = {
    let (mut log, mut exp) = ([0; 256], [0; 512]);
    let (mut x, mut i) = (1usize, 0);
    while i < 255 {
        exp[i] = x as u8;
        exp[i + 255] = x as u8;
        log[x] = i as u8;
        x <<= 1;
        if x > 255 {
            x ^= 0x11d;
        }
        i += 1;
    }
    (log, exp)
};

const fn product(a: usize, b: usize) -> u8 {
    if a == 0 || b == 0 {
        return 0;
    }
    LOG_EXP.1[LOG_EXP.0[a] as usize + LOG_EXP.0[b] as usize]
}

pub static MUL: [[u8; 256]; 256] = {
    let mut table = [[0; 256]; 256];
    let mut a = 0;
    while a < 256 {
        let mut b = 0;
        while b < 256 {
            table[a][b] = product(a, b);
            b += 1;
        }
        a += 1;
    }
    table
};

/// 乘以高半字节：`HIGH[c][n] = c * (n << 4)`。低半字节的就是 `MUL[c]` 的前 16 项
static HIGH: [[u8; 16]; 256] = {
    let mut table = [[0; 16]; 256];
    let mut c = 0;
    while c < 256 {
        let mut n = 0;
        while n < 16 {
            table[c][n] = product(c, n << 4);
            n += 1;
        }
        c += 1;
    }
    table
};

pub fn inverse(a: u8) -> u8 {
    LOG_EXP.1[255 - LOG_EXP.0[usize::from(a)] as usize]
}

/// `dst ^= c * src`。`dst` 可以更长，多出来的不变
pub fn add(dst: &mut [u8], src: &[u8], c: u8) {
    if c == 0 {
        return;
    }
    let dst = &mut dst[..src.len()];
    let done = simd(dst, src, c);
    let table = &MUL[usize::from(c)];
    for (d, s) in dst[done..].iter_mut().zip(&src[done..]) {
        *d ^= table[usize::from(*s)];
    }
}

pub fn scale(data: &mut [u8], c: u8) {
    let table = &MUL[usize::from(c)];
    for b in data {
        *b = table[usize::from(*b)];
    }
}

/// 返回做完了多少字节，剩下的由调用方查表
#[cfg(target_arch = "x86_64")]
fn simd(dst: &mut [u8], src: &[u8], c: u8) -> usize {
    if src.len() < 16 {
        0
    } else if is_x86_feature_detected!("avx2") {
        // SAFETY: 刚查过 CPU 支持 AVX2
        unsafe { avx2(dst, src, c) }
    } else if is_x86_feature_detected!("ssse3") {
        // SAFETY: 刚查过 CPU 支持 SSSE3
        unsafe { ssse3(dst, src, c) }
    } else {
        0
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn avx2(dst: &mut [u8], src: &[u8], c: u8) -> usize {
    use std::arch::x86_64::*;
    let low = _mm256_broadcastsi128_si256(_mm_loadu_si128(MUL[usize::from(c)].as_ptr().cast()));
    let high = _mm256_broadcastsi128_si256(_mm_loadu_si128(HIGH[usize::from(c)].as_ptr().cast()));
    let mask = _mm256_set1_epi8(15);
    for (d, s) in dst
        .as_chunks_mut::<32>()
        .0
        .iter_mut()
        .zip(src.as_chunks::<32>().0)
    {
        let s = _mm256_loadu_si256(s.as_ptr().cast());
        let l = _mm256_shuffle_epi8(low, _mm256_and_si256(s, mask));
        let h = _mm256_shuffle_epi8(high, _mm256_and_si256(_mm256_srli_epi64(s, 4), mask));
        let sum = _mm256_xor_si256(
            _mm256_loadu_si256(d.as_ptr().cast()),
            _mm256_xor_si256(l, h),
        );
        _mm256_storeu_si256(d.as_mut_ptr().cast(), sum);
    }
    src.len() & !31
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "ssse3")]
unsafe fn ssse3(dst: &mut [u8], src: &[u8], c: u8) -> usize {
    use std::arch::x86_64::*;
    let low = _mm_loadu_si128(MUL[usize::from(c)].as_ptr().cast());
    let high = _mm_loadu_si128(HIGH[usize::from(c)].as_ptr().cast());
    let mask = _mm_set1_epi8(15);
    for (d, s) in dst
        .as_chunks_mut::<16>()
        .0
        .iter_mut()
        .zip(src.as_chunks::<16>().0)
    {
        let s = _mm_loadu_si128(s.as_ptr().cast());
        let l = _mm_shuffle_epi8(low, _mm_and_si128(s, mask));
        let h = _mm_shuffle_epi8(high, _mm_and_si128(_mm_srli_epi64(s, 4), mask));
        let sum = _mm_xor_si128(_mm_loadu_si128(d.as_ptr().cast()), _mm_xor_si128(l, h));
        _mm_storeu_si128(d.as_mut_ptr().cast(), sum);
    }
    src.len() & !15
}

#[cfg(target_arch = "aarch64")]
fn simd(dst: &mut [u8], src: &[u8], c: u8) -> usize {
    use std::arch::aarch64::*;
    // SAFETY: aarch64 都有 NEON；每次读写的都是正好 16 字节的块和 16 字节的表
    unsafe {
        let low = vld1q_u8(MUL[usize::from(c)].as_ptr());
        let high = vld1q_u8(HIGH[usize::from(c)].as_ptr());
        for (d, s) in dst
            .as_chunks_mut::<16>()
            .0
            .iter_mut()
            .zip(src.as_chunks::<16>().0)
        {
            let s = vld1q_u8(s.as_ptr());
            let l = vqtbl1q_u8(low, vandq_u8(s, vdupq_n_u8(15)));
            let h = vqtbl1q_u8(high, vshrq_n_u8(s, 4));
            vst1q_u8(
                d.as_mut_ptr(),
                veorq_u8(vld1q_u8(d.as_ptr()), veorq_u8(l, h)),
            );
        }
    }
    src.len() & !15
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn simd(_: &mut [u8], _: &[u8], _: u8) -> usize {
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simd_agrees_with_the_definition_of_the_field() {
        let slow = |a: u8, b: u8| {
            let (mut x, mut product) = (u16::from(a), 0);
            for bit in 0..8 {
                if b >> bit & 1 != 0 {
                    product ^= x;
                }
                x <<= 1;
                if x > 255 {
                    x ^= 0x11d;
                }
            }
            product as u8
        };
        let src: Vec<u8> = (0..1200usize).map(|i| (i * 7 + i / 256) as u8).collect();
        for c in 0..=255 {
            for len in [0, 1, 15, 16, 31, 33, 47, 1152, 1200] {
                let mut dst: Vec<u8> = (0..1200usize).map(|i| (i * 13) as u8).collect();
                let want: Vec<u8> = dst
                    .iter()
                    .zip(&src)
                    .enumerate()
                    .map(|(i, (d, s))| if i < len { d ^ slow(c, *s) } else { *d })
                    .collect();
                add(&mut dst, &src[..len], c);
                assert_eq!(dst, want, "{c} {len}");
                #[cfg(target_arch = "x86_64")]
                if is_x86_feature_detected!("ssse3") {
                    let mut dst: Vec<u8> = (0..1200usize).map(|i| (i * 13) as u8).collect();
                    // SAFETY: 刚查过 CPU 支持 SSSE3
                    let done = unsafe { ssse3(&mut dst, &src[..len], c) };
                    assert_eq!(dst[..done], want[..done], "{c} {len}");
                }
            }
            if c > 0 {
                assert_eq!(slow(c, inverse(c)), 1);
            }
        }
    }
}
