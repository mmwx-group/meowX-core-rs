// Copyright 2023 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL crypto/fipsmodule/ec/builtin_curves.h at ac39ea6853833c1f18fd23614091d11855e71752 (NaiveProxy v154.0.8037.49-5).
//
// Rust-only file: naiveproxy-go uses Go's crypto/elliptic and crypto/ecdh here.
//
// Converted mechanically from the C header, which make_tables.go generates.
// P-224 is left out. Test builds have both word sizes, so that a 64-bit host
// can check the 32-bit tables.

pub(super) const P256_FIELD_N0: u64 = 0x0000000000000001;
pub(super) const P256_ORDER_N0: u64 = 0xccd1c8aaee00bc4f;
pub(super) const P384_FIELD_N0: u64 = 0x0000000100000001;
pub(super) const P384_ORDER_N0: u64 = 0x6ed46089e88fdc45;
pub(super) const P521_FIELD_N0: u64 = 0x0000000000000001;
pub(super) const P521_ORDER_N0: u64 = 0x1d2f5ccd79a995c7;

#[cfg(any(target_pointer_width = "64", test))]
pub(super) mod words64 {
    pub const P256_FIELD: [u64; 4] = [
        0xffffffffffffffff, 0x00000000ffffffff, 0x0000000000000000, 0xffffffff00000001,
    ];
    pub const P256_ORDER: [u64; 4] = [
        0xf3b9cac2fc632551, 0xbce6faada7179e84, 0xffffffffffffffff, 0xffffffff00000000,
    ];
    pub const P256_FIELD_R: [u64; 4] = [
        0x0000000000000001, 0xffffffff00000000, 0xffffffffffffffff, 0x00000000fffffffe,
    ];
    pub const P256_FIELD_RR: [u64; 4] = [
        0x0000000000000003, 0xfffffffbffffffff, 0xfffffffffffffffe, 0x00000004fffffffd,
    ];
    pub const P256_ORDER_RR: [u64; 4] = [
        0x83244c95be79eea2, 0x4699799c49bd6fa6, 0x2845b2392b6bec59, 0x66e12d94f3d95620,
    ];
    pub const P256_MONT_B: [u64; 4] = [
        0xd89cdf6229c4bddf, 0xacf005cd78843090, 0xe5a220abf7212ed6, 0xdc30061d04874834,
    ];
    pub const P256_MONT_GX: [u64; 4] = [
        0x79e730d418a9143c, 0x75ba95fc5fedb601, 0x79fb732b77622510, 0x18905f76a53755c6,
    ];
    pub const P256_MONT_GY: [u64; 4] = [
        0xddf25357ce95560a, 0x8b4ab8e4ba19e45c, 0xd2e88688dd21f325, 0x8571ff1825885d85,
    ];

    pub const P384_FIELD: [u64; 6] = [
        0x00000000ffffffff, 0xffffffff00000000, 0xfffffffffffffffe, 0xffffffffffffffff,
        0xffffffffffffffff, 0xffffffffffffffff,
    ];
    pub const P384_ORDER: [u64; 6] = [
        0xecec196accc52973, 0x581a0db248b0a77a, 0xc7634d81f4372ddf, 0xffffffffffffffff,
        0xffffffffffffffff, 0xffffffffffffffff,
    ];
    pub const P384_FIELD_R: [u64; 6] = [
        0xffffffff00000001, 0x00000000ffffffff, 0x0000000000000001, 0x0000000000000000,
        0x0000000000000000, 0x0000000000000000,
    ];
    pub const P384_FIELD_RR: [u64; 6] = [
        0xfffffffe00000001, 0x0000000200000000, 0xfffffffe00000000, 0x0000000200000000,
        0x0000000000000001, 0x0000000000000000,
    ];
    pub const P384_ORDER_RR: [u64; 6] = [
        0x2d319b2419b409a9, 0xff3d81e5df1aa419, 0xbc3e483afcb82947, 0xd40d49174aab1cc5,
        0x3fb05b7a28266895, 0x0c84ee012b39bf21,
    ];
    pub const P384_MONT_B: [u64; 6] = [
        0x081188719d412dcc, 0xf729add87a4c32ec, 0x77f2209b1920022e, 0xe3374bee94938ae2,
        0xb62b21f41f022094, 0xcd08114b604fbff9,
    ];
    pub const P384_MONT_GX: [u64; 6] = [
        0x3dd0756649c0b528, 0x20e378e2a0d6ce38, 0x879c3afc541b4d6e, 0x6454868459a30eff,
        0x812ff723614ede2b, 0x4d3aadc2299e1513,
    ];
    pub const P384_MONT_GY: [u64; 6] = [
        0x23043dad4b03a4fe, 0xa1bfa8bf7bb4a9ac, 0x8bade7562e83b050, 0xc6c3521968f4ffd9,
        0xdd8002263969a840, 0x2b78abc25a15c5e9,
    ];

    pub const P521_FIELD: [u64; 9] = [
        0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff,
        0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff,
        0x00000000000001ff,
    ];
    pub const P521_ORDER: [u64; 9] = [
        0xbb6fb71e91386409, 0x3bb5c9b8899c47ae, 0x7fcc0148f709a5d0, 0x51868783bf2f966b,
        0xfffffffffffffffa, 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff,
        0x00000000000001ff,
    ];
    pub const P521_FIELD_R: [u64; 9] = [
        0x0080000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000,
        0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000,
        0x0000000000000000,
    ];
    pub const P521_FIELD_RR: [u64; 9] = [
        0x0000000000000000, 0x0000400000000000, 0x0000000000000000, 0x0000000000000000,
        0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000,
        0x0000000000000000,
    ];
    pub const P521_ORDER_RR: [u64; 9] = [
        0x137cd04dcf15dd04, 0xf707badce5547ea3, 0x12a78d38794573ff, 0xd3721ef557f75e06,
        0xdd6e23d82e49c7db, 0xcff3d142b7756e3e, 0x5bcc6d61a8e567bc, 0x2d8e03d1492d0d45,
        0x000000000000003d,
    ];
    pub const P521_MONT_B: [u64; 9] = [
        0x8014654fae586387, 0x78f7a28fea35a81f, 0x839ab9efc41e961a, 0xbd8b29605e9dd8df,
        0xf0ab0c9ca8f63f49, 0xf9dc5a44c8c77884, 0x77516d392dccd98a, 0x0fc94d10d05b42a0,
        0x000000000000004d,
    ];
    pub const P521_MONT_GX: [u64; 9] = [
        0xb331a16381adc101, 0x4dfcbf3f18e172de, 0x6f19a459e0c2b521, 0x947f0ee093d17fd4,
        0xdd50a5af3bf7f3ac, 0x90fc1457b035a69e, 0x214e32409c829fda, 0xe6cf1f65b311cada,
        0x0000000000000074,
    ];
    pub const P521_MONT_GY: [u64; 9] = [
        0x28460e4a5a9e268e, 0x20445f4a3b4fe8b3, 0xb09a9e3843513961, 0x2062a85c809fd683,
        0x164bf7394caf7a13, 0x340bd7de8b939f33, 0xeccc7aa224abcda2, 0x022e452fda163e8d,
        0x00000000000001e0,
    ];
}

#[cfg(any(target_pointer_width = "32", test))]
pub(super) mod words32 {
    pub const P256_FIELD: [u32; 8] = [
        0xffffffff, 0xffffffff, 0xffffffff, 0x00000000, 0x00000000, 0x00000000, 0x00000001, 0xffffffff,
    ];
    pub const P256_ORDER: [u32; 8] = [
        0xfc632551, 0xf3b9cac2, 0xa7179e84, 0xbce6faad, 0xffffffff, 0xffffffff, 0x00000000, 0xffffffff,
    ];
    pub const P256_FIELD_R: [u32; 8] = [
        0x00000001, 0x00000000, 0x00000000, 0xffffffff, 0xffffffff, 0xffffffff, 0xfffffffe, 0x00000000,
    ];
    pub const P256_FIELD_RR: [u32; 8] = [
        0x00000003, 0x00000000, 0xffffffff, 0xfffffffb, 0xfffffffe, 0xffffffff, 0xfffffffd, 0x00000004,
    ];
    pub const P256_ORDER_RR: [u32; 8] = [
        0xbe79eea2, 0x83244c95, 0x49bd6fa6, 0x4699799c, 0x2b6bec59, 0x2845b239, 0xf3d95620, 0x66e12d94,
    ];
    pub const P256_MONT_B: [u32; 8] = [
        0x29c4bddf, 0xd89cdf62, 0x78843090, 0xacf005cd, 0xf7212ed6, 0xe5a220ab, 0x04874834, 0xdc30061d,
    ];
    pub const P256_MONT_GX: [u32; 8] = [
        0x18a9143c, 0x79e730d4, 0x5fedb601, 0x75ba95fc, 0x77622510, 0x79fb732b, 0xa53755c6, 0x18905f76,
    ];
    pub const P256_MONT_GY: [u32; 8] = [
        0xce95560a, 0xddf25357, 0xba19e45c, 0x8b4ab8e4, 0xdd21f325, 0xd2e88688, 0x25885d85, 0x8571ff18,
    ];

    pub const P384_FIELD: [u32; 12] = [
        0xffffffff, 0x00000000, 0x00000000, 0xffffffff, 0xfffffffe, 0xffffffff, 0xffffffff, 0xffffffff,
        0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
    ];
    pub const P384_ORDER: [u32; 12] = [
        0xccc52973, 0xecec196a, 0x48b0a77a, 0x581a0db2, 0xf4372ddf, 0xc7634d81, 0xffffffff, 0xffffffff,
        0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
    ];
    pub const P384_FIELD_R: [u32; 12] = [
        0x00000001, 0xffffffff, 0xffffffff, 0x00000000, 0x00000001, 0x00000000, 0x00000000, 0x00000000,
        0x00000000, 0x00000000, 0x00000000, 0x00000000,
    ];
    pub const P384_FIELD_RR: [u32; 12] = [
        0x00000001, 0xfffffffe, 0x00000000, 0x00000002, 0x00000000, 0xfffffffe, 0x00000000, 0x00000002,
        0x00000001, 0x00000000, 0x00000000, 0x00000000,
    ];
    pub const P384_ORDER_RR: [u32; 12] = [
        0x19b409a9, 0x2d319b24, 0xdf1aa419, 0xff3d81e5, 0xfcb82947, 0xbc3e483a, 0x4aab1cc5, 0xd40d4917,
        0x28266895, 0x3fb05b7a, 0x2b39bf21, 0x0c84ee01,
    ];
    pub const P384_MONT_B: [u32; 12] = [
        0x9d412dcc, 0x08118871, 0x7a4c32ec, 0xf729add8, 0x1920022e, 0x77f2209b, 0x94938ae2, 0xe3374bee,
        0x1f022094, 0xb62b21f4, 0x604fbff9, 0xcd08114b,
    ];
    pub const P384_MONT_GX: [u32; 12] = [
        0x49c0b528, 0x3dd07566, 0xa0d6ce38, 0x20e378e2, 0x541b4d6e, 0x879c3afc, 0x59a30eff, 0x64548684,
        0x614ede2b, 0x812ff723, 0x299e1513, 0x4d3aadc2,
    ];
    pub const P384_MONT_GY: [u32; 12] = [
        0x4b03a4fe, 0x23043dad, 0x7bb4a9ac, 0xa1bfa8bf, 0x2e83b050, 0x8bade756, 0x68f4ffd9, 0xc6c35219,
        0x3969a840, 0xdd800226, 0x5a15c5e9, 0x2b78abc2,
    ];

    pub const P521_FIELD: [u32; 17] = [
        0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
        0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
        0x000001ff,
    ];
    pub const P521_ORDER: [u32; 17] = [
        0x91386409, 0xbb6fb71e, 0x899c47ae, 0x3bb5c9b8, 0xf709a5d0, 0x7fcc0148, 0xbf2f966b, 0x51868783,
        0xfffffffa, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
        0x000001ff,
    ];
    pub const P521_FIELD_R: [u32; 17] = [
        0x00800000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
        0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
        0x00000000,
    ];
    pub const P521_FIELD_RR: [u32; 17] = [
        0x00000000, 0x00004000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
        0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
        0x00000000,
    ];
    pub const P521_ORDER_RR: [u32; 17] = [
        0x61c64ca7, 0x1163115a, 0x4374a642, 0x18354a56, 0x0791d9dc, 0x5d4dd6d3, 0xd3402705, 0x4fb35b72,
        0xb7756e3a, 0xcff3d142, 0xa8e567bc, 0x5bcc6d61, 0x492d0d45, 0x2d8e03d1, 0x8c44383d, 0x5b5a3afe,
        0x0000019a,
    ];
    pub const P521_MONT_B: [u32; 17] = [
        0x8014654f, 0xea35a81f, 0x78f7a28f, 0xc41e961a, 0x839ab9ef, 0x5e9dd8df, 0xbd8b2960, 0xa8f63f49,
        0xf0ab0c9c, 0xc8c77884, 0xf9dc5a44, 0x2dccd98a, 0x77516d39, 0xd05b42a0, 0x0fc94d10, 0xb0c70e4d,
        0x0000015c,
    ];
    pub const P521_MONT_GX: [u32; 17] = [
        0xb331a163, 0x18e172de, 0x4dfcbf3f, 0xe0c2b521, 0x6f19a459, 0x93d17fd4, 0x947f0ee0, 0x3bf7f3ac,
        0xdd50a5af, 0xb035a69e, 0x90fc1457, 0x9c829fda, 0x214e3240, 0xb311cada, 0xe6cf1f65, 0x5b820274,
        0x00000103,
    ];
    pub const P521_MONT_GY: [u32; 17] = [
        0x28460e4a, 0x3b4fe8b3, 0x20445f4a, 0x43513961, 0xb09a9e38, 0x809fd683, 0x2062a85c, 0x4caf7a13,
        0x164bf739, 0x8b939f33, 0x340bd7de, 0x24abcda2, 0xeccc7aa2, 0xda163e8d, 0x022e452f, 0x3c4d1de0,
        0x000000b5,
    ];
}

#[cfg(target_pointer_width = "32")]
pub(super) use words32::*;
#[cfg(target_pointer_width = "64")]
pub(super) use words64::*;
