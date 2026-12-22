// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of crypto/evp/evp.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;

impl PKey {
    /// EVP_PKEY_size: the maximum size of a signature by this key.
    pub fn size(&self) -> usize {
        if let Some(PKeyAsn1Method { pkey_size: Some(pkey_size), .. }) = self.ameth {
            return pkey_size(self);
        }
        0
    }

    pub fn bits(&self) -> usize {
        if let Some(PKeyAsn1Method { pkey_bits: Some(pkey_bits), .. }) = self.ameth {
            return pkey_bits(self);
        }
        0
    }

    pub fn id(&self) -> KeyID {
        let Some(ameth) = self.ameth else {
            return KeyID::NONE;
        };
        ameth.id
    }

    pub(super) fn set0(&mut self, method: &'static PKeyAsn1Method, data: PKeyData) {
        self.ameth = Some(method);
        self.pkey_data = data;
    }
}
