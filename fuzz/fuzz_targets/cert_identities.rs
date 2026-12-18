//! Certificate identity extraction never panics on arbitrary DER bytes.

#![no_main]

use libfuzzer_sys::fuzz_target;
use seal::callers::{certificate_identities, certificate_subject};

fuzz_target!(|data: &[u8]| {
    let _ = certificate_subject(data);
    let _ = certificate_identities(data);
});
