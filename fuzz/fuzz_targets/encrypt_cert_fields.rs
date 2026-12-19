//! The certificate terms of an `encrypt` rule: anchors, subject, key usage and extended
//! key usage are all written by whoever writes the policy, and reading them must never
//! panic. Every accepted rule has one canonical form, which is accepted again.

#![no_main]

use libfuzzer_sys::fuzz_target;
use seal_format::Policy;

fuzz_target!(|data: &[u8]| {
    let Ok(policy) = Policy::from_json(data) else {
        return;
    };
    let canonical = policy.canonical_json().expect("a policy has a canonical form");
    let again = Policy::from_json(&canonical).expect("a canonical policy is accepted");
    assert_eq!(
        canonical,
        again.canonical_json().expect("a canonical policy")
    );
});
