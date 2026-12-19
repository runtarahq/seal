//! A plaintext template is read before anything is encrypted with it, so reading one
//! must never panic, and one that is refused must be refused for a reason.

#![no_main]

use libfuzzer_sys::fuzz_target;
use seal_format::policy::EncryptTemplate;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if text.len() > 256 {
        return;
    }
    let Ok(template) = EncryptTemplate::parse(text) else {
        return;
    };
    // A template that was accepted has exactly one secret, keeps every byte it was
    // given, and reads at most four caller values.
    assert!(
        template
            .pieces()
            .iter()
            .filter(|piece| matches!(piece, seal_format::policy::EncryptPiece::Secret))
            .count()
            == 1
    );
    assert!(template.pointers().count() <= 4);
    let written: usize = template
        .pieces()
        .iter()
        .map(|piece| match piece {
            seal_format::policy::EncryptPiece::Text(text) => text.len(),
            seal_format::policy::EncryptPiece::Secret => 2,
            seal_format::policy::EncryptPiece::Body(pointer) => 7 + pointer.len(),
        })
        .sum();
    assert_eq!(written, text.len());
});
