use hpke::{OpModeR, OpModeS};

use super::*;
use crate::policy::builder;
use crate::secret::tests::take_dropped;

fn keyset() -> KeysetId {
    KeysetId::new("acme").unwrap()
}

fn kid() -> KeyId {
    KeyId::new("k3").unwrap()
}

fn item() -> ItemId {
    ItemId::new("c_123").unwrap()
}

fn field() -> FieldName {
    FieldName::new("api_key").unwrap()
}

fn policy() -> Policy {
    builder::bearer("https://api.example.com/v2/").unwrap()
}

/// Seals `secret` under a new key, bound to the fixtures above.
fn sealed(secret: &[u8]) -> (PrivateKey, Envelope) {
    let (private, public) = PrivateKey::generate();
    let (keyset, item, field) = (keyset(), item(), field());
    let binding = Binding {
        keyset: &keyset,
        item: &item,
        field: &field,
    };
    (
        private,
        seal(&public, &kid(), binding, secret, &policy()).unwrap(),
    )
}

fn open_fixture(private: &PrivateKey, envelope: &Envelope) -> Result<Sealed, FormatError> {
    let (keyset, item, field) = (keyset(), item(), field());
    open(
        private,
        envelope,
        Binding {
            keyset: &keyset,
            item: &item,
            field: &field,
        },
    )
}

fn hex(value: &str) -> Vec<u8> {
    (0..value.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&value[index..index + 2], 16).unwrap())
        .collect()
}

#[test]
fn a_sealed_value_opens() {
    let (private, envelope) = sealed(b"hunter2");
    let opened = open_fixture(&private, &envelope).unwrap();
    assert_eq!(opened.secret.expose(<[u8]>::to_vec), b"hunter2");
    assert_eq!(opened.policy, policy());
}

#[test]
fn secrets_of_any_length_and_content_open() {
    for secret in [
        Vec::new(),
        vec![0],
        vec![1, 2],
        vec![1, 2, 3],
        vec![0xff; 4],
        (0..=255).collect::<Vec<u8>>(),
        b"\"\\{}\n".to_vec(),
    ] {
        let (private, envelope) = sealed(&secret);
        let opened = open_fixture(&private, &envelope).unwrap();
        assert_eq!(opened.secret.expose(<[u8]>::to_vec), secret);
    }
}

#[test]
fn sealing_twice_gives_different_ciphertext() {
    let (private, public) = PrivateKey::generate();
    drop(private);
    let (keyset, item, field) = (keyset(), item(), field());
    let binding = Binding {
        keyset: &keyset,
        item: &item,
        field: &field,
    };
    let first = seal(&public, &kid(), binding, b"same", &policy()).unwrap();
    let second = seal(&public, &kid(), binding, b"same", &policy()).unwrap();
    assert_ne!(first.enc, second.enc);
    assert_ne!(first.ct, second.ct);
}

#[test]
fn the_envelope_records_the_keyset_and_kid_and_survives_json() {
    let (private, envelope) = sealed(b"hunter2");
    assert_eq!(*envelope.keyset(), keyset());
    assert_eq!(*envelope.kid(), kid());
    let parsed = Envelope::from_json(envelope.to_json().unwrap().as_bytes()).unwrap();
    assert!(open_fixture(&private, &parsed).is_ok());
}

#[test]
fn the_plaintext_is_not_in_the_envelope() {
    let (_, envelope) = sealed(b"hunter2-unique-marker");
    let json = envelope.to_json().unwrap();
    assert!(!json.contains("hunter2"));
    assert!(!json.contains("api.example.com"));
}

// Moving a value.

#[test]
fn a_value_moved_to_another_item_field_or_keyset_does_not_open() {
    let (private, envelope) = sealed(b"hunter2");
    let (keyset_id, item_id, field_name) = (keyset(), item(), field());
    let other_item = ItemId::new("c_999").unwrap();
    let other_field = FieldName::new("other").unwrap();
    let other_keyset = KeysetId::new("other").unwrap();

    let moved = open(
        &private,
        &envelope,
        Binding {
            keyset: &keyset_id,
            item: &other_item,
            field: &field_name,
        },
    );
    assert_eq!(moved.unwrap_err(), FormatError::OpenFailed);

    let moved = open(
        &private,
        &envelope,
        Binding {
            keyset: &keyset_id,
            item: &item_id,
            field: &other_field,
        },
    );
    assert_eq!(moved.unwrap_err(), FormatError::OpenFailed);

    let moved = open(
        &private,
        &envelope,
        Binding {
            keyset: &other_keyset,
            item: &item_id,
            field: &field_name,
        },
    );
    assert_eq!(moved.unwrap_err(), FormatError::KeysetMismatch);
}

#[test]
fn a_rewritten_keyset_or_kid_does_not_open() {
    let (private, mut envelope) = sealed(b"hunter2");
    envelope.kid = KeyId::new("k4").unwrap();
    assert_eq!(
        open_fixture(&private, &envelope).unwrap_err(),
        FormatError::OpenFailed
    );

    let (private, mut envelope) = sealed(b"hunter2");
    envelope.keyset = KeysetId::new("other").unwrap();
    let other = KeysetId::new("other").unwrap();
    let (item, field) = (item(), field());
    let moved = open(
        &private,
        &envelope,
        Binding {
            keyset: &other,
            item: &item,
            field: &field,
        },
    );
    assert_eq!(moved.unwrap_err(), FormatError::OpenFailed);
}

#[test]
fn another_key_does_not_open() {
    let (_, envelope) = sealed(b"hunter2");
    let (other, _) = PrivateKey::generate();
    assert_eq!(
        open_fixture(&other, &envelope).unwrap_err(),
        FormatError::OpenFailed
    );
}

// Tampering.

#[test]
fn every_single_byte_change_to_the_ciphertext_does_not_open() {
    let (private, envelope) = sealed(b"x");
    for index in 0..envelope.ct.len() {
        let mut changed = envelope.clone();
        changed.ct[index] ^= 0x01;
        assert_eq!(
            open_fixture(&private, &changed).unwrap_err(),
            FormatError::OpenFailed,
            "byte {index}"
        );
    }
}

#[test]
fn changes_across_enc_do_not_open() {
    let (private, envelope) = sealed(b"x");
    // Every byte of the 32-byte X25519 half, plus boundaries and sampled positions
    // across the 1088-byte ML-KEM-768 half (properties.rs also fuzzes random positions).
    let len = envelope.enc.len();
    let mlkem_end = len - 32;
    let indices = (0..16)
        .chain((16..mlkem_end - 16).step_by(16))
        .chain(mlkem_end - 16..len);
    for index in indices {
        let mut changed = envelope.clone();
        changed.enc[index] ^= 0x01;
        assert_eq!(
            open_fixture(&private, &changed).unwrap_err(),
            FormatError::OpenFailed,
            "byte {index}"
        );
    }
}

#[test]
fn a_truncated_or_extended_ciphertext_does_not_open() {
    let (private, envelope) = sealed(b"hunter2");
    let mut shorter = envelope.clone();
    shorter.ct.pop();
    open_fixture(&private, &shorter).unwrap_err();
    let mut longer = envelope;
    longer.ct.push(0);
    open_fixture(&private, &longer).unwrap_err();
}

// What is inside.

/// Encrypts arbitrary plaintext, to test what opening does with bad contents.
fn seal_raw(public: &PublicKey, plaintext: &[u8]) -> Envelope {
    let (keyset, item, field) = (keyset(), item(), field());
    let aad = associated_data(
        VERSION,
        &kid(),
        Binding {
            keyset: &keyset,
            item: &item,
            field: &field,
        },
    )
    .unwrap();
    let (enc, ct) = hpke::single_shot_seal::<AesGcm256, HkdfSha256, XWing>(
        &OpModeS::Base,
        &public.to_hpke().unwrap(),
        INFO,
        plaintext,
        &aad,
    )
    .unwrap();
    Envelope {
        v: VERSION,
        keyset,
        kid: kid(),
        enc: enc.to_bytes().to_vec(),
        ct,
    }
}

#[test]
fn the_plaintext_has_the_documented_form() {
    let plaintext = encode_plaintext(b"\xfb\xff", &policy()).unwrap();
    let text = std::str::from_utf8(&plaintext).unwrap();
    let canonical = String::from_utf8(policy().canonical_json().unwrap()).unwrap();
    assert_eq!(
        text,
        format!("{{\"policy\":{canonical},\"secret\":{{\"b64\":\"-_8\"}}}}")
    );
}

#[test]
fn a_well_formed_plaintext_with_other_key_order_opens() {
    let (private, public) = PrivateKey::generate();
    let canonical = String::from_utf8(policy().canonical_json().unwrap()).unwrap();
    let plaintext = format!("{{ \"secret\": {{\"b64\": \"aGk\"}}, \"policy\": {canonical} }}");
    let envelope = seal_raw(&public, plaintext.as_bytes());
    let opened = open_fixture(&private, &envelope).unwrap();
    assert_eq!(opened.secret.expose(<[u8]>::to_vec), b"hi");
}

#[test]
fn a_value_with_bad_contents_does_not_open() {
    let (private, public) = PrivateKey::generate();
    let good = String::from_utf8(policy().canonical_json().unwrap()).unwrap();
    let invalid_policy = r#"{"rules":[]}"#;
    let wildcard_host = good.replace("api.example.com", "api.*.example.com");
    assert_ne!(good, wildcard_host);
    let cases = [
        format!("{{\"policy\":{invalid_policy},\"secret\":{{\"b64\":\"aGk\"}}}}"),
        format!("{{\"policy\":{wildcard_host},\"secret\":{{\"b64\":\"aGk\"}}}}"),
        format!("{{\"policy\":{good}}}"),
        "{\"secret\":{\"b64\":\"aGk\"}}".to_owned(),
        format!("{{\"policy\":{good},\"secret\":{{\"b64\":\"not base64!\"}}}}"),
        format!("{{\"policy\":{good},\"secret\":{{\"b64\":\"aGk=\"}}}}"),
        format!("{{\"policy\":{good},\"secret\":{{\"b64\":\"a\\u0047k\"}}}}"),
        format!("{{\"policy\":{good},\"secret\":{{\"b64\":\"aGk\",\"extra\":1}}}}"),
        format!("{{\"policy\":{good},\"secret\":{{\"b64\":\"aGk\"}},\"extra\":1}}"),
        format!("{{\"policy\":{good},\"secret\":\"aGk\"}}"),
        "not json".to_owned(),
        String::new(),
    ];
    for case in cases {
        let envelope = seal_raw(&public, case.as_bytes());
        assert_eq!(
            open_fixture(&private, &envelope).unwrap_err(),
            FormatError::OpenFailed,
            "{case}"
        );
    }
}

#[test]
fn sealing_refuses_an_invalid_policy() {
    let (_, public) = PrivateKey::generate();
    let invalid = Policy {
        rules: Vec::new(),
        definitions: std::collections::BTreeMap::new(),
        shared: false,
        verify: None,
        intake: None,
    };
    let (keyset, item, field) = (keyset(), item(), field());
    let result = seal(
        &public,
        &kid(),
        Binding {
            keyset: &keyset,
            item: &item,
            field: &field,
        },
        b"x",
        &invalid,
    );
    assert!(matches!(result, Err(FormatError::InvalidPolicy(_))));
}

#[test]
fn sealing_refuses_what_would_not_fit_in_an_envelope() {
    let (private, public) = PrivateKey::generate();
    let (keyset, item, field) = (keyset(), item(), field());
    let binding = Binding {
        keyset: &keyset,
        item: &item,
        field: &field,
    };
    let result = seal(&public, &kid(), binding, &vec![7; MAX_CT_BYTES], &policy());
    assert_eq!(result.unwrap_err(), FormatError::PlaintextTooLarge);

    // The largest secret that fits still survives a round trip through JSON.
    let mut largest = 0;
    for length in (40_000..MAX_CT_BYTES).rev() {
        if seal(&public, &kid(), binding, &vec![7; length], &policy()).is_ok() {
            largest = length;
            break;
        }
    }
    assert!(largest > 40_000);
    let envelope = seal(&public, &kid(), binding, &vec![7; largest], &policy()).unwrap();
    let parsed = Envelope::from_json(envelope.to_json().unwrap().as_bytes()).unwrap();
    assert!(open_fixture(&private, &parsed).is_ok());
}

// The associated data.

#[test]
fn associated_data_has_the_documented_encoding() {
    let (keyset, item, field) = (keyset(), item(), field());
    let aad = associated_data(
        VERSION,
        &kid(),
        Binding {
            keyset: &keyset,
            item: &item,
            field: &field,
        },
    )
    .unwrap();
    let mut expected = b"seal/v2/aad\x02".to_vec();
    expected.extend_from_slice(b"\x00\x04acme");
    expected.extend_from_slice(b"\x00\x02k3");
    expected.extend_from_slice(b"\x00\x05c_123");
    expected.extend_from_slice(b"\x00\x07api_key");
    assert_eq!(aad, expected);
}

#[test]
fn associated_data_is_unambiguous_when_identifiers_shift() {
    let aad = |item: &str, field: &str| {
        let (keyset, item, field) = (
            keyset(),
            ItemId::new(item).unwrap(),
            FieldName::new(field).unwrap(),
        );
        associated_data(
            VERSION,
            &kid(),
            Binding {
                keyset: &keyset,
                item: &item,
                field: &field,
            },
        )
        .unwrap()
    };
    assert_ne!(aad("ab", "c"), aad("a", "bc"));
}

// Keys and redaction.

#[test]
fn private_keys_are_redacted_and_wiped() {
    let (private, _) = PrivateKey::generate();
    assert_eq!(format!("{private:?}"), "PrivateKey([REDACTED])");
    take_dropped();
    drop(private);
    assert_eq!(take_dropped(), [vec![0_u8; PRIVATE_KEY_BYTES]]);
}

#[test]
fn an_opened_secret_is_redacted_and_wiped() {
    let (private, envelope) = sealed(b"hunter2");
    let opened = open_fixture(&private, &envelope).unwrap();
    assert!(!format!("{opened:?}").contains("hunter2"));
    take_dropped();
    drop(opened);
    assert!(take_dropped().contains(&vec![0_u8; 7]));
}

#[test]
fn errors_from_a_failed_open_say_nothing_of_the_contents() {
    let (private, public) = PrivateKey::generate();
    let envelope = seal_raw(&public, b"SECRETVALUE not json");
    let error = open_fixture(&private, &envelope).unwrap_err();
    assert!(!error.to_string().contains("SECRETVALUE"));
    assert!(!format!("{error:?}").contains("SECRETVALUE"));
}

#[test]
fn keys_have_a_fixed_length_and_round_trip() {
    let (private, public) = PrivateKey::generate();
    assert_eq!(private.public_key().unwrap(), public);
    let copy = private.expose(PrivateKey::from_bytes).unwrap();
    assert_eq!(copy.public_key().unwrap(), public);
    assert_eq!(
        PublicKey::from_base64url(&public.to_base64url()).unwrap(),
        public
    );
    PublicKey::from_bytes(&[0; PUBLIC_KEY_BYTES - 1]).unwrap_err();
    PublicKey::from_bytes(&[0; PUBLIC_KEY_BYTES + 1]).unwrap_err();
    PublicKey::from_base64url("not base64!").unwrap_err();
    PrivateKey::from_bytes(&[0; PRIVATE_KEY_BYTES - 1]).unwrap_err();
    PrivateKey::from_bytes(&[0; PRIVATE_KEY_BYTES + 1]).unwrap_err();
}

#[test]
fn a_malformed_mlkem_public_key_is_refused() {
    // 12-bit coefficients of 0xfff (4095 >= q = 3329) fail FIPS 203 modulus validation.
    let malformed = PublicKey::from_bytes(&[0xff; PUBLIC_KEY_BYTES]).unwrap();
    let (keyset, item, field) = (keyset(), item(), field());
    let result = seal(
        &malformed,
        &kid(),
        Binding {
            keyset: &keyset,
            item: &item,
            field: &field,
        },
        b"x",
        &policy(),
    );
    assert_eq!(result.unwrap_err(), FormatError::InvalidKey);
}

// X-Wing (draft-connolly-cfrg-xwing-kem) known answer.

/// First vector from the X-Wing specification test suite.
mod xwing_kat {
    pub const SK: &str = "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26";
    pub const ESEED: &str = "3cb1eea988004b93103cfb0aeefd2a686e01fa4a58e8a3639ca8a1e3f9ae57e235b8cc873c23dc62b8d260169afa2f75ab916a58d974918835d25e6a435085b2";
    pub const PK: &str = "e2236b35a8c24b39b10aa1323a96a919a2ced88400633a7b07131713fc14b2b5b19cfc3da5fa1a92c49f25513e0fd30d6b1611c9ab9635d7086727a4b7d21d34244e66969cf15b3b2a785329f61b096b277ea037383479a6b556de7231fe4b7fa9c9ac24c0699a0018a5253401bacfa905ca816573e56a2d2e067e9b7287533ba13a937dedb31fa44baced40769923610034ae31e619a170245199b3c5c39864859fe1b4c9717a07c30495bdfb98a0a002ccf56c1286cef5041dede3c44cf16bf562c7448518026b3d8b9940680abd38a1575fd27b58da063bfac32c39c30869374c05c1aeb1898b6b303cc68be455346ee0af699636224a148ca2aea10463111c709f69b69c70ce8538746698c4c60a9aef0030c7924ceec42a5d36816f545eae13293460b3acb37ea0e13d70e4aa78686da398a8397c08eaf96882113fe4f7bad4da40b0501e1c753efe73053c87014e8661c33099afe8bede414a5b1aa27d8392b3e131e9a70c1055878240cad0f40d5fe3cdf85236ead97e2a97448363b2808caafd516cd25052c5c362543c2517e4acd0e60ec07163009b6425fc32277acee71c24bab53ed9f29e74c66a0a3564955998d76b96a9a8b50d1635a4d7a67eb42df5644d330457293a8042f53cc7a69288f17ed55827e82b28e82665a86a14fbd96645eca8172c044f83bc0d8c0b4c8626985631ca87af829068f1358963cb333664ca482763ba3b3bb208577f9ba6ac62c25f76592743b64be519317714cb4102cb7b2f9a25b2b4f0615de31decd9ca55026d6da0b65111b16fe52feed8a487e144462a6dba93728f500b6ffc49e515569ef25fed17aff520507368253525860f58be3be61c964604a6ac814e6935596402a520a4670b3d284318866593d15a4bb01c35e3e587ee0c67d2880d6f2407fb7a70712b838deb96c5d7bf2b44bcf6038ccbe33fbcf51a54a584fe90083c91c7a6d43d4fb15f48c60c2fd66e0a8aad4ad64e5c42bb8877c0ebec2b5e387c8a988fdc23beb9e16c8757781e0a1499c61e138c21f216c29d076979871caa6942bafc090544bee99b54b16cb9a9a364d6246d9f42cce53c66b59c45c8f9ae9299a75d15180c3c952151a91b7a10772429dc4cbae6fcc622fa8018c63439f890630b9928db6bb7f9438ae4065ed34d73d486f3f52f90f0807dc88dfdd8c728e954f1ac35c06c000ce41a0582580e3bb57b672972890ac5e7988e7850657116f1b57d0809aaedec0bede1ae148148311c6f7e317346e5189fb8cd635b986f8c0bdd27641c584b778b3a911a80be1c9692ab8e1bbb12839573cce19df183b45835bbb55052f9fc66a1678ef2a36dea78411e6c8d60501b4e60592d13698a943b509185db912e2ea10be06171236b327c71716094c964a68b03377f513a05bcd99c1f346583bb052977a10a12adfc758034e5617da4c1276585e5774e1f3b9978b09d0e9c44d3bc86151c43aad185712717340223ac381d21150a04294e97bb13bbda21b5a182b6da969e19a7fd072737fa8e880a53c2428e3d049b7d2197405296ddb361912a7bcf4827ced611d0c7a7da104dde4322095339f64a61d5bb108ff0bf4d780cae509fb22c256914193ff7349042581237d522828824ee3bdfd07fb03f1f942d2ea179fe722f06cc03de5b69859edb06eff389b27dce59844570216223593d4ba32d9abac8cd049040ef6534";
    pub const ENC: &str = "b83aa828d4d62b9a83ceffe1d3d3bb1ef31264643c070c5798927e41fb07914a273f8f96e7826cd5375a283d7da885304c5de0516a0f0654243dc5b97f8bfeb831f68251219aabdd723bc6512041acbaef8af44265524942b902e68ffd23221cda70b1b55d776a92d1143ea3a0c475f63ee6890157c7116dae3f62bf72f60acd2bb8cc31ce2ba0de364f52b8ed38c79d719715963a5dd3842d8e8b43ab704e4759b5327bf027c63c8fa857c4908d5a8a7b88ac7f2be394d93c3706ddd4e698cc6ce370101f4d0213254238b4a2e8821b6e414a1cf20f6c1244b699046f5a01caa0a1a55516300b40d2048c77cc73afba79afeea9d2c0118bdf2adb8870dc328c5516cc45b1a2058141039e2c90a110a9e16b318dfb53bd49a126d6b73f215787517b8917cc01cabd107d06859854ee8b4f9861c226d3764c87339ab16c3667d2f49384e55456dd40414b70a6af841585f4c90c68725d57704ee8ee7ce6e2f9be582dbee985e038ffc346ebfb4e22158b6c84374a9ab4a44e1f91de5aac5197f89bc5e5442f51f9a5937b102ba3beaebf6e1c58380a4a5fedce4a4e5026f88f528f59ffd2db41752b3a3d90efabe463899b7d40870c530c8841e8712b733668ed033adbfafb2d49d37a44d4064e5863eb0af0a08d47b3cc888373bc05f7a33b841bc2587c57eb69554e8a3767b7506917b6b70498727f16eac1a36ec8d8cfaf751549f2277db277e8a55a9a5106b23a0206b4721fa9b3048552c5bd5b594d6e247f38c18c591aea7f56249c72ce7b117afcc3a8621582f9cf71787e183dee09367976e98409ad9217a497df888042384d7707a6b78f5f7fb8409e3b535175373461b776002d799cbad62860be70573ecbe13b246e0da7e93a52168e0fb6a9756b895ef7f0147a0dc81bfa644b088a9228160c0f9acf1379a2941cd28c06ebc80e44e17aa2f8177010afd78a97ce0868d1629ebb294c5151812c583daeb88685220f4da9118112e07041fcc24d5564a99fdbde28869fe0722387d7a9a4d16e1cc8555917e09944aa5ebaaaec2cf62693afad42a3f518fce67d273cc6c9fb5472b380e8573ec7de06a3ba2fd5f931d725b493026cb0acbd3fe62d00e4c790d965d7a03a3c0b4222ba8c2a9a16e2ac658f572ae0e746eafc4feba023576f08942278a041fb82a70a595d5bacbf297ce2029898a71e5c3b0d1c6228b485b1ade509b35fbca7eca97b2132e7cb6bc465375146b7dceac969308ac0c2ac89e7863eb8943015b24314cafb9c7c0e85fe543d56658c213632599efabfc1ec49dd8c88547bb2cc40c9d38cbd3099b4547840560531d0188cd1e9c23a0ebee0a03d5577d66b1d2bcb4baaf21cc7fef1e03806ca96299df0dfbc56e1b2b43e4fc20c37f834c4af62127e7dae86c3c25a2f696ac8b589dec71d595bfbe94b5ed4bc07d800b330796fda89edb77be0294136139354eb8cd37591578f9c600dd9be8ec6219fdd507adf3397ed4d68707b8d13b24ce4cd8fb22851bfe9d632407f31ed6f7cb1600de56f17576740ce2a32fc5145030145cfb97e63e0e41d354274a079d3e6fb2e15";
    pub const INFO: &str = "4f6465206f6e2061204772656369616e2055726e";
    pub const AAD: &str = "436f756e742d30";
    pub const PT: &str = "4265617574792069732074727574682c20747275746820626561757479";
}

#[test]
fn the_suite_derives_the_xwing_public_key() {
    let private = PrivateKey::from_bytes(&hex(xwing_kat::SK)).unwrap();
    assert_eq!(
        private.public_key().unwrap().as_bytes().as_slice(),
        hex(xwing_kat::PK)
    );
}

/// The fixed-randomness path that vectors use has to produce the X-Wing spec's
/// encapsulated key, and open back to the same plaintext.
#[test]
fn fixed_randomness_reproduces_the_xwing_encapsulation_and_opens() {
    use hpke::rand_core::{TryCryptoRng, TryRng};

    struct Fixed(Vec<u8>);
    impl TryRng for Fixed {
        type Error = std::convert::Infallible;
        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            unreachable!()
        }
        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            unreachable!()
        }
        fn try_fill_bytes(&mut self, destination: &mut [u8]) -> Result<(), Self::Error> {
            destination.copy_from_slice(&self.0);
            Ok(())
        }
    }
    impl TryCryptoRng for Fixed {}

    let private = <XWing as Kem>::PrivateKey::from_bytes(&hex(xwing_kat::SK)).unwrap();
    let public = <XWing as Kem>::PublicKey::from_bytes(&hex(xwing_kat::PK)).unwrap();
    let (enc, ct) = hpke::single_shot_seal_with_rng::<AesGcm256, HkdfSha256, XWing>(
        &OpModeS::Base,
        &public,
        &hex(xwing_kat::INFO),
        &hex(xwing_kat::PT),
        &hex(xwing_kat::AAD),
        &mut Fixed(hex(xwing_kat::ESEED)),
    )
    .unwrap();
    assert_eq!(enc.to_bytes().as_slice(), hex(xwing_kat::ENC));

    let plaintext = hpke::single_shot_open::<AesGcm256, HkdfSha256, XWing>(
        &OpModeR::Base,
        &private,
        &enc,
        &hex(xwing_kat::INFO),
        &ct,
        &hex(xwing_kat::AAD),
    )
    .unwrap();
    assert_eq!(plaintext, hex(xwing_kat::PT));
}

#[test]
fn sealing_with_a_fixed_ephemeral_key_is_deterministic_and_opens() {
    let (private, public) = PrivateKey::generate();
    let (keyset, item, field) = (keyset(), item(), field());
    let binding = Binding {
        keyset: &keyset,
        item: &item,
        field: &field,
    };
    let ikm = [42; EPHEMERAL_RANDOMNESS_BYTES];
    let first = seal_with_ephemeral_ikm(&public, &kid(), binding, b"x", &policy(), &ikm).unwrap();
    let second = seal_with_ephemeral_ikm(&public, &kid(), binding, b"x", &policy(), &ikm).unwrap();
    assert_eq!(first, second);
    assert_eq!(
        open(&private, &first, binding)
            .unwrap()
            .secret
            .expose(<[u8]>::to_vec),
        b"x"
    );
}
