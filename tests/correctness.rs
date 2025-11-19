use lore_kem::{lore_level1, lore_level2, lore_level3};
use rand::thread_rng;

const NTESTS: usize = 100;

#[test]
fn test_kem_correctness_level1() {
    let mut rng = thread_rng();

    for _ in 0..NTESTS {
        let (dk, ek) = lore_level1::DecapsulationKey::generate(&mut rng);

        let (ct, ss_enc) = ek.encapsulate(&mut rng);

        let ss_dec = dk.decapsulate(&ct);

        assert_eq!(
            ss_enc.as_slice(),
            ss_dec.as_slice(),
            "Shared secrets do not match"
        );
    }
}

#[test]
fn test_kem_correctness_level2() {
    let mut rng = thread_rng();

    for _ in 0..NTESTS {
        let (dk, ek) = lore_level2::DecapsulationKey::generate(&mut rng);

        let (ct, ss_enc) = ek.encapsulate(&mut rng);

        let ss_dec = dk.decapsulate(&ct);

        assert_eq!(
            ss_enc.as_slice(),
            ss_dec.as_slice(),
            "Shared secrets do not match"
        );
    }
}

#[test]
fn test_kem_correctness_level3() {
    let mut rng = thread_rng();

    for _ in 0..NTESTS {
        let (dk, ek) = lore_level3::DecapsulationKey::generate(&mut rng);

        let (ct, ss_enc) = ek.encapsulate(&mut rng);

        let ss_dec = dk.decapsulate(&ct);

        assert_eq!(
            ss_enc.as_slice(),
            ss_dec.as_slice(),
            "Shared secrets do not match"
        );
    }
}

#[test]
fn test_serialization_level1() {
    let mut rng = thread_rng();

    let (dk, ek) = lore_level1::DecapsulationKey::generate(&mut rng);

    let dk_bytes = dk.to_bytes();
    let ek_bytes = ek.to_bytes();

    let dk_restored = lore_level1::DecapsulationKey::from_bytes(&dk_bytes);
    let ek_restored = lore_level1::EncapsulationKey::from_bytes(&ek_bytes);

    assert_eq!(
        dk, dk_restored,
        "DecapsulationKey serialization round-trip failed"
    );
    assert_eq!(
        ek, ek_restored,
        "EncapsulationKey serialization round-trip failed"
    );

    let (ct, ss_enc) = ek_restored.encapsulate(&mut rng);
    let ss_dec = dk_restored.decapsulate(&ct);

    assert_eq!(
        ss_enc.as_slice(),
        ss_dec.as_slice(),
        "Keys after deserialization don't work correctly"
    );
}

#[test]
fn test_serialization_level2() {
    let mut rng = thread_rng();

    let (dk, ek) = lore_level2::DecapsulationKey::generate(&mut rng);

    let dk_bytes = dk.to_bytes();
    let ek_bytes = ek.to_bytes();

    let dk_restored = lore_level2::DecapsulationKey::from_bytes(&dk_bytes);
    let ek_restored = lore_level2::EncapsulationKey::from_bytes(&ek_bytes);

    assert_eq!(
        dk, dk_restored,
        "DecapsulationKey serialization round-trip failed"
    );
    assert_eq!(
        ek, ek_restored,
        "EncapsulationKey serialization round-trip failed"
    );

    let (ct, ss_enc) = ek_restored.encapsulate(&mut rng);
    let ss_dec = dk_restored.decapsulate(&ct);

    assert_eq!(
        ss_enc.as_slice(),
        ss_dec.as_slice(),
        "Keys after deserialization don't work correctly"
    );
}

#[test]
fn test_serialization_level3() {
    let mut rng = thread_rng();

    let (dk, ek) = lore_level3::DecapsulationKey::generate(&mut rng);

    let dk_bytes = dk.to_bytes();
    let ek_bytes = ek.to_bytes();

    let dk_restored = lore_level3::DecapsulationKey::from_bytes(&dk_bytes);
    let ek_restored = lore_level3::EncapsulationKey::from_bytes(&ek_bytes);

    assert_eq!(
        dk, dk_restored,
        "DecapsulationKey serialization round-trip failed"
    );
    assert_eq!(
        ek, ek_restored,
        "EncapsulationKey serialization round-trip failed"
    );

    let (ct, ss_enc) = ek_restored.encapsulate(&mut rng);
    let ss_dec = dk_restored.decapsulate(&ct);

    assert_eq!(
        ss_enc.as_slice(),
        ss_dec.as_slice(),
        "Keys after deserialization don't work correctly"
    );
}

#[test]
fn test_invalid_ciphertext_level1() {
    let mut rng = thread_rng();

    for _ in 0..10 {
        let (dk, ek) = lore_level1::DecapsulationKey::generate(&mut rng);
        let (ct, ss_enc) = ek.encapsulate(&mut rng);

        let ss_dec = dk.decapsulate(&ct);
        assert_eq!(
            ss_enc.as_slice(),
            ss_dec.as_slice(),
            "Decapsulation with correct ciphertext failed"
        );

        let mut ct_modified = ct.clone();
        ct_modified[0] ^= 1;
        let ss_dec_modified = dk.decapsulate(&ct_modified);

        assert_ne!(
            ss_enc.as_slice(),
            ss_dec_modified.as_slice(),
            "Decapsulation should produce different shared secret for modified ciphertext"
        );
    }
}

#[test]
fn test_invalid_ciphertext_level2() {
    let mut rng = thread_rng();

    for _ in 0..10 {
        let (dk, ek) = lore_level2::DecapsulationKey::generate(&mut rng);
        let (ct, ss_enc) = ek.encapsulate(&mut rng);

        let ss_dec = dk.decapsulate(&ct);
        assert_eq!(
            ss_enc.as_slice(),
            ss_dec.as_slice(),
            "Decapsulation with correct ciphertext failed"
        );

        let mut ct_modified = ct.clone();
        ct_modified[0] ^= 1;
        let ss_dec_modified = dk.decapsulate(&ct_modified);

        assert_ne!(
            ss_enc.as_slice(),
            ss_dec_modified.as_slice(),
            "Decapsulation should produce different shared secret for modified ciphertext"
        );
    }
}

#[test]
fn test_invalid_ciphertext_level3() {
    let mut rng = thread_rng();

    for _ in 0..10 {
        let (dk, ek) = lore_level3::DecapsulationKey::generate(&mut rng);
        let (ct, ss_enc) = ek.encapsulate(&mut rng);

        let ss_dec = dk.decapsulate(&ct);
        assert_eq!(
            ss_enc.as_slice(),
            ss_dec.as_slice(),
            "Decapsulation with correct ciphertext failed"
        );

        let mut ct_modified = ct.clone();
        ct_modified[0] ^= 1;
        let ss_dec_modified = dk.decapsulate(&ct_modified);

        assert_ne!(
            ss_enc.as_slice(),
            ss_dec_modified.as_slice(),
            "Decapsulation should produce different shared secret for modified ciphertext"
        );
    }
}

#[test]
fn test_basic_functionality_level1() {
    let mut rng = thread_rng();

    let (dk, ek) = lore_level1::DecapsulationKey::generate(&mut rng);

    let dk_bytes = dk.to_bytes();
    let ek_bytes = ek.to_bytes();

    assert!(
        dk_bytes.as_slice().iter().any(|&x| x != 0),
        "Decapsulation key is all zeros"
    );
    assert!(
        ek_bytes.as_slice().iter().any(|&x| x != 0),
        "Encapsulation key is all zeros"
    );

    let (ct, ss1) = ek.encapsulate(&mut rng);

    assert!(ct.iter().any(|&x| x != 0), "Ciphertext is all zeros");
    assert!(
        ss1.as_slice().iter().any(|&x| x != 0),
        "Shared secret is all zeros"
    );

    let ss2 = dk.decapsulate(&ct);

    assert_eq!(ss1.as_slice(), ss2.as_slice(), "Shared secrets don't match");
}

#[test]
fn test_basic_functionality_level2() {
    let mut rng = thread_rng();

    let (dk, ek) = lore_level2::DecapsulationKey::generate(&mut rng);

    let dk_bytes = dk.to_bytes();
    let ek_bytes = ek.to_bytes();

    assert!(
        dk_bytes.as_slice().iter().any(|&x| x != 0),
        "Decapsulation key is all zeros"
    );
    assert!(
        ek_bytes.as_slice().iter().any(|&x| x != 0),
        "Encapsulation key is all zeros"
    );

    let (ct, ss1) = ek.encapsulate(&mut rng);

    assert!(ct.iter().any(|&x| x != 0), "Ciphertext is all zeros");
    assert!(
        ss1.as_slice().iter().any(|&x| x != 0),
        "Shared secret is all zeros"
    );

    let ss2 = dk.decapsulate(&ct);

    assert_eq!(ss1.as_slice(), ss2.as_slice(), "Shared secrets don't match");
}

#[test]
fn test_basic_functionality_level3() {
    let mut rng = thread_rng();

    let (dk, ek) = lore_level3::DecapsulationKey::generate(&mut rng);

    let dk_bytes = dk.to_bytes();
    let ek_bytes = ek.to_bytes();

    assert!(
        dk_bytes.as_slice().iter().any(|&x| x != 0),
        "Decapsulation key is all zeros"
    );
    assert!(
        ek_bytes.as_slice().iter().any(|&x| x != 0),
        "Encapsulation key is all zeros"
    );

    let (ct, ss1) = ek.encapsulate(&mut rng);

    assert!(ct.iter().any(|&x| x != 0), "Ciphertext is all zeros");
    assert!(
        ss1.as_slice().iter().any(|&x| x != 0),
        "Shared secret is all zeros"
    );

    let ss2 = dk.decapsulate(&ct);

    assert_eq!(ss1.as_slice(), ss2.as_slice(), "Shared secrets don't match");
}
