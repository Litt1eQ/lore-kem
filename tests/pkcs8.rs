#![cfg(all(feature = "pkcs8", feature = "alloc"))]

use lore_kem::{lore_level1, lore_level2, lore_level3};
use pkcs8::{
    DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey,
};

#[test]
fn pkcs8_level1_roundtrip() {
    let mut rng = rand::thread_rng();
    let (dk, ek) = lore_level1::DecapsulationKey::generate(&mut rng);

    let pub_der = ek.to_public_key_der().unwrap();
    let pub_bytes = pub_der.as_bytes();

    let ek_decoded = lore_level1::EncapsulationKey::from_public_key_der(pub_bytes).unwrap();
    assert_eq!(ek, ek_decoded);

    let priv_der = dk.to_pkcs8_der().unwrap();
    let priv_bytes = priv_der.as_bytes();

    let dk_decoded = lore_level1::DecapsulationKey::from_pkcs8_der(priv_bytes).unwrap();
    assert_eq!(dk, dk_decoded);
}

#[test]
fn pkcs8_level2_roundtrip() {
    let mut rng = rand::thread_rng();
    let (dk, ek) = lore_level2::DecapsulationKey::generate(&mut rng);

    let pub_der = ek.to_public_key_der().unwrap();
    let pub_bytes = pub_der.as_bytes();

    let ek_decoded = lore_level2::EncapsulationKey::from_public_key_der(pub_bytes).unwrap();
    assert_eq!(ek, ek_decoded);

    let priv_der = dk.to_pkcs8_der().unwrap();
    let priv_bytes = priv_der.as_bytes();

    let dk_decoded = lore_level2::DecapsulationKey::from_pkcs8_der(priv_bytes).unwrap();
    assert_eq!(dk, dk_decoded);
}

#[test]
fn pkcs8_level3_roundtrip() {
    let mut rng = rand::thread_rng();
    let (dk, ek) = lore_level3::DecapsulationKey::generate(&mut rng);

    let pub_der = ek.to_public_key_der().unwrap();
    let pub_bytes = pub_der.as_bytes();

    let ek_decoded = lore_level3::EncapsulationKey::from_public_key_der(pub_bytes).unwrap();
    assert_eq!(ek, ek_decoded);

    let priv_der = dk.to_pkcs8_der().unwrap();
    let priv_bytes = priv_der.as_bytes();

    let dk_decoded = lore_level3::DecapsulationKey::from_pkcs8_der(priv_bytes).unwrap();
    assert_eq!(dk, dk_decoded);
}

#[cfg(feature = "pem")]
#[test]
fn pkcs8_pem_roundtrip() {
    use pkcs8::LineEnding;

    let mut rng = rand::thread_rng();
    let (dk, ek) = lore_level1::DecapsulationKey::generate(&mut rng);

    let pub_pem = ek.to_public_key_pem(LineEnding::LF).unwrap();
    let ek_decoded = lore_level1::EncapsulationKey::from_public_key_pem(&pub_pem).unwrap();
    assert_eq!(ek, ek_decoded);

    let priv_pem = dk.to_pkcs8_pem(LineEnding::LF).unwrap();
    let dk_decoded = lore_level1::DecapsulationKey::from_pkcs8_pem(&priv_pem).unwrap();
    assert_eq!(dk, dk_decoded);
}
