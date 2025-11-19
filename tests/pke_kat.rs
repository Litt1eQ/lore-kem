use std::fs::File;
use std::io::{BufRead, BufReader};
use lore_kem::params::{LoreLevel1Params, LoreLevel2Params, LoreLevel3Params, SYMBYTES};
use lore_kem::pke::{indcpa_keypair_derand, indcpa_enc, indcpa_dec};

mod shake256_drbg;
use shake256_drbg::Shake256Drbg;

fn hex_to_bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

#[derive(Debug)]
struct TestCase {
    count: usize,
    seed: Vec<u8>,
    mlen: usize,
    msg: Vec<u8>,
    pk: Option<Vec<u8>>,
    sk: Option<Vec<u8>>,
    ct: Option<Vec<u8>>,
    pmsg: Option<Vec<u8>>,
}

fn parse_test_vectors(req_path: &str, rsp_path: &str) -> Vec<TestCase> {
    let req_file = File::open(req_path).expect("Failed to open req file");
    let rsp_file = File::open(rsp_path).expect("Failed to open rsp file");

    let req_reader = BufReader::new(req_file);
    let rsp_reader = BufReader::new(rsp_file);

    let mut test_cases = Vec::new();
    let mut current_test = TestCase {
        count: 0,
        seed: Vec::new(),
        mlen: 0,
        msg: Vec::new(),
        pk: None,
        sk: None,
        ct: None,
        pmsg: None,
    };

    for line in req_reader.lines() {
        let line = line.unwrap();
        let line = line.trim();

        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        if let Some(value) = line.strip_prefix("count = ") {
            if current_test.count > 0 {
                test_cases.push(current_test);
                current_test = TestCase {
                    count: 0,
                    seed: Vec::new(),
                    mlen: 0,
                    msg: Vec::new(),
                    pk: None,
                    sk: None,
                    ct: None,
                    pmsg: None,
                };
            }
            current_test.count = value.parse().unwrap();
        } else if let Some(value) = line.strip_prefix("seed = ") {
            current_test.seed = hex_to_bytes(value);
        } else if let Some(value) = line.strip_prefix("mlen = ") {
            current_test.mlen = value.parse().unwrap();
        } else if let Some(value) = line.strip_prefix("msg = ") {
            current_test.msg = hex_to_bytes(value);
        }
    }
    if current_test.count > 0 {
        test_cases.push(current_test);
    }

    let mut test_idx = 0;
    let mut in_test = false;

    for line in rsp_reader.lines() {
        let line = line.unwrap();
        let line = line.trim();

        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        if let Some(value) = line.strip_prefix("count = ") {
            let count: usize = value.parse().unwrap();
            if test_idx < test_cases.len() && test_cases[test_idx].count == count {
                in_test = true;
            } else {
                in_test = false;
            }
        } else if in_test {
            if let Some(value) = line.strip_prefix("pk = ") {
                test_cases[test_idx].pk = Some(hex_to_bytes(value));
            } else if let Some(value) = line.strip_prefix("sk = ") {
                test_cases[test_idx].sk = Some(hex_to_bytes(value));
            } else if let Some(value) = line.strip_prefix("ct = ") {
                test_cases[test_idx].ct = Some(hex_to_bytes(value));
            } else if let Some(value) = line.strip_prefix("pmsg = ") {
                test_cases[test_idx].pmsg = Some(hex_to_bytes(value));
                test_idx += 1;
                in_test = false;
            }
        }
    }

    test_cases
}

#[test]
fn test_pke_kat_lore128() {
    const PK_BYTES: usize = <LoreLevel1Params as lore_kem::params::LoreParams>::PUBLICKEYBYTES;
    const SK_BYTES: usize = <LoreLevel1Params as lore_kem::params::LoreParams>::SECRETKEYBYTES;
    const CT_BYTES: usize = <LoreLevel1Params as lore_kem::params::LoreParams>::CIPHERTEXTBYTES;

    let test_cases = parse_test_vectors(
        "tests/PQCpkeKAT_LORE-128.req",
        "tests/PQCpkeKAT_LORE-128.rsp"
    );

    for test in &test_cases {
        let mut seed_48 = [0u8; 48];
        seed_48.copy_from_slice(&test.seed);
        let mut drbg = Shake256Drbg::new(&seed_48);

        let mut keypair_coins = [0u8; SYMBYTES];
        let mut encrypt_coins = [0u8; SYMBYTES];

        drbg.generate(&mut keypair_coins);
        drbg.generate(&mut encrypt_coins);

        let mut pk = vec![0u8; PK_BYTES];
        let mut sk = vec![0u8; SK_BYTES];

        indcpa_keypair_derand::<LoreLevel1Params>(&mut pk, &mut sk, &keypair_coins);

        let mut ct = vec![0u8; CT_BYTES];
        let mut msg_array = [0u8; SYMBYTES];
        msg_array.copy_from_slice(&test.msg);

        indcpa_enc::<LoreLevel1Params>(&mut ct, &msg_array, &pk, &encrypt_coins);

        let mut decrypted_msg = [0u8; SYMBYTES];
        indcpa_dec::<LoreLevel1Params>(&mut decrypted_msg, &ct, &sk);

        assert_eq!(
            decrypted_msg, msg_array,
            "Test {}: Decrypted message mismatch",
            test.count
        );

        if let Some(expected_pk) = &test.pk {
            assert_eq!(
                &pk[..expected_pk.len()],
                &expected_pk[..],
                "Test {}: Public key mismatch",
                test.count
            );
        }

        if let Some(expected_ct) = &test.ct {
            assert_eq!(
                &ct[..expected_ct.len()],
                &expected_ct[..],
                "Test {}: Ciphertext mismatch",
                test.count
            );
        }

        if let Some(expected_pmsg) = &test.pmsg {
            assert_eq!(
                decrypted_msg.to_vec(),
                *expected_pmsg,
                "Test {}: Decrypted message does not match expected pmsg",
                test.count
            );
        }
    }
}

#[test]
fn test_pke_kat_lore192() {
    const PK_BYTES: usize = <LoreLevel2Params as lore_kem::params::LoreParams>::PUBLICKEYBYTES;
    const SK_BYTES: usize = <LoreLevel2Params as lore_kem::params::LoreParams>::SECRETKEYBYTES;
    const CT_BYTES: usize = <LoreLevel2Params as lore_kem::params::LoreParams>::CIPHERTEXTBYTES;

    let test_cases = parse_test_vectors(
        "tests/PQCpkeKAT_LORE-192.req",
        "tests/PQCpkeKAT_LORE-192.rsp"
    );

    for test in &test_cases {
        let mut seed_48 = [0u8; 48];
        seed_48.copy_from_slice(&test.seed);
        let mut drbg = Shake256Drbg::new(&seed_48);

        let mut keypair_coins = [0u8; SYMBYTES];
        let mut encrypt_coins = [0u8; SYMBYTES];

        drbg.generate(&mut keypair_coins);
        drbg.generate(&mut encrypt_coins);

        let mut pk = vec![0u8; PK_BYTES];
        let mut sk = vec![0u8; SK_BYTES];

        indcpa_keypair_derand::<LoreLevel2Params>(&mut pk, &mut sk, &keypair_coins);

        let mut ct = vec![0u8; CT_BYTES];
        let mut msg_array = [0u8; SYMBYTES];
        msg_array.copy_from_slice(&test.msg);

        indcpa_enc::<LoreLevel2Params>(&mut ct, &msg_array, &pk, &encrypt_coins);

        let mut decrypted_msg = [0u8; SYMBYTES];
        indcpa_dec::<LoreLevel2Params>(&mut decrypted_msg, &ct, &sk);

        assert_eq!(
            decrypted_msg, msg_array,
            "Test {}: Decrypted message mismatch",
            test.count
        );

        if let Some(expected_pk) = &test.pk {
            assert_eq!(
                &pk[..expected_pk.len()],
                &expected_pk[..],
                "Test {}: Public key mismatch",
                test.count
            );
        }

        if let Some(expected_ct) = &test.ct {
            assert_eq!(
                &ct[..expected_ct.len()],
                &expected_ct[..],
                "Test {}: Ciphertext mismatch",
                test.count
            );
        }

        if let Some(expected_pmsg) = &test.pmsg {
            assert_eq!(
                decrypted_msg.to_vec(),
                *expected_pmsg,
                "Test {}: Decrypted message does not match expected pmsg",
                test.count
            );
        }
    }
}

#[test]
fn test_pke_kat_lore256() {
    const PK_BYTES: usize = <LoreLevel3Params as lore_kem::params::LoreParams>::PUBLICKEYBYTES;
    const SK_BYTES: usize = <LoreLevel3Params as lore_kem::params::LoreParams>::SECRETKEYBYTES;
    const CT_BYTES: usize = <LoreLevel3Params as lore_kem::params::LoreParams>::CIPHERTEXTBYTES;

    let test_cases = parse_test_vectors(
        "tests/PQCpkeKAT_LORE-256.req",
        "tests/PQCpkeKAT_LORE-256.rsp"
    );

    for test in &test_cases {
        let mut seed_48 = [0u8; 48];
        seed_48.copy_from_slice(&test.seed);
        let mut drbg = Shake256Drbg::new(&seed_48);

        let mut keypair_coins = [0u8; SYMBYTES];
        let mut encrypt_coins = [0u8; SYMBYTES];

        drbg.generate(&mut keypair_coins);
        drbg.generate(&mut encrypt_coins);

        let mut pk = vec![0u8; PK_BYTES];
        let mut sk = vec![0u8; SK_BYTES];

        indcpa_keypair_derand::<LoreLevel3Params>(&mut pk, &mut sk, &keypair_coins);

        let mut ct = vec![0u8; CT_BYTES];
        let mut msg_array = [0u8; SYMBYTES];
        msg_array.copy_from_slice(&test.msg);

        indcpa_enc::<LoreLevel3Params>(&mut ct, &msg_array, &pk, &encrypt_coins);

        let mut decrypted_msg = [0u8; SYMBYTES];
        indcpa_dec::<LoreLevel3Params>(&mut decrypted_msg, &ct, &sk);

        assert_eq!(
            decrypted_msg, msg_array,
            "Test {}: Decrypted message mismatch",
            test.count
        );

        if let Some(expected_pk) = &test.pk {
            assert_eq!(
                &pk[..expected_pk.len()],
                &expected_pk[..],
                "Test {}: Public key mismatch",
                test.count
            );
        }

        if let Some(expected_ct) = &test.ct {
            assert_eq!(
                &ct[..expected_ct.len()],
                &expected_ct[..],
                "Test {}: Ciphertext mismatch",
                test.count
            );
        }

        if let Some(expected_pmsg) = &test.pmsg {
            assert_eq!(
                decrypted_msg.to_vec(),
                *expected_pmsg,
                "Test {}: Decrypted message does not match expected pmsg",
                test.count
            );
        }
    }
}
