use core::marker::PhantomData;
use alloc::vec::Vec;
use alloc::vec;

use crate::params::{ParameterSet, LoreParams, SYMBYTES, SharedKey};
use crate::pke::{indcpa_keypair_derand, indcpa_enc, indcpa_dec};
use crate::crypto::{B32, H, G, rkprf};
use crate::verify::{verify, cmov};

#[derive(Clone, Debug)]
pub struct DecapsulationKey<P: ParameterSet> {
    sk_pke: Vec<u8>,
    pk_pke: Vec<u8>,
    pk_hash: B32,
    z: B32,
    #[cfg(feature = "pkcs8")]
    seed: Option<[u8; 2 * SYMBYTES]>,
    _phantom: PhantomData<P>,
}

impl<P: ParameterSet> PartialEq for DecapsulationKey<P> {
    fn eq(&self, other: &Self) -> bool {
        self.sk_pke == other.sk_pke
            && self.pk_pke == other.pk_pke
            && self.pk_hash == other.pk_hash
            && self.z == other.z
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct EncapsulationKey<P: ParameterSet> {
    pk_pke: Vec<u8>,
    _phantom: PhantomData<P>,
}

impl<P: ParameterSet> DecapsulationKey<P> {
    pub fn generate_derand(coins: &[u8; 2 * SYMBYTES]) -> (Self, EncapsulationKey<P>) {
        let mut pk = vec![0u8; P::PUBLICKEYBYTES];
        let mut sk_pke = vec![0u8; P::SECRETKEYBYTES];

        let mut coins_temp = [0u8; SYMBYTES];
        coins_temp.copy_from_slice(&coins[..SYMBYTES]);
        indcpa_keypair_derand::<P>(&mut pk, &mut sk_pke, &coins_temp);

        let pk_hash = H(&pk);

        let mut z = B32::default();
        z.copy_from_slice(&coins[SYMBYTES..2 * SYMBYTES]);

        let dk = DecapsulationKey {
            sk_pke,
            pk_pke: pk.clone(),
            pk_hash,
            z,
            #[cfg(feature = "pkcs8")]
            seed: Some(*coins),
            _phantom: PhantomData,
        };

        let ek = EncapsulationKey {
            pk_pke: pk,
            _phantom: PhantomData,
        };

        (dk, ek)
    }

    pub fn generate(rng: &mut impl rand_core::CryptoRngCore) -> (Self, EncapsulationKey<P>) {
        let mut coins = [0u8; 2 * SYMBYTES];
        rng.fill_bytes(&mut coins);
        Self::generate_derand(&coins)
    }

    pub fn decapsulate(&self, ct: &[u8]) -> SharedKey {
        let mut mu = [0u8; SYMBYTES];
        let mut kr = [0u8; 2 * SYMBYTES];
        let mut ct_cmp = vec![0u8; P::CIPHERTEXTBYTES];
        let mut ss = SharedKey::default();

        indcpa_dec::<P>(&mut mu, ct, &self.sk_pke);
        let mut buf = [0u8; 2 * SYMBYTES];
        buf[..SYMBYTES].copy_from_slice(&mu);
        buf[SYMBYTES..].copy_from_slice(self.pk_hash.as_slice());

        let (k, r) = G(&[&buf]);
        kr[..SYMBYTES].copy_from_slice(k.as_slice());
        kr[SYMBYTES..].copy_from_slice(r.as_slice());

        let mut coins_temp = [0u8; SYMBYTES];
        coins_temp.copy_from_slice(r.as_slice());
        indcpa_enc::<P>(&mut ct_cmp, &mu, &self.pk_pke, &coins_temp);

        let fail = verify(ct, &ct_cmp, P::CIPHERTEXTBYTES);

        let ss_invalid = rkprf(&self.z, ct);
        cmov(ss.as_mut_slice(), &kr, SYMBYTES, (1 - fail) as u8);
        cmov(ss.as_mut_slice(), ss_invalid.as_slice(), SYMBYTES, fail as u8);

        ss
    }

    pub fn encapsulation_key(&self) -> EncapsulationKey<P> {
        EncapsulationKey {
            pk_pke: self.pk_pke.clone(),
            _phantom: PhantomData,
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(P::KEM_SECRETKEYBYTES);
        bytes.extend_from_slice(&self.sk_pke);
        bytes.extend_from_slice(&self.pk_pke);
        bytes.extend_from_slice(self.pk_hash.as_slice());
        bytes.extend_from_slice(self.z.as_slice());
        bytes
    }

    pub fn from_bytes(bytes: &[u8]) -> Self {
        let mut offset = 0;

        let mut sk_pke = vec![0u8; P::SECRETKEYBYTES];
        sk_pke.copy_from_slice(&bytes[offset..offset + P::SECRETKEYBYTES]);
        offset += P::SECRETKEYBYTES;

        let mut pk_pke = vec![0u8; P::PUBLICKEYBYTES];
        pk_pke.copy_from_slice(&bytes[offset..offset + P::PUBLICKEYBYTES]);
        offset += P::PUBLICKEYBYTES;

        let mut pk_hash = B32::default();
        pk_hash.copy_from_slice(&bytes[offset..offset + SYMBYTES]);
        offset += SYMBYTES;

        let mut z = B32::default();
        z.copy_from_slice(&bytes[offset..offset + SYMBYTES]);

        Self {
            sk_pke,
            pk_pke,
            pk_hash,
            z,
            #[cfg(feature = "pkcs8")]
            seed: None,
            _phantom: PhantomData,
        }
    }

    #[cfg(feature = "pkcs8")]
    pub fn to_seed(&self) -> Option<[u8; 2 * SYMBYTES]> {
        self.seed
    }

    #[cfg(feature = "pkcs8")]
    pub fn from_seed(seed: &[u8; 2 * SYMBYTES]) -> Self {
        let (dk, _) = Self::generate_derand(seed);
        dk
    }
}

impl<P: ParameterSet> EncapsulationKey<P> {
    pub fn encapsulate_derand(&self, coins: &[u8; SYMBYTES]) -> (Vec<u8>, SharedKey) {
        let mut ct = vec![0u8; P::CIPHERTEXTBYTES];
        let mut ss = SharedKey::default();

        let mu = coins;

        let pk_hash = H(&self.pk_pke);
        let mut buf = [0u8; 2 * SYMBYTES];
        buf[..SYMBYTES].copy_from_slice(mu);
        buf[SYMBYTES..].copy_from_slice(pk_hash.as_slice());

        let (k, r) = G(&[&buf]);

        let mut coins_temp = [0u8; SYMBYTES];
        coins_temp.copy_from_slice(r.as_slice());
        indcpa_enc::<P>(&mut ct, mu, &self.pk_pke, &coins_temp);

        ss.copy_from_slice(k.as_slice());

        (ct, ss)
    }

    pub fn encapsulate(&self, rng: &mut impl rand_core::CryptoRngCore) -> (Vec<u8>, SharedKey) {
        let mut coins = [0u8; SYMBYTES];
        rng.fill_bytes(&mut coins);
        self.encapsulate_derand(&coins)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.pk_pke.clone()
    }

    pub fn from_bytes(bytes: &[u8]) -> Self {
        let mut pk_pke = vec![0u8; P::PUBLICKEYBYTES];
        pk_pke.copy_from_slice(&bytes[..P::PUBLICKEYBYTES]);

        Self {
            pk_pke,
            _phantom: PhantomData,
        }
    }
}

pub fn crypto_kem_keypair_derand<P: ParameterSet>(
    pk: &mut [u8],
    sk: &mut [u8],
    coins: &[u8; 2 * SYMBYTES]
) {
    let (dk, ek) = DecapsulationKey::<P>::generate_derand(coins);
    pk[..P::PUBLICKEYBYTES].copy_from_slice(&ek.to_bytes());
    sk[..P::KEM_SECRETKEYBYTES].copy_from_slice(&dk.to_bytes());
}

pub fn crypto_kem_keypair<P: ParameterSet>(
    pk: &mut [u8],
    sk: &mut [u8],
    rng: &mut impl rand_core::CryptoRngCore
) {
    let mut coins = [0u8; 2 * SYMBYTES];
    rng.fill_bytes(&mut coins);
    crypto_kem_keypair_derand::<P>(pk, sk, &coins);
}

pub fn crypto_kem_enc_derand<P: ParameterSet>(
    ct: &mut [u8],
    ss: &mut [u8; SYMBYTES],
    pk: &[u8],
    coins: &[u8; SYMBYTES]
) {
    let ek = EncapsulationKey::<P>::from_bytes(pk);
    let (ciphertext, shared_secret) = ek.encapsulate_derand(coins);
    ct[..P::CIPHERTEXTBYTES].copy_from_slice(&ciphertext);
    ss.copy_from_slice(shared_secret.as_slice());
}

pub fn crypto_kem_enc<P: ParameterSet>(
    ct: &mut [u8],
    ss: &mut [u8; SYMBYTES],
    pk: &[u8],
    rng: &mut impl rand_core::CryptoRngCore
) {
    let mut coins = [0u8; SYMBYTES];
    rng.fill_bytes(&mut coins);
    crypto_kem_enc_derand::<P>(ct, ss, pk, &coins);
}

pub fn crypto_kem_dec<P: ParameterSet>(
    ss: &mut [u8; SYMBYTES],
    ct: &[u8],
    sk: &[u8]
) {
    let dk = DecapsulationKey::<P>::from_bytes(sk);
    let shared_secret = dk.decapsulate(ct);
    ss.copy_from_slice(shared_secret.as_slice());
}
