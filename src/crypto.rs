use sha3::{Shake128, Shake256, Sha3_256, Digest, digest::{Update, ExtendableOutput, XofReader}};
use crate::params::SYMBYTES;
use hybrid_array::Array;
use hybrid_array::typenum::U32;

pub type B32 = Array<u8, U32>;

pub fn H(input: &[u8]) -> B32 {
    let mut hasher = Sha3_256::new();
    Digest::update(&mut hasher, input);
    let result = hasher.finalize();
    let mut output = B32::default();
    output.copy_from_slice(&result);
    output
}

pub fn G(inputs: &[&[u8]]) -> (B32, B32) {
    let mut hasher = Shake256::default();
    for input in inputs {
        hasher.update(input);
    }
    let mut reader = hasher.finalize_xof();
    let mut output = [0u8; 64];
    reader.read(&mut output);

    let mut k = B32::default();
    let mut r = B32::default();
    k.copy_from_slice(&output[..32]);
    r.copy_from_slice(&output[32..]);
    (k, r)
}

pub fn prf(output: &mut [u8], seed: &[u8; SYMBYTES], nonce: u8) {
    let mut hasher = Shake256::default();
    hasher.update(seed);
    hasher.update(&[nonce]);
    let mut reader = hasher.finalize_xof();
    reader.read(output);
}

pub fn rkprf(key: &B32, input: &[u8]) -> B32 {
    let mut hasher = Shake256::default();
    hasher.update(key.as_slice());
    hasher.update(input);
    let mut reader = hasher.finalize_xof();
    let mut output = B32::default();
    reader.read(&mut output);
    output
}

pub struct XofState {
    reader: sha3::Shake128Reader,
}

impl XofState {
    pub fn new(seed: &[u8; SYMBYTES], x: u8, y: u8) -> Self {
        let mut hasher = Shake128::default();
        hasher.update(seed);
        hasher.update(&[x, y]);
        let reader = hasher.finalize_xof();
        Self { reader }
    }

    pub fn squeeze_blocks(&mut self, output: &mut [u8]) {
        self.reader.read(output);
    }
}
