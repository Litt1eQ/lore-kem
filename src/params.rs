use core::fmt::Debug;
use hybrid_array::typenum::{U2, U3, U4, U32, Unsigned};

pub use crate::traits::ArraySize;

pub const N: usize = 256;
pub const Q: u16 = 257;
pub const SYMBYTES: usize = 32;

pub trait ParameterSet: Default + Clone + Debug + PartialEq {
    type K: ArraySize;

    const T: i16;

    const R_BITS: usize;

    const HWT_P1: usize;
    const HWT_M1: usize;
    const HWT_P2: usize;
    const HWT_M2: usize;
}

pub trait LoreParams: ParameterSet {
    const HWT_TOTAL: usize = Self::HWT_P1 + Self::HWT_M1 + Self::HWT_P2 + Self::HWT_M2;

    const POLY_BYTES: usize = N * 2;
    const POLY_COMPRESSED_BYTES_T: usize = (N * Self::R_BITS + 7) / 8;
    const POLYVEC_COMPRESSED_BYTES_T: usize = Self::K::USIZE * Self::POLY_COMPRESSED_BYTES_T;

    const SECRETKEYBYTES: usize = (Self::K::USIZE * 2) + (Self::K::USIZE * Self::HWT_TOTAL * 2) + (Self::K::USIZE * Self::POLY_BYTES);
    const PUBLICKEYBYTES: usize = SYMBYTES + (Self::K::USIZE * N) + ((Self::K::USIZE * N + 7) / 8) + (Self::K::USIZE * Self::POLY_COMPRESSED_BYTES_T) + 50;
    const INDCPA_BYTES: usize = ((Self::K::USIZE + 1) * N) + (((Self::K::USIZE + 1) * N / 16)) + Self::POLYVEC_COMPRESSED_BYTES_T + 50;
    const CIPHERTEXTBYTES: usize = Self::INDCPA_BYTES;

    const KEM_SECRETKEYBYTES: usize = Self::SECRETKEYBYTES + Self::PUBLICKEYBYTES + 2 * SYMBYTES;
}

impl<P: ParameterSet> LoreParams for P {}

#[derive(Default, Clone, Debug, PartialEq)]
pub struct LoreLevel1Params;

impl ParameterSet for LoreLevel1Params {
    type K = U2;

    const T: i16 = 3;
    const R_BITS: usize = 0;
    const HWT_P1: usize = 40;
    const HWT_M1: usize = 40;
    const HWT_P2: usize = 0;
    const HWT_M2: usize = 0;
}

#[derive(Default, Clone, Debug, PartialEq)]
pub struct LoreLevel2Params;

impl ParameterSet for LoreLevel2Params {
    type K = U3;

    const T: i16 = 7;
    const R_BITS: usize = 1;
    const HWT_P1: usize = 50;
    const HWT_M1: usize = 50;
    const HWT_P2: usize = 1;
    const HWT_M2: usize = 1;
}

#[derive(Default, Clone, Debug, PartialEq)]
pub struct LoreLevel3Params;

impl ParameterSet for LoreLevel3Params {
    type K = U4;

    const T: i16 = 13;
    const R_BITS: usize = 2;
    const HWT_P1: usize = 40;
    const HWT_M1: usize = 40;
    const HWT_P2: usize = 22;
    const HWT_M2: usize = 22;
}

pub type SharedKey = hybrid_array::Array<u8, U32>;
