#![cfg_attr(not(test), no_std)]
#![allow(non_snake_case)]
#![warn(clippy::pedantic)]

extern crate alloc;

mod traits;

pub mod params;

mod crypto;

mod reduce;

mod ntt;

mod toomcook;

mod sampler;

mod poly;

mod polyvec;

pub mod pke;

mod verify;

pub mod kem;

#[cfg(feature = "pkcs8")]
pub mod pkcs8;

pub use hybrid_array as array;
pub use params::{
    LoreLevel1Params, LoreLevel2Params, LoreLevel3Params, ParameterSet, SharedKey, SYMBYTES,
};
pub use traits::*;

pub mod lore_level1 {
    use super::kem;

    pub type DecapsulationKey = kem::DecapsulationKey<super::LoreLevel1Params>;

    pub type EncapsulationKey = kem::EncapsulationKey<super::LoreLevel1Params>;
}

pub mod lore_level2 {
    use super::kem;

    pub type DecapsulationKey = kem::DecapsulationKey<super::LoreLevel2Params>;

    pub type EncapsulationKey = kem::EncapsulationKey<super::LoreLevel2Params>;
}

pub mod lore_level3 {
    use super::kem;

    pub type DecapsulationKey = kem::DecapsulationKey<super::LoreLevel3Params>;

    pub type EncapsulationKey = kem::EncapsulationKey<super::LoreLevel3Params>;
}
