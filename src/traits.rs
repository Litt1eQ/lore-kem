use core::fmt::Debug;
use hybrid_array::Array;

pub trait EncodedSizeUser {
    type EncodedSize: ArraySize;

    fn from_bytes(enc: &Encoded<Self>) -> Self;

    fn as_bytes(&self) -> Encoded<Self>;
}

pub type Encoded<T> = Array<u8, <T as EncodedSizeUser>::EncodedSize>;

pub trait ArraySize: hybrid_array::ArraySize + PartialEq + Debug {}

impl<T> ArraySize for T where T: hybrid_array::ArraySize + PartialEq + Debug {}

pub trait KemCore: Clone {
    type SharedKeySize: ArraySize;

    type CiphertextSize: ArraySize;

    type DecapsulationKey: EncodedSizeUser + Debug + PartialEq;

    type EncapsulationKey: EncodedSizeUser + Clone + Debug + PartialEq;
}
