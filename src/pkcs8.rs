#![cfg(feature = "pkcs8")]

pub use ::pkcs8::{DecodePrivateKey, DecodePublicKey, spki::AssociatedAlgorithmIdentifier};
pub use const_oid::AssociatedOid;

#[cfg(feature = "alloc")]
pub use ::pkcs8::{EncodePrivateKey, EncodePublicKey};

use crate::{
    LoreLevel1Params, LoreLevel2Params, LoreLevel3Params,
    kem::{DecapsulationKey, EncapsulationKey},
    params::{ParameterSet, LoreParams, SYMBYTES},
};
use ::pkcs8::{
    der::{
        AnyRef, Reader, SliceReader,
        asn1::{ContextSpecific, OctetStringRef},
    },
    spki,
};

#[cfg(feature = "alloc")]
use ::pkcs8::der::{Encode, TagMode, asn1::BitStringRef};

const SEED_TAG_NUMBER: u8 = 0;

type SeedString<'a> = ContextSpecific<OctetStringRef<'a>>;

impl AssociatedOid for LoreLevel1Params {
    const OID: ::pkcs8::ObjectIdentifier = ::pkcs8::ObjectIdentifier::new_unwrap("1.3.6.1.4.1.54392.5.1867.1.1");
}

impl AssociatedOid for LoreLevel2Params {
    const OID: ::pkcs8::ObjectIdentifier = ::pkcs8::ObjectIdentifier::new_unwrap("1.3.6.1.4.1.54392.5.1867.1.2");
}

impl AssociatedOid for LoreLevel3Params {
    const OID: ::pkcs8::ObjectIdentifier = ::pkcs8::ObjectIdentifier::new_unwrap("1.3.6.1.4.1.54392.5.1867.1.3");
}

impl AssociatedAlgorithmIdentifier for LoreLevel1Params {
    type Params = ::pkcs8::der::AnyRef<'static>;

    const ALGORITHM_IDENTIFIER: spki::AlgorithmIdentifier<Self::Params> =
        spki::AlgorithmIdentifier {
            oid: Self::OID,
            parameters: None,
        };
}

impl AssociatedAlgorithmIdentifier for LoreLevel2Params {
    type Params = ::pkcs8::der::AnyRef<'static>;

    const ALGORITHM_IDENTIFIER: spki::AlgorithmIdentifier<Self::Params> =
        spki::AlgorithmIdentifier {
            oid: Self::OID,
            parameters: None,
        };
}

impl AssociatedAlgorithmIdentifier for LoreLevel3Params {
    type Params = ::pkcs8::der::AnyRef<'static>;

    const ALGORITHM_IDENTIFIER: spki::AlgorithmIdentifier<Self::Params> =
        spki::AlgorithmIdentifier {
            oid: Self::OID,
            parameters: None,
        };
}

impl<P> AssociatedAlgorithmIdentifier for EncapsulationKey<P>
where
    P: ParameterSet + AssociatedAlgorithmIdentifier<Params = AnyRef<'static>>,
{
    type Params = P::Params;

    const ALGORITHM_IDENTIFIER: spki::AlgorithmIdentifier<Self::Params> = P::ALGORITHM_IDENTIFIER;
}

#[cfg(feature = "alloc")]
impl<P> pkcs8::EncodePublicKey for EncapsulationKey<P>
where
    P: ParameterSet + AssociatedAlgorithmIdentifier<Params = AnyRef<'static>>,
{
    fn to_public_key_der(&self) -> spki::Result<pkcs8::Document> {
        let public_key = self.to_bytes();
        let subject_public_key = BitStringRef::new(0, &public_key)?;

        ::pkcs8::SubjectPublicKeyInfo {
            algorithm: P::ALGORITHM_IDENTIFIER,
            subject_public_key,
        }
        .try_into()
    }
}

impl<P> TryFrom<::pkcs8::SubjectPublicKeyInfoRef<'_>> for EncapsulationKey<P>
where
    P: ParameterSet + AssociatedAlgorithmIdentifier<Params = AnyRef<'static>>,
{
    type Error = spki::Error;

    fn try_from(spki: ::pkcs8::SubjectPublicKeyInfoRef<'_>) -> Result<Self, Self::Error> {
        if spki.algorithm.oid != P::ALGORITHM_IDENTIFIER.oid {
            return Err(spki::Error::OidUnknown {
                oid: P::ALGORITHM_IDENTIFIER.oid,
            });
        }

        let bitstring_of_encapsulation_key = spki.subject_public_key;
        match bitstring_of_encapsulation_key.as_bytes() {
            Some(bytes) if bytes.len() == P::PUBLICKEYBYTES => {
                Ok(Self::from_bytes(bytes))
            }
            _ => Err(spki::Error::KeyMalformed),
        }
    }
}

impl<P> AssociatedAlgorithmIdentifier for DecapsulationKey<P>
where
    P: ParameterSet + AssociatedAlgorithmIdentifier<Params = AnyRef<'static>>,
{
    type Params = P::Params;

    const ALGORITHM_IDENTIFIER: spki::AlgorithmIdentifier<Self::Params> = P::ALGORITHM_IDENTIFIER;
}

#[cfg(feature = "alloc")]
impl<P> pkcs8::EncodePrivateKey for DecapsulationKey<P>
where
    P: ParameterSet + AssociatedAlgorithmIdentifier<Params = AnyRef<'static>>,
{
    fn to_pkcs8_der(&self) -> ::pkcs8::Result<pkcs8::SecretDocument> {
        let seed = self.to_seed().ok_or(pkcs8::Error::KeyMalformed)?;

        let seed_der = SeedString {
            tag_mode: TagMode::Implicit,
            tag_number: ::pkcs8::der::TagNumber::new(SEED_TAG_NUMBER),
            value: OctetStringRef::new(&seed)?,
        }
        .to_der()?;

        let private_key = OctetStringRef::new(&seed_der)?;
        let private_key_info = pkcs8::PrivateKeyInfo {
            algorithm: P::ALGORITHM_IDENTIFIER,
            private_key: private_key.as_bytes(),
            public_key: None,
        };
        pkcs8::SecretDocument::encode_msg(&private_key_info).map_err(pkcs8::Error::Asn1)
    }
}

impl<P> TryFrom<::pkcs8::PrivateKeyInfo<'_>> for DecapsulationKey<P>
where
    P: ParameterSet + AssociatedAlgorithmIdentifier<Params = AnyRef<'static>>,
{
    type Error = ::pkcs8::Error;

    fn try_from(private_key_info: ::pkcs8::PrivateKeyInfo<'_>) -> Result<Self, Self::Error> {
        private_key_info
            .algorithm
            .assert_algorithm_oid(P::ALGORITHM_IDENTIFIER.oid)?;

        let mut reader = SliceReader::new(private_key_info.private_key)?;
        let seed_string = SeedString::decode_implicit(
            &mut reader,
            ::pkcs8::der::TagNumber::new(SEED_TAG_NUMBER)
        )?
            .ok_or(pkcs8::Error::KeyMalformed)?;
        let seed: [u8; 2 * SYMBYTES] = seed_string
            .value
            .as_bytes()
            .try_into()
            .map_err(|_| pkcs8::Error::KeyMalformed)?;
        let _ = reader.finish(())?;

        Ok(Self::from_seed(&seed))
    }
}
