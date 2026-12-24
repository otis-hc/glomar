//! User IDs and attributes with their certifications.

use std::io::Write;

use crate::errors::Result;
use crate::packet::{PacketTrait, Signature, SignatureType, UserAttribute, UserId};
use crate::ser::Serialize;
use crate::types::{KeyDetails, Tag, Timestamp, VerifyingKey};

macro_rules! signed_component {
    ($(#[$meta:meta])* $name:ident, $field:ident: $ty:ident, $tag:ident) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct $name {
            #[doc = concat!("The [`", stringify!($ty), "`].")]
            pub $field: $ty,
            /// Its certifications.
            pub signatures: Vec<Signature>,
        }

        impl $name {
            /// The component with `signatures`, keeping only certifications.
            #[must_use]
            pub fn new($field: $ty, signatures: Vec<Signature>) -> Self {
                let signatures = signatures.into_iter().filter(Signature::is_certification).collect();
                Self { $field, signatures }
            }

            pub(crate) fn current_certification(
                &self,
                at: Timestamp,
                verify: impl Fn(&Signature) -> bool,
            ) -> Option<&Signature> {
                let revoked = |s: &Signature| s.typ() == Some(SignatureType::CertRevocation);
                self.signatures.iter()
                    .filter(|s| s.is_certification() && s.current_at(at) && verify(s))
                    .max_by_key(|s| (s.created(), revoked(s)))
                    .filter(|s| !revoked(s))
            }

            /// Verifies every signature as a self-certification by `key`.
            ///
            /// # Errors
            ///
            /// If there is none, or any fails.
            pub fn verify_bindings<V: VerifyingKey + Serialize>(&self, key: &V) -> Result<()> {
                ensure!(!self.signatures.is_empty(), "no signatures found");
                self.signatures.iter().try_for_each(|sig| sig.verify_certification(key, Tag::$tag, &self.$field))
            }

            /// Verifies every signature as a certification by `signer` on
            /// `subject`.
            ///
            /// # Errors
            ///
            /// If there is none, or any fails.
            pub fn verify_third_party<K, V>(&self, subject: &K, signer: &V) -> Result<()>
            where
                K: KeyDetails + Serialize,
                V: VerifyingKey + Serialize,
            {
                ensure!(!self.signatures.is_empty(), "no signatures found");
                self.signatures
                    .iter()
                    .try_for_each(|sig| sig.verify_third_party_certification(subject, signer, Tag::$tag, &self.$field))
            }
        }

        impl Serialize for $name {
            fn to_writer<W: Write>(&self, w: &mut W) -> Result<()> {
                self.$field.to_writer_with_header(w)?;
                self.signatures.iter().try_for_each(|sig| sig.to_writer_with_header(w))
            }

            fn write_len(&self) -> usize {
                self.signatures
                    .iter()
                    .fold(self.$field.write_len_with_header(), |sum, sig| sum.saturating_add(sig.write_len_with_header()))
            }
        }
    };
}

signed_component! {
    /// A User ID with its certifications.
    SignedUser, id: UserId, UserId
}

signed_component! {
    /// A User Attribute with its certifications.
    SignedUserAttribute, attr: UserAttribute, UserAttribute
}

impl SignedUser {
    /// Whether the current certification marks it primary.
    /// Assumes the self-certifications have already been verified.
    #[must_use]
    pub fn is_primary(&self) -> bool {
        self.current_certification(Timestamp::now(), |_| true)
            .is_some_and(Signature::is_primary)
    }
}
