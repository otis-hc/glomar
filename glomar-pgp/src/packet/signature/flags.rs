//! The Key Flags and Features subpackets (RFC 9580 §5.2.3.29, §5.2.3.32).

use std::io::{BufRead, Write};

use bytes::Bytes;

use crate::bitfield::{bitfield, bitfield_builder};
use crate::errors::Result;
use crate::parsing::reader_from;
use crate::ser::Serialize;

bitfield! {
    /// The flags of the first two Key Flags octets, little-endian.
    pub struct KnownKeyFlags(u16) {
        /// The key may certify other keys.
        certify: bool [0, 1] => CERTIFY_OFFSET, CERTIFY_BITS, set_certify, checked_set_certify;
        /// The key may sign data.
        sign: bool [1, 1] => SIGN_OFFSET, SIGN_BITS, set_sign, checked_set_sign;
        /// The key may encrypt communications.
        encrypt_comms: bool [2, 1] => ENCRYPT_COMMS_OFFSET, ENCRYPT_COMMS_BITS, set_encrypt_comms, checked_set_encrypt_comms;
        /// The key may encrypt storage.
        encrypt_storage: bool [3, 1] => ENCRYPT_STORAGE_OFFSET, ENCRYPT_STORAGE_BITS, set_encrypt_storage, checked_set_encrypt_storage;
        /// The secret key may be shared by several people.
        shared: bool [4, 1] => SHARED_OFFSET, SHARED_BITS, set_shared, checked_set_shared;
        /// The key may authenticate.
        authentication: bool [5, 1] => AUTHENTICATION_OFFSET, AUTHENTICATION_BITS, set_authentication, checked_set_authentication;
        /// The key decrypts forwarded messages (draft-wussler-openpgp-forwarding §3).
        draft_decrypt_forwarded: bool [6, 1] => DRAFT_DECRYPT_FORWARDED_OFFSET, DRAFT_DECRYPT_FORWARDED_BITS, set_draft_decrypt_forwarded, checked_set_draft_decrypt_forwarded;
        /// The secret key is held by a group.
        group: bool [7, 1] => GROUP_OFFSET, GROUP_BITS, set_group, checked_set_group;
        /// The key is an additional decryption subkey.
        adsk: bool [10, 1] => ADSK_OFFSET, ADSK_BITS, set_adsk, checked_set_adsk;
        /// The key may timestamp.
        timestamping: bool [11, 1] => TIMESTAMPING_OFFSET, TIMESTAMPING_BITS, set_timestamping, checked_set_timestamping;
    }
}

bitfield_builder! {
    /// A by-value builder of [`KnownKeyFlags`].
    pub struct KnownKeyFlagsBuilder for KnownKeyFlags {
        set_certify, checked_set_certify => with_certify, checked_with_certify;
        set_sign, checked_set_sign => with_sign, checked_with_sign;
        set_encrypt_comms, checked_set_encrypt_comms => with_encrypt_comms, checked_with_encrypt_comms;
        set_encrypt_storage, checked_set_encrypt_storage => with_encrypt_storage, checked_with_encrypt_storage;
        set_shared, checked_set_shared => with_shared, checked_with_shared;
        set_authentication, checked_set_authentication => with_authentication, checked_with_authentication;
        set_draft_decrypt_forwarded, checked_set_draft_decrypt_forwarded => with_draft_decrypt_forwarded, checked_with_draft_decrypt_forwarded;
        set_group, checked_set_group => with_group, checked_with_group;
        set_adsk, checked_set_adsk => with_adsk, checked_with_adsk;
        set_timestamping, checked_set_timestamping => with_timestamping, checked_with_timestamping;
    }
}

/// The Key Flags subpacket: the known flags, any further octets, and the
/// length read, so it serializes back unchanged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyFlags {
    known: KnownKeyFlags,
    rest: Option<Bytes>,
    original_len: usize,
}

impl Default for KeyFlags {
    fn default() -> Self {
        Self {
            known: KnownKeyFlags::default(),
            rest: None,
            original_len: 1,
        }
    }
}

macro_rules! key_flag_accessors {
    ($($get:ident, $set:ident;)+) => {$(
        #[doc = concat!("See [`KnownKeyFlags::", stringify!($get), "`].")]
        #[must_use]
        pub const fn $get(&self) -> bool {
            self.known.$get()
        }

        #[doc = concat!("See [`KnownKeyFlags::", stringify!($set), "`].")]
        pub const fn $set(&mut self, val: bool) {
            self.known.$set(val);
        }
    )+};
}

impl KeyFlags {
    /// Reads the subpacket body.
    ///
    /// # Errors
    ///
    /// If reading fails.
    pub fn try_from_reader<B: BufRead>(reader: B) -> Result<Self> {
        Ok(Self::from_slice(&reader_from(reader)?.rest()))
    }

    pub(crate) fn from_slice(body: &[u8]) -> Self {
        let original_len = body.len();
        let lo = body.first().copied().unwrap_or(0);
        let hi = body.get(1).copied().unwrap_or(0);
        let rest = body
            .get(2..)
            .filter(|r| !r.is_empty())
            .map(Bytes::copy_from_slice);
        Self {
            known: KnownKeyFlags::from_bits(u16::from_le_bytes([lo, hi])),
            rest,
            original_len,
        }
    }

    key_flag_accessors! {
        certify, set_certify;
        sign, set_sign;
        encrypt_comms, set_encrypt_comms;
        encrypt_storage, set_encrypt_storage;
        shared, set_shared;
        authentication, set_authentication;
        group, set_group;
        adsk, set_adsk;
        timestamping, set_timestamping;
    }

    /// See [`KnownKeyFlags::draft_decrypt_forwarded`].
    #[must_use]
    pub const fn draft_decrypt_forwarded(&self) -> bool {
        self.known.draft_decrypt_forwarded()
    }

    /// See [`KnownKeyFlags::set_draft_decrypt_forwarded`].
    #[cfg(feature = "draft-wussler-openpgp-forwarding")]
    #[cfg_attr(docsrs, doc(cfg(feature = "draft-wussler-openpgp-forwarding")))]
    pub const fn set_draft_decrypt_forwarded(&mut self, val: bool) {
        self.known.set_draft_decrypt_forwarded(val);
    }
}

impl Serialize for KeyFlags {
    fn to_writer<W: Write>(&self, w: &mut W) -> Result<()> {
        if self.original_len == 0 {
            return Ok(());
        }
        let [lo, hi] = self.known.into_bits().to_le_bytes();
        w.write_all(&[lo])?;
        if self.original_len > 1 || hi != 0 {
            w.write_all(&[hi])?;
        }
        if let Some(rest) = &self.rest {
            w.write_all(rest)?;
        }
        Ok(())
    }

    fn write_len(&self) -> usize {
        if self.original_len == 0 {
            return 0;
        }
        let [_, hi] = self.known.into_bits().to_le_bytes();
        let known: usize = if self.original_len > 1 || hi != 0 {
            2
        } else {
            1
        };
        known.saturating_add(self.rest.as_ref().map_or(0, Bytes::len))
    }
}

bitfield! {
    /// The flags of the first Features octet.
    pub struct KnownFeatures(u8) {
        /// Version 1 SEIPD (RFC 9580 §5.13.1).
        seipd_v1: bool [0, 1] => SEIPD_V1_OFFSET, SEIPD_V1_BITS, set_seipd_v1, checked_set_seipd_v1;
        /// LibrePGP's OCB Encrypted Data packet (reserved in RFC 9580).
        librepgp_ocb: bool [1, 1] => LIBREPGP_OCB_OFFSET, LIBREPGP_OCB_BITS, set_librepgp_ocb, checked_set_librepgp_ocb;
        /// LibrePGP's version 5 public keys (reserved in RFC 9580).
        librepgp_v5: bool [2, 1] => LIBREPGP_V5_OFFSET, LIBREPGP_V5_BITS, set_librepgp_v5, checked_set_librepgp_v5;
        /// Version 2 SEIPD (RFC 9580 §5.13.2).
        seipd_v2: bool [3, 1] => SEIPD_V2_OFFSET, SEIPD_V2_BITS, set_seipd_v2, checked_set_seipd_v2;
    }
}

bitfield_builder! {
    /// A by-value builder of [`KnownFeatures`].
    pub struct KnownFeaturesBuilder for KnownFeatures {
        set_seipd_v1, checked_set_seipd_v1 => with_seipd_v1, checked_with_seipd_v1;
        set_seipd_v2, checked_set_seipd_v2 => with_seipd_v2, checked_with_seipd_v2;
    }
}

/// The Features subpacket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Features {
    first: Option<KnownFeatures>,
    rest: Vec<u8>,
}

impl Default for Features {
    fn default() -> Self {
        Self {
            first: Some(KnownFeatures::default()),
            rest: Vec::new(),
        }
    }
}

impl From<&[u8]> for Features {
    fn from(value: &[u8]) -> Self {
        match value.split_first() {
            None => Self {
                first: None,
                rest: Vec::new(),
            },
            Some((&first, rest)) => Self {
                first: Some(KnownFeatures::from_bits(first)),
                rest: rest.to_vec(),
            },
        }
    }
}

impl From<&Features> for Vec<u8> {
    fn from(value: &Features) -> Self {
        value.first.map_or_else(Self::new, |first| {
            let mut out = vec![first.into_bits()];
            out.extend_from_slice(&value.rest);
            out
        })
    }
}

impl From<KnownFeatures> for Features {
    fn from(value: KnownFeatures) -> Self {
        Self {
            first: Some(value),
            rest: Vec::new(),
        }
    }
}

impl Features {
    /// No features.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether SEIPDv1 is supported.
    #[must_use]
    pub fn seipd_v1(&self) -> bool {
        self.first.is_some_and(|k| k.seipd_v1())
    }

    /// Sets SEIPDv1 support.
    pub fn set_seipd_v1(&mut self, val: bool) {
        self.first
            .get_or_insert_with(KnownFeatures::default)
            .set_seipd_v1(val);
    }

    /// Whether LibrePGP's OCB Encrypted Data packet is supported. Not in
    /// rPGP.
    #[must_use]
    pub fn librepgp_ocb(&self) -> bool {
        self.first.is_some_and(|k| k.librepgp_ocb())
    }

    /// Sets support for LibrePGP's OCB packet and v5 keys, which GnuPG
    /// announces together. Not in rPGP.
    pub fn set_librepgp(&mut self, val: bool) {
        let first = self.first.get_or_insert_with(KnownFeatures::default);
        first.set_librepgp_ocb(val);
        first.set_librepgp_v5(val);
    }

    /// Whether SEIPDv2 is supported.
    #[must_use]
    pub fn seipd_v2(&self) -> bool {
        self.first.is_some_and(|k| k.seipd_v2())
    }

    /// Sets SEIPDv2 support.
    pub fn set_seipd_v2(&mut self, val: bool) {
        self.first
            .get_or_insert_with(KnownFeatures::default)
            .set_seipd_v2(val);
    }
}

impl Serialize for Features {
    fn to_writer<W: Write>(&self, w: &mut W) -> Result<()> {
        Ok(w.write_all(&Vec::from(self))?)
    }

    fn write_len(&self) -> usize {
        self.first.map_or(0, |_| self.rest.len().saturating_add(1))
    }
}
