//! Grouping key packets into transferable keys (RFC 9580 §10.1).

use std::iter::Peekable;

use super::{SignedKeyDetails, SignedPublicSubKey, SignedSecretSubKey};
use crate::errors::{Error, Result};
use crate::packet::{Packet, PacketTrait, Signature, SignatureType};
use crate::types::{KeyDetails, KeyVersion, SignedUser, SignedUserAttribute, Tag};

/// The parts of one transferable key.
pub(super) type Parts<K> = (
    K,
    SignedKeyDetails,
    Vec<SignedPublicSubKey>,
    Vec<SignedSecretSubKey>,
);

/// Takes the packets while `tag` matches, unwrapped.
fn take_while<'a, I: Iterator<Item = Result<Packet>>>(
    packets: &'a mut Peekable<I>,
    mut keep: impl FnMut(Tag) -> bool + 'a,
) -> impl Iterator<Item = Result<Packet>> + 'a {
    std::iter::from_fn(move || packets.next_if(|p| p.as_ref().is_ok_and(|p| keep(p.tag()))))
}

fn signatures<I: Iterator<Item = Result<Packet>>>(
    packets: &mut Peekable<I>,
) -> Result<Vec<Signature>> {
    take_while(packets, |t| t == Tag::Signature)
        .map(|p| p.and_then(Signature::try_from))
        .collect()
}

/// The next key whose primary is tagged `key_tag`, skipping what comes
/// before it.
pub(super) fn next<I, K>(
    packets: &mut Peekable<I>,
    key_tag: Tag,
    secret_subkeys: bool,
) -> Option<Result<Parts<K>>>
where
    I: Iterator<Item = Result<Packet>>,
    K: TryFrom<Packet, Error = Error> + KeyDetails,
{
    packets.peek()?;
    for skipped in take_while(packets, |t| t != key_tag) {
        if let Err(e) = skipped {
            return Some(Err(e));
        }
    }
    parse_key(packets, secret_subkeys).transpose()
}

fn parse_key<I, K>(packets: &mut Peekable<I>, secret_subkeys: bool) -> Result<Option<Parts<K>>>
where
    I: Iterator<Item = Result<Packet>>,
    K: TryFrom<Packet, Error = Error> + KeyDetails,
{
    let Some(next) = packets.next() else {
        return Ok(None);
    };
    let primary_key = K::try_from(next?)?;
    let legacy = primary_key.version() < KeyVersion::V4;

    let mut revocation_signatures = Vec::new();
    let mut direct_signatures = Vec::new();
    for sig in signatures(packets)? {
        if sig.typ() == Some(SignatureType::KeyRevocation) {
            revocation_signatures.push(sig);
        } else if !legacy {
            direct_signatures.push(sig);
        }
    }

    let mut users = Vec::new();
    let mut user_attributes = Vec::new();
    while let Some(packet) = packets.next_if(|p| {
        p.as_ref()
            .is_ok_and(|p| matches!(p.tag(), Tag::UserId | Tag::UserAttribute))
    }) {
        match packet? {
            Packet::UserId(id) => users.push(SignedUser::new(id, signatures(packets)?)),
            Packet::UserAttribute(attr) => {
                user_attributes.push(SignedUserAttribute::new(attr, signatures(packets)?));
            }
            _ => {}
        }
    }

    let mut public_subkeys = Vec::new();
    let mut secret_subkey_list = Vec::new();
    while let Some(packet) = packets.next_if(|p| {
        p.as_ref().is_ok_and(|p| {
            p.tag() == Tag::PublicSubkey || (secret_subkeys && p.tag() == Tag::SecretSubkey)
        })
    }) {
        ensure!(!legacy, "V2/3 keys can not have subkeys");
        match packet? {
            Packet::PublicSubkey(key) => {
                public_subkeys.push(SignedPublicSubKey::new(key, signatures(packets)?));
            }
            Packet::SecretSubkey(key) => {
                secret_subkey_list.push(SignedSecretSubKey::new(key, signatures(packets)?));
            }
            _ => {}
        }
    }

    if let Some(Err(e)) = packets.next_if(Result::is_err)
        && !matches!(e, Error::Unsupported { .. })
    {
        bail!("error while parsing composed key: {e:?}");
    }

    if primary_key.version() == KeyVersion::V6 {
        let versions = public_subkeys
            .iter()
            .map(|k| k.key.version())
            .chain(secret_subkey_list.iter().map(|k| k.key.version()));
        for version in versions {
            ensure!(
                version == KeyVersion::V6,
                "Illegal subkey {version:?} in v6 key"
            );
        }
    }

    let details = SignedKeyDetails::new(
        revocation_signatures,
        direct_signatures,
        users,
        user_attributes,
    );
    Ok(Some((
        primary_key,
        details,
        public_subkeys,
        secret_subkey_list,
    )))
}
