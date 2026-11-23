//! Message numbers (RFC 4250 §4.1, RFC 8308, RFC 4254).

pub(crate) const DISCONNECT: u8 = 1;
pub(crate) const IGNORE: u8 = 2;
pub(crate) const UNIMPLEMENTED: u8 = 3;
pub(crate) const DEBUG: u8 = 4;
pub(crate) const SERVICE_REQUEST: u8 = 5;
pub(crate) const SERVICE_ACCEPT: u8 = 6;
pub(crate) const EXT_INFO: u8 = 7;
pub(crate) const KEXINIT: u8 = 20;
pub(crate) const NEWKEYS: u8 = 21;
pub(crate) const KEX_ECDH_INIT: u8 = 30;
pub(crate) const KEX_ECDH_REPLY: u8 = 31;
/// RFC 4250 §4.1.2: 30 to 49 are the key exchange method's own.
pub(crate) const KEX_METHOD_LAST: u8 = 49;

pub(crate) const USERAUTH_REQUEST: u8 = 50;
pub(crate) const USERAUTH_FAILURE: u8 = 51;
pub(crate) const USERAUTH_SUCCESS: u8 = 52;
pub(crate) const USERAUTH_BANNER: u8 = 53;
/// Numbers 60 to 79 depend on the method (RFC 4250 §4.1.2).
pub(crate) const USERAUTH_PK_OK: u8 = 60;
/// RFC 4256 §3.2.
pub(crate) const USERAUTH_INFO_REQUEST: u8 = 60;
pub(crate) const USERAUTH_INFO_RESPONSE: u8 = 61;
/// RFC 4462 §3.
pub(crate) const USERAUTH_GSSAPI_RESPONSE: u8 = 60;
pub(crate) const USERAUTH_GSSAPI_TOKEN: u8 = 61;
pub(crate) const USERAUTH_GSSAPI_EXCHANGE_COMPLETE: u8 = 63;
pub(crate) const USERAUTH_GSSAPI_ERROR: u8 = 64;
pub(crate) const USERAUTH_GSSAPI_ERRTOK: u8 = 65;
pub(crate) const USERAUTH_GSSAPI_MIC: u8 = 66;

pub(crate) const GLOBAL_REQUEST: u8 = 80;
pub(crate) const REQUEST_SUCCESS: u8 = 81;
pub(crate) const REQUEST_FAILURE: u8 = 82;
pub(crate) const CHANNEL_OPEN: u8 = 90;
pub(crate) const CHANNEL_OPEN_CONFIRMATION: u8 = 91;
pub(crate) const CHANNEL_OPEN_FAILURE: u8 = 92;
pub(crate) const CHANNEL_WINDOW_ADJUST: u8 = 93;
pub(crate) const CHANNEL_DATA: u8 = 94;
pub(crate) const CHANNEL_EXTENDED_DATA: u8 = 95;
pub(crate) const CHANNEL_EOF: u8 = 96;
pub(crate) const CHANNEL_CLOSE: u8 = 97;
pub(crate) const CHANNEL_REQUEST: u8 = 98;
pub(crate) const CHANNEL_SUCCESS: u8 = 99;
pub(crate) const CHANNEL_FAILURE: u8 = 100;

/// The connection protocol's messages (RFC 4254 §9): the numbers between
/// are unassigned.
pub(crate) const fn is_connection(number: u8) -> bool {
    matches!(
        number,
        GLOBAL_REQUEST..=REQUEST_FAILURE | CHANNEL_OPEN..=CHANNEL_FAILURE
    )
}

/// Key exchange messages: allowed while a key exchange runs (RFC 4253
/// §7.1).
pub(crate) const fn is_kex(number: u8) -> bool {
    matches!(number, KEXINIT..=KEX_METHOD_LAST)
}
