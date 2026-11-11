//! Times glomar's RSA decryption of each ciphertext that marvin-toolkit's
//! `step2.py` wrote, for its `extract.py` and `analysis.py`
//! (`scripts/marvin.sh` runs all three).
//!
//! `marvin-time MODE KEY CIPHERS TIMES` decrypts the modulus-sized
//! ciphertexts in CIPHERS, in order, with the PKCS#8 DER key in KEY, and
//! writes each one's time in nanoseconds to TIMES as a little-endian `u64`.
//! MODE is `pkcs1` (implicit rejection), `session` (a 48-byte TLS
//! premaster secret), `oaep-sha1` or `oaep-sha256`.

use core::hint::black_box;
use std::process::ExitCode;
use std::time::Instant;

use glomar::rand::{SecureRandom, SystemRandom};
use glomar::rsa::{
    OAEP_SHA1_MGF1SHA1, OAEP_SHA256_MGF1SHA256, OaepPrivateDecryptingKey,
    Pkcs1PrivateDecryptingKey, PrivateDecryptingKey,
};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [mode, key, ciphers, times] = args.as_slice() else {
        return ExitCode::FAILURE;
    };
    let (Ok(key), Ok(ciphers)) = (std::fs::read(key), std::fs::read(ciphers)) else {
        return ExitCode::FAILURE;
    };
    let Ok(key) = PrivateDecryptingKey::from_pkcs8(&key) else {
        return ExitCode::FAILURE;
    };
    let k = key.key_size_bytes();
    let Ok(pkcs1) = Pkcs1PrivateDecryptingKey::new(key.clone()) else {
        return ExitCode::FAILURE;
    };
    let Ok(oaep) = OaepPrivateDecryptingKey::new(key) else {
        return ExitCode::FAILURE;
    };
    let rng = SystemRandom::new();
    let mut out = vec![0; k];
    let mut session = [0; 48];
    let mut result =
        Vec::with_capacity(ciphers.len().checked_div(k).unwrap_or(0).saturating_mul(8));
    for ciphertext in ciphers.chunks_exact(k) {
        // The caller's random premaster secret, outside the timed call.
        if rng.fill(&mut session).is_err() {
            return ExitCode::FAILURE;
        }
        let start = Instant::now();
        let ok = match mode.as_str() {
            "pkcs1" => pkcs1.decrypt(ciphertext, &mut out).is_ok(),
            "session" => pkcs1.decrypt_session_key(ciphertext, &mut session).is_ok(),
            "oaep-sha1" => oaep
                .decrypt(&OAEP_SHA1_MGF1SHA1, ciphertext, &mut out, None)
                .is_ok(),
            "oaep-sha256" => oaep
                .decrypt(&OAEP_SHA256_MGF1SHA256, ciphertext, &mut out, None)
                .is_ok(),
            _ => return ExitCode::FAILURE,
        };
        let elapsed = start.elapsed();
        black_box((ok, &out, &session));
        let nanos = u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX);
        result.extend_from_slice(&nanos.to_le_bytes());
    }
    match std::fs::write(times, result) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}
