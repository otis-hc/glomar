use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock, RwLockReadGuard};
use std::thread::Thread;
use std::time::Duration;

use rustls::Error;
use rustls::crypto::GetRandomFailed;
use rustls::pki_types::UnixTime;
use rustls::server::ProducesTickets;
use tachyon_crypto::{aead, cpu, rand};
use zeroize::Zeroizing;

/// 3.5 days: a key lives two periods, within RFC 9325 §3.4's weekly key
/// change and RFC 8446 §4.6.1's 7-day ticket lifetime.
const MAX_ROTATION_SECS: u64 = 302_400;

/// The AEAD that seals session tickets. Every choice has a 16-byte tag:
/// tickets come from the network, so tags are never shortened.
///
/// Nonces are random. With the 12-byte nonces of every choice but
/// [`Self::XChaCha20Poly1305`], a key seals at most `2^32` tickets
/// (SP 800-38D §8.3); past that, no ticket is issued until the key rotates.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum TicketAead {
    /// [`Self::Aes256GcmSiv`] where AES and its authenticator run on
    /// dedicated instructions ([`cpu::has_aes_gcm_hardware`]), else
    /// [`Self::XChaCha20Poly1305`].
    #[default]
    Auto,
    /// AES-128-GCM (SP 800-38D).
    Aes128Gcm,
    /// AES-192-GCM (SP 800-38D).
    Aes192Gcm,
    /// AES-256-GCM (SP 800-38D).
    Aes256Gcm,
    /// AES-128-GCM-SIV (RFC 8452): a repeated nonce reveals only whether
    /// two tickets are equal.
    Aes128GcmSiv,
    /// AES-256-GCM-SIV (RFC 8452): a repeated nonce reveals only whether
    /// two tickets are equal.
    Aes256GcmSiv,
    /// AES-128-CCM (SP 800-38C).
    Aes128Ccm,
    /// AES-192-CCM (SP 800-38C).
    Aes192Ccm,
    /// AES-256-CCM (SP 800-38C).
    Aes256Ccm,
    /// AES-128-OCB (RFC 7253).
    Aes128Ocb,
    /// AES-192-OCB (RFC 7253).
    Aes192Ocb,
    /// AES-256-OCB (RFC 7253).
    Aes256Ocb,
    /// AES-SIV with CMAC (RFC 5297), two AES-128 keys: like
    /// [`Self::Aes256GcmSiv`], a repeated nonce reveals only equality.
    AesSivCmac256,
    /// AES-SIV with CMAC (RFC 5297), two AES-192 keys: like
    /// [`Self::Aes256GcmSiv`], a repeated nonce reveals only equality.
    AesSivCmac384,
    /// AES-SIV with CMAC (RFC 5297), two AES-256 keys: like
    /// [`Self::Aes256GcmSiv`], a repeated nonce reveals only equality.
    AesSivCmac512,
    /// ChaCha20-Poly1305 (RFC 8439).
    ChaCha20Poly1305,
    /// XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha-03): 24-byte nonces,
    /// safe to pick at random without a limit.
    XChaCha20Poly1305,
}

impl TicketAead {
    fn resolve(self) -> Self {
        match self {
            Self::Auto if cpu::has_aes_gcm_hardware() => Self::Aes256GcmSiv,
            Self::Auto => Self::XChaCha20Poly1305,
            chosen => chosen,
        }
    }

    const fn algorithm(self) -> &'static aead::Algorithm {
        match self {
            Self::Aes128Gcm => &aead::AES_128_GCM,
            Self::Aes192Gcm => &aead::AES_192_GCM,
            Self::Aes256Gcm => &aead::AES_256_GCM,
            Self::Aes128GcmSiv => &aead::AES_128_GCM_SIV,
            Self::Auto | Self::Aes256GcmSiv => &aead::AES_256_GCM_SIV,
            Self::Aes128Ccm => &aead::AES_128_CCM,
            Self::Aes192Ccm => &aead::AES_192_CCM,
            Self::Aes256Ccm => &aead::AES_256_CCM,
            Self::Aes128Ocb => &aead::AES_128_OCB,
            Self::Aes192Ocb => &aead::AES_192_OCB,
            Self::Aes256Ocb => &aead::AES_256_OCB,
            Self::AesSivCmac256 => &aead::AES_SIV_CMAC_256,
            Self::AesSivCmac384 => &aead::AES_SIV_CMAC_384,
            Self::AesSivCmac512 => &aead::AES_SIV_CMAC_512,
            Self::ChaCha20Poly1305 => &aead::CHACHA20_POLY1305,
            Self::XChaCha20Poly1305 => &aead::XCHACHA20_POLY1305,
        }
    }
}

/// Session ticket encryption for a [`rustls::ServerConfig`]: tickets are
/// sealed under a random key that is replaced every rotation period
/// (6 hours by default), and accepted for one to two periods.
///
/// A background thread replaces and erases keys on schedule, even on an
/// idle server: RFC 9325 §3.4 requires old keys to be destroyed when their
/// validity ends. It stops when the ticketer is dropped.
///
/// # Example
///
/// ```
/// # use std::sync::Arc;
/// # let certs = Arc::new(rustls::server::ResolvesServerCertUsingSni::new());
/// let provider = Arc::new(tachyon_rustls::default_provider());
/// let mut config = rustls::ServerConfig::builder_with_provider(provider)
///     .with_safe_default_protocol_versions()?
///     .with_no_client_auth()
///     .with_cert_resolver(certs);
/// config.ticketer = Arc::new(tachyon_rustls::Ticketer::new()?);
/// # Ok::<(), rustls::Error>(())
/// ```
pub struct Ticketer {
    rotator: Arc<Rotator>,
    // Dropped after `rotator`, so the woken eraser finds it gone.
    eraser: Option<Eraser>,
}

struct Eraser(Thread);

impl Drop for Eraser {
    fn drop(&mut self) {
        self.0.unpark();
    }
}

impl Ticketer {
    /// A ticketer with the defaults of [`TicketerBuilder`].
    ///
    /// # Errors
    ///
    /// If the system RNG fails, or the eraser thread cannot start.
    pub fn new() -> Result<Self, Error> {
        Self::builder().build()
    }

    /// A builder to choose the AEAD and the rotation period.
    ///
    /// # Example
    ///
    /// ```
    /// use std::time::Duration;
    /// use tachyon_rustls::{TicketAead, Ticketer};
    ///
    /// let ticketer = Ticketer::builder()
    ///     .aead(TicketAead::XChaCha20Poly1305)
    ///     .rotation(Duration::from_secs(2 * 60 * 60))
    ///     .build()?;
    /// assert_eq!(ticketer.aead(), TicketAead::XChaCha20Poly1305);
    /// # Ok::<(), rustls::Error>(())
    /// ```
    #[must_use]
    pub const fn builder() -> TicketerBuilder {
        TicketerBuilder {
            aead: TicketAead::Auto,
            rotation: Duration::from_secs(6 * 60 * 60),
            scheduled_erasure: true,
        }
    }

    /// The AEAD in use: never [`TicketAead::Auto`], which is resolved when
    /// the ticketer is built.
    #[must_use]
    pub fn aead(&self) -> TicketAead {
        self.rotator.aead
    }
}

impl ProducesTickets for Ticketer {
    fn enabled(&self) -> bool {
        true
    }

    /// One period: the shortest time a ticket is accepted for.
    fn lifetime(&self) -> u32 {
        self.rotator.rotation_secs
    }

    fn encrypt(&self, plain: &[u8]) -> Option<Vec<u8>> {
        self.rotator
            .keys_at(UnixTime::now().as_secs())?
            .current
            .encrypt(plain)
    }

    fn decrypt(&self, cipher: &[u8]) -> Option<Vec<u8>> {
        self.rotator.decrypt_at(UnixTime::now().as_secs(), cipher)
    }
}

impl std::fmt::Debug for Ticketer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ticketer")
            .field("aead", &self.rotator.aead)
            .field("rotation_secs", &self.rotator.rotation_secs)
            .field("scheduled_erasure", &self.eraser.is_some())
            .finish_non_exhaustive()
    }
}

/// Configures a [`Ticketer`]; made by [`Ticketer::builder`].
///
/// Defaults: [`TicketAead::Auto`], rotation every 6 hours, scheduled
/// erasure on.
#[derive(Clone, Copy, Debug)]
pub struct TicketerBuilder {
    aead: TicketAead,
    rotation: Duration,
    scheduled_erasure: bool,
}

impl TicketerBuilder {
    /// The AEAD that seals tickets.
    #[must_use]
    pub const fn aead(mut self, aead: TicketAead) -> Self {
        self.aead = aead;
        self
    }

    /// How long a key seals new tickets; it decrypts for twice as long.
    /// Clients are told one period, the least a ticket is accepted for.
    /// Whole seconds, from 1 second to 3.5 days. Shorter periods limit what
    /// a leaked key exposes, at the cost of more full handshakes.
    #[must_use]
    pub const fn rotation(mut self, rotation: Duration) -> Self {
        self.rotation = rotation;
        self
    }

    /// Whether a background thread replaces and erases keys on schedule.
    /// Without it, keys rotate only when a ticket is sealed or opened, so
    /// an idle server keeps expired keys in memory.
    #[must_use]
    pub const fn scheduled_erasure(mut self, enabled: bool) -> Self {
        self.scheduled_erasure = enabled;
        self
    }

    /// The ticketer, with a fresh random key.
    ///
    /// # Errors
    ///
    /// If the rotation period is out of range, the system RNG fails, or the
    /// eraser thread cannot start.
    pub fn build(self) -> Result<Ticketer, Error> {
        let rotation_secs = Some(self.rotation.as_secs())
            .filter(|secs| (1..=MAX_ROTATION_SECS).contains(secs))
            .and_then(|secs| u32::try_from(secs).ok())
            .ok_or_else(|| Error::General("ticket rotation must be 1 s to 3.5 days".into()))?;
        let aead = self.aead.resolve();
        let current = TicketKey::new(aead)?;
        let rotator = Arc::new(Rotator {
            aead,
            rotation_secs,
            keys: RwLock::new(Keys {
                current,
                previous: None,
                next_rotation: UnixTime::now()
                    .as_secs()
                    .saturating_add(rotation_secs.into()),
            }),
        });
        let eraser = if self.scheduled_erasure {
            Some(Rotator::spawn_eraser(&rotator)?)
        } else {
            None
        };
        Ok(Ticketer { rotator, eraser })
    }
}

struct Rotator {
    aead: TicketAead,
    rotation_secs: u32,
    keys: RwLock<Keys>,
}

struct Keys {
    current: TicketKey,
    /// The key before `current`, and when its tickets stop opening.
    previous: Option<(TicketKey, u64)>,
    next_rotation: u64,
}

impl Rotator {
    /// Replaces the current key once its period is over, keeping the old
    /// one for decryption, and returns the keys for reading.
    fn keys_at(&self, now: u64) -> Option<RwLockReadGuard<'_, Keys>> {
        {
            let keys = self.keys.read().ok()?;
            if now <= keys.next_rotation {
                return Some(keys);
            }
        }
        let next = TicketKey::new(self.aead).ok()?;
        {
            let mut keys = self.keys.write().ok()?;
            // Another thread may have rotated first.
            if now > keys.next_rotation {
                let expires = keys.next_rotation.saturating_add(self.rotation_secs.into());
                let retired = std::mem::replace(&mut keys.current, next);
                // A late rotation (idle server, suspended host) must not
                // revive a key whose tickets have expired.
                keys.previous = (now <= expires).then_some((retired, expires));
                keys.next_rotation = now.saturating_add(self.rotation_secs.into());
            }
        }
        self.keys.read().ok()
    }

    fn decrypt_at(&self, now: u64, cipher: &[u8]) -> Option<Vec<u8>> {
        let keys = self.keys_at(now)?;
        keys.current.decrypt(cipher).or_else(|| {
            let (key, _) = keys
                .previous
                .as_ref()
                .filter(|&&(_, expires)| now <= expires)?;
            key.decrypt(cipher)
        })
    }

    /// Rotates on schedule until the ticketer is dropped, which unparks it.
    /// Holds the rotator only while rotating, so dropping erases the keys.
    fn spawn_eraser(rotator: &Arc<Self>) -> Result<Eraser, Error> {
        /// After a failed rotation (RNG failure or a poisoned lock).
        const RETRY: Duration = Duration::from_secs(60);

        let rotator = Arc::downgrade(rotator);
        let erase = move || {
            while let Some(rotator) = rotator.upgrade() {
                let now = UnixTime::now().as_secs();
                let wait = rotator.keys_at(now).map_or(RETRY, |keys| {
                    Duration::from_secs(keys.next_rotation.saturating_sub(now).saturating_add(1))
                });
                drop(rotator);
                std::thread::park_timeout(wait);
            }
        };
        std::thread::Builder::new()
            .name("tachyon-ticket-eraser".into())
            .spawn(erase)
            .map(|handle| Eraser(handle.thread().clone()))
            .map_err(|err| Error::General(format!("ticket eraser thread: {err}")))
    }
}

const KEY_NAME_LEN: usize = 16;

/// A ticket is `key_name || nonce || ciphertext || tag`, with `key_name` as
/// the AAD. Nonces are random: a counter would link a client's tickets.
struct TicketKey {
    key: aead::RandomizedNonceKey,
    key_name: [u8; KEY_NAME_LEN],
    /// Rejecting longer tickets unread makes partitioning oracle attacks
    /// (eprint 2020/1491) costlier.
    max_ticket_len: AtomicUsize,
}

impl TicketKey {
    fn new(aead: TicketAead) -> Result<Self, GetRandomFailed> {
        let algorithm = aead.algorithm();
        let mut key = Zeroizing::new([0; 64]);
        let key = key.get_mut(..algorithm.key_len()).ok_or(GetRandomFailed)?;
        let mut key_name = [0; KEY_NAME_LEN];
        rand::fill(key).map_err(|_| GetRandomFailed)?;
        rand::fill(&mut key_name).map_err(|_| GetRandomFailed)?;
        let key = aead::RandomizedNonceKey::new(algorithm, key).map_err(|_| GetRandomFailed)?;
        Ok(Self {
            key,
            key_name,
            max_ticket_len: AtomicUsize::new(0),
        })
    }

    const fn header_len(&self) -> usize {
        KEY_NAME_LEN.saturating_add(self.key.algorithm().nonce_len())
    }

    fn encrypt(&self, message: &[u8]) -> Option<Vec<u8>> {
        let header_len = self.header_len();
        let mut ticket = Vec::with_capacity(
            header_len
                .saturating_add(message.len())
                .saturating_add(self.key.algorithm().tag_len()),
        );
        ticket.extend_from_slice(&self.key_name);
        ticket.resize(header_len, 0);
        ticket.extend_from_slice(message);
        let (nonce, tag) = self
            .key
            .seal_in_place_separate_tag(
                aead::Aad::from(self.key_name),
                ticket.get_mut(header_len..)?,
            )
            .ok()?;
        ticket
            .get_mut(KEY_NAME_LEN..header_len)?
            .copy_from_slice(nonce.as_ref());
        ticket.extend_from_slice(tag.as_ref());

        self.max_ticket_len
            .fetch_max(ticket.len(), Ordering::SeqCst);
        Some(ticket)
    }

    fn decrypt(&self, ticket: &[u8]) -> Option<Vec<u8>> {
        if ticket.len() > self.max_ticket_len.load(Ordering::SeqCst) {
            return None;
        }
        let (key_name, rest) = ticket.split_at_checked(KEY_NAME_LEN)?;
        let (nonce, sealed) = rest.split_at_checked(self.key.algorithm().nonce_len())?;
        if key_name != self.key_name {
            return None;
        }
        let mut plain = sealed.to_vec();
        let plain_len = self
            .key
            .open_in_place(
                aead::Nonce::try_assume_unique_for_key(nonce).ok()?,
                aead::Aad::from(self.key_name),
                &mut plain,
            )
            .ok()?
            .len();
        plain.truncate(plain_len);
        Some(plain)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use rustls::server::ProducesTickets as _;

    use super::{MAX_ROTATION_SECS, TicketAead, TicketKey, Ticketer};

    type Result = std::result::Result<(), Box<dyn std::error::Error>>;

    fn random_message() -> Vec<u8> {
        (0..rand::random_range(1..512))
            .map(|_| rand::random())
            .collect()
    }

    #[test]
    fn rejects_any_changed_byte() -> Result {
        for aead in [
            TicketAead::Aes128Gcm,
            TicketAead::Aes192Gcm,
            TicketAead::Aes256Gcm,
            TicketAead::Aes128GcmSiv,
            TicketAead::Aes256GcmSiv,
            TicketAead::Aes128Ccm,
            TicketAead::Aes192Ccm,
            TicketAead::Aes256Ccm,
            TicketAead::Aes128Ocb,
            TicketAead::Aes192Ocb,
            TicketAead::Aes256Ocb,
            TicketAead::AesSivCmac256,
            TicketAead::AesSivCmac384,
            TicketAead::AesSivCmac512,
            TicketAead::ChaCha20Poly1305,
            TicketAead::XChaCha20Poly1305,
        ] {
            let key = TicketKey::new(aead).map_err(|_| "RNG failed")?;
            let message = random_message();
            let mut ticket = key.encrypt(&message).ok_or("encrypt failed")?;
            assert_eq!(key.decrypt(&ticket), Some(message), "{aead:?}");

            let byte = rand::random_range(0..ticket.len());
            *ticket.get_mut(byte).ok_or("out of range")? ^= 1 << rand::random_range(0..8);
            assert_eq!(key.decrypt(&ticket), None, "{aead:?}");
        }
        Ok(())
    }

    /// A ticket opens for one period after its key's, however late keys
    /// rotate: offsets are seconds past the end of the key's period.
    #[test]
    fn tickets_expire_after_two_rotations() -> Result {
        let rotation = rand::random_range(1..=MAX_ROTATION_SECS);
        let late = rand::random_range(1..=rotation);
        for opens_at in [
            // Rotated late, then held past the ticket's expiry.
            &[(late, true), (rotation + 1, false)][..],
            // Idle for a whole period: the rotation retires an expired key.
            &[(rotation + late, false)],
        ] {
            let ticketer = Ticketer::builder()
                .rotation(Duration::from_secs(rotation))
                .scheduled_erasure(false)
                .build()?;
            assert_eq!(u64::from(ticketer.lifetime()), rotation);

            let message = random_message();
            let ticket = ticketer.encrypt(&message).ok_or("encrypt failed")?;
            let rotator = &ticketer.rotator;
            let end = rotator.keys.read().map_err(|_| "poisoned")?.next_rotation;
            for &(after, opens) in opens_at {
                let opened = rotator.decrypt_at(end + after, &ticket);
                assert_eq!(opened.as_ref() == Some(&message), opens, "{after} s late");
            }
        }
        Ok(())
    }

    /// Keys rotate with no tickets sealed or opened, and the eraser lets go
    /// of them once the ticketer is dropped.
    #[test]
    fn eraser_rotates_idle_keys() -> Result {
        let ticketer = Ticketer::builder()
            .rotation(Duration::from_secs(1))
            .build()?;
        let rotator = Arc::downgrade(&ticketer.rotator);
        let key_name = |ticketer: &Ticketer| {
            ticketer
                .rotator
                .keys
                .read()
                .map(|keys| keys.current.key_name)
                .map_err(|_| "poisoned")
        };
        let first = key_name(&ticketer)?;
        std::thread::sleep(Duration::from_secs(3));
        assert_ne!(key_name(&ticketer)?, first);
        drop(ticketer);
        // The eraser may be mid-rotation, briefly holding the keys.
        for _ in 0..100 {
            if rotator.upgrade().is_none() {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        Err("keys outlived the ticketer".into())
    }

    #[test]
    fn rotation_is_bounded() {
        for secs in [0, MAX_ROTATION_SECS + 1] {
            let built = Ticketer::builder()
                .rotation(Duration::from_secs(secs))
                .build();
            assert!(built.is_err(), "{secs} s accepted");
        }
    }
}
