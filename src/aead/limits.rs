//! Per-key usage limits (draft-irtf-cfrg-aead-limits-13): past them an
//! attacker's advantage exceeds `p = 2^-57`, so the key fails closed: every
//! seal once `sealed` is spent, every open once `forgeries` is, or `opened`
//! where a failed open charges it.
//!
//! The `data` budget is what a message costs: the draft's `s + q` for GCM,
//! `2L` per message for CCM, `σ` for the others. The confidentiality bound
//! counts only seals, in `sealed`; where the integrity bound has a `(v + q)`
//! term, `opened` counts seals and failed opens against the same budget.
//! So injected forgeries can stop opens but never seals. `forgeries` is
//! what a failed open costs: one per attempt where the bound is `v / 2^t`,
//! `L' + 1` for Poly1305. Charging by each message's own length makes the
//! bounds hold without assuming a maximum `L`.

use core::sync::atomic::Ordering;

#[cfg(not(target_has_atomic = "64"))]
use core::sync::atomic::AtomicU32 as Counter;
#[cfg(target_has_atomic = "64")]
use core::sync::atomic::AtomicU64 as Counter;
#[cfg(target_has_atomic = "64")]
type Stored = u64;
#[cfg(not(target_has_atomic = "64"))]
type Stored = u32;
/// The counter's saturation value.
#[cfg(target_has_atomic = "64")]
const STORED_MAX: u64 = u64::MAX;
#[cfg(not(target_has_atomic = "64"))]
const STORED_MAX: u64 = 0xffff_ffff;

/// How a message is charged, from `L = ⌈aad / 16⌉ + ⌈input / 16⌉`.
#[derive(Clone, Copy)]
pub(super) enum Charge {
    Nothing,
    One,
    /// `L + 1`: GCM's `s + q` (§6.2.1).
    BlocksPlusOne,
    /// `L + 2`: Poly1305's `L' + 1`, with its length block (§6.3.2).
    BlocksPlusTwo,
    /// `2 (L + 2)`: CCM's `2L`, with `B_0` and the AAD length (§6.4).
    TwiceBlocksPlusTwo,
    /// `L + 13`: EAX's `σ` for a message, which counts its nonce (at most
    /// 8 blocks), AAD and plaintext as at least one block each, plus one
    /// per string.
    BlocksPlusThirteen,
    /// MGM's `s + 4q`, in 16-byte blocks.
    MgmBlocks,
    /// [`Self::MgmBlocks`] in 8-byte blocks.
    MgmHalfBlocks,
}

impl Charge {
    fn cost(self, aad_len: usize, input_len: usize) -> u64 {
        let sum = |aad: usize, input: usize| {
            let wide = |blocks| u64::try_from(blocks).unwrap_or(u64::MAX);
            wide(aad).saturating_add(wide(input))
        };
        let l = sum(aad_len.div_ceil(16), input_len.div_ceil(16));
        match self {
            Self::Nothing => 0,
            Self::One => 1,
            Self::BlocksPlusOne => l.saturating_add(1),
            Self::BlocksPlusTwo => l.saturating_add(2),
            Self::TwiceBlocksPlusTwo => l.saturating_add(2).saturating_mul(2),
            Self::BlocksPlusThirteen => l.saturating_add(13),
            Self::MgmBlocks => l.saturating_add(4),
            Self::MgmHalfBlocks => {
                sum(aad_len.div_ceil(8), input_len.div_ceil(8)).saturating_add(4)
            }
        }
    }
}

/// An algorithm's budgets; `u64::MAX` is unlimited.
pub(crate) struct Limits {
    pub(super) seal: Charge,
    /// Charged per failed open, for bounds with a `(v + q)` term.
    pub(super) failure_data: Charge,
    pub(super) data: u64,
    pub(super) failure: Charge,
    pub(super) forgeries: u64,
}

const UNLIMITED: u64 = u64::MAX;

/// §6.2: `q + s <= p^(1/2) 2^(129/2)`. IA's `v (L + 1) <= p 2^127 = 2^70`
/// takes `2^70` blocks of forgeries, past what the counters can count.
pub(crate) const fn gcm(tag_len: usize) -> Limits {
    Limits {
        seal: Charge::BlocksPlusOne,
        failure_data: Charge::Nothing,
        data: 1 << 36,
        failure: Charge::One,
        forgeries: full_tag(tag_len, UNLIMITED),
    }
}

/// §6.3: no confidentiality limit; `v (L' + 1) <= p 2^103`. `XChaCha20`'s
/// per-nonce subkey only adds a PRF term.
pub(super) const fn chacha20_poly1305(tag_len: usize) -> Limits {
    Limits {
        seal: Charge::Nothing,
        failure_data: Charge::Nothing,
        data: UNLIMITED,
        failure: Charge::BlocksPlusTwo,
        forgeries: full_tag(tag_len, 1 << 46),
    }
}

/// §6.4, §6.5, each half of the bound at `p / 2`: `2L (v + q) <= 2^35`
/// and `v <= p 2^(t - 1)`. A 4-byte tag cannot meet `p = 2^-57` (one guess
/// wins with `2^-32`), so it gets `p = 2^-20`, as in Bluetooth LE, whose
/// link layer re-keys after a failure.
pub(super) const fn ccm(tag_len: usize) -> Limits {
    Limits {
        seal: Charge::TwiceBlocksPlusTwo,
        failure_data: Charge::TwiceBlocksPlusTwo,
        data: 1 << 35,
        failure: Charge::One,
        forgeries: match tag_len {
            4 => 1 << 11,
            8 => 1 << 6,
            12 => 1 << 38,
            16 => UNLIMITED,
            _ => 0,
        },
    }
}

/// Not in the draft. OCB3 (Krovetz and Rogaway, FSE 2011, Thm. 1):
/// `6σ² / 2^128` over every block queried, plus `2^-τ` per forgery; each
/// half at `p / 2`, as for CCM.
pub(super) const fn ocb(tag_len: usize) -> Limits {
    Limits {
        seal: Charge::BlocksPlusOne,
        failure_data: Charge::BlocksPlusOne,
        data: 1 << 33,
        failure: Charge::One,
        forgeries: match tag_len {
            8 => 1 << 6,
            12 => 1 << 38,
            16 => UNLIMITED,
            _ => 0,
        },
    }
}

/// Not in the draft. AEGIS (draft-irtf-cfrg-aegis-aead-18 §10.3): no
/// birthday bound on the data, as it is not a block cipher mode, and a
/// forgery chance of `2^-128` per attempt with a full tag.
pub(super) const fn aegis(tag_len: usize) -> Limits {
    Limits {
        seal: Charge::Nothing,
        failure_data: Charge::Nothing,
        data: UNLIMITED,
        failure: Charge::One,
        forgeries: full_tag(tag_len, UNLIMITED),
    }
}

/// Not in the draft. Ascon-AEAD128 (SP 800-232 §4.3), with or without
/// nonce masking: R6's `2^54` bytes per key, counted in 16-byte blocks with
/// one for the nonce, over seals and failed opens (a successful open replays
/// a seal). Failed opens: the lower of R5's `2^(λ - 32)` and this module's
/// `v <= p 2^(λ - 1)`, as for CCM and OCB; R5's 1 for 32-bit tags, which no
/// `p` near `2^-57` allows.
pub(super) const fn ascon(tag_len: usize) -> Limits {
    Limits {
        seal: Charge::BlocksPlusOne,
        failure_data: Charge::BlocksPlusOne,
        data: 1 << 50,
        failure: Charge::One,
        forgeries: match tag_len {
            4 => 1,
            8 => 1 << 6,
            12 => 1 << 38,
            16 => UNLIMITED,
            _ => 0,
        },
    }
}

/// Not in the draft. EAX (Bellare, Rogaway and Wagner, FSE 2004, Cor. 6):
/// `11 σ² / 2^128` over every query, seals and opens, plus `2^-τ` per
/// forgery; each half at `p / 2`, as for CCM. (The paper proves the `σ²`
/// term once per forgery attempt and conjectures it once overall, as here.)
pub(super) const fn eax(tag_len: usize) -> Limits {
    Limits {
        seal: Charge::BlocksPlusThirteen,
        failure_data: Charge::BlocksPlusThirteen,
        data: 1 << 33,
        failure: Charge::One,
        forgeries: full_tag(tag_len, UNLIMITED),
    }
}

/// Not in the draft. MGM (RFC 9058 §6): `3 σ² / 2^n + 2 / 2^S` with
/// `σ = s + 4q`, plus a forgery's own blocks; each half at `p / 2`, as for CCM.
/// Magma's 64-bit blocks allow 4 of them at `p = 2^-57`, so its data gets
/// `p = 2^-20`: 8 MiB a key.
pub(super) const fn mgm(block_len: usize, tag_len: usize) -> Limits {
    let (charge, data) = match block_len {
        8 => (Charge::MgmHalfBlocks, 1 << 20),
        16 => (Charge::MgmBlocks, 1 << 34),
        _ => (Charge::MgmBlocks, 0),
    };
    Limits {
        seal: charge,
        failure_data: charge,
        data,
        failure: Charge::One,
        forgeries: match tag_len {
            8 => 1 << 5,
            12 => 1 << 37,
            16 => UNLIMITED,
            _ => 0,
        },
    }
}

/// Not in the draft. RFC 8452 §9: `2^48` blocks for `2^-32`, a `σ²`
/// bound, so `2^35` for `2^-57`. SIV (RFC 5297) has the same birthday
/// bound on its CMAC and CTR.
pub(super) const fn misuse_resistant(tag_len: usize) -> Limits {
    Limits {
        seal: Charge::BlocksPlusOne,
        failure_data: Charge::BlocksPlusOne,
        data: 1 << 35,
        failure: Charge::One,
        forgeries: full_tag(tag_len, UNLIMITED),
    }
}

/// `budget` for the 16-byte tag the bound assumes. Every other length
/// gets none, so a key with an underived tag length fails closed.
const fn full_tag(tag_len: usize, budget: u64) -> u64 {
    if tag_len == 16 { budget } else { 0 }
}

/// A key's spent budgets. Only a reservation is ever given back, so an
/// exhausted budget stays so.
pub(crate) struct Usage {
    sealed: Counter,
    opened: Counter,
    forgeries: Counter,
}

impl Usage {
    pub(crate) const fn new() -> Self {
        Self {
            sealed: Counter::new(0),
            opened: Counter::new(0),
            forgeries: Counter::new(0),
        }
    }

    /// Charges a seal; `false`, charging nothing, if it would overspend.
    /// Spent open budgets do not stop it: a seal gives a forger no guess,
    /// and the owner of a key that can no longer open may still have to send
    /// a rekey or a close under it. Opens see it, past their budget too.
    pub(crate) fn seal(&self, limits: &Limits, aad_len: usize, input_len: usize) -> bool {
        let cost = limits.seal.cost(aad_len, input_len);
        if limits.forgeries == 0 || !charge(&self.sealed, cost, limits.data) {
            return false;
        }
        if !matches!(limits.failure_data, Charge::Nothing) && limits.data != UNLIMITED {
            update(&self.opened, |c| Some(c.saturating_add(narrow(cost))));
        }
        true
    }

    /// Reserves an open's cost as if it fails: the draft's `v` counts every
    /// forgery attempt, and reserving before the verdict keeps concurrent
    /// opens within the budget. `false`, reserving nothing, if it does not
    /// fit.
    pub(super) fn reserve_open(&self, limits: &Limits, aad_len: usize, input_len: usize) -> bool {
        let forgeries = limits.failure.cost(aad_len, input_len);
        if !charge(&self.forgeries, forgeries, limits.forgeries) {
            return false;
        }
        let data = limits.failure_data.cost(aad_len, input_len);
        if charge(&self.opened, data, limits.data) {
            return true;
        }
        refund(&self.forgeries, forgeries, limits.forgeries);
        false
    }

    /// Gives back a successful open's reservation, once its verdict is
    /// public. Meanwhile it may have refused a concurrent open: the safe
    /// side.
    pub(super) fn opened(&self, limits: &Limits, aad_len: usize, input_len: usize) {
        let cost = |charge: Charge| charge.cost(aad_len, input_len);
        refund(&self.opened, cost(limits.failure_data), limits.data);
        refund(&self.forgeries, cost(limits.failure), limits.forgeries);
    }
}

/// `budget`, below the counter's saturation value.
fn clamp(budget: u64) -> u64 {
    budget.min(STORED_MAX.saturating_sub(1))
}

/// Adds `cost` unless the total would pass `budget`. An unlimited budget
/// is not counted.
fn charge(counter: &Counter, cost: u64, budget: u64) -> bool {
    if budget == UNLIMITED {
        return true;
    }
    let (budget, cost) = (narrow(clamp(budget)), narrow(cost));
    update(counter, |c| {
        c.checked_add(cost).filter(|&total| total <= budget)
    })
}

/// Takes back a [`charge`] of `cost` against `budget`.
fn refund(counter: &Counter, cost: u64, budget: u64) {
    if budget != UNLIMITED {
        let cost = narrow(cost);
        update(counter, |c| Some(c.saturating_sub(cost)));
    }
}

/// Replaces the count `c` with `f(c)` atomically; `false` if `f` refuses.
/// Never inlined, so `tools/gate asm-audit` finds its CMPXCHG here, on
/// public lengths only.
#[inline(never)]
fn update(counter: &Counter, f: impl Fn(Stored) -> Option<Stored>) -> bool {
    let mut current = counter.load(Ordering::Relaxed);
    loop {
        let Some(next) = f(current) else {
            return false;
        };
        match counter.compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return true,
            Err(actual) => current = actual,
        }
    }
}

/// `value`, saturated to the counter's width.
fn narrow(value: u64) -> Stored {
    Stored::try_from(value).unwrap_or(Stored::MAX)
}

/// Seals under random nonces. Below 128 bits, nonces collide: SP 800-38D
/// §8.3 allows `2^32` random 96-bit IVs per key, which this applies to every
/// nonce under 16 bytes.
pub(super) struct RandomNonces(Counter);

impl RandomNonces {
    pub(super) const fn new() -> Self {
        Self(Counter::new(0))
    }

    /// Takes one nonce of `len` bytes; `false` once they run out.
    pub(super) fn take(&self, len: usize) -> bool {
        len >= 16 || charge(&self.0, 1, 1 << 32)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn underived_tag_lengths_fail_closed() {
        type Bound = fn(usize) -> Limits;
        let bounds: [(Bound, &[usize]); 6] = [
            (gcm, &[16]),
            (chacha20_poly1305, &[16]),
            (ccm, &[4, 8, 12, 16]),
            (ocb, &[8, 12, 16]),
            (misuse_resistant, &[16]),
            (ascon, &[4, 8, 12, 16]),
        ];
        for (limits, derived) in bounds {
            let tag_len = rand::random_range(1..=32);
            let usage = Usage::new();
            let usable =
                usage.seal(&limits(tag_len), 0, 16) && usage.reserve_open(&limits(tag_len), 0, 16);
            assert_eq!(usable, derived.contains(&tag_len), "tag {tag_len}");
        }
    }

    /// Seals are charged by length and refused, uncharged, past the budget.
    /// An open reserves its failure's cost first, so a concurrent one that
    /// would overspend is refused, and gets it back only once it succeeds.
    /// Failed opens never stop seals.
    #[test]
    fn data_budget_is_charged_by_length() {
        let blocks = rand::random_range(1..100u64);
        let limits = Limits {
            seal: Charge::BlocksPlusOne,
            failure_data: Charge::BlocksPlusOne,
            data: 3 * (blocks + 1),
            failure: Charge::Nothing,
            forgeries: UNLIMITED,
        };
        let len = usize::try_from(blocks * 16).unwrap();
        let usage = Usage::new();
        assert!(usage.seal(&limits, 0, len));
        assert!(usage.seal(&limits, len - 15, 0));
        assert!(!usage.seal(&limits, 0, len + 1));
        assert!(!usage.reserve_open(&limits, 0, len + 16));
        assert!(usage.reserve_open(&limits, 0, len));
        assert!(!usage.reserve_open(&limits, 0, 0));
        usage.opened(&limits, 0, len);
        assert!(usage.reserve_open(&limits, 0, len));
        assert!(usage.seal(&limits, 0, len));
        assert!(!usage.seal(&limits, 0, 0));
        assert!(!usage.reserve_open(&limits, 0, 0));
    }
}
