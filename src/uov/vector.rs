//! What the vector tiers share: [`kernels!`] builds `axpy`, `outer` and
//! `combine` from a tier's byte-vector primitives.
//!
//! A product `c x` is two 16-entry byte shuffles (PSHUFB, TBL) of tables
//! built from `c`, one indexed by the low nibbles of `x`, one by the high
//! ones (see [`super::gf::Field::table_scalars`]). A table is a sum of the
//! scalars masked by [`BIT_MASKS`], so `c` only ever sits in registers.

/// `BIT_MASKS[j][i]`: all ones where bit `j` of `i & 15` is set.
pub(super) const fn bit_masks<const W: usize>() -> [[u8; W]; 4] {
    let mut out = [[0; W]; 4];
    let (mut j, mut planes): (u32, &mut [[u8; W]]) = (0, &mut out);
    while let [plane, rest @ ..] = planes {
        let (mut i, mut bytes): (u8, &mut [u8]) = (0, plane);
        while let [byte, tail @ ..] = bytes {
            if (i & 15).wrapping_shr(j) & 1 == 1 {
                *byte = 0xff;
            }
            (i, bytes) = (i.wrapping_add(1), tail);
        }
        (j, planes) = (j.wrapping_add(1), rest);
    }
    out
}

/// Expects, in scope: `V`, `W` (its bytes), and `#[target_feature]`
/// `load`, `store`, `zero`, `xor`, `and`, `splat`, `lookup` (a byte
/// shuffle within 16-byte lanes), `low` and `high` (each byte's low and
/// high nibble), and `masks` ([`bit_masks`] in registers).
macro_rules! kernels {
    ($feature:literal) => {
        use super::super::gf::Field;
        use crate::platform::array::copy;

        const CHUNKS: usize = super::super::MAX_ITEM.div_ceil(W);

        #[target_feature(enable = $feature)]
        fn tables(field: Field, c: u8, masks: &[V; 4]) -> [V; 2] {
            let (first, second) = field.table_scalars(c);
            let (mut t0, mut t1) = (zero(), zero());
            for ((&m, a), b) in masks.iter().zip(first).zip(second) {
                t0 = xor(t0, and(m, splat(a)));
                t1 = xor(t1, and(m, splat(b)));
            }
            [t0, t1]
        }

        #[target_feature(enable = $feature)]
        fn product([t0, t1]: &[V; 2], x: V) -> V {
            xor(lookup(*t0, low(x)), lookup(*t1, high(x)))
        }

        #[target_feature(enable = $feature)]
        fn load_tail(bytes: &[u8]) -> V {
            let mut chunk = [0; W];
            copy(&mut chunk, bytes);
            load(&chunk)
        }

        /// The chunks of `x`, the last zero-padded.
        #[target_feature(enable = $feature)]
        fn load_all(x: &[u8]) -> [V; CHUNKS] {
            let mut out = [zero(); CHUNKS];
            let (full, tail) = x.as_chunks::<W>();
            let mut slots = out.iter_mut();
            for (chunk, slot) in full.iter().zip(slots.by_ref()) {
                *slot = load(chunk);
            }
            if let (Some(slot), false) = (slots.next(), tail.is_empty()) {
                *slot = load_tail(tail);
            }
            out
        }

        /// `y += v` for each chunk of `y` and vector `v` of `vs` in turn.
        #[target_feature(enable = $feature)]
        fn add_all<'a>(y: &mut [u8], mut vs: impl Iterator<Item = &'a V>) {
            let (full, tail) = y.as_chunks_mut::<W>();
            for (chunk, &v) in full.iter_mut().zip(vs.by_ref()) {
                *chunk = store(xor(load(chunk), v));
            }
            if let (Some(&v), false) = (vs.next(), tail.is_empty()) {
                copy(tail, &store(xor(load_tail(tail), v)));
            }
        }

        #[target_feature(enable = $feature)]
        pub(super) fn axpy(field: Field, y: &mut [u8], x: &[u8], c: u8) {
            let t = tables(field, c, &masks());
            let (ys, y_tail) = y.as_chunks_mut::<W>();
            let (xs, x_tail) = x.as_chunks::<W>();
            for (y, x) in ys.iter_mut().zip(xs) {
                *y = store(xor(load(y), product(&t, load(x))));
            }
            if !y_tail.is_empty() {
                let v = xor(load_tail(y_tail), product(&t, load_tail(x_tail)));
                copy(y_tail, &store(v));
            }
        }

        #[target_feature(enable = $feature)]
        pub(super) fn outer(field: Field, ys: &mut [u8], x: &[u8], cs: &[u8]) {
            let masks = masks();
            let xs = load_all(x);
            let xs = xs.get(..x.len().div_ceil(W)).unwrap_or_default();
            let mut products = [zero(); CHUNKS];
            for (y, &c) in crate::platform::buffer::blocks_mut(ys, x.len()).zip(cs) {
                let t = tables(field, c, &masks);
                for (p, &x) in products.iter_mut().zip(xs) {
                    *p = product(&t, x);
                }
                add_all(y, products.iter());
            }
        }

        #[target_feature(enable = $feature)]
        pub(super) fn combine(field: Field, y: &mut [u8], xs: &[u8], cs: &[u8]) {
            let masks = masks();
            let mut acc = [zero(); CHUNKS];
            for (x, &c) in crate::platform::buffer::blocks(xs, y.len()).zip(cs) {
                let t = tables(field, c, &masks);
                let (full, tail) = x.as_chunks::<W>();
                let mut slots = acc.iter_mut();
                for (x, a) in full.iter().zip(slots.by_ref()) {
                    *a = xor(*a, product(&t, load(x)));
                }
                if let (Some(a), false) = (slots.next(), tail.is_empty()) {
                    *a = xor(*a, product(&t, load_tail(tail)));
                }
            }
            add_all(y, acc.iter());
        }
    };
}
pub(super) use kernels;
