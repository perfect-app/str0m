use std::cell::RefCell;
use std::sync::{Arc, Mutex, OnceLock};

/// Install the random fill behind [`NonCryptographicRng`].
///
/// Every random value str0m makes outside SCTP comes from this fill: ICE credentials, STUN
/// transaction ids, ICE tie breakers, SSRCs, CNAMEs, msids, mids and other ids. `Rtc` installs
/// the `secure_random` of the first crypto provider that has one, so most applications never
/// call this directly.
///
/// `fill` must fill the whole slice with random bytes, or panic. The first call installs it for
/// the life of the process and returns `true`. A later call changes nothing and returns `false`.
///
/// With no fill installed, draws fall back to fastrand when the `fastrand` feature is enabled
/// (the default), and panic when it is not.
pub fn set_fill(fill: fn(&mut [u8])) -> bool {
    FILL.set(fill).is_ok()
}

/// The process-wide random fill, installed once with [`set_fill`].
static FILL: OnceLock<fn(&mut [u8])> = OnceLock::new();

thread_local! {
    // The seeded generator active for the current thread's operation. Holds a
    // `SeededRng` handle owned by the `Rtc` being driven; draws advance that
    // generator in place. `Rtc` installs it only when a seed is configured.
    static SCOPED: RefCell<Option<SeededRng>> = const { RefCell::new(None) };
}

/// State of a seeded non-crypto RNG, owned by an `Rtc`.
///
/// The generator is seeded once from the configured seed and advanced by every
/// draw, so an `Rtc`'s random sequence continues across its operations instead
/// of restarting on each one. Every `Rtc` owns its own state; the install only
/// points the current thread at the one being driven, so two `Rtc`s on one
/// thread keep independent sequences that depend on their own seed and call
/// history.
#[derive(Clone, Debug)]
pub struct SeededRng(Arc<Mutex<fastrand::Rng>>);

impl SeededRng {
    /// Create a generator seeded from `seed`.
    pub fn new(seed: u64) -> Self {
        SeededRng(Arc::new(Mutex::new(fastrand::Rng::with_seed(seed))))
    }
}

/// A guard installing a [`SeededRng`] for the current thread until it drops.
pub struct SeededScope(Option<SeededRng>);

impl Drop for SeededScope {
    fn drop(&mut self) {
        SCOPED.with(|slot| *slot.borrow_mut() = self.0.take());
    }
}

/// Install `rng` for the current thread until the returned guard drops.
///
/// Draws made through [`NonCryptographicRng`] while the guard is alive advance
/// `rng`. Drop the guard to restore the previous scope. `Rtc` uses this to make
/// its non-crypto draws reproducible from a seed; applications normally never
/// call it directly.
pub fn seeded_scope(rng: &SeededRng) -> SeededScope {
    let prev = SCOPED.with(|slot| slot.replace(Some(rng.clone())));
    SeededScope(prev)
}

/// Source of str0m's random values.
///
/// Draws come from the fill installed with [`set_fill`], or from a seeded
/// generator installed with [`seeded_scope`] on the current thread. That fill is
/// cryptographically secure when it comes from a crypto provider. Without a
/// fill, draws come from fastrand, which is not.
pub struct NonCryptographicRng;

impl NonCryptographicRng {
    /// Fill the whole of `buf` with random bytes.
    #[inline(always)]
    pub fn fill(buf: &mut [u8]) {
        if scoped_fill(buf) {
            return;
        }
        match FILL.get() {
            Some(fill) => fill(buf),
            None => fallback(buf),
        }
    }

    #[inline(always)]
    pub fn u8() -> u8 {
        let mut b = [0; 1];
        Self::fill(&mut b);
        b[0]
    }

    #[inline(always)]
    pub fn u16() -> u16 {
        let mut b = [0; 2];
        Self::fill(&mut b);
        u16::from_le_bytes(b)
    }

    #[inline(always)]
    pub fn u32() -> u32 {
        let mut b = [0; 4];
        Self::fill(&mut b);
        u32::from_le_bytes(b)
    }

    #[inline(always)]
    pub fn u64() -> u64 {
        let mut b = [0; 8];
        Self::fill(&mut b);
        u64::from_le_bytes(b)
    }

    /// A value in `[0, 1)`, from the top 24 bits of [`Self::u32`] so that every value is exact.
    #[inline(always)]
    pub fn f32() -> f32 {
        (Self::u32() >> 8) as f32 / 16_777_216.0
    }
}

/// Fill from the scoped generator, returning whether one was installed.
#[inline(always)]
fn scoped_fill(buf: &mut [u8]) -> bool {
    SCOPED.with(|slot| match slot.borrow().as_ref() {
        Some(rng) => {
            rng.0.lock().unwrap().fill(buf);
            true
        }
        None => false,
    })
}

#[cfg(feature = "fastrand")]
fn fallback(buf: &mut [u8]) {
    fastrand::fill(buf);
}

#[cfg(not(feature = "fastrand"))]
#[cold]
fn fallback(_buf: &mut [u8]) {
    panic!("no random fill installed: use a crypto provider with secure_random or call set_fill");
}

#[cfg(test)]
mod test {
    use super::*;

    #[cfg(feature = "fastrand")]
    #[test]
    fn f32_stays_below_one() {
        for _ in 0..1000 {
            let v = NonCryptographicRng::f32();
            assert!((0.0..1.0).contains(&v), "{v}");
        }
    }

    #[test]
    fn a_seed_reproduces_draws_and_advances_across_scopes() {
        let rng = SeededRng::new(42);
        let first = {
            let _guard = seeded_scope(&rng);
            (NonCryptographicRng::u32(), NonCryptographicRng::u64())
        };
        let second = {
            let _guard = seeded_scope(&rng);
            (NonCryptographicRng::u32(), NonCryptographicRng::u64())
        };
        // Distinct operations continue the sequence instead of repeating it.
        assert_ne!(first, second);

        // A fresh generator with the same seed reproduces the same sequence.
        let other = SeededRng::new(42);
        let first_other = {
            let _guard = seeded_scope(&other);
            (NonCryptographicRng::u32(), NonCryptographicRng::u64())
        };
        assert_eq!(first, first_other);

        // A different seed diverges.
        let diff = SeededRng::new(43);
        let first_diff = {
            let _guard = seeded_scope(&diff);
            (NonCryptographicRng::u32(), NonCryptographicRng::u64())
        };
        assert_ne!(first, first_diff);
    }

    #[test]
    fn interleaving_does_not_perturb_sequences() {
        // Two generators for the same seed and draw pattern produce the same
        // sequence even when an unrelated generator is interleaved between the
        // draws on the same thread.
        let a = SeededRng::new(7);
        let noise = SeededRng::new(99);

        let (a_first, a_second) = {
            let _ga = seeded_scope(&a);
            let first = NonCryptographicRng::u64();
            {
                let _gn = seeded_scope(&noise);
                let _ = NonCryptographicRng::u64();
            }
            (first, NonCryptographicRng::u64())
        };

        let b = SeededRng::new(7);
        let (b_first, b_second) = {
            let _gb = seeded_scope(&b);
            (NonCryptographicRng::u64(), NonCryptographicRng::u64())
        };
        assert_eq!((a_first, a_second), (b_first, b_second));

        // A different seed draws a different first value.
        let c_first = {
            let _gc = seeded_scope(&SeededRng::new(8));
            NonCryptographicRng::u64()
        };
        assert_ne!(a_first, c_first);
    }

    #[cfg(not(feature = "fastrand"))]
    #[test]
    #[should_panic(expected = "no random fill installed")]
    fn without_a_fill_or_fastrand_a_draw_panics() {
        NonCryptographicRng::u32();
    }
}
