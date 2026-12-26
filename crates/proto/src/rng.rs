use std::cell::RefCell;
use std::sync::OnceLock;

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
    // A seeded override installed for the duration of one `Rtc` operation. While
    // present, every `NonCryptographicRng` draw comes from it instead of the
    // process-wide fill. `Rtc` installs it only when a seed is configured.
    static SCOPED: RefCell<Option<fastrand::Rng>> = const { RefCell::new(None) };
}

/// A guard holding the previous scoped generator while a seeded one is active.
pub struct RngScope(Option<fastrand::Rng>);

impl Drop for RngScope {
    fn drop(&mut self) {
        SCOPED.with(|slot| *slot.borrow_mut() = self.0.take());
    }
}

/// Install a generator seeded from `seed` for the current thread.
///
/// Draws made through [`NonCryptographicRng`] while the returned guard is alive
/// come from that generator. Drop the guard to restore the previous scope (or
/// none). `Rtc` uses this internally when a rng seed is configured; applications
/// normally never call it directly.
pub fn rng_scope(seed: u64) -> RngScope {
    let prev = SCOPED.with(|slot| slot.replace(Some(fastrand::Rng::with_seed(seed))));
    RngScope(prev)
}

/// Source of str0m's random values.
///
/// Draws come from the fill installed with [`set_fill`], or from a seeded
/// generator installed with [`rng_scope`] on the current thread. That fill is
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
    SCOPED.with(|slot| {
        let mut slot = slot.borrow_mut();
        match slot.as_mut() {
            Some(rng) => {
                rng.fill(buf);
                true
            }
            None => false,
        }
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
    fn a_seed_reproduces_draws() {
        let first = {
            let _guard = rng_scope(42);
            (
                NonCryptographicRng::u32(),
                NonCryptographicRng::u64(),
                NonCryptographicRng::u16(),
            )
        };
        let second = {
            let _guard = rng_scope(42);
            (
                NonCryptographicRng::u32(),
                NonCryptographicRng::u64(),
                NonCryptographicRng::u16(),
            )
        };
        let other = {
            let _guard = rng_scope(43);
            (
                NonCryptographicRng::u32(),
                NonCryptographicRng::u64(),
                NonCryptographicRng::u16(),
            )
        };
        assert_eq!(first, second);
        assert_ne!(first, other);
    }

    #[cfg(not(feature = "fastrand"))]
    #[test]
    #[should_panic(expected = "no random fill installed")]
    fn without_a_fill_or_fastrand_a_draw_panics() {
        NonCryptographicRng::u32();
    }
}
