//! Simulator random number generator.
//!
//! Packet loss, jitter, duplicates and node epochs derive from one seed.

use crate::Time;

/// xoshiro256** seeded through SplitMix64. The same seed
/// gives the same sequence on any platform.
#[derive(Clone, Debug)]
pub struct SimRng {
    s: [u64; 4],
}

fn splitmix(x: &mut u64) -> u64 {
    *x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *x;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

impl SimRng {
    pub fn new(seed: u64) -> SimRng {
        let mut x = seed;
        SimRng {
            s: [
                splitmix(&mut x),
                splitmix(&mut x),
                splitmix(&mut x),
                splitmix(&mut x),
            ],
        }
    }

    /// Independent stream `stream` of the main seed `seed`.
    pub fn derive(seed: u64, stream: u64) -> SimRng {
        let mut s = stream;
        let mut x = seed ^ splitmix(&mut s);
        SimRng::new(splitmix(&mut x))
    }

    /// Uniform number in `[0, 1)`.
    pub fn f64(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 * (1.0 / (1u64 << 53) as f64)
    }

    /// `true` with probability `p`. For `p <= 0` the generator is not touched.
    pub fn chance(&mut self, p: f64) -> bool {
        p > 0.0 && self.f64() < p
    }

    /// Uniform number in `[lo, hi]`. For `lo >= hi` returns `lo`, the generator is not touched.
    pub fn range(&mut self, lo: Time, hi: Time) -> Time {
        if lo >= hi {
            lo
        } else {
            lo + ((self.next_u64() as u128 * (hi as u128 - lo as u128 + 1)) >> 64) as u64
        }
    }
}

impl SimRng {
    pub fn next_u64(&mut self) -> u64 {
        let s = &mut self.s;
        let result = s[1].wrapping_mul(5).rotate_left(7).wrapping_mul(9);
        let t = s[1] << 17;
        s[2] ^= s[0];
        s[3] ^= s[1];
        s[1] ^= s[2];
        s[0] ^= s[3];
        s[2] ^= t;
        s[3] = s[3].rotate_left(45);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn streams_are_reproducible_and_distinct() {
        let a: Vec<u64> = (0..4).map(|_| SimRng::derive(7, 1).next_u64()).collect();
        assert!(a.iter().all(|&x| x == a[0]));
        let mut x = SimRng::derive(7, 1);
        let mut y = SimRng::derive(7, 2);
        let mut z = SimRng::derive(8, 1);
        let (x, y, z) = (x.next_u64(), y.next_u64(), z.next_u64());
        assert!(x != y && x != z && y != z);
    }

    #[test]
    fn range_and_f64_bounds() {
        let mut r = SimRng::new(1);
        for _ in 0..10_000 {
            let v = r.range(5, 9);
            assert!((5..=9).contains(&v));
            let f = r.f64();
            assert!((0.0..1.0).contains(&f));
        }
        assert_eq!(r.range(3, 3), 3);
    }
}
