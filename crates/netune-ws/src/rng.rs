//! Cryptographic PRNG for WebSocket masking keys and handshake nonces.
//!
//! Uses an RFC 8439 ChaCha20 block generator seeded once per thread with 32 bytes
//! from `/dev/urandom` on Unix (closing the descriptor immediately), falling back
//! to `std`'s `RandomState` + clock/process/counter mixing only if `/dev/urandom`
//! cannot be opened. Zero `unsafe`, zero extra dependencies, zero persistent FDs.

use std::cell::RefCell;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime};

/// ChaCha20 initial state constants: `"expand 32-byte k"` in little-endian words.
const SIGMA: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

static SEED_COUNTER: AtomicU64 = AtomicU64::new(1);

thread_local! {
    static THREAD_RNG: RefCell<ChaCha20Rng> = RefCell::new(ChaCha20Rng::from_os());
}

/// Fill `dest` with cryptographically strong pseudorandom bytes.
pub(crate) fn fill_bytes(dest: &mut [u8]) {
    THREAD_RNG.with(|rng| rng.borrow_mut().fill(dest));
}

struct ChaCha20Rng {
    key: [u32; 8],
    nonce: [u32; 3],
    counter: u32,
    buf: [u8; 64],
    pos: usize,
}

impl ChaCha20Rng {
    fn from_os() -> Self {
        let seed = seed_bytes();
        Self::from_seed(&seed)
    }

    fn from_seed(seed: &[u8; 32]) -> Self {
        let mut key = [0u32; 8];
        for (word, chunk) in key.iter_mut().zip(seed.chunks_exact(4)) {
            *word = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        let seq = SEED_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nonce = [seq as u32, (seq >> 32) as u32, 0];
        Self {
            key,
            nonce,
            counter: 0,
            buf: [0u8; 64],
            pos: 64,
        }
    }

    fn fill(&mut self, mut dest: &mut [u8]) {
        while !dest.is_empty() {
            if self.pos == self.buf.len() {
                self.refill();
            }
            let avail = self.buf.len() - self.pos;
            let take = dest.len().min(avail);
            dest[..take].copy_from_slice(&self.buf[self.pos..self.pos + take]);
            self.pos += take;
            dest = &mut dest[take..];
        }
    }

    fn refill(&mut self) {
        self.buf = chacha20_block(&self.key, self.counter, &self.nonce);
        self.pos = 0;
        if let Some(next) = self.counter.checked_add(1) {
            self.counter = next;
        } else {
            // Rekey before the 32-bit block counter wraps so no keystream block
            // is ever repeated.
            let next_key = chacha20_block(&self.key, 0, &self.nonce);
            for (word, chunk) in self.key.iter_mut().zip(next_key[..32].chunks_exact(4)) {
                *word = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            }
            self.nonce[2] = self.nonce[2].wrapping_add(1);
            self.counter = 1;
        }
    }
}

fn seed_bytes() -> [u8; 32] {
    #[cfg(unix)]
    if let Some(seed) = read_urandom() {
        return seed;
    }
    fallback_seed()
}

#[cfg(unix)]
fn read_urandom() -> Option<[u8; 32]> {
    use std::io::Read;

    let mut file = std::fs::File::open("/dev/urandom").ok()?;
    let mut seed = [0u8; 32];
    file.read_exact(&mut seed).ok()?;
    // `file` is dropped here, closing the descriptor immediately.
    Some(seed)
}

fn fallback_seed() -> [u8; 32] {
    let wall = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0u128, |d| d.as_nanos());
    let mono = Instant::now();
    let pid = std::process::id();
    let tid = std::thread::current().id();
    let seq = SEED_COUNTER.fetch_add(1, Ordering::Relaxed);

    let mut out = [0u8; 32];
    for (idx, chunk) in out.chunks_exact_mut(8).enumerate() {
        let mut hasher = RandomState::new().build_hasher();
        hasher.write_usize(idx);
        hasher.write_u128(wall);
        hasher.write_u32(pid);
        hasher.write_u64(seq);
        std::hash::Hash::hash(&mono, &mut hasher);
        std::hash::Hash::hash(&tid, &mut hasher);
        chunk.copy_from_slice(&hasher.finish().to_le_bytes());
    }
    out
}

#[inline]
fn quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] = (state[d] ^ state[a]).rotate_left(16);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_left(12);

    state[a] = state[a].wrapping_add(state[b]);
    state[d] = (state[d] ^ state[a]).rotate_left(8);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_left(7);
}

/// Compute one 64-byte ChaCha20 keystream block per RFC 8439 §2.3.
fn chacha20_block(key: &[u32; 8], counter: u32, nonce: &[u32; 3]) -> [u8; 64] {
    let initial = [
        SIGMA[0], SIGMA[1], SIGMA[2], SIGMA[3], key[0], key[1], key[2], key[3], key[4], key[5],
        key[6], key[7], counter, nonce[0], nonce[1], nonce[2],
    ];
    let mut working = initial;

    for _ in 0..10 {
        // Column rounds
        quarter_round(&mut working, 0, 4, 8, 12);
        quarter_round(&mut working, 1, 5, 9, 13);
        quarter_round(&mut working, 2, 6, 10, 14);
        quarter_round(&mut working, 3, 7, 11, 15);
        // Diagonal rounds
        quarter_round(&mut working, 0, 5, 10, 15);
        quarter_round(&mut working, 1, 6, 11, 12);
        quarter_round(&mut working, 2, 7, 8, 13);
        quarter_round(&mut working, 3, 4, 9, 14);
    }

    let mut out = [0u8; 64];
    for i in 0..16 {
        let word = working[i].wrapping_add(initial[i]);
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn chacha20_block_matches_rfc8439_section_2_3_2_vector() {
        let key_bytes: [u8; 32] = core::array::from_fn(|i| i as u8);
        let mut key = [0u32; 8];
        for (word, chunk) in key.iter_mut().zip(key_bytes.chunks_exact(4)) {
            *word = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        let nonce = [0x0900_0000, 0x4a00_0000, 0x0000_0000];
        let block = chacha20_block(&key, 1, &nonce);

        let expected: [u8; 64] = [
            0x10, 0xf1, 0xe7, 0xe4, 0xd1, 0x3b, 0x59, 0x15, 0x50, 0x0f, 0xdd, 0x1f, 0xa3, 0x20,
            0x71, 0xc4, 0xc7, 0xd1, 0xf4, 0xc7, 0x33, 0xc0, 0x68, 0x03, 0x04, 0x22, 0xaa, 0x9a,
            0xc3, 0xd4, 0x6c, 0x4e, 0xd2, 0x82, 0x64, 0x46, 0x07, 0x9f, 0xaa, 0x09, 0x14, 0xc2,
            0xd7, 0x05, 0xd9, 0x8b, 0x02, 0xa2, 0xb5, 0x12, 0x9c, 0xd1, 0xde, 0x16, 0x4e, 0xb9,
            0xcb, 0xd0, 0x83, 0xe8, 0xa2, 0x50, 0x3c, 0x4e,
        ];
        assert_eq!(block, expected);
    }

    #[test]
    fn csprng_produces_unique_nonces_and_balanced_distribution() {
        let mut nonces = HashSet::new();
        for _ in 0..512 {
            let mut nonce = [0u8; 16];
            fill_bytes(&mut nonce);
            assert!(nonces.insert(nonce), "duplicate 128-bit nonce generated");
        }

        // Across 16 KiB of output, bit balance should be close to 50% and all
        // 256 byte values should appear.
        let mut sample = vec![0u8; 16 * 1024];
        fill_bytes(&mut sample);
        let ones: usize = sample.iter().map(|b| b.count_ones() as usize).sum();
        let total_bits = sample.len() * 8;
        let ratio = ones as f64 / total_bits as f64;
        assert!(
            (0.47..=0.53).contains(&ratio),
            "bit distribution skewed: {ratio}"
        );
        let mut seen = [false; 256];
        for &b in &sample {
            seen[usize::from(b)] = true;
        }
        assert!(
            seen.iter().all(|&present| present),
            "all 256 byte values should occur in 16 KiB of CSPRNG output"
        );
    }

    #[test]
    fn separate_threads_seed_independently() {
        let handles: Vec<_> = (0..4)
            .map(|_| {
                std::thread::spawn(|| {
                    let mut out = [0u8; 16];
                    fill_bytes(&mut out);
                    out
                })
            })
            .collect();
        let results: HashSet<[u8; 16]> = handles
            .into_iter()
            .map(|h| h.join().expect("thread join"))
            .collect();
        assert_eq!(results.len(), 4);
    }

    #[test]
    fn fallback_seed_is_non_zero_and_non_repeating() {
        let s1 = fallback_seed();
        let s2 = fallback_seed();
        assert_ne!(s1, [0u8; 32]);
        assert_ne!(s1, s2);
    }
}
