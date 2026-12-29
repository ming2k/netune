/// Generate an unpredictable 4-byte masking key for client-to-server frames.
pub fn generate_mask() -> [u8; 4] {
    let mut mask = [0u8; 4];
    crate::rng::fill_bytes(&mut mask);
    mask
}

/// Apply in-place XOR masking to a payload slice (RFC 6455 §5.3).
///
/// Uses 64-bit word chunks for high-throughput throughput on modern CPUs,
/// followed by byte-wise handling for remaining tail bytes.
pub fn apply_mask(payload: &mut [u8], mask: [u8; 4]) {
    let len = payload.len();
    if len == 0 {
        return;
    }

    let mut i = 0;
    if len >= 8 {
        let mask_8 = [
            mask[0], mask[1], mask[2], mask[3], mask[0], mask[1], mask[2], mask[3],
        ];
        let mask_u64 = u64::from_ne_bytes(mask_8);

        while i + 8 <= len {
            let chunk = u64::from_ne_bytes(payload[i..i + 8].try_into().unwrap_or([0; 8]));
            let masked = chunk ^ mask_u64;
            payload[i..i + 8].copy_from_slice(&masked.to_ne_bytes());
            i += 8;
        }
    }

    while i < len {
        payload[i] ^= mask[i % 4];
        i += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_apply_mask_matches_naive_and_roundtrips() {
        let mask = [0x12, 0x34, 0x56, 0x78];
        let test_sizes = [
            0, 1, 2, 3, 4, 7, 8, 9, 15, 16, 17, 31, 32, 33, 125, 126, 1024,
        ];

        for &size in &test_sizes {
            let original: Vec<u8> = (0..size).map(|i| (i * 7 + 13) as u8).collect();
            let mut masked = original.clone();
            apply_mask(&mut masked, mask);

            // Verify with naive byte loop
            let mut expected = original.clone();
            for (idx, b) in expected.iter_mut().enumerate() {
                *b ^= mask[idx % 4];
            }
            assert_eq!(masked, expected, "Failed for size {size}");

            // Verify unmasking roundtrip
            let mut unmasked = masked.clone();
            apply_mask(&mut unmasked, mask);
            assert_eq!(unmasked, original, "Roundtrip failed for size {size}");
        }
    }

    #[test]
    fn test_generate_mask_uniqueness() {
        let mut seen = std::collections::HashSet::new();
        for _ in 0..128 {
            seen.insert(generate_mask());
        }
        assert!(seen.len() >= 126, "mask generator should be high-entropy");
    }
}
