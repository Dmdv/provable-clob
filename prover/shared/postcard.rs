//! Postcard `&[u8]` framing of `input.bin`, for the runners whose guests deserialize their input.

use crate::framing::{order0_seq_offset, validate_raw_batch_framing};

/// Decodes the leading Postcard varint length of `&[u8]` as `(prefix_bytes, payload_len)`.
/// Returns `None` if it is unterminated, overflows `u64` or is not minimally encoded.
pub fn postcard_len_prefix(input_bin: &[u8]) -> Option<(usize, u64)> {
    let mut len = 0u64;
    for (idx, &byte) in input_bin.iter().take(10).enumerate() {
        let bits = u64::from(byte & 0x7f);
        let shift = 7 * idx as u32;
        if (bits << shift) >> shift != bits {
            return None;
        }
        len |= bits << shift;
        if byte & 0x80 == 0 {
            return (idx == 0 || byte != 0).then_some((idx + 1, len));
        }
    }
    None
}

/// Checks that `input_bin` is exactly one Postcard `&[u8]` holding one canonical input and
/// returns its order count.
pub fn validate_postcard_batch_framing(
    input_bin: &[u8],
    max_input_size: u64,
) -> Result<u32, String> {
    let len = input_bin.len() as u64;
    if len > max_input_size {
        return Err(format!(
            "input is {len} bytes, above max_input_size {max_input_size}"
        ));
    }
    let (prefix_bytes, payload_len) = postcard_len_prefix(input_bin)
        .ok_or("input does not start with a canonical Postcard length prefix")?;
    let payload = &input_bin[prefix_bytes..];
    if payload.len() as u64 != payload_len {
        return Err(format!(
            "Postcard prefix claims {payload_len} payload bytes, but {} follow",
            payload.len()
        ));
    }
    validate_raw_batch_framing(payload, max_input_size)
}

/// Splits a validated `input.bin` into its length prefix and the raw input.
pub fn split_prefix(input_bin: &[u8]) -> (&[u8], &[u8]) {
    let prefix_bytes = postcard_len_prefix(input_bin).map_or(0, |(bytes, _)| bytes);
    input_bin.split_at(prefix_bytes)
}

/// Offset of order 0's `seq` field inside `input.bin`, or `None` for an empty batch.
pub fn order0_seq_input_offset(input_bin: &[u8]) -> Option<usize> {
    let (prefix_bytes, _) = postcard_len_prefix(input_bin)?;
    Some(prefix_bytes + order0_seq_offset(&input_bin[prefix_bytes..])?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn warm_inputs_are_validated_and_addressed_behind_the_prefix() {
        // One resting order and two zeroed commands: 16 + (96 + 24) + (64 + 64) bytes.
        let mut raw = vec![0u8; 264];
        raw[..5].copy_from_slice(b"CLBW\x01");
        raw[8] = 120;
        raw[12] = 128;
        raw[16..29].copy_from_slice(b"CLOB_STATE_V1");
        raw[16 + 52] = 1;
        raw[136..140].copy_from_slice(b"CLOB");
        raw[136 + 12] = 2;

        let mut input = vec![0x88, 0x02];
        input.extend_from_slice(&raw);
        assert_eq!(validate_postcard_batch_framing(&input, 65_536), Ok(2));
        assert_eq!(split_prefix(&input), (&[0x88, 0x02][..], &raw[..]));
        assert_eq!(order0_seq_input_offset(&input), Some(2 + 136 + 64));

        assert!(validate_postcard_batch_framing(&input[..input.len() - 1], 65_536).is_err());
        input.push(0);
        assert!(validate_postcard_batch_framing(&input, 65_536).is_err());
    }
}
