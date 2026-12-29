use super::*;

#[test]
fn integer_encoding_and_decoding_round_trip() {
    for value in [0, 1, 10, 127, 128, 255, 1337, 65535, 1_000_000] {
        let mut buf = Vec::new();
        encode_integer(value, 5, 0x20, &mut buf);
        let mut slice = &buf[..];
        let decoded = decode_integer(5, &mut slice).expect("decode integer");
        assert_eq!(value, decoded);
        assert!(slice.is_empty());
    }
}

#[test]
fn an_integer_with_endless_continuation_is_refused() {
    let mut bytes = vec![0xffu8];
    bytes.extend_from_slice(&[0xff; 8]);
    let mut slice = &bytes[..];
    let error = decode_integer(7, &mut slice).expect_err("must refuse");
    assert!(error.to_string().contains("overflow"), "{error}");
}

#[test]
fn header_block_round_trip() {
    let mut encoder = HpackEncoder::new();
    let mut decoder = HpackDecoder::new();
    let original = [
        (":method", "GET"),
        (":scheme", "https"),
        (":path", "/api/v1/chat"),
        (":authority", "api.example.com"),
        ("user-agent", "netune-h2/0.1"),
        ("accept", "application/json"),
    ];
    let block = encoder.encode(original.iter().copied());
    let decoded = decoder.decode(&block).expect("decode headers");
    assert_eq!(original.len(), decoded.len());
    for ((expected_name, expected_value), (name, value)) in original.iter().zip(decoded.iter()) {
        assert_eq!(*expected_name, name.as_str());
        assert_eq!(*expected_value, value.as_str());
    }
}

#[test]
fn a_decoded_header_list_over_the_advertised_limit_is_refused() {
    let mut encoder = HpackEncoder::new();
    let mut decoder = HpackDecoder::new();
    let block = encoder.encode([("x-custom", "0123456789")]);

    // `x-custom` (8) + value (10) + the 32-byte per-field overhead = 50.
    let error = decoder
        .decode_with_limit(&block, 49)
        .expect_err("must refuse an oversized header list");
    assert!(error.to_string().contains("49 byte limit"), "{error}");

    let mut decoder = HpackDecoder::new();
    assert_eq!(
        decoder.decode_with_limit(&block, 50).expect("exactly fits"),
        vec![("x-custom".to_owned(), "0123456789".to_owned())]
    );
}

#[test]
fn a_second_block_indexes_into_the_dynamic_table() {
    // The property that made the old decoder unusable against a real server: the second
    // block refers to entries the first block inserted.
    let mut encoder = HpackEncoder::new();
    let mut decoder = HpackDecoder::new();
    let pair = [("x-custom", "a-value-not-in-the-static-table")];

    let block = encoder.encode(pair.iter().copied());
    let first = decoder.decode(&block).expect("first block");
    assert_eq!(
        first,
        vec![(
            "x-custom".to_owned(),
            "a-value-not-in-the-static-table".to_owned()
        )]
    );
    assert_eq!(decoder.table().len(), 1, "the entry was indexed");

    let block = encoder.encode(pair.iter().copied());
    assert_eq!(block.len(), 1, "a repeated pair costs one octet");
    assert_eq!(decoder.decode(&block).expect("second block"), first);
}

#[test]
fn the_dynamic_table_evicts_oldest_first() {
    // Each entry costs name + value + 32. With a 120-byte table, two 56-byte entries fit
    // and a third does not.
    let mut table = DynamicTable::new(120);
    table.insert("a".repeat(16), "b".repeat(8));
    table.insert("c".repeat(16), "d".repeat(8));
    assert_eq!(table.len(), 2, "two entries fit in 120 bytes");
    table.insert("e".repeat(16), "f".repeat(8));
    assert_eq!(table.len(), 2, "the third evicts the oldest");
    assert_eq!(table.get(1).expect("newest").0, "e".repeat(16).as_bytes());
    assert_eq!(table.get(2).expect("older").0, "c".repeat(16).as_bytes());
    assert_eq!(table.size(), 112);
}

#[test]
fn an_entry_that_exactly_fits_is_kept() {
    let mut table = DynamicTable::new(56);
    table.insert("a".repeat(16), "b".repeat(8));
    assert_eq!(
        table.len(),
        1,
        "cost == max_size must be stored, not dropped"
    );
    assert_eq!(table.size(), 56);
}

#[test]
fn an_entry_larger_than_the_table_clears_it() {
    let mut table = DynamicTable::new(64);
    table.insert("a".to_owned(), "b".to_owned());
    assert_eq!(table.len(), 1);
    table.insert("x".repeat(100), "y".repeat(100));
    assert!(table.is_empty(), "an oversized entry empties the table");
}

#[test]
fn a_size_update_beyond_the_advertised_cap_is_refused() {
    let mut decoder = HpackDecoder::with_max_table_size(2048);
    let mut block = Vec::new();
    encode_integer(8192, 5, 0x20, &mut block);
    let error = decoder.decode(&block).expect_err("must refuse");
    assert!(error.to_string().contains("exceeds"), "{error}");
}

#[test]
fn a_size_update_after_a_field_is_refused() {
    let mut decoder = HpackDecoder::new();
    let mut block = Vec::new();
    encode_integer(2, 7, 0x80, &mut block);
    encode_integer(1024, 5, 0x20, &mut block);
    let error = decoder.decode(&block).expect_err("must refuse");
    assert!(
        error.to_string().contains("after a header field"),
        "{error}"
    );
}

#[test]
fn an_index_beyond_both_tables_is_refused() {
    let mut decoder = HpackDecoder::new();
    let mut block = Vec::new();
    encode_integer(200, 7, 0x80, &mut block);
    let error = decoder.decode(&block).expect_err("must refuse");
    assert!(error.to_string().contains("beyond both tables"), "{error}");
}

#[test]
fn index_zero_is_refused() {
    let mut decoder = HpackDecoder::new();
    let error = decoder.decode(&[0x80u8]).expect_err("must refuse");
    assert!(error.to_string().contains("index 0"), "{error}");
}

#[test]
fn a_truncated_string_is_refused_rather_than_read_past() {
    let mut slice = &[0x05u8, b'a'][..];
    let error = decode_string(&mut slice).expect_err("must refuse");
    assert!(error.to_string().contains("truncated"), "{error}");
}

#[test]
fn huffman_is_skipped_when_it_does_not_shrink() {
    // "ab" Huffman-encodes to the same number of bytes as the raw form, so the encoder
    // must choose the plain literal (high bit clear on the length prefix).
    let mut dst = Vec::new();
    encode_string("ab", true, &mut dst);
    assert_eq!(dst[0] & 0x80, 0, "fell back to a plain literal");
}

#[test]
fn huffman_is_used_when_it_shrinks() {
    // A repeated character compresses well, so the Huffman form must be chosen.
    let mut dst = Vec::new();
    encode_string(&"a".repeat(64), true, &mut dst);
    assert_eq!(
        dst[0] & 0x80,
        0x80,
        "a long repeated value must be Huffman-coded"
    );
}

#[test]
fn dynamic_table_shrink_to_zero_then_grow_back_succeeds_up_to_advertised() {
    let mut decoder = HpackDecoder::with_max_table_size(4096);
    let mut encoder = HpackEncoder::new();
    let initial = encoder.encode([("x-alpha", "one"), ("x-beta", "two")]);
    decoder.decode(&initial).expect("initial decode");
    assert_eq!(decoder.table().len(), 2);

    // RFC 7541 §4.2: shrink to 0 (evicting all entries), then grow back to 4096.
    let mut block = Vec::new();
    encode_integer(0, 5, 0x20, &mut block);
    encode_integer(4096, 5, 0x20, &mut block);
    encode_integer(2, 7, 0x80, &mut block); // :method GET
    let decoded = decoder
        .decode(&block)
        .expect("shrink-to-0 then grow-back must succeed");
    assert_eq!(decoded, vec![(":method".to_owned(), "GET".to_owned())]);
    assert!(decoder.table().is_empty(), "shrink to 0 evicted entries");
    assert_eq!(decoder.table().max_size(), 4096);
    assert_eq!(decoder.table().advertised_max_size(), 4096);

    // Growing past the advertised ceiling still fails even after shrinking.
    let mut bad_block = Vec::new();
    encode_integer(0, 5, 0x20, &mut bad_block);
    encode_integer(4097, 5, 0x20, &mut bad_block);
    assert!(decoder.decode(&bad_block).is_err());
}

#[test]
fn sensitive_headers_use_never_indexed_literal_and_stay_out_of_dynamic_table() {
    let mut encoder = HpackEncoder::new();
    let mut decoder = HpackDecoder::new();
    let sensitive = [
        ("authorization", "Bearer super-secret-token"),
        ("proxy-authorization", "Basic dXNlcjpwYXNz"),
        ("cookie", "session=xyz123"),
        ("set-cookie", "session=abc456; HttpOnly"),
    ];

    for (name, value) in sensitive {
        let block = encoder.encode([(name, value)]);
        assert_eq!(
            block[0] & 0xF0,
            0x10,
            "{name} must use never-indexed prefix 0x10, got {:#x}",
            block[0]
        );
        assert!(
            encoder.table().is_empty(),
            "{name} must never enter the encoder dynamic table"
        );
        let decoded = decoder.decode(&block).expect("decode never-indexed");
        assert_eq!(decoded, vec![(name.to_owned(), value.to_owned())]);
        assert!(
            decoder.table().is_empty(),
            "{name} must never enter the decoder dynamic table"
        );
    }
}

#[test]
fn obs_text_header_values_decode_with_exact_octet_accounting() {
    // RFC 9110 §5.5 allows obs-text (0x80..=0xFF) in header values.
    let mut encoder = HpackEncoder::new();
    let raw_value = b"caf\xe9-\xff";
    let block = encoder.encode_bytes([(b"x-latin1".as_slice(), raw_value.as_slice())]);
    assert_eq!(encoder.table().size(), 8 + raw_value.len() + 32);

    let mut decoder = HpackDecoder::new();
    let decoded_bytes = decoder
        .decode_bytes_with_limit(&block, 1024)
        .expect("raw obs-text decode");
    assert_eq!(
        decoded_bytes,
        vec![(
            Bytes::from_static(b"x-latin1"),
            Bytes::from_static(raw_value)
        )]
    );
    assert_eq!(
        decoder.table().size(),
        8 + raw_value.len() + 32,
        "dynamic table accounting must remain byte-exact for obs-text"
    );

    // String API maps obs-text without killing the connection.
    let mut string_decoder = HpackDecoder::new();
    let decoded_strings = string_decoder
        .decode_with_limit(&block, 1024)
        .expect("string decode");
    assert_eq!(
        decoded_strings,
        vec![("x-latin1".to_owned(), "caf\u{00e9}-\u{00ff}".to_owned())]
    );
}
