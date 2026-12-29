use super::*;

#[test]
fn chrome_pseudo_header_ordering() {
    let fp = H2Fingerprint::chrome();
    let extra = [("user-agent".into(), "Mozilla/5.0".into())];
    let headers = fp.order_request_headers("GET", "example.com", "https", "/index.html", &extra, 0);

    assert_eq!(headers[0], (":method", "GET"));
    assert_eq!(headers[1], (":authority", "example.com"));
    assert_eq!(headers[2], (":scheme", "https"));
    assert_eq!(headers[3], (":path", "/index.html"));
    assert_eq!(headers[4], ("user-agent", "Mozilla/5.0"));
}

#[test]
fn firefox_pseudo_header_ordering() {
    let fp = H2Fingerprint::firefox();
    let headers = fp.order_request_headers("POST", "api.local", "https", "/v1/submit", &[], 0);
    assert_eq!(headers[0], (":method", "POST"));
    assert_eq!(headers[1], (":path", "/v1/submit"));
    assert_eq!(headers[2], (":authority", "api.local"));
    assert_eq!(headers[3], (":scheme", "https"));
}

/// The Go identity is the one stack that leads with `:authority`, and its
/// SETTINGS set is four entries in Go's `writeSettings` order — the values
/// live-captured from the 1.5.3 `agy` client. Freezing them here means a
/// change to `go()` can only be a deliberate one.
#[test]
fn go_identity_matches_the_captured_antigravity_cli_framing() {
    let fp = H2Fingerprint::go();
    assert_eq!(fp.connection.name, "go-nethttp");
    assert_eq!(
        fp.connection.settings,
        vec![(2, 0), (4, 4_194_304), (5, 1_048_576), (6, 10_485_760)]
    );
    assert_eq!(
        fp.connection.initial_connection_window_update,
        Some(1_073_741_824)
    );
    assert!(
        !fp.connection.send_priority_frames,
        "Go never sends PRIORITY frames"
    );

    let extra = [
        ("authorization".to_string(), "Bearer x".to_string()),
        ("content-type".to_string(), "application/json".to_string()),
        ("accept-encoding".to_string(), "gzip".to_string()),
    ];
    let headers = fp.order_request_headers(
        "POST",
        "daily-cloudcode-pa.googleapis.com",
        "https",
        "/v1internal:loadCodeAssist",
        &extra,
        0,
    );
    assert_eq!(
        headers[0],
        (":authority", "daily-cloudcode-pa.googleapis.com")
    );
    assert_eq!(headers[1], (":method", "POST"));
    assert_eq!(headers[2], (":path", "/v1internal:loadCodeAssist"));
    assert_eq!(headers[3], (":scheme", "https"));
    // The application's own headers are the shuffled map; the
    // transport-stamped `accept-encoding: gzip` is pinned at the tail,
    // exactly where Go's EncodeHeaders puts it.
    assert_eq!(headers.len(), 7);
    let mut middle: Vec<&str> = headers[4..6].iter().map(|(name, _)| *name).collect();
    middle.sort_unstable();
    assert_eq!(middle, ["authorization", "content-type"]);
    assert_eq!(
        headers[6],
        ("accept-encoding", "gzip"),
        "the transport-stamped header is the fixed tail, never shuffled"
    );
}

/// [INV-CUSTOM-22]: the go-nethttp profile varies the caller's map
/// headers per request the way Go's map iterator does — a rotation of
/// the caller's order by a per-request offset — while the
/// transport-stamped tail stays fixed. Same seed, same rotation;
/// different request seed (the client mixes the stream id in), a
/// different rotation; the multiset never changes, and the offset's
/// collapse rule (offset >= n → insertion order) is honored.
#[test]
fn go_regular_header_order_varies_per_request_and_is_reproducible() {
    let fp = H2Fingerprint::go();
    let extra = [
        ("authorization".to_string(), "Bearer x".to_string()),
        ("content-type".to_string(), "application/json".to_string()),
        ("x-trace-id".to_string(), "t-1".to_string()),
        ("x-app-version".to_string(), "2026.1".to_string()),
        ("accept-encoding".to_string(), "gzip".to_string()),
        ("user-agent".to_string(), "Go-http-client/2.0".to_string()),
    ];
    let map_names = |headers: &[_]| {
        headers[4..8]
            .iter()
            .map(|(name, _)| *name)
            .collect::<Vec<_>>()
    };

    // Offsets for these seeds, derived the way `rotate_like_go_map`
    // derives them (splitmix stream, `& 7`): seed 7 -> 7, 7^1 = 6 -> 0,
    // 7^3 = 4 -> 2. Offsets 6 and 7 are past the four-entry map, so they
    // collapse to rotation 0 — the insertion order itself, exactly what
    // a Go iterator scanning empty cells before wrapping produces.
    let first = fp.order_request_headers("POST", "a", "https", "/p", &extra, 7);
    let first_again = fp.order_request_headers("POST", "a", "https", "/p", &extra, 7);
    assert_eq!(first, first_again, "a seed reproduces the exact rotation");
    assert_eq!(
        map_names(&first),
        [
            "authorization",
            "content-type",
            "x-trace-id",
            "x-app-version"
        ],
        "seed 7 draws offset 7 >= 4: the insertion order itself"
    );

    let stream_one = fp.order_request_headers("POST", "a", "https", "/p", &extra, 7 ^ 1);
    assert_eq!(
        map_names(&stream_one),
        [
            "authorization",
            "content-type",
            "x-trace-id",
            "x-app-version"
        ],
        "seed 6 draws offset 6 >= 4: collapses to rotation 0 as well"
    );
    let stream_three = fp.order_request_headers("POST", "a", "https", "/p", &extra, 7 ^ 3);
    assert_eq!(
        map_names(&stream_three),
        [
            "x-trace-id",
            "x-app-version",
            "authorization",
            "content-type"
        ],
        "seed 4 draws offset 2: rotation 2 of the insertion order"
    );

    // The multiset is preserved by every rotation, and the stamped
    // tail keeps Go's fixed order in every one of them.
    for headers in [first, stream_one, stream_three] {
        let mut names: Vec<&str> = headers[4..].iter().map(|(name, _)| *name).collect();
        names.sort_unstable();
        assert_eq!(
            names,
            [
                "accept-encoding",
                "authorization",
                "content-type",
                "user-agent",
                "x-app-version",
                "x-trace-id"
            ]
        );
        assert_eq!(
            headers[8..],
            [
                ("accept-encoding", "gzip"),
                ("user-agent", "Go-http-client/2.0")
            ],
            "the stamped tail is content-length-order: accept-encoding, then user-agent"
        );
    }
}

/// The rotation set is the fingerprint-relevant property Go's map
/// iteration has and an arbitrary shuffle lacks: within one connection,
/// every emitted order is a rotation of one fixed base order, so the
/// distinct orders never exceed the entry count. A Fisher-Yates shuffle
/// would fail this; a regime correlating order across requests cannot
/// distinguish netune from Go by order-set size.
#[test]
fn go_orders_across_a_connection_are_rotations_of_one_base() {
    let fp = H2Fingerprint::go();
    let extra = [
        ("authorization".to_string(), "Bearer x".to_string()),
        ("content-type".to_string(), "application/json".to_string()),
        ("x-trace-id".to_string(), "t-1".to_string()),
        ("x-app-version".to_string(), "2026.1".to_string()),
    ];
    let base: Vec<&str> = extra.iter().map(|(name, _)| name.as_str()).collect();

    let mut distinct: Vec<Vec<&str>> = Vec::new();
    for stream_id in 1..=64u64 {
        let headers =
            fp.order_request_headers("POST", "a", "https", "/p", &extra, 0xC0FFEE ^ stream_id);
        let map: Vec<&str> = headers[4..8].iter().map(|(name, _)| *name).collect();
        // Every emitted order is a rotation of the caller's order.
        let rotation = base
            .iter()
            .position(|name| *name == map[0])
            .expect("the first header is one of the map's own");
        let rotated: Vec<&str> = base[rotation..]
            .iter()
            .chain(base[..rotation].iter())
            .copied()
            .collect();
        assert_eq!(
            map, rotated,
            "stream {stream_id}: the order is rotation {rotation} of the base"
        );
        if !distinct.contains(&map) {
            distinct.push(map);
        }
    }
    assert!(
        distinct.len() <= base.len(),
        "at most n distinct orders across a connection (Go's rotation set), got {}",
        distinct.len()
    );
    assert!(
        distinct.len() >= 2,
        "the orders vary across requests, not one fixed order"
    );
}

/// The stamped tail skips names the request does not carry and keeps the
/// profile's declared order among those it does (`content-length` before
/// `accept-encoding` before `user-agent`) — Go writes only what it has.
#[test]
fn go_stamped_tail_skips_absent_names_and_keeps_declared_order() {
    let fp = H2Fingerprint::go();
    let extra = [
        ("user-agent".to_string(), "Go-http-client/2.0".to_string()),
        ("content-type".to_string(), "application/json".to_string()),
        ("content-length".to_string(), "12".to_string()),
        ("authorization".to_string(), "Bearer x".to_string()),
    ];
    let headers = fp.order_request_headers("POST", "a", "https", "/p", &extra, 3);
    let names: Vec<&str> = headers[4..].iter().map(|(name, _)| *name).collect();
    assert_eq!(names.len(), 4);
    assert_eq!(
        names[2..],
        ["content-length", "user-agent"],
        "content-length then user-agent, accept-encoding skipped"
    );
    let mut middle: Vec<&str> = names[..2].to_vec();
    middle.sort_unstable();
    assert_eq!(middle, ["authorization", "content-type"]);
}

/// [INV-CUSTOM-21]: `Fixed` is a named policy — named headers lead in the
/// declared order, unnamed headers keep their relative order after them.
#[test]
fn fixed_regular_header_order_is_declared_policy() {
    let mut fp = H2Fingerprint::chrome();
    fp.request.regular_header_order = RegularHeaderOrder::Fixed(&["content-type", "host"]);
    let extra = [
        ("x-custom".to_string(), "1".to_string()),
        ("host".to_string(), "a".to_string()),
        ("content-type".to_string(), "json".to_string()),
        ("x-other".to_string(), "2".to_string()),
    ];
    let headers = fp.order_request_headers("GET", "a", "https", "/", &extra, 0);
    let regular: Vec<&str> = headers[4..].iter().map(|(name, _)| *name).collect();
    assert_eq!(regular, ["content-type", "host", "x-custom", "x-other"]);
}
