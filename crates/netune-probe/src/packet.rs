//! Pure Ethernet/IPv4/TCP parsing. No sockets, no unsafe — so it can be tested
//! with hand-built frames.
//!
//! Only what the probe needs is parsed: the 4-tuple (to filter), and the TCP
//! header fields that describe the segment (flags, sequence, payload length).
//! Anything else — IPv6, IP options, VLAN tags, fragmentation — is reported as
//! `None` rather than guessed at.

/// `FIN`.
pub const FLAG_FIN: u8 = 0x01;
/// `SYN`.
pub const FLAG_SYN: u8 = 0x02;
/// `RST`.
pub const FLAG_RST: u8 = 0x04;
/// `PSH`.
pub const FLAG_PSH: u8 = 0x08;
/// `ACK`.
pub const FLAG_ACK: u8 = 0x10;

const ETHERTYPE_IPV4: u16 = 0x0800;
const IPPROTO_TCP: u8 = 6;
const ETH_HEADER_LEN: usize = 14;
const IPV4_MIN_HEADER_LEN: usize = 20;
const TCP_MIN_HEADER_LEN: usize = 20;

/// Maximum TCP payload size that fits in an IPv4 packet with minimal 20-byte
/// IPv4 and 20-byte TCP headers (`u16::MAX - 40 = 65_495` bytes).
pub const MAX_IPV4_TCP_PAYLOAD: usize =
    (u16::MAX as usize) - IPV4_MIN_HEADER_LEN - TCP_MIN_HEADER_LEN;

/// A parsed TCP segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpSegment {
    /// Source IPv4 address and TCP port.
    pub source: ([u8; 4], u16),
    /// Destination IPv4 address and TCP port.
    pub destination: ([u8; 4], u16),
    /// TCP sequence number.
    pub seq: u32,
    /// TCP acknowledgement number.
    pub ack: u32,
    /// TCP header flags byte.
    pub flags: u8,
    /// TCP payload byte length.
    pub payload_len: u32,
}

impl TcpSegment {
    pub(crate) const fn is_data_payload(payload_len: u32) -> bool {
        payload_len > 0
    }

    pub(crate) const fn is_bare_ack_fields(payload_len: u32, flags: u8) -> bool {
        payload_len == 0 && flags & FLAG_ACK != 0
    }

    /// Whether this segment carried application data.
    pub const fn carries_data(&self) -> bool {
        Self::is_data_payload(self.payload_len)
    }

    /// Whether this segment is a bare acknowledgement.
    pub const fn is_bare_ack(&self) -> bool {
        Self::is_bare_ack_fields(self.payload_len, self.flags)
    }
}

/// Parse one Ethernet frame into a TCP segment.
///
/// `None` for anything the probe does not model: a non-IPv4 frame, a
/// non-TCP transport, a fragmented datagram, or a frame too short to contain
/// the headers it claims.
pub fn parse_ethernet_ipv4_tcp(frame: &[u8]) -> Option<TcpSegment> {
    if frame.len() < ETH_HEADER_LEN {
        return None;
    }
    // A VLAN tag shifts the network header by 4 bytes.
    let mut offset = ETH_HEADER_LEN;
    let mut ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    if ethertype == 0x8100 || ethertype == 0x88A8 {
        if frame.len() < offset + 4 {
            return None;
        }
        ethertype = u16::from_be_bytes([frame[16], frame[17]]);
        offset += 4;
    }
    if ethertype != ETHERTYPE_IPV4 {
        return None;
    }
    if frame.len() < offset + 20 {
        return None;
    }
    let ip = &frame[offset..];
    let version = ip[0] >> 4;
    if version != 4 {
        return None;
    }
    let header_len = usize::from(ip[0] & 0x0F) * 4;
    if header_len < 20 || ip.len() < header_len {
        return None;
    }
    // Fragmented datagrams (either MF set or non-zero fragment offset) do not
    // carry a complete transport segment in this single frame.
    let flags_frag = u16::from_be_bytes([ip[6], ip[7]]);
    if flags_frag & 0x3FFF != 0 {
        return None;
    }
    if ip[9] != IPPROTO_TCP {
        return None;
    }
    let total_len = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
    if total_len < header_len {
        return None;
    }
    let source_ip = [ip[12], ip[13], ip[14], ip[15]];
    let destination_ip = [ip[16], ip[17], ip[18], ip[19]];

    let tcp = ip.get(header_len..)?;
    if tcp.len() < TCP_MIN_HEADER_LEN {
        return None;
    }
    let source_port = u16::from_be_bytes([tcp[0], tcp[1]]);
    let destination_port = u16::from_be_bytes([tcp[2], tcp[3]]);
    let seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
    let ack = u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]);
    let data_offset = usize::from(tcp[12] >> 4) * 4;
    if data_offset < TCP_MIN_HEADER_LEN || tcp.len() < data_offset {
        return None;
    }
    let headers_len = header_len + data_offset;
    if total_len < headers_len {
        return None;
    }
    let flags = tcp[13];

    // Trust the IP total length when it is consistent with the frame; a NIC can
    // pad a frame to the Ethernet minimum, and padding is not payload.
    let ip_available = ip.len().min(total_len);
    let payload_len = ip_available.saturating_sub(headers_len);

    Some(TcpSegment {
        source: (source_ip, source_port),
        destination: (destination_ip, destination_port),
        seq,
        ack,
        flags,
        payload_len: payload_len as u32,
    })
}

/// Whether `segment` belongs to the connection identified by `local` and
/// `remote` (either direction).
pub fn matches_flow(
    segment: &TcpSegment,
    local: ([u8; 4], u16),
    remote: ([u8; 4], u16),
) -> Option<bool> {
    if segment.source == local && segment.destination == remote {
        Some(true)
    } else if segment.source == remote && segment.destination == local {
        Some(false)
    } else {
        None
    }
}

// ---- construction (the injection half) -----------------------------------
//
// The parser's dual: bytes out, structured spec in. This is the first piece
// of the "change behaviour / forge" capability set: a pure frame builder
// that makes RST injection, forged seq/ack, and window manipulation
// *constructible and testable offline* (zero privileges, no socket). The
// privileged `send` path lives behind a feature — the default build of this
// crate stays receive-only, exactly as the daemon must never carry
// packet-sniffing authority.
//
// Invariants, chosen so `parse(build(spec)) == spec-ish` holds and so every
// field a fingerprint would read is the sender's own choice:
// - No IPv4 options, no TCP options (data offset 5): the minimum frame. A
//   forged segment does not need to look like any *other* sender's options;
//   it needs to be internally consistent.
// - Both the IPv4 header checksum (RFC 1071) and the TCP segment checksum over
//   the IPv4 pseudo-header (RFC 9293 §3.1) are computed so kernels and
//   middleboxes that validate checksums accept the frame.
// - Nothing here invents values: every field of [`FrameSpec`] is explicit.

/// A minimal Ethernet+IPv4+TCP frame to construct, by field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameSpec {
    /// Source MAC (6 bytes).
    pub source_mac: [u8; 6],
    /// Destination MAC (6 bytes).
    pub destination_mac: [u8; 6],
    /// Source IPv4 address and TCP port.
    pub source: ([u8; 4], u16),
    /// Destination IPv4 address and TCP port.
    pub destination: ([u8; 4], u16),
    /// TCP sequence number.
    pub seq: u32,
    /// TCP acknowledgement number.
    pub ack: u32,
    /// TCP header flags (`FLAG_*` ORed together).
    pub flags: u8,
    /// Advertised receive window.
    pub window: u16,
    /// Application payload.
    pub payload: &'static [u8],
}

/// Build an Ethernet + IPv4 + TCP frame from `spec`, returning `None` if the
/// payload exceeds [`MAX_IPV4_TCP_PAYLOAD`].
///
/// Pure: no allocation beyond the returned buffer, no clock, no socket. Both
/// the IPv4 header checksum (header length 20, no options) and the RFC 9293
/// IPv4+TCP pseudo-header checksum are computed over the built bytes.
pub fn try_build_ethernet_ipv4_tcp(spec: &FrameSpec) -> Option<Vec<u8>> {
    let tcp_len = u16::try_from(TCP_MIN_HEADER_LEN.checked_add(spec.payload.len())?).ok()?;
    let ip_total_len =
        u16::try_from(IPV4_MIN_HEADER_LEN.checked_add(usize::from(tcp_len))?).ok()?;
    Some(build_frame_with_len(spec, spec.payload, ip_total_len))
}

/// Build an Ethernet + IPv4 + TCP frame from `spec`.
///
/// Pure: no allocation beyond the returned buffer, no clock, no socket. Both
/// the IPv4 header checksum (header length 20, no options) and the RFC 9293
/// IPv4+TCP pseudo-header checksum are computed over the built bytes.
///
/// Payloads longer than [`MAX_IPV4_TCP_PAYLOAD`] are clamped so the IPv4
/// `total_len` field never wraps `u16`; use [`try_build_ethernet_ipv4_tcp`] to
/// reject oversized payloads instead.
pub fn build_ethernet_ipv4_tcp(spec: &FrameSpec) -> Vec<u8> {
    let clamped_len = spec.payload.len().min(MAX_IPV4_TCP_PAYLOAD);
    let payload = &spec.payload[..clamped_len];
    let ip_total_len = (IPV4_MIN_HEADER_LEN + TCP_MIN_HEADER_LEN + clamped_len) as u16;
    build_frame_with_len(spec, payload, ip_total_len)
}

fn build_frame_with_len(spec: &FrameSpec, payload: &[u8], ip_total_len: u16) -> Vec<u8> {
    let mut frame = Vec::with_capacity(ETH_HEADER_LEN + usize::from(ip_total_len));
    // IEEE 802.3 Ethernet header: destination MAC (0..6), source MAC (6..12), EtherType (12..14).
    frame.extend_from_slice(&spec.destination_mac);
    frame.extend_from_slice(&spec.source_mac);
    frame.extend_from_slice(&ETHERTYPE_IPV4.to_be_bytes());

    // IPv4 header, checksum computed after the fixed fields are placed.
    let ip_start = frame.len();
    frame.extend_from_slice(&[0x45, 0x00]); // version 4, IHL 5, DSCP/ECN 0
    frame.extend_from_slice(&ip_total_len.to_be_bytes());
    frame.extend_from_slice(&[0x00, 0x00]); // identification
    frame.extend_from_slice(&[0x40, 0x00]); // don't fragment, no offset
    frame.push(64); // TTL
    frame.push(IPPROTO_TCP);
    frame.extend_from_slice(&[0x00, 0x00]); // checksum placeholder
    frame.extend_from_slice(&spec.source.0);
    frame.extend_from_slice(&spec.destination.0);
    let checksum = ipv4_checksum(&frame[ip_start..]);
    frame[ip_start + 10..ip_start + 12].copy_from_slice(&checksum.to_be_bytes());

    // TCP header and payload, followed by RFC 9293 pseudo-header checksum.
    let tcp_start = frame.len();
    frame.extend_from_slice(&spec.source.1.to_be_bytes());
    frame.extend_from_slice(&spec.destination.1.to_be_bytes());
    frame.extend_from_slice(&spec.seq.to_be_bytes());
    frame.extend_from_slice(&spec.ack.to_be_bytes());
    frame.push(0x50); // data offset 5 words = 20 bytes
    frame.push(spec.flags);
    frame.extend_from_slice(&spec.window.to_be_bytes());
    frame.extend_from_slice(&[0x00, 0x00]); // checksum placeholder
    frame.extend_from_slice(&[0x00, 0x00]); // urgent pointer
    frame.extend_from_slice(payload);
    let tcp_sum = tcp_checksum(spec.source.0, spec.destination.0, &frame[tcp_start..]);
    frame[tcp_start + 16..tcp_start + 18].copy_from_slice(&tcp_sum.to_be_bytes());
    frame
}

fn ones_complement_acc(mut sum: u32, bytes: &[u8]) -> u32 {
    let mut chunks = bytes.chunks_exact(2);
    for pair in &mut chunks {
        sum += u32::from(u16::from_be_bytes([pair[0], pair[1]]));
    }
    if let [last] = chunks.remainder() {
        sum += u32::from(u16::from_be_bytes([*last, 0]));
    }
    sum
}

fn fold_ones_complement(mut sum: u32) -> u16 {
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    sum as u16
}

fn ipv4_tcp_pseudo_header_sum(source_ip: [u8; 4], destination_ip: [u8; 4], tcp_len: u16) -> u32 {
    let mut sum = 0u32;
    sum = ones_complement_acc(sum, &source_ip);
    sum = ones_complement_acc(sum, &destination_ip);
    sum += u32::from(IPPROTO_TCP);
    sum += u32::from(tcp_len);
    sum
}

/// The IPv4 header checksum (RFC 1071): 16-bit one's-complement sum of the
/// header, folded, complemented. The checksum field itself must be zero
/// while summing — `header` is the full 20-byte header with the placeholder
/// in place.
fn ipv4_checksum(header: &[u8]) -> u16 {
    debug_assert!(
        header.len() >= IPV4_MIN_HEADER_LEN && header.len().is_multiple_of(2),
        "an IPv4 header is at least 20 bytes and even-length"
    );
    !fold_ones_complement(ones_complement_acc(0, header))
}

/// RFC 9293 §3.1 IPv4+TCP checksum over the IPv4 pseudo-header and the full TCP
/// segment (header with zero checksum field + payload).
fn tcp_checksum(source_ip: [u8; 4], destination_ip: [u8; 4], tcp_segment: &[u8]) -> u16 {
    debug_assert!(tcp_segment.len() >= TCP_MIN_HEADER_LEN);
    debug_assert!(tcp_segment.len() <= usize::from(u16::MAX));
    let pseudo = ipv4_tcp_pseudo_header_sum(source_ip, destination_ip, tcp_segment.len() as u16);
    !fold_ones_complement(ones_complement_acc(pseudo, tcp_segment))
}

/// Verify an IPv4 header checksum. `true` for an even-length header of at least
/// 20 bytes whose RFC 1071 checksum field is valid.
pub fn ipv4_checksum_ok(header: &[u8]) -> bool {
    if header.len() < IPV4_MIN_HEADER_LEN || !header.len().is_multiple_of(2) {
        return false;
    }
    fold_ones_complement(ones_complement_acc(0, header)) == 0xFFFF
}

/// Verify a TCP checksum over an IPv4 pseudo-header and TCP segment (RFC 9293 §3.1).
pub fn tcp_checksum_ok(source_ip: [u8; 4], destination_ip: [u8; 4], tcp_segment: &[u8]) -> bool {
    if tcp_segment.len() < TCP_MIN_HEADER_LEN {
        return false;
    }
    let Ok(tcp_len) = u16::try_from(tcp_segment.len()) else {
        return false;
    };
    let pseudo = ipv4_tcp_pseudo_header_sum(source_ip, destination_ip, tcp_len);
    fold_ones_complement(ones_complement_acc(pseudo, tcp_segment)) == 0xFFFF
}

#[cfg(test)]
mod tests;
