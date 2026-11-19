//! Dual-stack IPv6 transport codecs, Router Advertisement / NDP routing, and
//! CIDR packet filtering (`#![no_std]`).
//!
//! Provides RFC 8200 IPv6 header, TCP-over-IPv6, and UDP-over-IPv6 codecs
//! (strictly rejecting zero UDPv6 checksums per RFC 8200 §8.1), RFC 4861
//! ICMPv6 Router Advertisement parsing (`hop_limit == 255` and zero-length
//! option hardening), a bounded 16-entry NDP neighbor cache, static/RA default
//! gateway routing, and a longest-prefix-first 5-tuple IPv6 CIDR firewall
//! (`FirewallV6Table`).

use cuttle_contracts::{
    FilterAction, TcpSegmentView, Verdict, IP_PROTO_TCP, IP_PROTO_UDP,
};

/// IPv6 fixed header length (`40` bytes, RFC 8200 §3).
pub const IPV6_HEADER_LEN: usize = 40;
/// Ethernet II EtherType for IPv6 (`0x86DD`).
pub const IPV6_ETHERTYPE: u16 = 0x86DD;
/// IPv6 Next Header protocol number for ICMPv6 (`58`, RFC 4443).
pub const IPV6_PROTO_ICMPV6: u8 = 58;
/// ICMPv6 Echo Request type (`128`, RFC 4443).
pub const ICMPV6_TYPE_ECHO_REQUEST: u8 = 128;
/// ICMPv6 Echo Reply type (`129`, RFC 4443).
pub const ICMPV6_TYPE_ECHO_REPLY: u8 = 129;
/// ICMPv6 Router Solicitation type (`133`, RFC 4861).
pub const ICMPV6_TYPE_ROUTER_SOLICITATION: u8 = 133;
/// ICMPv6 Router Advertisement type (`134`, RFC 4861).
pub const ICMPV6_TYPE_ROUTER_ADVERTISEMENT: u8 = 134;
/// ICMPv6 Neighbor Solicitation type (`135`, RFC 4861).
pub const ICMPV6_TYPE_NEIGHBOR_SOLICITATION: u8 = 135;
/// ICMPv6 Neighbor Advertisement type (`136`, RFC 4861).
pub const ICMPV6_TYPE_NEIGHBOR_ADVERTISEMENT: u8 = 136;

/// NDP option type: Source Link-Layer Address (`1`, RFC 4861 §4.6.1).
pub const NDP_OPT_SOURCE_LLA: u8 = 1;
/// NDP option type: Target Link-Layer Address (`2`, RFC 4861 §4.6.1).
pub const NDP_OPT_TARGET_LLA: u8 = 2;
/// NDP option type: Prefix Information (`3`, RFC 4861 §4.6.2).
pub const NDP_OPT_PREFIX_INFO: u8 = 3;
/// NDP option type: MTU (`5`, RFC 4861 §4.6.4).
pub const NDP_OPT_MTU: u8 = 5;

/// Minimum IPv6 link MTU (`1280` bytes, RFC 8200 §5).
pub const IPV6_MIN_MTU: u32 = 1280;
/// Maximum standard Ethernet IPv6 payload (`1500 - 40 = 1460` bytes).
pub const IPV6_MAX_ETHERNET_PAYLOAD: usize = 1460;
/// Maximum number of entries in [`NdpNeighborCache`].
pub const NDP_CACHE_CAPACITY: usize = 16;
/// Maximum number of on-link prefixes tracked by [`Ipv6RouteTable`].
pub const IPV6_MAX_PREFIXES: usize = 4;
/// Maximum ASCII length of an IPv6 address literal (`8*4 + 7 = 39` bytes).
pub const IPV6_ADDR_STR_MAX: usize = 39;
/// Maximum ASCII length of an IPv6 firewall rule text line (`192` bytes).
pub const IPV6_RULE_STR_MAX: usize = 192;

/// All-nodes link-local IPv6 multicast address (`ff02::1`).
pub const IPV6_ALL_NODES_MULTICAST: [u8; 16] = [
    0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
];

/// All-routers link-local IPv6 multicast address (`ff02::2`).
pub const IPV6_ALL_ROUTERS_MULTICAST: [u8; 16] = [
    0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
];

/// Dual-stack IPv4 or IPv6 network address.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum IpAddr {
    /// 32-bit IPv4 address.
    V4([u8; 4]),
    /// 128-bit IPv6 address.
    V6([u8; 16]),
}

impl IpAddr {
    /// Unspecified IPv4 address (`0.0.0.0`).
    pub const UNSPECIFIED_V4: Self = Self::V4([0; 4]);
    /// Unspecified IPv6 address (`::`).
    pub const UNSPECIFIED_V6: Self = Self::V6([0; 16]);

    /// True if this address is `0.0.0.0` or `::`.
    #[inline]
    pub const fn is_unspecified(&self) -> bool {
        match self {
            Self::V4(b) => b[0] == 0 && b[1] == 0 && b[2] == 0 && b[3] == 0,
            Self::V6(b) => {
                b[0] == 0
                    && b[1] == 0
                    && b[2] == 0
                    && b[3] == 0
                    && b[4] == 0
                    && b[5] == 0
                    && b[6] == 0
                    && b[7] == 0
                    && b[8] == 0
                    && b[9] == 0
                    && b[10] == 0
                    && b[11] == 0
                    && b[12] == 0
                    && b[13] == 0
                    && b[14] == 0
                    && b[15] == 0
            }
        }
    }

    /// True if this is an IPv4 address.
    #[inline]
    pub const fn is_v4(&self) -> bool {
        matches!(self, Self::V4(_))
    }

    /// True if this is an IPv6 address.
    #[inline]
    pub const fn is_v6(&self) -> bool {
        matches!(self, Self::V6(_))
    }

    /// Return the IPv4 octets if this is [`IpAddr::V4`].
    #[inline]
    pub const fn as_v4(&self) -> Option<[u8; 4]> {
        match *self {
            Self::V4(b) => Some(b),
            Self::V6(_) => None,
        }
    }

    /// Return the IPv6 octets if this is [`IpAddr::V6`].
    #[inline]
    pub const fn as_v6(&self) -> Option<[u8; 16]> {
        match *self {
            Self::V4(_) => None,
            Self::V6(b) => Some(b),
        }
    }

    /// Encode this address as a canonical 16-byte key (`::ffff:a.b.c.d` for IPv4,
    /// raw 16 bytes for IPv6) for dual-stack rate-limiting and HMAC binding.
    #[inline]
    pub const fn to_canonical_16(&self) -> [u8; 16] {
        match *self {
            Self::V4(b) => [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, b[0], b[1], b[2], b[3]],
            Self::V6(b) => b,
        }
    }
}

/// Errors produced by IPv6 header, TCPv6/UDPv6, RA/NDP, and IPv6 firewall codecs.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Ipv6Error {
    /// Empty input slice.
    Empty,
    /// Input is shorter than the required fixed header length.
    TooShort,
    /// IPv6 version nibble is not `6`.
    InvalidVersion,
    /// Payload length exceeds the caller's MTU or protocol maximum (`65535`).
    OversizedPayload,
    /// Stated payload or option length extends past the input slice.
    TruncatedPayload,
    /// IPv6 Hop Limit is `0`.
    ZeroHopLimit,
    /// Upper-layer or ICMPv6 checksum does not match.
    InvalidChecksum,
    /// UDP-over-IPv6 header carried a zero checksum (forbidden by RFC 8200 §8.1).
    ZeroUdpChecksum,
    /// Length field inside UDP or TCP header is invalid.
    InvalidLength,
    /// TCP data offset is smaller than `5` (`20` bytes) or exceeds segment length.
    InvalidDataOffset,
    /// Output buffer cannot hold the encoded packet without truncation.
    BufferTooSmall,
    /// ICMPv6 NDP/RA message did not carry `hop_limit == 255` (RFC 4861).
    InvalidHopLimit,
    /// ICMPv6 type or code does not match the expected message type.
    InvalidIcmpType,
    /// NDP option carried a zero length (infinite-loop DoS) or illegal size.
    InvalidOptionLength,
    /// NDP option extends beyond the ICMPv6 payload.
    OversizedOption,
    /// NDP MTU option is below [`IPV6_MIN_MTU`] (`1280`).
    InvalidMtu,
    /// CIDR prefix length exceeds `128`.
    InvalidCidrPrefix,
    /// IPv6 address syntax or scope (e.g. non-link-local RA source) is invalid.
    InvalidAddress,
    /// Fixed-capacity table is full.
    TableFull,
    /// Firewall rule text or parameters are malformed or oversized.
    MalformedRule,
}

/// Parsed RFC 8200 40-byte IPv6 fixed header.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Ipv6HeaderView {
    /// 8-bit Traffic Class field.
    pub traffic_class: u8,
    /// 20-bit Flow Label field.
    pub flow_label: u32,
    /// 16-bit Payload Length in bytes.
    pub payload_len: u16,
    /// Next Header protocol number (`6` = TCP, `17` = UDP, `58` = ICMPv6).
    pub next_header: u8,
    /// Hop Limit (`1..=255` on valid packets).
    pub hop_limit: u8,
    /// 128-bit source IPv6 address.
    pub src: [u8; 16],
    /// 128-bit destination IPv6 address.
    pub dst: [u8; 16],
}

/// True if `addr` is an IPv6 link-local unicast address (`fe80::/10`).
#[inline]
pub const fn is_ipv6_link_local(addr: &[u8; 16]) -> bool {
    addr[0] == 0xfe && (addr[1] & 0xc0) == 0x80
}

/// True if `addr` is an IPv6 multicast address (`ff00::/8`).
#[inline]
pub const fn is_ipv6_multicast(addr: &[u8; 16]) -> bool {
    addr[0] == 0xff
}

/// True if `addr` is the IPv6 loopback address (`::1`).
#[inline]
pub const fn is_ipv6_loopback(addr: &[u8; 16]) -> bool {
    addr[0] == 0
        && addr[1] == 0
        && addr[2] == 0
        && addr[3] == 0
        && addr[4] == 0
        && addr[5] == 0
        && addr[6] == 0
        && addr[7] == 0
        && addr[8] == 0
        && addr[9] == 0
        && addr[10] == 0
        && addr[11] == 0
        && addr[12] == 0
        && addr[13] == 0
        && addr[14] == 0
        && addr[15] == 1
}

/// Compute the solicited-node multicast address (`ff02::1:ffXX:XXXX`) for `target`.
#[inline]
pub const fn solicited_node_multicast(target: &[u8; 16]) -> [u8; 16] {
    [
        0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0xff, target[13], target[14], target[15],
    ]
}

/// Compute the RFC 2464 Ethernet multicast MAC (`33:33:XX:XX:XX:XX`) for an IPv6 multicast address.
#[inline]
pub const fn ipv6_multicast_mac(addr: &[u8; 16]) -> [u8; 6] {
    [0x33, 0x33, addr[12], addr[13], addr[14], addr[15]]
}

/// Parse an RFC 8200 IPv6 packet with strict MTU and bounds checking.
pub fn parse_ipv6_packet(pkt: &[u8]) -> Result<(Ipv6HeaderView, &[u8]), Ipv6Error> {
    parse_ipv6_packet_with_mtu(pkt, IPV6_MAX_ETHERNET_PAYLOAD)
}

/// Parse an RFC 8200 IPv6 packet rejecting payloads larger than `max_payload`.
pub fn parse_ipv6_packet_with_mtu(
    pkt: &[u8],
    max_payload: usize,
) -> Result<(Ipv6HeaderView, &[u8]), Ipv6Error> {
    if pkt.is_empty() {
        return Err(Ipv6Error::Empty);
    }
    if pkt.len() < IPV6_HEADER_LEN {
        return Err(Ipv6Error::TooShort);
    }
    if (pkt[0] >> 4) != 6 {
        return Err(Ipv6Error::InvalidVersion);
    }
    let traffic_class = ((pkt[0] & 0x0f) << 4) | (pkt[1] >> 4);
    let flow_label = (((pkt[1] & 0x0f) as u32) << 16) | ((pkt[2] as u32) << 8) | (pkt[3] as u32);
    let payload_len = u16::from_be_bytes([pkt[4], pkt[5]]);
    let plen = payload_len as usize;
    if plen > max_payload {
        return Err(Ipv6Error::OversizedPayload);
    }
    let Some(end) = IPV6_HEADER_LEN.checked_add(plen) else {
        return Err(Ipv6Error::OversizedPayload);
    };
    if end > pkt.len() {
        return Err(Ipv6Error::TruncatedPayload);
    }
    let next_header = pkt[6];
    let hop_limit = pkt[7];
    if hop_limit == 0 {
        return Err(Ipv6Error::ZeroHopLimit);
    }
    let mut src = [0u8; 16];
    src.copy_from_slice(&pkt[8..24]);
    let mut dst = [0u8; 16];
    dst.copy_from_slice(&pkt[24..40]);
    Ok((
        Ipv6HeaderView {
            traffic_class,
            flow_label,
            payload_len,
            next_header,
            hop_limit,
            src,
            dst,
        },
        &pkt[IPV6_HEADER_LEN..end],
    ))
}

/// Compute the RFC 8200 §8.1 16-bit one's-complement checksum over the 40-byte
/// IPv6 pseudo-header `(src, dst, upper_layer_len, next_header)` and `payload`,
/// optionally treating a 2-byte checksum field at `zero_field_offset` as zero.
pub fn ipv6_pseudo_checksum_zeroing(
    src: &[u8; 16],
    dst: &[u8; 16],
    next_header: u8,
    payload: &[u8],
    zero_field_offset: Option<usize>,
) -> u16 {
    let mut sum: u64 = 0;
    let mut i = 0usize;
    while i < 16 {
        sum += u16::from_be_bytes([src[i], src[i + 1]]) as u64;
        sum += u16::from_be_bytes([dst[i], dst[i + 1]]) as u64;
        i += 2;
    }
    let plen = u32::try_from(payload.len()).unwrap_or(u32::MAX) as u64;
    sum += plen >> 16;
    sum += plen & 0xFFFF;
    sum += next_header as u64;

    let mut p = 0usize;
    while p + 1 < payload.len() {
        let word = if zero_field_offset == Some(p) {
            0u16
        } else {
            u16::from_be_bytes([payload[p], payload[p + 1]])
        };
        sum += word as u64;
        p += 2;
    }
    if p < payload.len() {
        sum += (payload[p] as u64) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Compute the RFC 8200 §8.1 upper-layer checksum over `(src, dst, next_header, payload)`.
#[inline]
pub fn ipv6_pseudo_checksum(
    src: &[u8; 16],
    dst: &[u8; 16],
    next_header: u8,
    payload: &[u8],
) -> u16 {
    ipv6_pseudo_checksum_zeroing(src, dst, next_header, payload, None)
}

/// Parsed TCP header carried over IPv6 (RFC 9293 + RFC 8200 §8.1).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TcpV6Header {
    /// Source TCP port.
    pub src_port: u16,
    /// Destination TCP port.
    pub dst_port: u16,
    /// Sequence number.
    pub seq: u32,
    /// Acknowledgment number.
    pub ack: u32,
    /// Header length in 32-bit words (`5..=15`).
    pub data_offset: u8,
    /// TCP control flags (`FIN`, `SYN`, `RST`, `PSH`, `ACK`, `URG`).
    pub flags: u8,
    /// Receive window size.
    pub window: u16,
    /// Wire checksum value.
    pub checksum: u16,
    /// Urgent pointer.
    pub urgent_ptr: u16,
}

/// Zero-copy view of a validated TCP-over-IPv6 segment.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TcpV6SegmentView<'a> {
    /// Parsed fixed TCP header fields.
    pub header: TcpV6Header,
    /// Optional TCP header options (`0..=40` bytes).
    pub options: &'a [u8],
    /// TCP segment payload slice.
    pub payload: &'a [u8],
}

impl<'a> TcpV6SegmentView<'a> {
    /// Project into the locked [`cuttle_contracts::TcpSegmentView`] so the shared
    /// TCP state machine in [`crate::tcp`] handles IPv4 and IPv6 identically.
    #[inline]
    pub const fn to_contract_view(&self) -> TcpSegmentView<'a> {
        TcpSegmentView {
            src_port: self.header.src_port,
            dst_port: self.header.dst_port,
            seq: self.header.seq,
            ack: self.header.ack,
            header_len: self.header.data_offset.saturating_mul(4),
            flags: self.header.flags,
            window: self.header.window,
            checksum: self.header.checksum,
            urgent: self.header.urgent_ptr,
            payload: self.payload,
        }
    }
}

/// Parse and checksum-verify a TCP segment over IPv6 (RFC 8200 §8.1).
pub fn parse_tcp_v6<'a>(
    tcp: &'a [u8],
    src: &[u8; 16],
    dst: &[u8; 16],
) -> Result<TcpV6SegmentView<'a>, Ipv6Error> {
    if tcp.is_empty() {
        return Err(Ipv6Error::Empty);
    }
    if tcp.len() < 20 {
        return Err(Ipv6Error::TooShort);
    }
    if tcp.len() > u16::MAX as usize {
        return Err(Ipv6Error::OversizedPayload);
    }
    let data_offset = tcp[12] >> 4;
    let hdr_len = (data_offset as usize) * 4;
    if data_offset < 5 || hdr_len > tcp.len() {
        return Err(Ipv6Error::InvalidDataOffset);
    }
    let wire_ck = u16::from_be_bytes([tcp[16], tcp[17]]);
    let expected = ipv6_pseudo_checksum_zeroing(src, dst, IP_PROTO_TCP, tcp, Some(16));
    if wire_ck != expected {
        return Err(Ipv6Error::InvalidChecksum);
    }
    let header = TcpV6Header {
        src_port: u16::from_be_bytes([tcp[0], tcp[1]]),
        dst_port: u16::from_be_bytes([tcp[2], tcp[3]]),
        seq: u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]),
        ack: u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]),
        data_offset,
        flags: tcp[13] & 0x3F,
        window: u16::from_be_bytes([tcp[14], tcp[15]]),
        checksum: wire_ck,
        urgent_ptr: u16::from_be_bytes([tcp[18], tcp[19]]),
    };
    Ok(TcpV6SegmentView {
        header,
        options: &tcp[20..hdr_len],
        payload: &tcp[hdr_len..],
    })
}

/// Build a TCP-over-IPv6 segment into `out` with an RFC 8200 §8.1 checksum.
#[allow(clippy::too_many_arguments)]
pub fn build_tcp_v6(
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    payload: &[u8],
    src: &[u8; 16],
    dst: &[u8; 16],
    out: &mut [u8],
) -> Result<usize, Ipv6Error> {
    let Some(total) = 20usize.checked_add(payload.len()) else {
        return Err(Ipv6Error::OversizedPayload);
    };
    if total > u16::MAX as usize {
        return Err(Ipv6Error::OversizedPayload);
    }
    if total > out.len() {
        return Err(Ipv6Error::BufferTooSmall);
    }
    out[0..2].copy_from_slice(&src_port.to_be_bytes());
    out[2..4].copy_from_slice(&dst_port.to_be_bytes());
    out[4..8].copy_from_slice(&seq.to_be_bytes());
    out[8..12].copy_from_slice(&ack.to_be_bytes());
    out[12] = 5 << 4;
    out[13] = flags & 0x3F;
    out[14..16].copy_from_slice(&window.to_be_bytes());
    out[16..18].copy_from_slice(&[0, 0]);
    out[18..20].copy_from_slice(&[0, 0]);
    out[20..total].copy_from_slice(payload);
    let ck = ipv6_pseudo_checksum_zeroing(src, dst, IP_PROTO_TCP, &out[..total], Some(16));
    out[16..18].copy_from_slice(&ck.to_be_bytes());
    Ok(total)
}

/// Parsed UDP header carried over IPv6 (RFC 768 + RFC 8200 §8.1).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct UdpV6Header {
    /// Source UDP port.
    pub src_port: u16,
    /// Destination UDP port.
    pub dst_port: u16,
    /// UDP header + payload length in bytes (`>= 8`).
    pub length: u16,
    /// Non-zero RFC 8200 §8.1 UDP checksum.
    pub checksum: u16,
}

/// Zero-copy view of a validated UDP-over-IPv6 datagram.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct UdpV6DatagramView<'a> {
    /// Parsed 8-byte UDP header.
    pub header: UdpV6Header,
    /// UDP payload slice (`length - 8` bytes).
    pub payload: &'a [u8],
}

/// Parse and checksum-verify a UDP datagram over IPv6.
///
/// Strictly rejects `checksum == 0` as required by RFC 8200 §8.1.
pub fn parse_udp_v6<'a>(
    udp: &'a [u8],
    src: &[u8; 16],
    dst: &[u8; 16],
) -> Result<UdpV6DatagramView<'a>, Ipv6Error> {
    if udp.is_empty() {
        return Err(Ipv6Error::Empty);
    }
    if udp.len() < 8 {
        return Err(Ipv6Error::TooShort);
    }
    let length = u16::from_be_bytes([udp[4], udp[5]]);
    let ulen = length as usize;
    if ulen < 8 || ulen > udp.len() {
        return Err(Ipv6Error::InvalidLength);
    }
    let wire_ck = u16::from_be_bytes([udp[6], udp[7]]);
    if wire_ck == 0 {
        return Err(Ipv6Error::ZeroUdpChecksum);
    }
    let computed = ipv6_pseudo_checksum_zeroing(src, dst, IP_PROTO_UDP, &udp[..ulen], Some(6));
    let expected = if computed == 0 { 0xFFFF } else { computed };
    if wire_ck != expected {
        return Err(Ipv6Error::InvalidChecksum);
    }
    Ok(UdpV6DatagramView {
        header: UdpV6Header {
            src_port: u16::from_be_bytes([udp[0], udp[1]]),
            dst_port: u16::from_be_bytes([udp[2], udp[3]]),
            length,
            checksum: wire_ck,
        },
        payload: &udp[8..ulen],
    })
}

/// Build a UDP-over-IPv6 datagram into `out` with an RFC 8200 §8.1 checksum
/// (substituting `0xFFFF` whenever the one's-complement sum evaluates to `0x0000`).
pub fn build_udp_v6(
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
    src: &[u8; 16],
    dst: &[u8; 16],
    out: &mut [u8],
) -> Result<usize, Ipv6Error> {
    let Some(total) = 8usize.checked_add(payload.len()) else {
        return Err(Ipv6Error::OversizedPayload);
    };
    if total > u16::MAX as usize {
        return Err(Ipv6Error::OversizedPayload);
    }
    if total > out.len() {
        return Err(Ipv6Error::BufferTooSmall);
    }
    out[0..2].copy_from_slice(&src_port.to_be_bytes());
    out[2..4].copy_from_slice(&dst_port.to_be_bytes());
    out[4..6].copy_from_slice(&(total as u16).to_be_bytes());
    out[6..8].copy_from_slice(&[0, 0]);
    out[8..total].copy_from_slice(payload);
    let computed = ipv6_pseudo_checksum_zeroing(src, dst, IP_PROTO_UDP, &out[..total], Some(6));
    let wire_ck = if computed == 0 { 0xFFFF } else { computed };
    out[6..8].copy_from_slice(&wire_ck.to_be_bytes());
    Ok(total)
}

/// Prefix Information Option parsed from an ICMPv6 Router Advertisement (RFC 4861 §4.6.2).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RaPrefixInfo {
    /// Network prefix bytes (unmasked bits zeroed on install).
    pub prefix: [u8; 16],
    /// Prefix length in bits (`0..=128`).
    pub prefix_len: u8,
    /// `L` (on-link) flag.
    pub on_link: bool,
    /// `A` (autonomous address-configuration / SLAAC) flag.
    pub autonomous: bool,
    /// Valid lifetime in seconds.
    pub valid_lifetime: u32,
    /// Preferred lifetime in seconds.
    pub preferred_lifetime: u32,
}

/// Validated ICMPv6 Router Advertisement message (Type 134, RFC 4861 §4.2).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RouterAdvertisement {
    /// Link-local IPv6 address of the advertising router.
    pub router_ip: [u8; 16],
    /// Current Hop Limit suggested by the router (`0` = unspecified).
    pub cur_hop_limit: u8,
    /// Router flags byte (`M`, `O`, etc.).
    pub flags: u8,
    /// Default router lifetime in seconds (`0` withdraws this router as default gateway).
    pub router_lifetime: u16,
    /// Reachable time in milliseconds.
    pub reachable_time: u32,
    /// Retransmit timer in milliseconds.
    pub retrans_timer: u32,
    /// Optional Source Link-Layer Address (Option 1).
    pub source_lla: Option<[u8; 6]>,
    /// Optional link MTU (Option 5, guaranteed `>= 1280`).
    pub mtu: Option<u32>,
    /// Up to 4 Prefix Information options (Option 3).
    pub prefixes: [Option<RaPrefixInfo>; IPV6_MAX_PREFIXES],
    /// Count of populated entries in `prefixes`.
    pub prefix_count: usize,
}

/// Parse and strictly validate an ICMPv6 Router Advertisement (Type 134).
///
/// Enforces RFC 4861 §6.1.2 invariants:
/// - `hop_limit == 255`
/// - `src_ip` is link-local (`fe80::/10`)
/// - `icmp6.len() >= 16` and `<= IPV6_MAX_ETHERNET_PAYLOAD`
/// - `type == 134`, `code == 0`, valid non-zero ICMPv6 checksum
/// - Every NDP option has `length_units > 0` and stays within `icmp6`
pub fn parse_router_advertisement(
    src_ip: &[u8; 16],
    dst_ip: &[u8; 16],
    hop_limit: u8,
    icmp6: &[u8],
) -> Result<RouterAdvertisement, Ipv6Error> {
    if icmp6.is_empty() {
        return Err(Ipv6Error::Empty);
    }
    if hop_limit != 255 {
        return Err(Ipv6Error::InvalidHopLimit);
    }
    if !is_ipv6_link_local(src_ip) {
        return Err(Ipv6Error::InvalidAddress);
    }
    if icmp6.len() < 16 {
        return Err(Ipv6Error::TooShort);
    }
    if icmp6.len() > IPV6_MAX_ETHERNET_PAYLOAD {
        return Err(Ipv6Error::OversizedPayload);
    }
    if icmp6[0] != ICMPV6_TYPE_ROUTER_ADVERTISEMENT || icmp6[1] != 0 {
        return Err(Ipv6Error::InvalidIcmpType);
    }
    let wire_ck = u16::from_be_bytes([icmp6[2], icmp6[3]]);
    if wire_ck == 0 {
        return Err(Ipv6Error::InvalidChecksum);
    }
    let expected = ipv6_pseudo_checksum_zeroing(src_ip, dst_ip, IPV6_PROTO_ICMPV6, icmp6, Some(2));
    if wire_ck != expected {
        return Err(Ipv6Error::InvalidChecksum);
    }

    let mut ra = RouterAdvertisement {
        router_ip: *src_ip,
        cur_hop_limit: icmp6[4],
        flags: icmp6[5],
        router_lifetime: u16::from_be_bytes([icmp6[6], icmp6[7]]),
        reachable_time: u32::from_be_bytes([icmp6[8], icmp6[9], icmp6[10], icmp6[11]]),
        retrans_timer: u32::from_be_bytes([icmp6[12], icmp6[13], icmp6[14], icmp6[15]]),
        source_lla: None,
        mtu: None,
        prefixes: [None; IPV6_MAX_PREFIXES],
        prefix_count: 0,
    };

    let mut pos = 16usize;
    while pos < icmp6.len() {
        if pos + 2 > icmp6.len() {
            return Err(Ipv6Error::TruncatedPayload);
        }
        let opt_type = icmp6[pos];
        let opt_units = icmp6[pos + 1] as usize;
        if opt_units == 0 {
            return Err(Ipv6Error::InvalidOptionLength);
        }
        let Some(opt_bytes) = opt_units.checked_mul(8) else {
            return Err(Ipv6Error::OversizedOption);
        };
        let Some(opt_end) = pos.checked_add(opt_bytes) else {
            return Err(Ipv6Error::OversizedOption);
        };
        if opt_end > icmp6.len() {
            return Err(Ipv6Error::OversizedOption);
        }
        match opt_type {
            NDP_OPT_SOURCE_LLA => {
                if opt_units != 1 {
                    return Err(Ipv6Error::InvalidOptionLength);
                }
                let mut mac = [0u8; 6];
                mac.copy_from_slice(&icmp6[pos + 2..pos + 8]);
                if mac == [0u8; 6] || (mac[0] & 0x01) != 0 {
                    return Err(Ipv6Error::InvalidAddress);
                }
                ra.source_lla = Some(mac);
            }
            NDP_OPT_MTU => {
                if opt_units != 1 {
                    return Err(Ipv6Error::InvalidOptionLength);
                }
                let mtu = u32::from_be_bytes([
                    icmp6[pos + 4],
                    icmp6[pos + 5],
                    icmp6[pos + 6],
                    icmp6[pos + 7],
                ]);
                if mtu < IPV6_MIN_MTU {
                    return Err(Ipv6Error::InvalidMtu);
                }
                ra.mtu = Some(mtu);
            }
            NDP_OPT_PREFIX_INFO => {
                if opt_units != 4 {
                    return Err(Ipv6Error::InvalidOptionLength);
                }
                let prefix_len = icmp6[pos + 2];
                if prefix_len > 128 {
                    return Err(Ipv6Error::InvalidCidrPrefix);
                }
                let pflags = icmp6[pos + 3];
                let valid_lifetime = u32::from_be_bytes([
                    icmp6[pos + 4],
                    icmp6[pos + 5],
                    icmp6[pos + 6],
                    icmp6[pos + 7],
                ]);
                let preferred_lifetime = u32::from_be_bytes([
                    icmp6[pos + 8],
                    icmp6[pos + 9],
                    icmp6[pos + 10],
                    icmp6[pos + 11],
                ]);
                let mut prefix = [0u8; 16];
                prefix.copy_from_slice(&icmp6[pos + 16..pos + 32]);
                if ra.prefix_count < IPV6_MAX_PREFIXES {
                    ra.prefixes[ra.prefix_count] = Some(RaPrefixInfo {
                        prefix,
                        prefix_len,
                        on_link: (pflags & 0x80) != 0,
                        autonomous: (pflags & 0x40) != 0,
                        valid_lifetime,
                        preferred_lifetime,
                    });
                    ra.prefix_count += 1;
                }
            }
            _ => {
                // Unknown NDP options with valid non-zero length are safely skipped (RFC 4861 §4.6).
            }
        }
        pos = opt_end;
    }

    Ok(ra)
}

/// Active RA-learned default gateway entry.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RaDefaultRoute {
    /// Link-local IPv6 address of the default router.
    pub router_ip: [u8; 16],
    /// Optional router MAC learned from RA Source LLA option or Ethernet source.
    pub router_mac: Option<[u8; 6]>,
    /// Route lifetime converted to kernel timer ticks.
    pub lifetime_ticks: u32,
    /// Kernel tick when this RA was installed/refreshed.
    pub installed_tick: u32,
    /// Link MTU advertised by the router (defaults to `1500` if omitted).
    pub mtu: u32,
    /// Hop limit advertised by the router (`64` if omitted).
    pub cur_hop_limit: u8,
}

/// On-link IPv6 prefix tracked by [`Ipv6RouteTable`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct OnLinkPrefix {
    /// Prefix bytes.
    pub prefix: [u8; 16],
    /// Prefix length in bits (`0..=128`).
    pub prefix_len: u8,
    /// Autonomous SLAAC flag (`A` bit).
    pub autonomous: bool,
}

/// IPv6 static & RA default gateway + on-link prefix route table.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Ipv6RouteTable {
    /// Operator-configured static default gateway (takes precedence over RA).
    pub static_gateway: Option<[u8; 16]>,
    /// Default gateway learned dynamically from ICMPv6 Router Advertisements.
    pub ra_gateway: Option<RaDefaultRoute>,
    /// Learned or configured on-link prefixes.
    pub prefixes: [Option<OnLinkPrefix>; IPV6_MAX_PREFIXES],
    /// Optional SLAAC / statically assigned global IPv6 unicast address.
    pub global_addr: Option<[u8; 16]>,
}

impl Default for Ipv6RouteTable {
    fn default() -> Self {
        Self::new()
    }
}

impl Ipv6RouteTable {
    /// Construct an empty IPv6 route table.
    pub const fn new() -> Self {
        Self {
            static_gateway: None,
            ra_gateway: None,
            prefixes: [None; IPV6_MAX_PREFIXES],
            global_addr: None,
        }
    }

    /// Configure a static IPv6 default gateway (rejects unspecified/multicast/loopback).
    pub fn set_static_gateway(&mut self, gw: [u8; 16]) -> Result<(), Ipv6Error> {
        if gw == [0u8; 16] || is_ipv6_multicast(&gw) || is_ipv6_loopback(&gw) {
            return Err(Ipv6Error::InvalidAddress);
        }
        self.static_gateway = Some(gw);
        Ok(())
    }

    /// Clear any operator-configured static default gateway.
    pub fn clear_static_gateway(&mut self) {
        self.static_gateway = None;
    }

    /// Configure an explicit global/site IPv6 unicast address for this node.
    pub fn set_global_addr(&mut self, addr: [u8; 16]) -> Result<(), Ipv6Error> {
        if addr == [0u8; 16] || is_ipv6_multicast(&addr) || is_ipv6_loopback(&addr) {
            return Err(Ipv6Error::InvalidAddress);
        }
        self.global_addr = Some(addr);
        Ok(())
    }

    /// Apply a validated [`RouterAdvertisement`] into the route table.
    ///
    /// If `ra.router_lifetime == 0`, withdraws the matching RA default router per RFC 4861 §6.3.4.
    /// If a `/64` autonomous prefix is advertised and no `global_addr` is set, derives a
    /// Modified EUI-64 SLAAC unicast address using `node_mac`.
    pub fn install_ra(
        &mut self,
        ra: &RouterAdvertisement,
        sender_mac: [u8; 6],
        node_mac: [u8; 6],
        now_tick: u32,
        timer_hz: u32,
    ) {
        let hz = timer_hz.clamp(16, 4096);
        if ra.router_lifetime == 0 {
            if let Some(cur) = self.ra_gateway
                && cur.router_ip == ra.router_ip
            {
                self.ra_gateway = None;
            }
        } else {
            let lifetime_ticks = (ra.router_lifetime as u32).saturating_mul(hz);
            let mac = ra.source_lla.or_else(|| {
                if sender_mac != [0u8; 6] && (sender_mac[0] & 0x01) == 0 {
                    Some(sender_mac)
                } else {
                    None
                }
            });
            self.ra_gateway = Some(RaDefaultRoute {
                router_ip: ra.router_ip,
                router_mac: mac,
                lifetime_ticks,
                installed_tick: now_tick,
                mtu: ra.mtu.unwrap_or(1500),
                cur_hop_limit: if ra.cur_hop_limit == 0 {
                    64
                } else {
                    ra.cur_hop_limit
                },
            });
        }

        let mut i = 0usize;
        while i < ra.prefix_count {
            if let Some(pi) = ra.prefixes[i] {
                if pi.on_link && pi.valid_lifetime > 0 && !is_ipv6_link_local(&pi.prefix) {
                    self.add_prefix(OnLinkPrefix {
                        prefix: pi.prefix,
                        prefix_len: pi.prefix_len,
                        autonomous: pi.autonomous,
                    });
                }
                if pi.autonomous
                    && pi.prefix_len == 64
                    && pi.valid_lifetime > 0
                    && !is_ipv6_link_local(&pi.prefix)
                    && !is_ipv6_multicast(&pi.prefix)
                    && self.global_addr.is_none()
                {
                    let mut slaac = [0u8; 16];
                    slaac[..8].copy_from_slice(&pi.prefix[..8]);
                    slaac[8] = node_mac[0] ^ 0x02;
                    slaac[9] = node_mac[1];
                    slaac[10] = node_mac[2];
                    slaac[11] = 0xff;
                    slaac[12] = 0xfe;
                    slaac[13] = node_mac[3];
                    slaac[14] = node_mac[4];
                    slaac[15] = node_mac[5];
                    self.global_addr = Some(slaac);
                }
            }
            i += 1;
        }
    }

    fn add_prefix(&mut self, entry: OnLinkPrefix) {
        let mut free_idx: Option<usize> = None;
        let mut i = 0usize;
        while i < IPV6_MAX_PREFIXES {
            if let Some(cur) = self.prefixes[i] {
                if cur.prefix_len == entry.prefix_len
                    && ipv6_prefix_matches(&cur.prefix, &entry.prefix, entry.prefix_len)
                {
                    self.prefixes[i] = Some(entry);
                    return;
                }
            } else if free_idx.is_none() {
                free_idx = Some(i);
            }
            i += 1;
        }
        let slot = free_idx.unwrap_or(0);
        self.prefixes[slot] = Some(entry);
    }

    /// Expire any RA-learned default gateway whose lifetime has elapsed.
    pub fn expire_routes(&mut self, now_tick: u32) {
        if let Some(ra) = self.ra_gateway
            && now_tick.wrapping_sub(ra.installed_tick) >= ra.lifetime_ticks
        {
            self.ra_gateway = None;
        }
    }

    /// Return the active default gateway (`static_gateway` takes precedence over `ra_gateway`).
    #[inline]
    pub fn default_gateway(&self) -> Option<[u8; 16]> {
        self.static_gateway
            .or_else(|| self.ra_gateway.map(|r| r.router_ip))
    }

    /// True if `dst` is directly reachable on the local link (`fe80::/10`, `fd00::/64`,
    /// or any RA-learned on-link prefix).
    pub fn is_on_link(&self, dst: &[u8; 16]) -> bool {
        if is_ipv6_link_local(dst) {
            return true;
        }
        const ULA_PREFIX: [u8; 16] = [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        if ipv6_prefix_matches(&ULA_PREFIX, dst, 64) {
            return true;
        }
        let mut i = 0usize;
        while i < IPV6_MAX_PREFIXES {
            if let Some(p) = self.prefixes[i]
                && ipv6_prefix_matches(&p.prefix, dst, p.prefix_len)
            {
                return true;
            }
            i += 1;
        }
        false
    }

    /// Resolve the IPv6 next-hop address for `dst`: `dst` itself if on-link,
    /// otherwise the active static or RA default gateway.
    pub fn next_hop(&self, dst: &[u8; 16]) -> Option<[u8; 16]> {
        if self.is_on_link(dst) {
            Some(*dst)
        } else {
            self.default_gateway()
        }
    }
}

/// Entry in [`NdpNeighborCache`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NdpEntry {
    /// Whether this cache slot is populated.
    pub valid: bool,
    /// Neighbor's 128-bit IPv6 address.
    pub ip: [u8; 16],
    /// Neighbor's 48-bit Ethernet MAC address.
    pub mac: [u8; 6],
    /// Kernel tick when this entry was inserted or last refreshed.
    pub last_tick: u32,
    /// True if this neighbor is a default router (deprioritized for eviction).
    pub is_router: bool,
}

impl NdpEntry {
    const EMPTY: Self = Self {
        valid: false,
        ip: [0u8; 16],
        mac: [0u8; 6],
        last_tick: 0,
        is_router: false,
    };
}

/// Fixed-capacity 16-entry IPv6 Neighbor Discovery Protocol (NDP) cache.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NdpNeighborCache {
    entries: [NdpEntry; NDP_CACHE_CAPACITY],
}

impl Default for NdpNeighborCache {
    fn default() -> Self {
        Self::new()
    }
}

impl NdpNeighborCache {
    /// Construct an empty 16-entry NDP neighbor cache.
    pub const fn new() -> Self {
        Self {
            entries: [NdpEntry::EMPTY; NDP_CACHE_CAPACITY],
        }
    }

    /// Number of valid entries currently stored.
    pub fn len(&self) -> usize {
        let mut c = 0usize;
        let mut i = 0usize;
        while i < NDP_CACHE_CAPACITY {
            if self.entries[i].valid {
                c += 1;
            }
            i += 1;
        }
        c
    }

    /// True if no entries are cached.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Insert or refresh `(ip, mac)` in the neighbor cache.
    ///
    /// Rejects unspecified/multicast/loopback IPv6 addresses and zero/multicast MACs.
    /// When full, evicts the oldest non-router entry first, then the oldest entry overall.
    pub fn insert(&mut self, ip: [u8; 16], mac: [u8; 6], now_tick: u32, is_router: bool) -> bool {
        if ip == [0u8; 16]
            || is_ipv6_multicast(&ip)
            || is_ipv6_loopback(&ip)
            || mac == [0u8; 6]
            || (mac[0] & 0x01) != 0
        {
            return false;
        }
        let mut free_idx: Option<usize> = None;
        let mut oldest_host: Option<(usize, u32)> = None;
        let mut oldest_any: (usize, u32) = (0, 0);
        let mut i = 0usize;
        while i < NDP_CACHE_CAPACITY {
            let e = &self.entries[i];
            if e.valid && e.ip == ip {
                self.entries[i].mac = mac;
                self.entries[i].last_tick = now_tick;
                self.entries[i].is_router |= is_router;
                return true;
            }
            if !e.valid && free_idx.is_none() {
                free_idx = Some(i);
            } else if e.valid {
                let age = now_tick.wrapping_sub(e.last_tick);
                if age >= oldest_any.1 {
                    oldest_any = (i, age);
                }
                if !e.is_router {
                    match oldest_host {
                        None => oldest_host = Some((i, age)),
                        Some((_, best_age)) if age >= best_age => oldest_host = Some((i, age)),
                        _ => {}
                    }
                }
            }
            i += 1;
        }
        let slot = free_idx
            .or_else(|| oldest_host.map(|(idx, _)| idx))
            .unwrap_or(oldest_any.0);
        self.entries[slot] = NdpEntry {
            valid: true,
            ip,
            mac,
            last_tick: now_tick,
            is_router,
        };
        true
    }

    /// Look up the cached MAC address for `ip`.
    pub fn lookup(&self, ip: &[u8; 16]) -> Option<[u8; 6]> {
        let mut i = 0usize;
        while i < NDP_CACHE_CAPACITY {
            let e = &self.entries[i];
            if e.valid && e.ip == *ip {
                return Some(e.mac);
            }
            i += 1;
        }
        None
    }

    /// Evict entries older than `max_age_ticks`. Returns the number evicted.
    pub fn evict_stale(&mut self, now_tick: u32, max_age_ticks: u32) -> usize {
        let mut evicted = 0usize;
        let mut i = 0usize;
        while i < NDP_CACHE_CAPACITY {
            if self.entries[i].valid
                && now_tick.wrapping_sub(self.entries[i].last_tick) >= max_age_ticks
            {
                self.entries[i] = NdpEntry::EMPTY;
                evicted += 1;
            }
            i += 1;
        }
        evicted
    }

    /// Build a 32-byte ICMPv6 Neighbor Solicitation (Type 135, RFC 4861 §4.3)
    /// with a Source Link-Layer Address option targeting `target_ip`.
    ///
    /// Returns `(bytes_written, solicited_node_multicast_dst, multicast_dst_mac)`.
    pub fn build_neighbor_solicitation(
        src_ip: &[u8; 16],
        target_ip: &[u8; 16],
        src_mac: [u8; 6],
        out: &mut [u8],
    ) -> Result<(usize, [u8; 16], [u8; 6]), Ipv6Error> {
        if out.len() < 32 {
            return Err(Ipv6Error::BufferTooSmall);
        }
        if is_ipv6_multicast(target_ip) || *target_ip == [0u8; 16] {
            return Err(Ipv6Error::InvalidAddress);
        }
        let dst_mc = solicited_node_multicast(target_ip);
        let dst_mac = ipv6_multicast_mac(&dst_mc);
        out[0] = ICMPV6_TYPE_NEIGHBOR_SOLICITATION;
        out[1] = 0;
        out[2] = 0;
        out[3] = 0;
        out[4..8].copy_from_slice(&[0, 0, 0, 0]);
        out[8..24].copy_from_slice(target_ip);
        out[24] = NDP_OPT_SOURCE_LLA;
        out[25] = 1;
        out[26..32].copy_from_slice(&src_mac);
        let ck = ipv6_pseudo_checksum_zeroing(src_ip, &dst_mc, IPV6_PROTO_ICMPV6, &out[..32], Some(2));
        out[2..4].copy_from_slice(&ck.to_be_bytes());
        Ok((32, dst_mc, dst_mac))
    }
}

/// 5-tuple view of an inbound IPv6 packet evaluated by [`FirewallV6Table`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Ipv6PacketView {
    /// Source IPv6 address.
    pub src_ip: [u8; 16],
    /// Destination IPv6 address.
    pub dst_ip: [u8; 16],
    /// Upper-layer protocol (`6` = TCP, `17` = UDP, `58` = ICMPv6).
    pub next_header: u8,
    /// Source L4 port (`0` for ICMPv6 / non-port protocols).
    pub src_port: u16,
    /// Destination L4 port (`0` for ICMPv6 / non-port protocols).
    pub dst_port: u16,
}

/// Single IPv6 5-tuple CIDR firewall rule.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FilterRuleV6 {
    /// Source IPv6 prefix.
    pub src_ip: [u8; 16],
    /// Source prefix length (`0..=128`; `0` matches any source).
    pub src_prefix: u8,
    /// Destination IPv6 prefix.
    pub dst_ip: [u8; 16],
    /// Destination prefix length (`0..=128`; `0` matches any destination).
    pub dst_prefix: u8,
    /// Protocol (`0` = any, `6` = TCP, `17` = UDP, `58` = ICMPv6).
    pub proto: u8,
    /// Inclusive source port start (`0` with `src_port_end == 0` means any).
    pub src_port_start: u16,
    /// Inclusive source port end (`0` with `src_port_start == 0` means any).
    pub src_port_end: u16,
    /// Inclusive destination port start (`0` with `dst_port_end == 0` means any).
    pub dst_port_start: u16,
    /// Inclusive destination port end (`0` with `dst_port_start == 0` means any).
    pub dst_port_end: u16,
    /// Action taken when this rule wins.
    pub action: FilterAction,
}

impl FilterRuleV6 {
    /// Construct a wildcard-matching rule template with `action`.
    pub const fn allow_all() -> Self {
        Self {
            src_ip: [0u8; 16],
            src_prefix: 0,
            dst_ip: [0u8; 16],
            dst_prefix: 0,
            proto: 0,
            src_port_start: 0,
            src_port_end: 0,
            dst_port_start: 0,
            dst_port_end: 0,
            action: FilterAction::Accept,
        }
    }
}

/// Return `true` if `addr` matches `prefix/prefix_len` (`prefix_len <= 128`).
pub fn ipv6_prefix_matches(prefix: &[u8; 16], addr: &[u8; 16], prefix_len: u8) -> bool {
    if prefix_len == 0 {
        return true;
    }
    if prefix_len > 128 {
        return false;
    }
    let full_bytes = (prefix_len / 8) as usize;
    let rem_bits = prefix_len % 8;
    let mut i = 0usize;
    while i < full_bytes {
        if prefix[i] != addr[i] {
            return false;
        }
        i += 1;
    }
    if rem_bits > 0 {
        let mask = 0xFFu8 << (8 - rem_bits);
        if (prefix[full_bytes] & mask) != (addr[full_bytes] & mask) {
            return false;
        }
    }
    true
}

fn port_in_range(port: u16, start: u16, end: u16) -> bool {
    if start == 0 && end == 0 {
        true
    } else {
        port >= start && port <= end
    }
}

/// Fixed-capacity IPv6 5-tuple CIDR firewall table with longest-prefix-first matching.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FirewallV6Table<const N: usize> {
    rules: [FilterRuleV6; N],
    len: usize,
    default_action: FilterAction,
}

impl<const N: usize> Default for FirewallV6Table<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> FirewallV6Table<N> {
    /// Create an empty IPv6 firewall table with default-allow policy.
    pub const fn new() -> Self {
        Self {
            rules: [FilterRuleV6::allow_all(); N],
            len: 0,
            default_action: FilterAction::Accept,
        }
    }

    /// Create an empty IPv6 firewall table with an explicit default policy (`Accept`/`Drop`/`Reject`).
    pub const fn with_default_action(default_action: FilterAction) -> Self {
        Self {
            rules: [FilterRuleV6::allow_all(); N],
            len: 0,
            default_action,
        }
    }

    /// Set the default policy applied when no explicit rule matches.
    pub fn set_default_action(&mut self, action: FilterAction) {
        self.default_action = action;
    }

    /// Return the configured default policy.
    pub const fn default_action(&self) -> FilterAction {
        self.default_action
    }

    /// Number of active rules in the table.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// True if no rules are installed.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Slice of active rules.
    pub fn as_slice(&self) -> &[FilterRuleV6] {
        &self.rules[..self.len]
    }

    /// Remove all rules (preserves `default_action`).
    pub fn clear(&mut self) {
        self.len = 0;
    }

    /// Validate and insert `rule`. Rejects invalid prefix lengths (`> 128`),
    /// inverted port ranges, or a full table.
    pub fn insert(&mut self, rule: FilterRuleV6) -> Result<(), Ipv6Error> {
        if rule.src_prefix > 128 || rule.dst_prefix > 128 {
            return Err(Ipv6Error::InvalidCidrPrefix);
        }
        if (rule.src_port_start != 0 || rule.src_port_end != 0)
            && rule.src_port_start > rule.src_port_end
        {
            return Err(Ipv6Error::MalformedRule);
        }
        if (rule.dst_port_start != 0 || rule.dst_port_end != 0)
            && rule.dst_port_start > rule.dst_port_end
        {
            return Err(Ipv6Error::MalformedRule);
        }
        if self.len >= N {
            return Err(Ipv6Error::TableFull);
        }
        self.rules[self.len] = rule;
        self.len += 1;
        Ok(())
    }

    /// Evaluate explicit rules only (returning [`Verdict::NoMatch`] if none match).
    ///
    /// Selects the matching rule with the highest `(src_prefix + dst_prefix)` score,
    /// breaking ties in insertion order (first-inserted wins).
    pub fn evaluate_rules_only(&self, pkt: &Ipv6PacketView) -> Verdict {
        let mut best_verdict = Verdict::NoMatch;
        let mut best_score: i32 = -1;
        let mut i = 0usize;
        while i < self.len {
            let r = &self.rules[i];
            let proto_ok = r.proto == 0 || r.proto == pkt.next_header;
            if proto_ok
                && ipv6_prefix_matches(&r.src_ip, &pkt.src_ip, r.src_prefix)
                && ipv6_prefix_matches(&r.dst_ip, &pkt.dst_ip, r.dst_prefix)
                && port_in_range(pkt.src_port, r.src_port_start, r.src_port_end)
                && port_in_range(pkt.dst_port, r.dst_port_start, r.dst_port_end)
            {
                let score = (r.src_prefix as i32) + (r.dst_prefix as i32);
                if score > best_score {
                    best_score = score;
                    best_verdict = Verdict::from_action(r.action);
                }
            }
            i += 1;
        }
        best_verdict
    }

    /// Evaluate `pkt` against explicit rules, falling back to [`Self::default_action`].
    pub fn evaluate(&self, pkt: &Ipv6PacketView) -> Verdict {
        match self.evaluate_rules_only(pkt) {
            Verdict::NoMatch => Verdict::from_action(self.default_action),
            v => v,
        }
    }
}

/// Strictly parse an RFC 4291 / RFC 5952 IPv6 address literal (no IPv4-embedded suffix).
///
/// Rejects empty inputs, inputs exceeding [`IPV6_ADDR_STR_MAX`] (`39`) bytes,
/// multiple `::` compressions, triple colons, >8 groups, >4 hex digits per group,
/// and any non-hex/non-colon characters.
pub fn parse_ipv6_addr(input: &[u8]) -> Result<[u8; 16], Ipv6Error> {
    if input.is_empty() {
        return Err(Ipv6Error::Empty);
    }
    if input.len() > IPV6_ADDR_STR_MAX {
        return Err(Ipv6Error::InvalidAddress);
    }
    let mut head = [0u16; 8];
    let mut head_len = 0usize;
    let mut tail = [0u16; 8];
    let mut tail_len = 0usize;
    let mut seen_compress = false;

    let mut i = 0usize;
    if input[0] == b':' {
        if input.len() < 2 || input[1] != b':' {
            return Err(Ipv6Error::InvalidAddress);
        }
        seen_compress = true;
        i = 2;
        if i == input.len() {
            return Ok([0u8; 16]);
        }
    }

    while i < input.len() {
        let mut val: u16 = 0;
        let mut digits = 0usize;
        while i < input.len() && input[i] != b':' {
            let d = match input[i] {
                b'0'..=b'9' => (input[i] - b'0') as u16,
                b'a'..=b'f' => (input[i] - b'a' + 10) as u16,
                b'A'..=b'F' => (input[i] - b'A' + 10) as u16,
                _ => return Err(Ipv6Error::InvalidAddress),
            };
            digits += 1;
            if digits > 4 {
                return Err(Ipv6Error::InvalidAddress);
            }
            val = (val << 4) | d;
            i += 1;
        }
        if digits == 0 {
            return Err(Ipv6Error::InvalidAddress);
        }
        if !seen_compress {
            if head_len >= 8 {
                return Err(Ipv6Error::InvalidAddress);
            }
            head[head_len] = val;
            head_len += 1;
        } else {
            if tail_len >= 8 {
                return Err(Ipv6Error::InvalidAddress);
            }
            tail[tail_len] = val;
            tail_len += 1;
        }

        if i == input.len() {
            break;
        }
        // Current byte is ':'
        i += 1;
        if i == input.len() {
            // Trailing single ':' is invalid.
            return Err(Ipv6Error::InvalidAddress);
        }
        if input[i] == b':' {
            if seen_compress {
                return Err(Ipv6Error::InvalidAddress);
            }
            seen_compress = true;
            i += 1;
            if i == input.len() {
                break;
            }
            if input[i] == b':' {
                return Err(Ipv6Error::InvalidAddress);
            }
        }
    }

    let mut groups = [0u16; 8];
    if seen_compress {
        if head_len + tail_len >= 8 {
            // `::` must compress at least one 16-bit zero group.
            return Err(Ipv6Error::InvalidAddress);
        }
        let mut k = 0usize;
        while k < head_len {
            groups[k] = head[k];
            k += 1;
        }
        let tail_start = 8 - tail_len;
        let mut t = 0usize;
        while t < tail_len {
            groups[tail_start + t] = tail[t];
            t += 1;
        }
    } else {
        if head_len != 8 {
            return Err(Ipv6Error::InvalidAddress);
        }
        groups = head;
    }

    let mut out = [0u8; 16];
    let mut g = 0usize;
    while g < 8 {
        let be = groups[g].to_be_bytes();
        out[g * 2] = be[0];
        out[g * 2 + 1] = be[1];
        g += 1;
    }
    Ok(out)
}

/// Strictly parse an IPv6 CIDR literal `<addr>/<0..=128>`.
pub fn parse_ipv6_cidr(input: &[u8]) -> Result<([u8; 16], u8), Ipv6Error> {
    if input.is_empty() {
        return Err(Ipv6Error::Empty);
    }
    let Some(slash) = input.iter().position(|&b| b == b'/') else {
        return Err(Ipv6Error::InvalidCidrPrefix);
    };
    let addr = parse_ipv6_addr(&input[..slash])?;
    let plen_bytes = &input[slash + 1..];
    if plen_bytes.is_empty() || plen_bytes.len() > 3 {
        return Err(Ipv6Error::InvalidCidrPrefix);
    }
    if plen_bytes.len() > 1 && plen_bytes[0] == b'0' {
        return Err(Ipv6Error::InvalidCidrPrefix);
    }
    let mut plen: u16 = 0;
    let mut i = 0usize;
    while i < plen_bytes.len() {
        let b = plen_bytes[i];
        if !b.is_ascii_digit() {
            return Err(Ipv6Error::InvalidCidrPrefix);
        }
        plen = plen * 10 + (b - b'0') as u16;
        i += 1;
    }
    if plen > 128 {
        return Err(Ipv6Error::InvalidCidrPrefix);
    }
    Ok((addr, plen as u8))
}

fn parse_u16_strict(s: &[u8]) -> Result<u16, Ipv6Error> {
    if s.is_empty() || s.len() > 5 || (s.len() > 1 && s[0] == b'0') {
        return Err(Ipv6Error::MalformedRule);
    }
    let mut acc: u32 = 0;
    let mut i = 0usize;
    while i < s.len() {
        let b = s[i];
        if !b.is_ascii_digit() {
            return Err(Ipv6Error::MalformedRule);
        }
        acc = acc * 10 + (b - b'0') as u32;
        if acc > u16::MAX as u32 {
            return Err(Ipv6Error::MalformedRule);
        }
        i += 1;
    }
    Ok(acc as u16)
}

fn parse_port_range(tok: &[u8]) -> Result<(u16, u16), Ipv6Error> {
    if let Some(dash) = tok.iter().position(|&b| b == b'-') {
        let a = parse_u16_strict(&tok[..dash])?;
        let b = parse_u16_strict(&tok[dash + 1..])?;
        if a == 0 || a > b {
            return Err(Ipv6Error::MalformedRule);
        }
        Ok((a, b))
    } else {
        let p = parse_u16_strict(tok)?;
        if p == 0 {
            return Err(Ipv6Error::MalformedRule);
        }
        Ok((p, p))
    }
}

fn next_token<'a>(input: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    while *pos < input.len()
        && (input[*pos] == b' ' || input[*pos] == b'\t' || input[*pos] == b'\r' || input[*pos] == b'\n')
    {
        *pos += 1;
    }
    if *pos >= input.len() {
        return None;
    }
    let start = *pos;
    while *pos < input.len()
        && input[*pos] != b' '
        && input[*pos] != b'\t'
        && input[*pos] != b'\r'
        && input[*pos] != b'\n'
    {
        *pos += 1;
    }
    Some(&input[start..*pos])
}

/// Parse an ASCII IPv6 firewall rule:
/// `<allow|drop|reject> <src_cidr> [dst <dst_cidr>] [proto <tcp|udp|icmpv6|any>] [sport <p|a-b>] [dport <p|a-b>]`.
///
/// Rejects empty, oversized (`> IPV6_RULE_STR_MAX`), or malformed inputs without truncation.
pub fn parse_rule_v6(line: &[u8]) -> Result<FilterRuleV6, Ipv6Error> {
    if line.is_empty() {
        return Err(Ipv6Error::Empty);
    }
    if line.len() > IPV6_RULE_STR_MAX {
        return Err(Ipv6Error::MalformedRule);
    }
    let mut pos = 0usize;
    let action_tok = next_token(line, &mut pos).ok_or(Ipv6Error::Empty)?;
    let action = if action_tok.eq_ignore_ascii_case(b"allow")
        || action_tok.eq_ignore_ascii_case(b"accept")
    {
        FilterAction::Accept
    } else if action_tok.eq_ignore_ascii_case(b"drop") || action_tok.eq_ignore_ascii_case(b"block")
    {
        FilterAction::Drop
    } else if action_tok.eq_ignore_ascii_case(b"reject") {
        FilterAction::Reject
    } else {
        return Err(Ipv6Error::MalformedRule);
    };

    let src_tok = next_token(line, &mut pos).ok_or(Ipv6Error::MalformedRule)?;
    let (src_ip, src_prefix) = parse_ipv6_cidr(src_tok)?;

    let mut rule = FilterRuleV6 {
        src_ip,
        src_prefix,
        dst_ip: [0u8; 16],
        dst_prefix: 0,
        proto: 0,
        src_port_start: 0,
        src_port_end: 0,
        dst_port_start: 0,
        dst_port_end: 0,
        action,
    };

    while let Some(kw) = next_token(line, &mut pos) {
        let val = next_token(line, &mut pos).ok_or(Ipv6Error::MalformedRule)?;
        if kw.eq_ignore_ascii_case(b"dst") {
            let (dip, dplen) = parse_ipv6_cidr(val)?;
            rule.dst_ip = dip;
            rule.dst_prefix = dplen;
        } else if kw.eq_ignore_ascii_case(b"proto") {
            rule.proto = if val.eq_ignore_ascii_case(b"tcp") {
                IP_PROTO_TCP
            } else if val.eq_ignore_ascii_case(b"udp") {
                IP_PROTO_UDP
            } else if val.eq_ignore_ascii_case(b"icmpv6") || val.eq_ignore_ascii_case(b"icmp6") {
                IPV6_PROTO_ICMPV6
            } else if val.eq_ignore_ascii_case(b"any") {
                0
            } else {
                return Err(Ipv6Error::MalformedRule);
            };
        } else if kw.eq_ignore_ascii_case(b"sport") {
            let (a, b) = parse_port_range(val)?;
            rule.src_port_start = a;
            rule.src_port_end = b;
        } else if kw.eq_ignore_ascii_case(b"dport") {
            let (a, b) = parse_port_range(val)?;
            rule.dst_port_start = a;
            rule.dst_port_end = b;
        } else {
            return Err(Ipv6Error::MalformedRule);
        }
    }

    Ok(rule)
}

#[cfg(test)]
mod tests {
    use super::*;
    use cuttle_contracts::tcp_flags;

    const SRC_LL: [u8; 16] = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    const DST_LL: [u8; 16] = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];

    #[test]
    fn tcp_v6_roundtrip_and_parser_edge_cases() {
        let mut buf = [0u8; 128];
        let payload = b"GET /healthz HTTP/1.1\r\nHost: [::1]\r\n\r\n";
        let n = build_tcp_v6(
            54321,
            80,
            0x1122_3344,
            0x5566_7788,
            tcp_flags::ACK | tcp_flags::PSH,
            65535,
            payload,
            &SRC_LL,
            &DST_LL,
            &mut buf,
        )
        .unwrap();
        let seg = parse_tcp_v6(&buf[..n], &SRC_LL, &DST_LL).unwrap();
        assert_eq!(seg.header.src_port, 54321);
        assert_eq!(seg.header.dst_port, 80);
        assert_eq!(seg.header.seq, 0x1122_3344);
        assert_eq!(seg.header.ack, 0x5566_7788);
        assert_eq!(seg.payload, payload);
        let cv = seg.to_contract_view();
        assert_eq!(cv.dst_port, 80);
        assert_eq!(cv.payload, payload);

        // Corrupt 1 bit -> InvalidChecksum
        buf[25] ^= 0x01;
        assert_eq!(
            parse_tcp_v6(&buf[..n], &SRC_LL, &DST_LL),
            Err(Ipv6Error::InvalidChecksum)
        );

        // Empty / truncated / bad data offset / oversized buffer check
        assert_eq!(parse_tcp_v6(b"", &SRC_LL, &DST_LL), Err(Ipv6Error::Empty));
        assert_eq!(
            parse_tcp_v6(&[0u8; 19], &SRC_LL, &DST_LL),
            Err(Ipv6Error::TooShort)
        );
        let mut bad_off = [0u8; 20];
        bad_off[12] = 4 << 4; // data_offset < 5
        assert_eq!(
            parse_tcp_v6(&bad_off, &SRC_LL, &DST_LL),
            Err(Ipv6Error::InvalidDataOffset)
        );
        let mut short_out = [0u8; 19];
        assert_eq!(
            build_tcp_v6(1, 2, 0, 0, tcp_flags::SYN, 1024, b"", &SRC_LL, &DST_LL, &mut short_out),
            Err(Ipv6Error::BufferTooSmall)
        );
    }

    #[test]
    fn udp_v6_roundtrip_and_rfc8200_zero_checksum_rejected() {
        let mut buf = [0u8; 64];
        let n = build_udp_v6(40000, 8080, b"STATUS?", &SRC_LL, &DST_LL, &mut buf).unwrap();
        let dgram = parse_udp_v6(&buf[..n], &SRC_LL, &DST_LL).unwrap();
        assert_eq!(dgram.header.src_port, 40000);
        assert_eq!(dgram.header.dst_port, 8080);
        assert_ne!(dgram.header.checksum, 0);
        assert_eq!(dgram.payload, b"STATUS?");

        // RFC 8200 §8.1: UDPv6 checksum == 0 MUST be strictly rejected.
        let mut zero_ck = buf;
        zero_ck[6] = 0;
        zero_ck[7] = 0;
        assert_eq!(
            parse_udp_v6(&zero_ck[..n], &SRC_LL, &DST_LL),
            Err(Ipv6Error::ZeroUdpChecksum)
        );

        // Bad checksum / empty / truncated / invalid length
        buf[8] ^= 0x80;
        assert_eq!(
            parse_udp_v6(&buf[..n], &SRC_LL, &DST_LL),
            Err(Ipv6Error::InvalidChecksum)
        );
        assert_eq!(parse_udp_v6(b"", &SRC_LL, &DST_LL), Err(Ipv6Error::Empty));
        assert_eq!(
            parse_udp_v6(&[0u8; 7], &SRC_LL, &DST_LL),
            Err(Ipv6Error::TooShort)
        );
        let mut bad_len = [0u8; 16];
        bad_len[4..6].copy_from_slice(&4u16.to_be_bytes());
        assert_eq!(
            parse_udp_v6(&bad_len, &SRC_LL, &DST_LL),
            Err(Ipv6Error::InvalidLength)
        );
    }

    #[test]
    fn ipv6_header_parser_edge_cases() {
        assert_eq!(parse_ipv6_packet(b""), Err(Ipv6Error::Empty));
        assert_eq!(parse_ipv6_packet(&[0x60u8; 39]), Err(Ipv6Error::TooShort));
        let mut bad_ver = [0u8; 48];
        bad_ver[0] = 0x45;
        assert_eq!(parse_ipv6_packet(&bad_ver), Err(Ipv6Error::InvalidVersion));

        let mut zero_hl = [0u8; 48];
        zero_hl[0] = 0x60;
        zero_hl[4..6].copy_from_slice(&8u16.to_be_bytes());
        zero_hl[7] = 0;
        assert_eq!(parse_ipv6_packet(&zero_hl), Err(Ipv6Error::ZeroHopLimit));

        let mut oversized = [0u8; 48];
        oversized[0] = 0x60;
        oversized[4..6].copy_from_slice(&1500u16.to_be_bytes());
        oversized[7] = 64;
        assert_eq!(
            parse_ipv6_packet(&oversized),
            Err(Ipv6Error::OversizedPayload)
        );

        let mut trunc = [0u8; 48];
        trunc[0] = 0x60;
        trunc[4..6].copy_from_slice(&32u16.to_be_bytes());
        trunc[7] = 64;
        assert_eq!(parse_ipv6_packet(&trunc), Err(Ipv6Error::TruncatedPayload));
    }

    fn build_valid_ra(
        src: &[u8; 16],
        dst: &[u8; 16],
        lifetime: u16,
        router_mac: [u8; 6],
        mtu: u32,
        prefix: [u8; 16],
    ) -> alloc::vec::Vec<u8> {
        let mut ra = alloc::vec![0u8; 16 + 8 + 8 + 32];
        ra[0] = ICMPV6_TYPE_ROUTER_ADVERTISEMENT;
        ra[1] = 0;
        ra[4] = 64; // cur_hop_limit
        ra[5] = 0;
        ra[6..8].copy_from_slice(&lifetime.to_be_bytes());
        // Option 1: Source LLA (8 bytes)
        ra[16] = NDP_OPT_SOURCE_LLA;
        ra[17] = 1;
        ra[18..24].copy_from_slice(&router_mac);
        // Option 5: MTU (8 bytes)
        ra[24] = NDP_OPT_MTU;
        ra[25] = 1;
        ra[28..32].copy_from_slice(&mtu.to_be_bytes());
        // Option 3: Prefix Info (32 bytes)
        ra[32] = NDP_OPT_PREFIX_INFO;
        ra[33] = 4;
        ra[34] = 64; // /64
        ra[35] = 0xC0; // L | A
        ra[36..40].copy_from_slice(&3600u32.to_be_bytes());
        ra[40..44].copy_from_slice(&1800u32.to_be_bytes());
        ra[48..64].copy_from_slice(&prefix);
        let ck = ipv6_pseudo_checksum_zeroing(src, dst, IPV6_PROTO_ICMPV6, &ra, Some(2));
        ra[2..4].copy_from_slice(&ck.to_be_bytes());
        ra
    }

    #[test]
    fn router_advertisement_validation_routing_and_ndp_cache() {
        let router_mac = [0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc];
        let node_mac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
        let prefix = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];
        let ra_bytes = build_valid_ra(
            &SRC_LL,
            &IPV6_ALL_NODES_MULTICAST,
            1800,
            router_mac,
            1500,
            prefix,
        );

        // Hop limit != 255 MUST be rejected (RFC 4861 §6.1.2).
        assert_eq!(
            parse_router_advertisement(&SRC_LL, &IPV6_ALL_NODES_MULTICAST, 64, &ra_bytes),
            Err(Ipv6Error::InvalidHopLimit)
        );

        // Non-link-local source MUST be rejected.
        let non_ll = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1];
        assert_eq!(
            parse_router_advertisement(&non_ll, &IPV6_ALL_NODES_MULTICAST, 255, &ra_bytes),
            Err(Ipv6Error::InvalidAddress)
        );

        // Zero-length option MUST be rejected immediately (no infinite loop).
        let mut zero_opt = ra_bytes.clone();
        zero_opt[17] = 0;
        let zck = ipv6_pseudo_checksum_zeroing(
            &SRC_LL,
            &IPV6_ALL_NODES_MULTICAST,
            IPV6_PROTO_ICMPV6,
            &zero_opt,
            Some(2),
        );
        zero_opt[2..4].copy_from_slice(&zck.to_be_bytes());
        assert_eq!(
            parse_router_advertisement(&SRC_LL, &IPV6_ALL_NODES_MULTICAST, 255, &zero_opt),
            Err(Ipv6Error::InvalidOptionLength)
        );

        // Truncated option extending past packet MUST be rejected.
        let mut over_opt = ra_bytes.clone();
        over_opt[17] = 20;
        let ock = ipv6_pseudo_checksum_zeroing(
            &SRC_LL,
            &IPV6_ALL_NODES_MULTICAST,
            IPV6_PROTO_ICMPV6,
            &over_opt,
            Some(2),
        );
        over_opt[2..4].copy_from_slice(&ock.to_be_bytes());
        assert_eq!(
            parse_router_advertisement(&SRC_LL, &IPV6_ALL_NODES_MULTICAST, 255, &over_opt),
            Err(Ipv6Error::OversizedOption)
        );

        // Valid RA installs default gateway + on-link prefix + SLAAC global address.
        let parsed =
            parse_router_advertisement(&SRC_LL, &IPV6_ALL_NODES_MULTICAST, 255, &ra_bytes).unwrap();
        assert_eq!(parsed.source_lla, Some(router_mac));
        assert_eq!(parsed.mtu, Some(1500));
        assert_eq!(parsed.prefix_count, 1);

        let mut rt = Ipv6RouteTable::new();
        rt.install_ra(&parsed, router_mac, node_mac, 100, 250);
        assert_eq!(rt.default_gateway(), Some(SRC_LL));
        assert!(rt.global_addr.is_some());
        let remote_global = [0x26, 0x06, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11];
        assert_eq!(rt.next_hop(&remote_global), Some(SRC_LL));
        let on_link_peer = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 9];
        assert_eq!(rt.next_hop(&on_link_peer), Some(on_link_peer));

        // Static gateway overrides RA default gateway; clearing falls back to RA.
        let static_gw = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xfe];
        rt.set_static_gateway(static_gw).unwrap();
        assert_eq!(rt.default_gateway(), Some(static_gw));
        rt.clear_static_gateway();
        assert_eq!(rt.default_gateway(), Some(SRC_LL));

        // Lifetime == 0 withdraws RA default gateway.
        let withdraw = build_valid_ra(
            &SRC_LL,
            &IPV6_ALL_NODES_MULTICAST,
            0,
            router_mac,
            1500,
            prefix,
        );
        let parsed_w =
            parse_router_advertisement(&SRC_LL, &IPV6_ALL_NODES_MULTICAST, 255, &withdraw).unwrap();
        rt.install_ra(&parsed_w, router_mac, node_mac, 200, 250);
        assert_eq!(rt.default_gateway(), None);

        // 16-entry NDP neighbor cache: router preserved during host overflow eviction.
        let mut ndp = NdpNeighborCache::new();
        assert!(ndp.insert(SRC_LL, router_mac, 10, true));
        for idx in 1..=20u8 {
            let ip = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, idx];
            let mac = [0x02, 0x00, 0x00, 0x00, 0x01, idx];
            assert!(ndp.insert(ip, mac, 10 + idx as u32, false));
        }
        assert_eq!(ndp.len(), NDP_CACHE_CAPACITY);
        assert_eq!(ndp.lookup(&SRC_LL), Some(router_mac));
        // Rejects multicast IP and multicast MAC.
        assert!(!ndp.insert(IPV6_ALL_NODES_MULTICAST, router_mac, 50, false));
        assert!(!ndp.insert(DST_LL, [0x33, 0x33, 0, 0, 0, 1], 50, false));
    }

    #[test]
    fn firewall_v6_cidr_longest_prefix_and_strict_parsers() {
        let mut fw = FirewallV6Table::<16>::new();
        let r_net = parse_rule_v6(b"drop 2001:db8::/32 proto tcp dport 443").unwrap();
        let r_host = parse_rule_v6(b"allow 2001:db8::42/128 proto tcp dport 443").unwrap();
        fw.insert(r_net).unwrap();
        fw.insert(r_host).unwrap();

        let p_allowed = Ipv6PacketView {
            src_ip: parse_ipv6_addr(b"2001:db8::42").unwrap(),
            dst_ip: DST_LL,
            next_header: IP_PROTO_TCP,
            src_port: 50000,
            dst_port: 443,
        };
        let p_dropped = Ipv6PacketView {
            src_ip: parse_ipv6_addr(b"2001:db8::99").unwrap(),
            dst_ip: DST_LL,
            next_header: IP_PROTO_TCP,
            src_port: 50000,
            dst_port: 443,
        };
        assert_eq!(fw.evaluate(&p_allowed), Verdict::Accept);
        assert_eq!(fw.evaluate(&p_dropped), Verdict::Drop);

        // Default-deny policy drops unmatched packets.
        fw.set_default_action(FilterAction::Drop);
        let p_other = Ipv6PacketView {
            src_ip: parse_ipv6_addr(b"fd00::7").unwrap(),
            dst_ip: DST_LL,
            next_header: IP_PROTO_UDP,
            src_port: 40000,
            dst_port: 8080,
        };
        assert_eq!(fw.evaluate(&p_other), Verdict::Drop);

        // Parser edge cases: empty, invalid prefix >128, double ::, triple :::, oversized rule.
        assert_eq!(parse_ipv6_addr(b""), Err(Ipv6Error::Empty));
        assert_eq!(parse_ipv6_addr(b"2001::db8::1"), Err(Ipv6Error::InvalidAddress));
        assert_eq!(parse_ipv6_addr(b"2001:::1"), Err(Ipv6Error::InvalidAddress));
        assert_eq!(parse_ipv6_addr(b"2001:db8:1:2:3:4:5:6:7"), Err(Ipv6Error::InvalidAddress));
        assert_eq!(parse_ipv6_addr(b"2001:db800::1"), Err(Ipv6Error::InvalidAddress));
        assert_eq!(parse_ipv6_cidr(b"2001:db8::/129"), Err(Ipv6Error::InvalidCidrPrefix));
        assert_eq!(parse_ipv6_cidr(b"2001:db8::/064"), Err(Ipv6Error::InvalidCidrPrefix));
        assert_eq!(parse_rule_v6(b""), Err(Ipv6Error::Empty));
        assert_eq!(
            parse_rule_v6(&[b'a'; IPV6_RULE_STR_MAX + 1]),
            Err(Ipv6Error::MalformedRule)
        );
        assert_eq!(
            parse_rule_v6(b"drop 2001:db8::/32 dport 500-100"),
            Err(Ipv6Error::MalformedRule)
        );
    }
}
