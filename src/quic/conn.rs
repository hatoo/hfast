//! One connection: keys, packet numbers, acknowledgement and the handshake
//!
//! rustls does TLS 1.3, the QUIC key schedule and the AEAD. What is here is
//! the transport around it.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::Side;
use rustls::quic::{
    DirectionalKeys, KeyChange, Keys, PacketKey, PacketKeySet, Secrets, ServerConnection, Version,
};

use super::packet::{self, Kind, Space};
use super::wire::{
    ConnectionId, Error, Result, decode_packet_number, encode_packet_number, protect_header,
    put_varint, unprotect_header, varint_len,
};
use super::{MAX_DATAGRAM, TAG_LEN, assemble::Assembler, frame, transport};

use crate::h3::{CONTROL_PRELUDE, RESPONSE};

mod sent_packets;
use sent_packets::PacketHistory;

mod stream_credit;
use stream_credit::{MAX_STREAM_OFFSET, StreamCredits};
mod send_credit;
use send_credit::{Fragments, SendCredit};
mod closing;
use closing::Closing;
mod uni_type;
use uni_type::UniType;

/// The uni stream this server opens for its control stream. Server-initiated
/// unidirectional streams are 3, 7, 11 (RFC 9000 Section 2.1) and this opens
/// exactly one.
const CONTROL_STREAM: u64 = 3;

/// A request stream. Nothing about a request changes the answer, so the only
/// thing worth keeping is how far it got.
#[derive(Default)]
struct Request {
    /// The largest offset seen, which is the request's size once it ends
    size: u64,
    /// The client has said where the request ends
    fin: bool,
    /// The answer has been queued
    answered: bool,
    /// The sending direction was reset; receive accounting must continue.
    stopped: bool,
    /// Highest response offset sent, charged once to connection credit.
    sent: u8,
    /// The peer acknowledged the response or our RESET_STREAM.
    send_done: bool,
    /// The peer's limit, capped at the fixed response length.
    send_limit: u8,
    /// Credit or loss moved this response to range recovery.
    partial: bool,
    /// The response has an entry in `ready`.
    queued: bool,
}

/// A higher stream opens the lower slots too, but their request data may still
/// be in flight. Only a completed slot can be retired or ignore duplicates.
#[derive(Default)]
enum StreamSlot {
    #[default]
    Unseen,
    Active(Request),
    Complete,
}

/// Room a packet's header and tag need before any payload fits
const PACKET_OVERHEAD: usize =
    1 + 4 + 1 + ConnectionId::MAX + 1 + ConnectionId::MAX + 1 + 4 + 4 + TAG_LEN;

/// What the peer has sent that we owe an acknowledgement for
#[derive(Default)]
struct AckState {
    /// `(smallest, largest)`, largest first, newest range at the front
    ranges: Vec<(u64, u64)>,
    /// An ack-eliciting packet has arrived that no ACK has covered yet
    owed: bool,
}

impl AckState {
    fn record(&mut self, pn: u64, ack_eliciting: bool) {
        self.owed |= ack_eliciting;
        // Almost always the next one along, which extends the newest range
        if let Some(front) = self.ranges.first_mut() {
            if pn == front.1 + 1 {
                front.1 = pn;
                return;
            }
            if pn >= front.0 && pn <= front.1 {
                return;
            }
        }
        self.insert(pn);
    }

    /// Out of order, or filling a gap. Ranges are kept largest first, and one
    /// that ends up next to another is joined to it: an ACK frame is a list of
    /// gaps, so two ranges with nothing between them cost a frame more to say
    /// and mean the same thing.
    #[cold]
    fn insert(&mut self, pn: u64) {
        let at = self.ranges.partition_point(|r| r.0 > pn);
        if let Some(r) = self.ranges.get(at)
            && pn >= r.0
            && pn <= r.1
        {
            return;
        }
        let joins_above = at > 0 && self.ranges[at - 1].0 == pn + 1;
        let joins_below = self.ranges.get(at).is_some_and(|r| r.1 + 1 == pn);
        match (joins_above, joins_below) {
            (true, true) => {
                self.ranges[at - 1].0 = self.ranges[at].0;
                self.ranges.remove(at);
            }
            (true, false) => self.ranges[at - 1].0 = pn,
            (false, true) => self.ranges[at].1 = pn,
            (false, false) => self.ranges.insert(at, (pn, pn)),
        }
        // Reaching back for ever costs more than it is worth: a peer that has
        // not had one of these acknowledged by now will not.
        self.ranges.truncate(8);
    }
}

/// A CRYPTO range and every packet that carried it. Keeping earlier packet
/// numbers lets a late ACK cancel a queued probe or a retransmitted copy.
struct CryptoFlight {
    sent_in: Vec<u64>,
    offset: u64,
    data: Vec<u8>,
    pending: bool,
}

/// A fixed control payload, retained until any transmission is acknowledged.
/// Earlier packet numbers remain valid when a probe is queued or retransmitted.
type ControlFlight = Flight<Vec<u64>>;

/// Delivery rules are shared; only fragments use inline packet histories.
struct Flight<H> {
    sent_in: H,
    pending: bool,
}

/// Cancellation is uncommon, so retain its recovery state separately instead
/// of adding a packet-number vector to every request slot.
struct ResetFlight {
    id: u64,
    error_code: u64,
    final_size: u64,
    flight: ControlFlight,
}

impl<H: PacketHistory> Flight<H> {
    fn new() -> Self {
        Self {
            sent_in: H::default(),
            pending: true,
        }
    }

    fn sent(&mut self, pn: u64) {
        self.sent_in.push(pn);
        self.pending = false;
    }

    fn on_ack(&mut self, largest: u64, first_range: u64, rest: &[u8]) -> bool {
        let acknowledged = self.sent_in.iter().any(|&pn| {
            frame::AckRanges::new(largest, first_range, rest).any(|(lo, hi)| pn >= lo && pn <= hi)
        });
        self.on_acknowledged(largest, acknowledged)
    }

    fn on_ack_ranges(&mut self, largest: u64, ranges: &[(u64, u64)]) -> bool {
        let acknowledged = if ranges.len() <= 4 {
            self.sent_in
                .iter()
                .any(|&pn| ranges.iter().any(|&(lo, hi)| pn >= lo && pn <= hi))
        } else {
            // Decoded ACK ranges are disjoint and descending. The first range
            // starting at or below this packet is the only possible match.
            // Fresh copies often fall in the newest range even when old gaps
            // leave a long sparse tail. Keep those hits (and newer misses)
            // constant-time before searching the older ranges.
            let newest = ranges[0];
            let ranges = &ranges[1..];
            self.sent_in.iter().any(|&pn| {
                if pn >= newest.0 {
                    return pn <= newest.1;
                }
                let at = ranges.partition_point(|&(lo, _)| lo > pn);
                ranges.get(at).is_some_and(|&(_, hi)| pn <= hi)
            })
        };
        self.on_acknowledged(largest, acknowledged)
    }

    fn on_acknowledged(&mut self, largest: u64, acknowledged: bool) -> bool {
        if acknowledged {
            self.sent_in.clear();
            self.pending = false;
            return true;
        }
        // Only the newest copy can require another transmission. An ACK for
        // an old packet must not repeatedly declare a newer probe lost.
        if self
            .sent_in
            .last()
            .is_some_and(|&pn| largest >= pn + Connection::LOSS_THRESHOLD)
        {
            self.pending = true;
        }
        false
    }

    fn on_timeout(&mut self) {
        self.pending |= !self.sent_in.is_empty();
    }
}

/// A monotonic credit limit. Only transmissions of the latest advertised
/// value matter: acknowledging an obsolete value cannot deliver a newer one.
struct Credit {
    told: u64,
    flight: ControlFlight,
}

impl Credit {
    fn new(initial: u64) -> Self {
        Self {
            told: initial,
            // The initial limit is delivered by the TLS transport parameters.
            flight: ControlFlight {
                sent_in: Vec::new(),
                pending: false,
            },
        }
    }

    fn owed(&self, limit: u64, window: u64) -> bool {
        self.flight.pending
            || limit.saturating_sub(self.told) >= (window / 2).max(1)
            || (limit == MAX_STREAM_OFFSET && limit > self.told)
    }

    fn write(&mut self, body: &mut Vec<u8>, body_room: usize, pn: u64, kind: u64, limit: u64) {
        let need = varint_len(kind) + varint_len(limit);
        if body.len() + need > body_room {
            return;
        }
        if limit > self.told {
            // A probe carries the latest available credit, even if it has
            // grown by less than half a window. Old ACKs no longer cover it.
            self.told = limit;
            self.flight.sent_in.clear();
        }
        put_varint(body, kind);
        put_varint(body, self.told);
        self.flight.sent(pn);
    }
}

/// One packet number space: what has been sent in it and what has arrived
#[derive(Default)]
struct SpaceState {
    next_pn: u64,
    largest_acked: Option<u64>,
    ack: AckState,
    /// TLS bytes still to send, and the offset they start at
    crypto_out: Vec<u8>,
    crypto_offset: u64,
    crypto_in: Assembler,
    /// TLS bytes handed to a packet that has not been acknowledged, and the
    /// packet they went in. A handshake flight is a few of these at most.
    crypto_flight: Vec<CryptoFlight>,
    /// When the oldest unacknowledged packet in this space went out
    oldest_sent: Option<Instant>,
}

impl SpaceState {
    fn write_crypto(&mut self, body: &mut Vec<u8>, body_room: usize, pn: u64) {
        let retry = self.crypto_flight.iter().position(|f| f.pending);
        if retry.is_none() && self.crypto_out.is_empty() {
            return;
        }
        let offset = retry.map_or(self.crypto_offset, |i| self.crypto_flight[i].offset);
        // Use the available room's length encoding as an upper bound, so even
        // a large CRYPTO offset cannot make the frame exceed the packet.
        let room = body_room
            .saturating_sub(body.len() + 1 + varint_len(offset) + varint_len(body_room as u64));
        if room == 0 {
            return;
        }
        if let Some(i) = retry {
            let flight = &mut self.crypto_flight[i];
            if flight.data.len() > room {
                // ACKs can take more space in a probe than in the original
                // packet. Both pieces inherit the earlier transmissions.
                let tail = CryptoFlight {
                    sent_in: flight.sent_in.clone(),
                    offset: flight.offset + room as u64,
                    data: flight.data.split_off(room),
                    pending: true,
                };
                self.crypto_flight.insert(i + 1, tail);
            }
            let flight = &mut self.crypto_flight[i];
            frame::put_crypto(body, flight.offset, &flight.data);
            flight.sent_in.push(pn);
            flight.pending = false;
        } else if !self.crypto_out.is_empty() {
            let n = self.crypto_out.len().min(room);
            let chunk: Vec<u8> = self.crypto_out.drain(..n).collect();
            frame::put_crypto(body, self.crypto_offset, &chunk);
            self.crypto_flight.push(CryptoFlight {
                sent_in: vec![pn],
                offset: self.crypto_offset,
                data: chunk,
                pending: false,
            });
            self.crypto_offset += n as u64;
        }
    }
}

/// Packet keys rotate together; header protection keys never change (RFC 9001
/// Section 6). Retained secrets and extra keys live outside the inline stream state.
struct KeyUpdates {
    secrets: Secrets,
    // Prepared only when a changed phase needs it; failed authentication keeps
    // this pair so repeated forgeries cannot repeatedly derive keys.
    next: Option<PacketKeySet>,
    previous: Option<(Box<dyn PacketKey>, Instant)>,
    phase: bool,
    /// Lowest authenticated packet number in the current generation.
    first: Option<u64>,
    /// Highest authenticated packet number in the previous generation.
    previous_largest: Option<u64>,
    failed_decryptions: u64,
    #[cfg(test)]
    preparations: u64,
}

impl KeyUpdates {
    fn new(secrets: Secrets) -> Self {
        Self {
            secrets,
            next: None,
            previous: None,
            phase: false,
            first: None,
            previous_largest: None,
            failed_decryptions: 0,
            #[cfg(test)]
            preparations: 0,
        }
    }
}

pub struct Connection {
    tls: ServerConnection,
    initial: Option<Keys>,
    handshake: Option<Keys>,
    one_rtt_local: Option<DirectionalKeys>,
    one_rtt_remote: Option<DirectionalKeys>,
    key_updates: Option<Box<KeyUpdates>>,
    spaces: [SpaceState; 3],
    /// The id this server answers to
    pub local_cid: ConnectionId,
    /// The id the peer answers to
    peer_cid: ConnectionId,
    pub peer: transport::Peer,
    /// 1-RTT keys are in use. rustls hands a server these as soon as it has
    /// answered the ClientHello, so this says nothing about whether the
    /// handshake is confirmed - the older spaces still have a flight to send.
    pub connected: bool,
    handshake_done: ControlFlight,
    /// A PATH_CHALLENGE waiting to be answered
    path_response: Option<[u8; 8]>,
    pub closed: bool,
    closing: Option<Box<Closing>>,

    // ---- streams ----
    /// Client bidirectional streams, which requests are, indexed by number
    /// from `base_stream`. A stream id says where its stream is, so nothing is
    /// searched for. A circular table retires prefixes without moving the
    /// remaining requests, even when ACKs arrive one stream at a time.
    streams: VecDeque<StreamSlot>,
    base_stream: u64,
    /// Largest received offsets for the fixed allowance of client uni streams.
    /// Retained after FIN too, so late duplicates cannot grant credit again.
    uni_sizes: [u64; transport::MAX_STREAMS_UNI],
    /// One bit per uni stream whose final size is known (FIN or RESET_STREAM).
    uni_final: u8,
    // Only the type varint is retained, at most eight bytes per granted stream.
    uni_types: [UniType; transport::MAX_STREAMS_UNI],
    /// The initial receive window, replenished as request bytes are discarded.
    stream_max_data: u64,
    /// Only streams that outgrow their initial window need delivery state.
    receive_credit: Option<Box<StreamCredits>>,
    /// Streams whose answer is written but not yet in a packet
    ready: Vec<u64>,
    /// `(packet number, stream)` for complete answers, in packet-number order.
    /// ACKs consume only the affected prefix; newer packets stay in place.
    unacked: VecDeque<(u64, u64)>,
    resets: Vec<ResetFlight>,
    /// Scratch ranges reused as ACK frames arrive.
    ack_ranges: Vec<(u64, u64)>,
    /// Packet assembly storage, returned here after each transmit attempt.
    packet_body: Vec<u8>,
    /// The fixed SETTINGS prelude at control-stream offset zero
    control: ControlFlight,
    send_credit: SendCredit,
    /// Requests finished, which is the credit the client gets back
    finished: u64,
    /// The latest stream/data credit and its delivery state
    streams_credit: Credit,
    data_credit: Credit,
    /// Sum of the largest received offsets across all streams
    data_seen: u64,
    max_streams_bidi: u64,
    initial_max_data: u64,

    // ---- loss recovery ----
    /// Smoothed round trip time, and how much it varies (RFC 9002 Section 5)
    srtt: Duration,
    rttvar: Duration,
    /// When the packet a round trip is being measured from went out
    rtt_probe: Option<(Space, u64, Instant)>,
    /// How many probe timeouts have fired in a row without an acknowledgement,
    /// which is what backs the timer off
    pto_count: u32,
    /// Enabled only by an endpoint whose socket forbids IP fragmentation.
    discover_mtu: bool,
    path_mtu: Option<Box<super::pmtu::PathMtu>>,
}

impl Connection {
    /// Take up a client's first packet
    ///
    /// `original_dcid` is the id the client made up and addressed that packet
    /// to; the initial keys on both sides come from it, and the client checks
    /// that the server echoes it back in the handshake.
    pub fn accept(
        config: &Arc<rustls::ServerConfig>,
        original_dcid: ConnectionId,
        peer_cid: ConnectionId,
        local_cid: ConnectionId,
        max_streams_bidi: u64,
        initial_max_data: u64,
        initial_max_stream_data: u64,
    ) -> Result<Self> {
        let rustls::SupportedCipherSuite::Tls13(suite) =
            rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256;
        let quic = suite.quic.ok_or(Error)?;
        let initial = Keys::initial(
            Version::V1,
            suite,
            quic,
            original_dcid.as_slice(),
            Side::Server,
        );
        let params = transport::encode(&transport::Local {
            original_dcid,
            initial_scid: local_cid,
            max_streams_bidi,
            initial_max_data,
            initial_max_stream_data,
        });
        let tls = ServerConnection::new(config.clone(), Version::V1, params).map_err(|_| Error)?;
        Ok(Connection {
            tls,
            initial: Some(initial),
            handshake: None,
            one_rtt_local: None,
            one_rtt_remote: None,
            key_updates: None,
            spaces: Default::default(),
            local_cid,
            peer_cid,
            peer: transport::Peer::default(),
            connected: false,
            handshake_done: ControlFlight::new(),
            path_response: None,
            closed: false,
            closing: None,
            streams: VecDeque::new(),
            base_stream: 0,
            uni_sizes: [0; transport::MAX_STREAMS_UNI],
            uni_final: 0,
            uni_types: [UniType::default(); transport::MAX_STREAMS_UNI],
            stream_max_data: initial_max_stream_data,
            receive_credit: None,
            ready: Vec::new(),
            unacked: VecDeque::new(),
            resets: Vec::new(),
            ack_ranges: Vec::new(),
            packet_body: Vec::new(),
            control: ControlFlight::new(),
            send_credit: SendCredit::default(),
            finished: 0,
            streams_credit: Credit::new(max_streams_bidi),
            data_credit: Credit::new(initial_max_data),
            data_seen: 0,
            max_streams_bidi,
            initial_max_data,
            // RFC 9002 Section 6.2.2: 333ms until a round trip has been seen
            srtt: Duration::from_millis(333),
            rttvar: Duration::from_millis(166),
            rtt_probe: None,
            pto_count: 0,
            discover_mtu: false,
            path_mtu: None,
        })
    }

    pub(super) fn enable_path_mtu_discovery(&mut self) {
        self.discover_mtu = true;
    }

    fn start_path_mtu_discovery(&mut self) {
        if self.discover_mtu && self.connected && !self.tls.is_handshaking() {
            self.discover_mtu = false;
            self.path_mtu = super::pmtu::PathMtu::new(self.peer.max_udp_payload_size).map(Box::new);
        }
    }

    /// The slot for a client bidirectional stream, made if it is new
    ///
    /// Client bidirectional streams are 0, 4, 8 (RFC 9000 Section 2.1), so the
    /// id says which slot without anything being searched for.
    fn stream_slot_mut(&mut self, id: u64) -> Option<&mut StreamSlot> {
        if id & 3 != 0 {
            return None;
        }
        let n = id >> 2;
        // The limit is an absolute stream count, independent of gaps and the
        // current table length. Only credit actually sent permits new ids.
        if n >= self.streams_credit.told {
            return None;
        }
        let i = usize::try_from(n.checked_sub(self.base_stream)?).ok()?;
        if i >= self.streams.len() {
            self.streams.resize_with(i + 1, StreamSlot::default);
        }
        Some(&mut self.streams[i])
    }

    fn stream_mut(&mut self, id: u64) -> Option<&mut Request> {
        let send_limit = self
            .peer
            .initial_max_stream_data_bidi_local
            .min(RESPONSE.len() as u64) as u8;
        let slot = self.stream_slot_mut(id)?;
        if matches!(slot, StreamSlot::Unseen) {
            *slot = StreamSlot::Active(Request {
                send_limit,
                ..Request::default()
            });
        }
        match slot {
            StreamSlot::Active(req) => Some(req),
            _ => None,
        }
    }

    /// Forget the streams at the front that have been answered and
    /// acknowledged, so the table does not grow for the life of the run
    fn retire(&mut self) {
        let n = self
            .streams
            .iter()
            .position(|s| !matches!(s, StreamSlot::Complete))
            .unwrap_or(self.streams.len());
        if n > 0 {
            // A prefix drain advances the circular table's head and retains
            // its capacity for newly granted streams.
            self.streams.drain(..n);
            self.base_stream += n as u64;
        }
    }

    fn remote_keys(&self, space: Space) -> Option<&DirectionalKeys> {
        match space {
            Space::Initial => self.initial.as_ref().map(|k| &k.remote),
            Space::Handshake => self.handshake.as_ref().map(|k| &k.remote),
            Space::Data => self.one_rtt_remote.as_ref(),
        }
    }

    fn local_keys(&self, space: Space) -> Option<&DirectionalKeys> {
        match space {
            Space::Initial => self.initial.as_ref().map(|k| &k.local),
            Space::Handshake => self.handshake.as_ref().map(|k| &k.local),
            Space::Data => self.one_rtt_local.as_ref(),
        }
    }

    /// Take in one datagram, which may hold several packets
    pub fn recv(&mut self, datagram: &mut [u8]) -> Result<()> {
        if self.closed {
            return Err(Error);
        }
        if let Some(close) = &mut self.closing {
            close.receive(datagram, self.local_cid);
            return Ok(());
        }
        let mut at = 0;
        while at < datagram.len() {
            // A datagram is padded to its end once a packet fails to parse,
            // which is what a run of zeroes after the last packet is
            if datagram[at] == 0 {
                break;
            }
            let (end, kind, dcid) = {
                let h = packet::parse(datagram, at)?;
                (h.end, h.kind, h.dcid)
            };
            if kind == Kind::Retry || kind == Kind::ZeroRtt {
                at = end;
                continue;
            }
            let Some(space) = kind.space() else {
                at = end;
                continue;
            };
            // Keys for a space we have not reached yet: the packet is early,
            // and dropping it is allowed - the peer will send it again.
            if self.remote_keys(space).is_none() {
                at = end;
                continue;
            }
            let received = self.recv_packet(&mut datagram[at..end], space);
            if received.is_err() && self.closing.as_ref().is_some_and(|c| c.needs_packet()) {
                self.prepare_handshake_close(dcid)?;
                return Err(Error);
            }
            if !received? {
                at = end;
                continue;
            }
            // RFC 9001 Section 4.9.1: a Handshake packet from the client
            // proves it has moved on, and the Initial space is done with
            if space == Space::Handshake {
                self.discard(Space::Initial);
                self.initial = None;
            }
            // Section 4.9.2: once the handshake is complete the Handshake
            // space is done too. Holding on to either means sending packets
            // the peer threw away the keys for, for ever.
            if self.handshake.is_some() && !self.tls.is_handshaking() {
                self.discard(Space::Handshake);
                self.handshake = None;
            }
            at = end;
        }
        Ok(())
    }

    fn recv_packet(&mut self, packet: &mut [u8], space: Space) -> Result<bool> {
        // Having 1-RTT keys does not prove the client finished the handshake.
        if space == Space::Data && self.tls.is_handshaking() {
            return Ok(false);
        }
        let pn_offset = {
            let h = packet::parse(packet, 0)?;
            h.pn_offset
        };
        let keys = self.remote_keys(space).ok_or(Error)?;
        let Ok((first, pn_len)) = unprotect_header(keys.header.as_ref(), packet, pn_offset) else {
            return Ok(false);
        };
        packet[0] = first;

        let mut truncated = 0u64;
        for b in &packet[pn_offset..pn_offset + pn_len] {
            truncated = (truncated << 8) | *b as u64;
        }
        let st = &mut self.spaces[space as usize];
        let largest = st.ack.ranges.first().map_or(0, |r| r.1);
        let pn = decode_packet_number(largest, truncated, pn_len as u32 * 8);

        let header_end = pn_offset + pn_len;
        let (header, payload) = packet.split_at_mut(header_end);
        let plain_len = if space == Space::Data {
            let Some(len) = self.decrypt_data(pn, largest, first & 0x04 != 0, header, payload)?
            else {
                return Ok(false);
            };
            len
        } else {
            let keys = self.remote_keys(space).ok_or(Error)?;
            let Ok(plain) = keys.packet.decrypt_in_place(pn, header, payload) else {
                return Ok(false);
            };
            plain.len()
        };

        // The caller owns packet independently of the connection. Consume
        // borrowed frames directly instead of allocating a list per packet.
        let mut ack_eliciting = false;
        let payload_range = header_end..header_end + plain_len;
        for f in frame::Frames::new(&packet[payload_range]) {
            let f = f?;
            if !matches!(f, frame::Frame::Ack { .. } | frame::Frame::Padding) {
                ack_eliciting = true;
            }
            self.on_frame(&f, space)?;
        }
        self.spaces[space as usize].ack.record(pn, ack_eliciting);
        Ok(true)
    }

    /// Select one receive key by phase and packet number. No active keys,
    /// ACKs, packet numbers or stream state advance until AEAD authenticates.
    fn decrypt_data(
        &mut self,
        pn: u64,
        largest: u64,
        phase: bool,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<Option<usize>> {
        let updates = self.key_updates.as_mut().ok_or(Error)?;
        let current = self.one_rtt_remote.as_mut().ok_or(Error)?;
        let changed = phase != updates.phase;
        let previous = changed && updates.first.is_some_and(|first| pn < first);
        let retained = if previous {
            updates
                .previous
                .as_ref()
                .filter(|(_, until)| Instant::now() < *until)
        } else {
            None
        };
        let key = if !changed {
            current.packet.as_ref()
        } else if let Some((key, _)) = retained {
            key.as_ref()
        } else {
            // Expired/missing old keys still perform one AEAD attempt with a
            // next-generation key, avoiding a cheap oracle for the protected
            // phase. Prepare at most once until an authenticated transition
            // consumes the pair. Secrets advance exactly with preparation.
            let next = updates.next.get_or_insert_with(|| {
                #[cfg(test)]
                {
                    updates.preparations += 1;
                }
                updates.secrets.next_packet_keys()
            });
            next.remote.as_ref()
        };
        let plain_len = match key.decrypt_in_place(pn, header, payload) {
            Ok(plain) => plain.len(),
            Err(_) => {
                updates.failed_decryptions += 1;
                if updates.failed_decryptions >= current.packet.integrity_limit() {
                    return Err(Error);
                }
                // An unauthenticated datagram must not tear down the connection.
                return Ok(None);
            }
        };
        if previous {
            if retained.is_none() {
                return Err(Error);
            }
            updates.previous_largest = Some(updates.previous_largest.map_or(pn, |n| n.max(pn)));
        } else if changed {
            // An update cannot move backwards in packet-number space.
            if updates.first.is_some() && pn <= largest {
                return Err(Error);
            }
            let next = updates.next.take().ok_or(Error)?;
            let old = std::mem::replace(&mut current.packet, next.remote);
            self.one_rtt_local.as_mut().ok_or(Error)?.packet = next.local;
            let pto = self.srtt
                + (4 * self.rttvar).max(Duration::from_millis(1))
                + Duration::from_millis(25);
            updates.previous = Some((old, Instant::now() + 3 * pto));
            updates.previous_largest = updates.first.map(|_| largest);
            updates.first = Some(pn);
            updates.phase = phase;
        } else {
            if updates.previous_largest.is_some_and(|n| pn <= n) {
                return Err(Error);
            }
            updates.first = Some(updates.first.map_or(pn, |n| n.min(pn)));
        }
        Ok(Some(plain_len))
    }

    fn on_frame(&mut self, f: &frame::Frame<'_>, space: Space) -> Result<()> {
        match *f {
            frame::Frame::Crypto { offset, data } => {
                let st = &mut self.spaces[space as usize];
                st.crypto_in.push(offset, data);
                let taken = st.crypto_in.read().len();
                if taken > 0 {
                    // The borrow checker will not let rustls read out of the
                    // assembler while it is borrowed from self, so the bytes
                    // are handed over as a slice of it first
                    let bytes = st.crypto_in.read().to_vec();
                    st.crypto_in.consume(taken);
                    self.tls.read_hs(&bytes).map_err(|_| Error)?;
                    self.pump_tls()?;
                }
            }
            frame::Frame::Ack {
                largest,
                first_range,
                rest,
                ..
            } => {
                let st = &mut self.spaces[space as usize];
                st.largest_acked = Some(st.largest_acked.map_or(largest, |l| l.max(largest)));
                let acknowledged = |pn| {
                    frame::AckRanges::new(largest, first_range, rest)
                        .any(|(lo, hi)| pn >= lo && pn <= hi)
                };
                let before = st.crypto_flight.len();
                st.crypto_flight
                    .retain(|f| !f.sent_in.iter().copied().any(acknowledged));
                let mut progress = st.crypto_flight.len() < before;
                if let Some((probe_space, pn, at)) = self.rtt_probe
                    && probe_space == space
                    && acknowledged(pn)
                {
                    self.rtt_probe = None;
                    progress = true;
                    // The ACK delay describes only the largest acknowledged
                    // packet (RFC 9002 Section 5.1).
                    if pn == largest {
                        self.on_rtt(Instant::now() - at);
                    }
                }
                if space == Space::Data {
                    if let Some(mtu) = &mut self.path_mtu {
                        mtu.on_ack(acknowledged, Instant::now());
                        self.closed |= mtu.failed();
                    }
                    progress |= self.control.on_ack(largest, first_range, rest);
                    progress |= self.on_send_credit_ack(largest, first_range, rest);
                    progress |= self.handshake_done.on_ack(largest, first_range, rest);
                    progress |= self
                        .streams_credit
                        .flight
                        .on_ack(largest, first_range, rest);
                    progress |= self.data_credit.flight.on_ack(largest, first_range, rest);
                    if let Some(credits) = &mut self.receive_credit {
                        progress |= credits.on_ack(largest, first_range, rest);
                    }
                    if !self.unacked.is_empty() || !self.resets.is_empty() {
                        progress |= self.on_ack(largest, first_range, rest);
                    }
                }
                if progress {
                    self.pto_count = 0;
                    self.settle_timer(space, Instant::now());
                }
            }
            frame::Frame::PathChallenge(data) => self.path_response = Some(data),
            frame::Frame::Close => self.closed = true,
            frame::Frame::MaxData(limit) => self.on_max_data(limit),
            frame::Frame::MaxStreamData { id, limit } => self.on_max_stream_data(id, limit),
            frame::Frame::MaxStreams { bidi: false, limit } => {
                self.send_credit.control_allowed |= limit > 0;
            }
            frame::Frame::MaxStreams { bidi: true, .. }
            | frame::Frame::Ping
            | frame::Frame::Padding
            | frame::Frame::Ignored => {}
            frame::Frame::Stream {
                id,
                offset,
                data,
                fin,
            } => self.on_stream(id, offset, data, fin)?,
            frame::Frame::StopSending { id, error_code } => self.stop_sending(id, error_code),
            frame::Frame::ResetStream {
                id,
                error_code,
                final_size,
            } => {
                self.on_reset(id, error_code, final_size)?;
            }
        }
        Ok(())
    }

    /// A request stream, or one of the client's own unidirectional streams
    ///
    /// Request bytes are not read. A request's stream id says which stream
    /// to answer on, and its end is what says to answer at all; nothing in it
    /// changes the answer, so nothing in it is put back together.
    fn on_stream(&mut self, id: u64, offset: u64, data: &[u8], fin: bool) -> Result<()> {
        let end = offset.checked_add(data.len() as u64).ok_or(Error)?;
        if end > MAX_STREAM_OFFSET {
            return Err(Error);
        }
        if id & 3 == 2 {
            self.receive_uni(id, end, fin)?;
            let n = id >> 2;
            if n < self.uni_types.len() as u64 {
                self.uni_types[n as usize].receive(offset, data);
            }
            return self.check_uni_closed(id);
        }
        let available = self.data_credit.told.saturating_sub(self.data_seen);
        let limit = self.receive_limit(id);
        let Some(req) = self.stream_mut(id) else {
            // Completed requests, invalid stream types and ungranted ids do
            // not reopen a request or replenish its connection credit.
            return Ok(());
        };
        if end > if req.fin { req.size } else { limit } {
            return Err(Error);
        }
        let fresh = Self::received_bytes(req.size, req.fin, end, fin, available)?;
        req.size = req.size.max(end);
        req.fin |= fin;
        let answer = req.fin && !req.answered && !req.stopped;
        req.answered |= answer;
        let complete = req.fin && req.send_done;
        let (size, final_known) = (req.size, req.fin);
        self.data_seen += fresh;
        self.update_receive_credit(id, size, final_known);
        if answer {
            self.queue_response(id);
        }
        if complete {
            self.complete_stream(id);
        }
        Ok(())
    }

    /// Check final-size consistency and credit before changing any accounting.
    fn received_bytes(
        size: u64,
        final_known: bool,
        end: u64,
        fin: bool,
        available: u64,
    ) -> Result<u64> {
        if (final_known && (end > size || (fin && end != size))) || (fin && end < size) {
            return Err(Error);
        }
        let fresh = end.saturating_sub(size);
        if fresh > available {
            return Err(Error);
        }
        Ok(fresh)
    }

    fn receive_uni(&mut self, id: u64, end: u64, fin: bool) -> Result<()> {
        let n = id >> 2;
        if n >= self.uni_sizes.len() as u64 {
            return Ok(());
        }
        let final_known = self.uni_final & (1 << n) != 0;
        let limit = if final_known {
            self.uni_sizes[n as usize]
        } else {
            self.receive_limit(id)
        };
        if end > limit {
            return Err(Error);
        }
        let size = &mut self.uni_sizes[n as usize];
        let fresh = Self::received_bytes(
            *size,
            final_known,
            end,
            fin,
            self.data_credit.told.saturating_sub(self.data_seen),
        )?;
        *size = (*size).max(end);
        if fin {
            self.uni_final |= 1 << n;
        }
        self.data_seen += fresh;
        self.update_receive_credit(id, self.uni_sizes[n as usize], final_known || fin);
        Ok(())
    }

    fn on_reset(&mut self, id: u64, error_code: u64, final_size: u64) -> Result<()> {
        if final_size > MAX_STREAM_OFFSET {
            return Err(Error);
        }
        if id & 3 == 2 {
            self.receive_uni(id, final_size, true)?;
            return self.check_uni_closed(id);
        }
        let available = self.data_credit.told.saturating_sub(self.data_seen);
        let limit = self.receive_limit(id);
        let Some(req) = self.stream_mut(id) else {
            return Ok(());
        };
        if final_size > if req.fin { req.size } else { limit } {
            return Err(Error);
        }
        let fresh = Self::received_bytes(req.size, req.fin, final_size, true, available)?;
        req.size = final_size;
        req.fin = true;
        // Receiving a reset does not cancel an already queued/sent response.
        // If no request was completed, this application abandons its response
        // with its own reliable reset, not an HTTP success for a cancelled call.
        let cancel = !req.answered;
        let complete = req.send_done;
        self.data_seen += fresh;
        self.update_receive_credit(id, final_size, true);
        if cancel {
            self.stop_sending(id, error_code);
        }
        if complete {
            self.complete_stream(id);
        }
        Ok(())
    }

    fn receive_limit(&self, id: u64) -> u64 {
        self.receive_credit
            .as_ref()
            .map_or(self.stream_max_data, |credits| credits.limit(id))
    }

    fn update_receive_credit(&mut self, id: u64, size: u64, final_known: bool) {
        if final_known {
            if let Some(credits) = &mut self.receive_credit {
                credits.remove(id);
                if credits.is_empty() {
                    self.receive_credit = None;
                }
                if !self.in_flight(Space::Data) {
                    self.spaces[Space::Data as usize].oldest_sent = None;
                }
            }
        } else if size >= (self.stream_max_data / 2).max(1) {
            self.receive_credit
                .get_or_insert_with(|| Box::new(StreamCredits::new(self.stream_max_data)))
                .update(id, size);
        }
    }

    fn stop_sending(&mut self, id: u64, error_code: u64) {
        let Some(req) = self.stream_mut(id) else {
            return;
        };
        if req.stopped || req.send_done {
            return;
        }
        req.stopped = true;
        let final_size = u64::from(req.sent);
        req.queued = false;
        self.resets.push(ResetFlight {
            id,
            error_code,
            final_size,
            flight: ControlFlight::new(),
        });
        self.ready.retain(|&stream| stream != id);
        self.unacked.retain(|&(_, stream)| stream != id);
        self.send_credit.responses.remove(&id);
        self.send_credit.blocked.remove(&id);
        if !self.in_flight(Space::Data) {
            self.spaces[Space::Data as usize].oldest_sent = None;
        }
    }

    fn complete_stream(&mut self, id: u64) {
        if let Some(slot) = self.stream_slot_mut(id)
            && matches!(slot, StreamSlot::Active(req) if req.fin && req.send_done)
        {
            *slot = StreamSlot::Complete;
            self.finished += 1;
            self.retire();
        }
    }

    /// Retire every answer the peer has acknowledged, and send again the ones
    /// far enough behind an acknowledged packet to be lost
    ///
    /// RFC 9002 Section 6.1.1: an acknowledged packet number at least three
    /// higher is enough to call an unacknowledged packet lost. Waiting for the
    /// probe timer instead can delay recovery by tens of milliseconds.
    const LOSS_THRESHOLD: u64 = 3;

    fn on_ack(&mut self, largest: u64, first_range: u64, rest: &[u8]) -> bool {
        let ranges = &mut self.ack_ranges;
        ranges.clear();
        ranges.extend(frame::AckRanges::new(largest, first_range, rest));
        let mut retired = false;
        let mut acknowledged = false;
        // Inclusive boundary, as for Flight. No packet is threshold-lost
        // before the largest ACK reaches LOSS_THRESHOLD (including PN 0).
        let lost_through = largest.checked_sub(Self::LOSS_THRESHOLD);
        let ready = &mut self.ready;
        let responses = &mut self.send_credit.responses;
        let streams = &mut self.streams;
        let base = self.base_stream;
        let mut finished = self.finished;
        let finish_send = |streams: &mut VecDeque<StreamSlot>,
                           finished: &mut u64,
                           retired: &mut bool,
                           id: u64| {
            if let Some(i) = (id >> 2)
                .checked_sub(base)
                .and_then(|n| usize::try_from(n).ok())
                && let Some(StreamSlot::Active(req)) = streams.get_mut(i)
            {
                req.send_done = true;
                if req.fin {
                    streams[i] = StreamSlot::Complete;
                    *finished += 1;
                    *retired = true;
                }
            }
        };
        let mut examined = 0;
        let mut retained = 0;
        // Packet numbers ascend in this ledger; decoded ACK ranges descend.
        // Walk each range once instead of restarting the search per response.
        // There is always a first range ending at `largest`, and the loop below
        // only examines pn <= largest, so the cursor cannot pass that range.
        let mut range = ranges.len() - 1;
        let (mut lo, mut hi) = ranges[range];
        while let Some(&(pn, id)) = self.unacked.get(examined)
            && pn <= largest
        {
            examined += 1;
            while pn > hi {
                range -= 1;
                (lo, hi) = ranges[range];
            }
            if pn < lo {
                if lost_through.is_some_and(|last| pn <= last) {
                    if let Some(StreamSlot::Active(req)) =
                        streams.get_mut(((id >> 2) - base) as usize)
                        && !req.stopped
                        && !req.send_done
                    {
                        // Keep the original identity while a retry is queued,
                        // then let bounded range recovery track later copies.
                        req.partial = true;
                        responses.insert(id, Fragments::lost_response(pn));
                        if !req.queued {
                            req.queued = true;
                            ready.push(id);
                        }
                    }
                    continue;
                }
                self.unacked[retained] = (pn, id);
                retained += 1;
                continue;
            }
            acknowledged = true;
            finish_send(streams, &mut finished, &mut retired, id);
        }
        // Only the few packet numbers within the loss threshold can survive
        // this prefix. Draining a ring moves the shorter side, so it never
        // shifts the entire newer suffix for a small ascending ACK.
        self.unacked.drain(retained..examined);
        self.resets.retain_mut(|reset| {
            if reset.flight.on_ack(largest, first_range, rest) {
                acknowledged = true;
                finish_send(streams, &mut finished, &mut retired, reset.id);
                return false;
            }
            true
        });
        self.finished = finished;
        if retired {
            self.retire();
        }
        acknowledged
    }

    /// Collect whatever rustls now has to say, and the keys it hands over
    fn pump_tls(&mut self) -> Result<()> {
        loop {
            let space = if self.handshake.is_none() {
                Space::Initial
            } else {
                Space::Handshake
            };
            let mut buf = Vec::new();
            let change = self.tls.write_hs(&mut buf);
            if !buf.is_empty() {
                self.spaces[space as usize]
                    .crypto_out
                    .extend_from_slice(&buf);
            }
            match change {
                Some(KeyChange::Handshake { keys }) => self.handshake = Some(keys),
                Some(KeyChange::OneRtt { keys, next }) => {
                    let peer = self
                        .tls
                        .quic_transport_parameters()
                        .ok_or(Error)
                        .and_then(transport::decode)
                        .inspect_err(|_| {
                            self.closing = Some(Box::new(Closing::new(self.pto())));
                        })?;
                    self.peer = peer;
                    self.send_credit.initialize(&peer);
                    self.key_updates = Some(Box::new(KeyUpdates::new(next)));
                    self.one_rtt_local = Some(keys.local);
                    self.one_rtt_remote = Some(keys.remote);
                    self.connected = true;
                    return Ok(());
                }
                None => {
                    self.start_path_mtu_discovery();
                    return Ok(());
                }
            }
        }
    }

    /// Whether anything is waiting to go out
    pub fn wants_send(&self) -> bool {
        if self.closed {
            return false;
        }
        if let Some(close) = &self.closing {
            return close.pending;
        }
        self.path_mtu
            .as_ref()
            .is_some_and(|m| m.probe_size().is_some())
            || !self.ready.is_empty()
            || self.resets.iter().any(|reset| reset.flight.pending)
            || self.path_response.is_some()
            || (!self.tls.is_handshaking() && self.handshake_done.pending)
            || (self.connected && self.control_sendable())
            || self.credit_owed()
            || self.spaces.iter().any(|s| {
                !s.crypto_out.is_empty() || s.crypto_flight.iter().any(|f| f.pending) || s.ack.owed
            })
    }

    /// Fill `out` with one datagram's worth of packets
    pub fn poll_transmit(&mut self, out: &mut Vec<u8>) -> Result<bool> {
        if self.closed {
            return Ok(false);
        }
        if let Some(close) = &mut self.closing {
            return Ok(close.transmit(out));
        }
        if let Some(size) = self.path_mtu.as_ref().and_then(|m| m.probe_size()) {
            self.write_mtu_probe(out, size)?;
            return Ok(true);
        }
        let start = out.len();
        for space in [Space::Initial, Space::Handshake, Space::Data] {
            if self.local_keys(space).is_none() {
                continue;
            }
            self.write_packet(out, space, start)?;
        }
        Ok(out.len() > start)
    }

    /// Standalone authenticated PING/PADDING: no application/control data is
    /// speculatively sent above the confirmed limit. Probes have their own
    /// bounded timer and do not consume the application's RTT/PTO sample.
    fn write_mtu_probe(&mut self, out: &mut Vec<u8>, size: usize) -> Result<()> {
        let st = &self.spaces[Space::Data as usize];
        let pn = st.next_pn;
        let (truncated, pn_len) = encode_packet_number(pn, st.largest_acked);
        let start = out.len();
        let phase = self.key_updates.as_ref().is_some_and(|keys| keys.phase);
        out.push(0x40 | (u8::from(phase) << 2) | (pn_len as u8 - 1));
        out.extend_from_slice(self.peer_cid.as_slice());
        let pn_offset = out.len() - start;
        out.extend_from_slice(&truncated.to_be_bytes()[8 - pn_len..]);
        let header_len = out.len() - start;
        out.push(frame::PING as u8);
        out.resize(start + size - TAG_LEN, 0);
        let keys = self.local_keys(Space::Data).ok_or(Error)?;
        let (header, payload) = out[start..].split_at_mut(header_len);
        let tag = keys
            .packet
            .encrypt_in_place(pn, header, payload)
            .map_err(|_| Error)?;
        out.extend_from_slice(tag.as_ref());
        let keys = self.local_keys(Space::Data).ok_or(Error)?;
        protect_header(keys.header.as_ref(), &mut out[start..], pn_offset, pn_len)?;
        debug_assert_eq!(out.len() - start, size);
        self.spaces[Space::Data as usize].next_pn += 1;
        let pto = self.pto();
        self.path_mtu
            .as_mut()
            .unwrap()
            .probe_sent(pn, Instant::now(), pto);
        Ok(())
    }

    /// What the client may open and send by now
    fn streams_limit(&self) -> u64 {
        self.max_streams_bidi + self.finished
    }

    fn data_limit(&self) -> u64 {
        self.initial_max_data
            .saturating_add(self.data_seen)
            .min(MAX_STREAM_OFFSET)
    }

    /// Whether a credit has grown enough to be worth a frame. Half a window at
    /// a time keeps the client from ever waiting without saying so on every
    /// request.
    fn credit_owed(&self) -> bool {
        self.streams_credit
            .owed(self.streams_limit(), self.max_streams_bidi)
            || self
                .data_credit
                .owed(self.data_limit(), self.initial_max_data)
            || self.receive_credit.as_ref().is_some_and(|c| c.owed())
    }

    /// The 1-RTT payload: the control stream, credit, and answers
    fn write_data(&mut self, body: &mut Vec<u8>, body_room: usize, pn: u64) {
        self.write_control(body, body_room, pn);
        if self
            .streams_credit
            .owed(self.streams_limit(), self.max_streams_bidi)
        {
            self.streams_credit.write(
                body,
                body_room,
                pn,
                frame::MAX_STREAMS_BIDI,
                self.streams_limit(),
            );
        }
        if self
            .data_credit
            .owed(self.data_limit(), self.initial_max_data)
        {
            self.data_credit
                .write(body, body_room, pn, frame::MAX_DATA, self.data_limit());
        }
        if let Some(credits) = &mut self.receive_credit {
            credits.write(body, body_room, pn);
        }
        for reset in &mut self.resets {
            if !reset.flight.pending {
                continue;
            }
            let need = 1
                + varint_len(reset.id)
                + varint_len(reset.error_code)
                + varint_len(reset.final_size);
            if body.len() + need > body_room {
                break;
            }
            put_varint(body, frame::RESET_STREAM);
            put_varint(body, reset.id);
            put_varint(body, reset.error_code);
            put_varint(body, reset.final_size);
            reset.flight.sent(pn);
        }
        // Answers, as many as the packet holds. They go out newest first,
        // which costs nothing: every one of them is the same answer.
        while let Some(&id) = self.ready.last() {
            let available = self.send_credit.available();
            let Some(req) = self.stream_mut(id) else {
                self.ready.pop();
                continue;
            };
            if req.stopped || req.send_done {
                req.queued = false;
                self.ready.pop();
                continue;
            }
            if req.partial
                || req.send_limit < RESPONSE.len() as u8
                || (req.sent == 0 && available < RESPONSE.len() as u64)
            {
                if self.write_partial_response(id, body, body_room, pn) {
                    break;
                }
                continue;
            }
            let need = frame::stream_overhead(id, 0, RESPONSE.len()) + RESPONSE.len();
            if body.len() + need > body_room {
                break;
            }
            self.ready.pop();
            if let Some(req) = self.stream_mut(id) {
                let fresh = RESPONSE.len() as u8 - req.sent;
                req.sent = RESPONSE.len() as u8;
                req.queued = false;
                self.send_credit.sent += u64::from(fresh);
            }
            frame::put_stream(body, id, 0, true, RESPONSE);
            self.unacked.push_back((pn, id));
        }
    }

    fn write_packet(
        &mut self,
        out: &mut Vec<u8>,
        space: Space,
        datagram_start: usize,
    ) -> Result<()> {
        // Take the scratch storage out so write_data can still mutate the
        // connection. Restore it on errors and empty packets as well.
        let mut body = std::mem::take(&mut self.packet_body);
        body.clear();
        let result = self.write_packet_into(out, space, datagram_start, &mut body);
        self.packet_body = body;
        result
    }

    fn write_packet_into(
        &mut self,
        out: &mut Vec<u8>,
        space: Space,
        datagram_start: usize,
        body: &mut Vec<u8>,
    ) -> Result<()> {
        // Keep Initial/Handshake and any coalesced datagram at the base size.
        let limit = if space == Space::Data && out.len() == datagram_start {
            self.path_mtu.as_ref().map_or(MAX_DATAGRAM, |m| m.current())
        } else {
            MAX_DATAGRAM
        };
        let room = limit.saturating_sub(out.len() - datagram_start);
        if room < PACKET_OVERHEAD + 4 {
            return Ok(());
        }
        let body_room = room - PACKET_OVERHEAD;

        // The packet number is needed while the body is built, because an
        // answer written into it has to be remembered against the packet it
        // went in. It is only spent if the packet turns out to have something
        // in it.
        let pn = self.spaces[space as usize].next_pn;

        body.reserve(body_room);
        let st = &mut self.spaces[space as usize];
        if st.ack.owed && !st.ack.ranges.is_empty() {
            frame::put_ack(body, &st.ack.ranges, 0);
            if body.len() <= body_room {
                st.ack.owed = false;
            } else {
                // A coalesced packet may not have room for all the ranges.
                // Keep the whole ACK owed for a later datagram. Smaller
                // frames can still use the space left in this one.
                body.clear();
            }
        }
        let ack_only_len = body.len();
        st.write_crypto(body, body_room, pn);
        if space == Space::Data {
            if let Some(data) = self.path_response
                && body.len() + 1 + data.len() <= body_room
            {
                put_varint(body, frame::PATH_RESPONSE);
                body.extend_from_slice(&data);
                self.path_response = None;
            }
            // RFC 9001 Section 4.1.2: this says the handshake is confirmed,
            // which it is not until the client's Finished has arrived. Sending
            // it as soon as rustls hands over 1-RTT keys tells the client it is
            // done before it is, so it throws away its handshake keys and never
            // sends the Finished at all - and then nothing ever confirms.
            if !self.tls.is_handshaking() && self.handshake_done.pending && body.len() < body_room {
                put_varint(body, frame::HANDSHAKE_DONE);
                self.handshake_done.sent(pn);
            }
            self.write_data(body, body_room, pn);
        }
        if body.is_empty() {
            return Ok(());
        }
        let ack_eliciting = body.len() > ack_only_len;
        // Header protection samples 16 bytes starting four past where the
        // packet number begins, so a packet has to carry that much whatever it
        // has to say (RFC 9001 Section 5.4.2). A HANDSHAKE_DONE on its own
        // does not, and padding is what makes up the difference.
        // Reckoned against the shortest a packet number can be, since padding
        // a little more than needed costs nothing and guessing high loses the
        // packet.
        const SAMPLED: usize = 4 + 16;
        if 1 + body.len() + TAG_LEN < SAMPLED {
            body.resize(SAMPLED - TAG_LEN - 1, 0);
        }
        debug_assert!(body.len() <= body_room);

        let st = &mut self.spaces[space as usize];
        st.next_pn += 1;
        let (truncated, pn_len) = encode_packet_number(pn, st.largest_acked);

        let packet_start = out.len();
        let length_at = match space {
            Space::Data => {
                let phase = self.key_updates.as_ref().is_some_and(|keys| keys.phase);
                out.push(0x40 | (u8::from(phase) << 2) | (pn_len as u8 - 1));
                out.extend_from_slice(self.peer_cid.as_slice());
                usize::MAX
            }
            _ => {
                let kind = match space {
                    Space::Initial => Kind::Initial,
                    _ => Kind::Handshake,
                };
                packet::put_long_header(
                    out,
                    kind,
                    &self.peer_cid,
                    &self.local_cid,
                    pn_len,
                    body.len(),
                )
            }
        };
        let pn_offset = out.len();
        out.extend_from_slice(&truncated.to_be_bytes()[8 - pn_len..]);
        let header_end = out.len();
        out.extend_from_slice(body);

        if length_at != usize::MAX {
            packet::patch_length(out, length_at, (pn_len + body.len() + TAG_LEN) as u64)?;
        }

        let keys = self.local_keys(space).ok_or(Error)?;
        let (header, payload) = out[packet_start..].split_at_mut(header_end - packet_start);
        let tag = keys
            .packet
            .encrypt_in_place(pn, header, payload)
            .map_err(|_| Error)?;
        out.extend_from_slice(tag.as_ref());

        // Header protection samples the ciphertext, so it goes on last
        let keys = self.local_keys(space).ok_or(Error)?;
        protect_header(
            keys.header.as_ref(),
            &mut out[packet_start..],
            pn_offset - packet_start,
            pn_len,
        )?;
        debug_assert!(out.len() - datagram_start <= limit);

        // A packet carrying nothing but an acknowledgement is not itself
        // acknowledged, so waiting for one would be waiting for ever
        if ack_eliciting {
            let now = Instant::now();
            let pto = self.pto();
            if let Some(mtu) = &mut self.path_mtu {
                mtu.data_sent(pn, out.len() - datagram_start, now, pto);
            }
            self.spaces[space as usize].oldest_sent.get_or_insert(now);
            if self.rtt_probe.is_none() {
                self.rtt_probe = Some((space, pn, now));
            }
        }
        Ok(())
    }

    /// When to give up waiting and send what has not been acknowledged again
    ///
    /// RFC 9002 Section 6.2. This is the fallback, not the usual way a loss is
    /// noticed: three packets acknowledged past one is what normally catches
    /// it, and this only has to be short enough that a connection with nothing
    /// left in flight to trigger that does not sit there. Making it tight
    /// instead turns every quiet moment into a resend of everything.
    pub fn timeout(&self) -> Option<Instant> {
        if self.closed {
            return None;
        }
        if let Some(close) = &self.closing {
            return Some(close.deadline);
        }
        let key_deadline = self
            .key_updates
            .as_ref()
            .and_then(|keys| keys.previous.as_ref().map(|(_, until)| *until));
        self.loss_timeout()
            .into_iter()
            .chain(key_deadline)
            .chain(self.path_mtu.as_ref().and_then(|m| m.timeout()))
            .min()
    }

    fn pto(&self) -> Duration {
        self.srtt + (4 * self.rttvar).max(Duration::from_millis(1)) + Duration::from_millis(25)
    }

    fn loss_timeout(&self) -> Option<Instant> {
        let oldest = self.spaces.iter().filter_map(|s| s.oldest_sent).min()?;
        Some(oldest + self.pto() * (1 << self.pto_count.min(6)))
    }

    /// Discard expired receive keys and put back flight data only when its own
    /// PTO expires. Key retirement alone must not trigger retransmissions.
    pub fn on_timeout(&mut self, now: Instant) {
        if self.closed {
            return;
        }
        if let Some(close) = &self.closing {
            self.closed |= now >= close.deadline;
            return;
        }
        if let Some(mtu) = &mut self.path_mtu {
            mtu.on_timeout(now);
            if mtu.failed() {
                // The path failed three base-size probes. QUIC cannot use a
                // path that cannot carry 1200-byte datagrams (RFC 9000 §14.2).
                self.closed = true;
                return;
            }
        }
        if let Some(keys) = self.key_updates.as_mut()
            && keys
                .previous
                .as_ref()
                .is_some_and(|(_, until)| now >= *until)
        {
            keys.previous = None;
        }
        if self.loss_timeout().is_none_or(|t| now < t) {
            return;
        }
        self.pto_count = self.pto_count.saturating_add(1);
        if let Some(mtu) = &mut self.path_mtu {
            mtu.on_loss_timeout(now);
        }
        self.rtt_probe = None;
        for st in &mut self.spaces {
            st.oldest_sent = None;
            // An ACK can leave holes between CRYPTO ranges. Retransmit each
            // at its original offset without rewinding the unsent TLS bytes.
            for flight in &mut st.crypto_flight {
                flight.pending = true;
            }
        }
        // An answer that was not acknowledged is queued to go again
        for &(pn, id) in &self.unacked {
            if let Some(StreamSlot::Active(req)) = self
                .streams
                .get_mut(((id >> 2) - self.base_stream) as usize)
                && !req.stopped
                && !req.send_done
            {
                req.partial = true;
                self.send_credit
                    .responses
                    .insert(id, Fragments::lost_response(pn));
            }
        }
        self.unacked.clear();
        self.on_send_credit_timeout();
        self.control.on_timeout();
        self.handshake_done.on_timeout();
        self.streams_credit.flight.on_timeout();
        self.data_credit.flight.on_timeout();
        if let Some(credits) = &mut self.receive_credit {
            credits.on_timeout();
        }
        for reset in &mut self.resets {
            reset.flight.on_timeout();
        }
    }

    /// Forget a space: its keys are gone, so nothing in it can be sent or
    /// acknowledged any more
    fn discard(&mut self, space: Space) {
        let st = &mut self.spaces[space as usize];
        st.crypto_out.clear();
        st.crypto_flight.clear();
        st.ack.ranges.clear();
        st.ack.owed = false;
        st.oldest_sent = None;
        if self.rtt_probe.is_some_and(|(s, _, _)| s == space) {
            self.rtt_probe = None;
        }
    }

    /// Whether this space is waiting on an acknowledgement for anything
    fn in_flight(&self, space: Space) -> bool {
        !self.spaces[space as usize].crypto_flight.is_empty()
            || (space == Space::Data
                && (!self.unacked.is_empty()
                    || !self.control.sent_in.is_empty()
                    || self.send_credit.in_flight()
                    || !self.handshake_done.sent_in.is_empty()
                    || !self.streams_credit.flight.sent_in.is_empty()
                    || !self.data_credit.flight.sent_in.is_empty()
                    || self.receive_credit.as_ref().is_some_and(|c| c.in_flight())))
            || (space == Space::Data
                && self
                    .resets
                    .iter()
                    .any(|reset| !reset.flight.sent_in.is_empty()))
    }

    /// An acknowledgement arrived: the timer either has nothing left to wait
    /// for, or starts again from now for whatever is still out there
    fn settle_timer(&mut self, space: Space, now: Instant) {
        let running = self.in_flight(space).then_some(now);
        self.spaces[space as usize].oldest_sent = running;
    }

    /// Fold a round trip sample in (RFC 9002 Section 5.3)
    fn on_rtt(&mut self, sample: Duration) {
        let var = self.srtt.abs_diff(sample);
        self.rttvar = (self.rttvar * 3 + var) / 4;
        self.srtt = (self.srtt * 7 + sample) / 8;
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    mod ack_ledger;
    mod connection_wakeup;
    mod control_ack;
    mod credit_wakeup;
    mod critical_stream;
    mod crypto_handshake;
    mod crypto_output;
    mod datagram_budget;
    pub(in crate::quic) mod endpoint_timers;
    mod flight_history;
    pub(in crate::quic) mod key_updates;
    mod path_mtu;
    mod receive_headers;
    mod response_queue;
    mod response_recovery;
    mod send_credit;
    mod stream_credit;
    mod stream_table;
    mod tls_tickets;

    fn connection() -> Connection {
        connection_and_client().0
    }

    fn connection_and_client() -> (Connection, rustls::quic::ClientConnection) {
        connection_and_client_with_provider(rustls::crypto::ring::default_provider())
    }

    fn connection_and_client_with_provider(
        provider: rustls::crypto::CryptoProvider,
    ) -> (Connection, rustls::quic::ClientConnection) {
        let provider = Arc::new(provider);
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(cert.key_pair.serialize_der().into());
        let config = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.cert.der().clone()], key)
            .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.cert.der().clone()).unwrap();
        let client_config = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut params = Vec::new();
        for (id, value) in [
            (4, 1 << 30),
            (5, 1 << 24),
            (6, 1 << 24),
            (7, 1 << 24),
            (9, 8),
        ] {
            put_varint(&mut params, id);
            put_varint(&mut params, varint_len(value) as u64);
            put_varint(&mut params, value);
        }
        let client = rustls::quic::ClientConnection::new(
            Arc::new(client_config),
            Version::V1,
            "localhost".try_into().unwrap(),
            params,
        )
        .unwrap();
        let conn = Connection::accept(
            &Arc::new(config),
            ConnectionId::new(&[1; 8]).unwrap(),
            ConnectionId::new(&[2; 8]).unwrap(),
            ConnectionId::new(&[3; 8]).unwrap(),
            64,
            1 << 30,
            1 << 24,
        )
        .unwrap();
        (conn, client)
    }

    fn data_connection() -> Connection {
        let (mut conn, finished) = data_connection_before_finished();
        finish_handshake(&mut conn, &finished);
        conn
    }

    fn finish_handshake(conn: &mut Connection, finished: &[u8]) {
        conn.tls.read_hs(finished).unwrap();
        conn.pump_tls().unwrap();
        conn.discard(Space::Handshake);
        conn.handshake = None;
        assert!(!conn.tls.is_handshaking());
    }

    fn data_connection_before_finished() -> (Connection, Vec<u8>) {
        let (mut conn, mut client) = connection_and_client();
        let mut bytes = Vec::new();
        client.write_hs(&mut bytes);
        conn.tls.read_hs(&bytes).unwrap();
        conn.pump_tls().unwrap();
        for space in [Space::Initial, Space::Handshake] {
            client
                .read_hs(&conn.spaces[space as usize].crypto_out)
                .unwrap();
            bytes.clear();
            client.write_hs(&mut bytes);
            conn.discard(space);
        }
        assert!(conn.tls.is_handshaking());
        assert!(!bytes.is_empty());
        assert!(conn.connected);
        conn.initial = None;
        (conn, bytes)
    }

    /// Decrypt the actual 1-RTT output, including standalone padded probes.
    fn send_data(conn: &mut Connection) -> (u64, Vec<u8>) {
        let pn = conn.spaces[Space::Data as usize].next_pn;
        let mut packet = Vec::new();
        assert!(conn.poll_transmit(&mut packet).unwrap());
        let keys = conn.local_keys(Space::Data).unwrap();
        let pn_offset = 1 + conn.peer_cid.as_slice().len();
        let (_, pn_len) = unprotect_header(keys.header.as_ref(), &mut packet, pn_offset).unwrap();
        let (header, body) = packet.split_at_mut(pn_offset + pn_len);
        let plain = keys.packet.decrypt_in_place(pn, header, body).unwrap();
        (pn, plain.to_vec())
    }

    fn credit_connection() -> Connection {
        let mut conn = data_connection();
        let (pn, _) = send_data(&mut conn);
        acknowledge(&mut conn, Space::Data, &[(pn, pn)]);
        conn.max_streams_bidi = 4;
        conn.streams_credit.told = 4;
        conn.initial_max_data = 128;
        conn.data_credit.told = 128;
        assert!(!conn.wants_send());
        assert!(conn.timeout().is_none());
        conn
    }

    fn assert_credit(plain: &[u8], streams: Option<u64>, data: Option<u64>) {
        let actual: Vec<_> = frame::Frames::new(plain)
            .map(|f| f.unwrap())
            .filter(|f| !matches!(f, frame::Frame::Padding))
            .collect();
        let mut expected = Vec::new();
        if let Some(limit) = streams {
            expected.push(frame::Frame::MaxStreams { bidi: true, limit });
        }
        if let Some(limit) = data {
            expected.push(frame::Frame::MaxData(limit));
        }
        assert_eq!(actual, expected);
    }

    #[test]
    fn uni_accounting_duplicates_and_overlaps_grant_credit_once() {
        let mut conn = credit_connection();
        conn.on_stream(2, 0, &[0x21; 32], false).unwrap();
        conn.on_stream(2, 0, &[0x21; 32], false).unwrap();
        assert_eq!(conn.data_seen, 32);
        assert!(!conn.wants_send());
        conn.on_stream(2, 16, &[0x21; 32], false).unwrap();
        conn.on_stream(2, 0, &[0x21; 16], false).unwrap();
        assert_eq!(conn.data_seen, 48);
        conn.on_stream(2, 63, &[0], false).unwrap();
        let (pn, plain) = send_data(&mut conn);
        assert_credit(&plain, None, Some(192));
        acknowledge(&mut conn, Space::Data, &[(pn, pn)]);
        for _ in 0..4 {
            conn.on_stream(2, 0, &[0x21; 64], true).unwrap();
        }
        assert_eq!(conn.data_seen, 64);
        assert!(!conn.wants_send());
        assert_eq!(conn.finished, 0);
        assert!(conn.ready.is_empty());
        assert!(conn.streams.is_empty());
    }

    #[test]
    fn uni_accounting_gaps_and_empty_fin_use_the_highest_offset() {
        let mut conn = connection();
        conn.on_stream(2, 128, &[], true).unwrap();
        assert_eq!(conn.data_seen, 128);
        conn.on_stream(2, 64, &[0x21; 64], true).unwrap();
        conn.on_stream(2, 0, &[0x21; 64], false).unwrap();
        conn.on_stream(2, 128, &[], true).unwrap();
        assert_eq!(conn.data_seen, 128);
        assert_eq!(conn.finished, 0);
        assert!(conn.ready.is_empty());
    }

    #[test]
    fn uni_accounting_each_advertised_stream_has_independent_credit() {
        let mut conn = credit_connection();
        // A higher uni id does not account for unseen lower streams.
        for id in [30, 10, 6, 2] {
            conn.on_stream(id, 8, &[0x21; 8], false).unwrap();
        }
        assert_eq!(conn.data_seen, 64);
        let (pn, plain) = send_data(&mut conn);
        assert_credit(&plain, None, Some(192));
        acknowledge(&mut conn, Space::Data, &[(pn, pn)]);
        for id in [2, 6, 10, 30] {
            conn.on_stream(id, 0, &[0x21; 16], true).unwrap();
        }
        assert_eq!(conn.data_seen, 64);
        assert!(!conn.wants_send());
        assert_eq!(conn.finished, 0);
    }

    #[test]
    fn uni_accounting_ungranted_ids_cannot_replenish_credit() {
        let mut conn = connection();
        // The server advertises eight client uni streams: ids 2 through 30.
        for id in [34, 38, (1 << 62) - 2, 1, 3] {
            conn.on_stream(id, 64, b"invalid", true).unwrap();
        }
        assert_eq!(conn.data_seen, 0);
        assert_eq!(conn.finished, 0);
        assert!(conn.ready.is_empty());
        assert!(conn.streams.is_empty());
        conn.on_stream(30, 0, b"valid", false).unwrap();
        assert_eq!(conn.data_seen, 5);
    }

    #[test]
    fn uni_accounting_rejects_offsets_beyond_advertised_byte_limit() {
        let mut conn = connection();
        let limit = conn.stream_max_data;
        assert_eq!(limit, 1 << 24);
        for (offset, data) in [
            (limit, &b"x"[..]),
            (limit + 1, &b""[..]),
            ((1 << 62) - 1, &b"x"[..]),
            (u64::MAX, &b"x"[..]),
        ] {
            let f = frame::Frame::Stream {
                id: 2,
                offset,
                data,
                fin: true,
            };
            assert_eq!(conn.on_frame(&f, Space::Data), Err(Error));
            assert_eq!(conn.data_seen, 0);
            assert_eq!(conn.uni_sizes, [0; transport::MAX_STREAMS_UNI]);
        }
        let f = frame::Frame::Stream {
            id: 2,
            offset: limit - 1,
            data: b"x",
            fin: true,
        };
        for _ in 0..2 {
            conn.on_frame(&f, Space::Data).unwrap();
            assert_eq!(conn.data_seen, limit);
        }
    }

    #[test]
    fn uni_accounting_encrypted_offset_violation_keeps_credit_unchanged() {
        let mut conn = credit_connection();
        let mut body = Vec::new();
        frame::put_stream(&mut body, 2, conn.stream_max_data, false, b"x");
        let mut packet = peer_data_packet(&conn, 10, &body);
        assert_eq!(conn.recv(&mut packet), Err(Error));
        assert_eq!(conn.data_seen, 0);
        assert_eq!(conn.data_credit.told, 128);
        assert!(!conn.wants_send());
    }

    #[test]
    fn uni_accounting_survives_request_retirement() {
        let mut conn = credit_connection();
        conn.on_stream(2, 0, &[0x21; 32], true).unwrap();
        conn.on_stream(0, 0, &[0x21; 32], true).unwrap();
        let (pn, plain) = send_data(&mut conn);
        assert!(frame::Frames::new(&plain).any(|f| f.unwrap() == frame::Frame::MaxData(192)));
        acknowledge(&mut conn, Space::Data, &[(pn, pn)]);
        assert_eq!(conn.finished, 1);
        assert_eq!(conn.base_stream, 1);
        assert!(conn.streams.is_empty());
        for id in [0, 2] {
            conn.on_stream(id, 0, &[0x21; 32], true).unwrap();
        }
        assert_eq!(conn.data_seen, 64);
        assert_eq!(conn.finished, 1);
        assert!(!conn.wants_send());
    }

    /// Construct real peer ciphertext so replay and retransmission take the
    /// full header-protection, decryption and frame-parsing path.
    fn peer_data_packet(conn: &Connection, pn: u32, body: &[u8]) -> Vec<u8> {
        let mut packet = vec![0x43]; // short header with a four-byte PN
        packet.extend_from_slice(conn.local_cid.as_slice());
        let pn_offset = packet.len();
        packet.extend_from_slice(&pn.to_be_bytes());
        let header_end = packet.len();
        packet.extend_from_slice(body);
        let keys = conn.remote_keys(Space::Data).unwrap();
        let (header, payload) = packet.split_at_mut(header_end);
        let tag = keys
            .packet
            .encrypt_in_place(pn as u64, header, payload)
            .unwrap();
        packet.extend_from_slice(tag.as_ref());
        protect_header(keys.header.as_ref(), &mut packet, pn_offset, 4).unwrap();
        packet
    }

    #[test]
    fn uni_accounting_packet_replay_and_new_packet_retransmission() {
        let mut conn = credit_connection();
        let mut body = Vec::new();
        frame::put_stream(&mut body, 2, 0, false, &[0; 64]);
        let original = peer_data_packet(&conn, 10, &body);
        conn.recv(&mut original.clone()).unwrap();
        let (pn, plain) = send_data(&mut conn);
        assert!(frame::Frames::new(&plain).any(|f| f.unwrap() == frame::Frame::MaxData(192)));
        acknowledge(&mut conn, Space::Data, &[(pn, pn)]);
        conn.recv(&mut original.clone()).unwrap();
        let mut retransmit = peer_data_packet(&conn, 11, &body);
        conn.recv(&mut retransmit).unwrap();
        assert_eq!(conn.data_seen, 64);
        assert_eq!(conn.data_credit.told, 192);
        let (_, plain) = send_data(&mut conn);
        assert!(
            frame::Frames::new(&plain)
                .all(|f| matches!(f.unwrap(), frame::Frame::Ack { .. } | frame::Frame::Padding))
        );
        assert_eq!(conn.spaces[Space::Data as usize].ack.ranges, [(10, 11)]);
        assert_eq!(conn.finished, 0);
        assert!(conn.ready.is_empty());
    }

    #[test]
    fn credit_recovery_pto_repeats_until_acknowledged() {
        let mut conn = credit_connection();
        conn.finished = 2;
        conn.data_seen = 64;
        let (original, plain) = send_data(&mut conn);
        assert_credit(&plain, Some(6), Some(192));
        for attempt in 1..=3 {
            conn.on_timeout(conn.timeout().unwrap());
            assert_eq!(conn.pto_count, attempt);
            assert!(conn.wants_send(), "lost credit must arm a probe");
            let (_, plain) = send_data(&mut conn);
            assert_credit(&plain, Some(6), Some(192));
            assert_eq!((conn.finished, conn.data_seen), (2, 64));
        }
        // Even the original transmission's late ACK retires all its copies.
        acknowledge(&mut conn, Space::Data, &[(original, original)]);
        assert!(!conn.wants_send());
        assert!(conn.timeout().is_none());
    }

    #[test]
    fn credit_recovery_sparse_ack_queues_loss_and_late_ack_cancels_probe() {
        let mut conn = credit_connection();
        conn.finished = 2;
        conn.data_seen = 64;
        let (original, _) = send_data(&mut conn);
        let mut later = original;
        for _ in 0..Connection::LOSS_THRESHOLD {
            conn.path_response = Some([0; 8]);
            later = send_data(&mut conn).0;
        }
        acknowledge(&mut conn, Space::Data, &[(later, later)]);
        assert!(conn.wants_send(), "the gap is lost, not acknowledged");
        assert!(conn.timeout().is_some());
        acknowledge(&mut conn, Space::Data, &[(original, original)]);
        assert!(!conn.wants_send());
        assert!(conn.timeout().is_none());
    }

    #[test]
    fn credit_recovery_old_ack_cannot_retire_larger_limits() {
        let mut conn = credit_connection();
        conn.finished = 2;
        conn.data_seen = 64;
        let (old, _) = send_data(&mut conn);
        conn.finished = 4;
        conn.data_seen = 128;
        let (new, plain) = send_data(&mut conn);
        assert_credit(&plain, Some(8), Some(256));
        acknowledge(&mut conn, Space::Data, &[(old, old)]);
        assert!(conn.timeout().is_some(), "new limits still need delivery");
        conn.on_timeout(conn.timeout().unwrap());
        let deadline = conn.timeout();
        acknowledge(&mut conn, Space::Data, &[(old, old)]);
        assert_eq!(conn.pto_count, 1, "duplicate ACK is not progress");
        assert_eq!(conn.timeout(), deadline);
        let (_, plain) = send_data(&mut conn);
        assert_credit(&plain, Some(8), Some(256));
        acknowledge(&mut conn, Space::Data, &[(old, new)]);
        assert!(!conn.wants_send());
        assert!(conn.timeout().is_none());
        assert_eq!((conn.finished, conn.data_seen), (4, 128));
    }

    #[test]
    fn credit_recovery_data_ack_keeps_stream_credit_in_flight() {
        let mut conn = credit_connection();
        conn.finished = 2;
        let (streams, plain) = send_data(&mut conn);
        assert_credit(&plain, Some(6), None);
        conn.data_seen = 64;
        let (data, plain) = send_data(&mut conn);
        assert_credit(&plain, None, Some(192));
        acknowledge(&mut conn, Space::Data, &[(data, data)]);
        assert!(conn.timeout().is_some());
        conn.on_timeout(conn.timeout().unwrap());
        let (_, plain) = send_data(&mut conn);
        assert_credit(&plain, Some(6), None);
        acknowledge(&mut conn, Space::Data, &[(streams, streams)]);
        assert!(conn.timeout().is_none());
        assert!(!conn.wants_send());
    }

    #[test]
    fn credit_recovery_waits_for_packet_room() {
        let mut conn = credit_connection();
        conn.finished = 2;
        conn.data_seen = 64;
        let mut body = Vec::new();
        conn.write_data(&mut body, 1, 1);
        assert!(body.is_empty());
        assert_eq!((conn.streams_credit.told, conn.data_credit.told), (4, 128));
        conn.write_data(&mut body, 2, 1);
        assert_credit(&body, Some(6), None);
        assert_eq!(conn.data_credit.told, 128);
        body.clear();
        conn.write_data(&mut body, 3, 2);
        assert_credit(&body, None, Some(192));
        assert!(!conn.credit_owed());
    }

    #[test]
    fn credit_recovery_zero_and_one_windows_do_not_send_unchanged_limits() {
        for window in [0, 1] {
            let mut conn = credit_connection();
            conn.max_streams_bidi = window;
            conn.streams_credit.told = window;
            conn.initial_max_data = window;
            conn.data_credit.told = window;
            assert!(!conn.wants_send(), "no new credit exists");
            let mut out = Vec::new();
            assert!(!conn.poll_transmit(&mut out).unwrap());
            assert!(out.is_empty());
        }
    }

    #[test]
    fn credit_recovery_probe_refreshes_limits_below_update_threshold() {
        let mut conn = credit_connection();
        conn.finished = 2;
        conn.data_seen = 64;
        let (old, _) = send_data(&mut conn);
        conn.finished += 1;
        conn.data_seen += 1;
        assert!(!conn.wants_send());
        conn.on_timeout(conn.timeout().unwrap());
        let (new, plain) = send_data(&mut conn);
        assert_credit(&plain, Some(7), Some(193));
        acknowledge(&mut conn, Space::Data, &[(old, old)]);
        assert!(conn.timeout().is_some());
        conn.on_timeout(conn.timeout().unwrap());
        let (_, plain) = send_data(&mut conn);
        assert_credit(&plain, Some(7), Some(193));
        acknowledge(&mut conn, Space::Data, &[(new, new)]);
        assert!(conn.timeout().is_none());
        assert!(!conn.wants_send());
    }

    #[test]
    fn credit_recovery_old_ack_keeps_unsent_increase_owed() {
        let mut conn = credit_connection();
        conn.finished = 2;
        conn.data_seen = 64;
        let (old, _) = send_data(&mut conn);
        conn.finished = 4;
        conn.data_seen = 128;
        // A full packet cannot advertise or supersede the old limits.
        let mut body = vec![0; 10];
        conn.write_data(&mut body, 10, old + 1);
        assert_eq!(body, [0; 10]);
        assert_eq!((conn.streams_credit.told, conn.data_credit.told), (6, 192));
        acknowledge(&mut conn, Space::Data, &[(old, old)]);
        assert!(conn.timeout().is_none());
        assert!(conn.wants_send());
        let (new, plain) = send_data(&mut conn);
        assert_credit(&plain, Some(8), Some(256));
        acknowledge(&mut conn, Space::Data, &[(new, new)]);
        assert!(!conn.wants_send());
        assert!(conn.timeout().is_none());
    }

    #[test]
    fn credit_recovery_requests_progress_without_duplicate_credit() {
        let mut conn = credit_connection();
        let request = [0; 64];
        for n in 0..12 {
            let id = n * 4;
            conn.on_stream(id, 0, &request, true).unwrap();
            let (original, _) = send_data(&mut conn);
            conn.on_timeout(conn.timeout().unwrap());
            let (retry, plain) = send_data(&mut conn);
            let frames = frame::Frames::new(&plain)
                .collect::<Result<Vec<_>>>()
                .unwrap();
            assert!(frames.contains(&frame::Frame::MaxData(128 + (n + 1) * 64)));
            assert!(frames.contains(&frame::Frame::Stream {
                id,
                offset: 0,
                data: RESPONSE,
                fin: true,
            }));
            acknowledge(&mut conn, Space::Data, &[(retry, retry)]);
            acknowledge(&mut conn, Space::Data, &[(original, retry)]);
            conn.on_stream(id, 0, &request, true).unwrap();
            assert_eq!(conn.finished, n + 1);
            assert_eq!(conn.data_seen, (n + 1) * 64);
            assert!(conn.ready.is_empty());
            if (n + 1) % 2 == 0 {
                let (pn, plain) = send_data(&mut conn);
                assert_credit(&plain, Some(4 + n + 1), None);
                conn.on_timeout(conn.timeout().unwrap());
                let (_, plain) = send_data(&mut conn);
                assert_credit(&plain, Some(4 + n + 1), None);
                acknowledge(&mut conn, Space::Data, &[(pn, pn)]);
            }
            assert!(!conn.wants_send());
            assert!(conn.timeout().is_none());
        }
        assert_eq!(conn.base_stream, 12);
        assert_eq!(conn.data_seen, 768);
    }

    fn assert_control(plain: &[u8]) {
        let frames = frame::Frames::new(plain)
            .collect::<Result<Vec<_>>>()
            .unwrap();
        assert!(frames.contains(&frame::Frame::Stream {
            id: CONTROL_STREAM,
            offset: 0,
            data: CONTROL_PRELUDE,
            fin: false,
        }));
        // With no other frames queued, this byte identifies HANDSHAKE_DONE.
        assert_eq!(plain[0], frame::HANDSHAKE_DONE as u8);
    }

    #[test]
    fn control_recovery_pto_repeats_until_acknowledged() {
        let mut conn = data_connection();
        let (original, plain) = send_data(&mut conn);
        assert_control(&plain);
        for attempt in 1..=3 {
            conn.on_timeout(conn.timeout().unwrap());
            assert_eq!(conn.pto_count, attempt);
            assert!(conn.wants_send(), "lost control must arm a probe");
            let (_, plain) = send_data(&mut conn);
            assert_control(&plain);
        }
        acknowledge(&mut conn, Space::Data, &[(original, original)]);
        assert!(!conn.wants_send());
        assert!(conn.timeout().is_none());
        assert_eq!(conn.finished, 0);
    }

    #[test]
    fn control_recovery_sparse_response_ack_keeps_timer() {
        let mut conn = data_connection();
        send_data(&mut conn); // Lose SETTINGS and HANDSHAKE_DONE.
        conn.on_stream(0, 0, b"request", true).unwrap();
        let (response, _) = send_data(&mut conn);
        acknowledge(&mut conn, Space::Data, &[(response, response)]);
        assert_eq!(conn.finished, 1);
        assert!(conn.timeout().is_some(), "control is still unacknowledged");
        conn.on_timeout(conn.timeout().unwrap());
        let (probe, plain) = send_data(&mut conn);
        assert_control(&plain);
        acknowledge(&mut conn, Space::Data, &[(probe, probe)]);
        assert!(conn.timeout().is_none());
        assert_eq!(conn.finished, 1);
    }

    #[test]
    fn control_recovery_late_ack_cancels_queued_probe() {
        let mut conn = data_connection();
        let (pn, _) = send_data(&mut conn);
        conn.on_timeout(conn.timeout().unwrap());
        assert!(conn.wants_send());
        acknowledge(&mut conn, Space::Data, &[(pn, pn)]);
        assert!(!conn.wants_send());
        assert!(conn.timeout().is_none());
        let mut packet = Vec::new();
        assert!(!conn.poll_transmit(&mut packet).unwrap());
    }

    #[test]
    fn control_recovery_packet_threshold_uses_newest_copy() {
        let mut conn = data_connection();
        let (original, _) = send_data(&mut conn);
        for id in [0, 4, 8] {
            conn.on_stream(id, 0, b"request", true).unwrap();
            let (pn, _) = send_data(&mut conn);
            // Sparse ACKs exclude the missing control packet.
            acknowledge(&mut conn, Space::Data, &[(pn, pn)]);
            assert_eq!(conn.wants_send(), pn == original + 3);
        }
        let (retry, plain) = send_data(&mut conn);
        assert_control(&plain);
        acknowledge(&mut conn, Space::Data, &[(original + 3, original + 3)]);
        assert!(!conn.wants_send(), "old ACK must not lose the new probe");
        acknowledge(&mut conn, Space::Data, &[(retry, retry)]);
        assert!(conn.timeout().is_none());
        assert_eq!(conn.finished, 3);
    }

    #[test]
    fn control_recovery_duplicate_ack_keeps_backoff_and_deadline() {
        let mut conn = data_connection();
        send_data(&mut conn);
        conn.on_stream(0, 0, b"request", true).unwrap();
        let (response, _) = send_data(&mut conn);
        acknowledge(&mut conn, Space::Data, &[(response, response)]);
        conn.on_timeout(conn.timeout().unwrap());
        send_data(&mut conn);
        let deadline = conn.timeout();
        assert_eq!(conn.pto_count, 1);
        acknowledge(&mut conn, Space::Data, &[(response, response)]);
        assert_eq!(conn.pto_count, 1);
        assert_eq!(conn.timeout(), deadline);
        assert_eq!(conn.finished, 1);
    }

    #[test]
    fn control_recovery_ack_is_scoped_to_data_space() {
        let mut conn = data_connection();
        let (pn, _) = send_data(&mut conn);
        let deadline = conn.timeout();
        for space in [Space::Initial, Space::Handshake] {
            acknowledge(&mut conn, space, &[(pn, pn)]);
            assert_eq!(conn.timeout(), deadline);
        }
        conn.on_timeout(deadline.unwrap());
        assert_control(&send_data(&mut conn).1);
    }

    #[test]
    fn control_recovery_settings_ack_does_not_ack_handshake_done() {
        let (mut conn, finished) = data_connection_before_finished();
        let (settings_pn, plain) = send_data(&mut conn);
        assert!(matches!(
            frame::Frames::new(&plain)
                .collect::<Result<Vec<_>>>()
                .unwrap()
                .as_slice(),
            [frame::Frame::Stream {
                id: CONTROL_STREAM,
                ..
            }]
        )); // No premature HANDSHAKE_DONE before the client's Finished.
        acknowledge(&mut conn, Space::Data, &[(settings_pn, settings_pn)]);
        assert!(conn.timeout().is_none());
        finish_handshake(&mut conn, &finished);
        let (confirmation_pn, plain) = send_data(&mut conn);
        assert_eq!(plain, [frame::HANDSHAKE_DONE as u8, 0, 0]);
        conn.on_timeout(conn.timeout().unwrap());
        acknowledge(&mut conn, Space::Data, &[(settings_pn, settings_pn)]);
        assert!(conn.wants_send());
        let (_, plain) = send_data(&mut conn);
        assert_eq!(plain, [frame::HANDSHAKE_DONE as u8, 0, 0]);
        acknowledge(
            &mut conn,
            Space::Data,
            &[(confirmation_pn, confirmation_pn)],
        );
        assert!(conn.timeout().is_none());
        assert!(!conn.wants_send());
        assert_eq!(conn.finished, 0);
    }

    #[test]
    fn control_recovery_confirmation_ack_keeps_missing_settings() {
        let (mut conn, finished) = data_connection_before_finished();
        let (settings_pn, _) = send_data(&mut conn);
        finish_handshake(&mut conn, &finished);
        let (confirmation_pn, _) = send_data(&mut conn);
        acknowledge(
            &mut conn,
            Space::Data,
            &[(confirmation_pn, confirmation_pn)],
        );
        conn.on_timeout(conn.timeout().unwrap());
        let (_, plain) = send_data(&mut conn);
        assert_eq!(
            frame::Frames::new(&plain)
                .collect::<Result<Vec<_>>>()
                .unwrap(),
            [frame::Frame::Stream {
                id: CONTROL_STREAM,
                offset: 0,
                data: CONTROL_PRELUDE,
                fin: false,
            }]
        );
        acknowledge(&mut conn, Space::Data, &[(settings_pn, settings_pn)]);
        assert!(conn.timeout().is_none());
        assert!(!conn.wants_send());
    }

    #[test]
    fn control_recovery_waits_for_packet_room() {
        let mut conn = data_connection();
        let mut body = Vec::new();
        let need = frame::stream_overhead(CONTROL_STREAM, 0, CONTROL_PRELUDE.len())
            + CONTROL_PRELUDE.len();
        conn.write_data(&mut body, need - 1, 0);
        assert!(body.is_empty());
        assert!(conn.control.sent_in.is_empty());
        assert!(conn.control.pending);
        conn.write_data(&mut body, need, 1);
        assert_eq!(body.len(), need);
        assert_eq!(conn.control.sent_in, [1]);
        assert!(!conn.control.pending);
    }

    #[test]
    fn successive_packets_decrypt_without_previous_payload_bytes() {
        let mut conn = connection();
        let rustls::SupportedCipherSuite::Tls13(suite) =
            rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256;
        let client_keys = Keys::initial(
            Version::V1,
            suite,
            suite.quic.unwrap(),
            &[1; 8],
            Side::Client,
        );
        let mut out = Vec::new();
        for (pn, largest) in [7, 100, 1000].into_iter().enumerate() {
            let ack = &mut conn.spaces[Space::Initial as usize].ack;
            ack.ranges.clear();
            ack.record(largest, true);
            out.clear();
            assert!(conn.poll_transmit(&mut out).unwrap());
            let header = packet::parse(&out, 0).unwrap();
            assert_eq!(header.end, out.len());
            let (_, pn_len) = unprotect_header(
                client_keys.remote.header.as_ref(),
                &mut out,
                header.pn_offset,
            )
            .unwrap();
            let (head, body) = out.split_at_mut(header.pn_offset + pn_len);
            let plain = client_keys
                .remote
                .packet
                .decrypt_in_place(pn as u64, head, body)
                .unwrap();
            let frames = frame::Frames::new(plain)
                .collect::<Result<Vec<_>>>()
                .unwrap();
            assert!(
                matches!(frames.as_slice(), [frame::Frame::Ack { largest: n, .. }] if *n == largest)
            );
            out.clear();
            assert!(!conn.poll_transmit(&mut out).unwrap());
            assert!(out.is_empty());
        }
    }

    #[test]
    fn successive_acks_only_retire_their_own_ranges() {
        let mut conn = connection();
        for id in [0, 4, 8] {
            conn.on_stream(id, 0, b"request", true).unwrap();
        }
        conn.ready.clear();
        conn.unacked = [(10, 0), (11, 4), (12, 8)].into();
        conn.on_ack(11, 0, &[]);
        assert_eq!(conn.unacked, [(10, 0), (12, 8)]);
        assert_eq!(conn.finished, 1);
        conn.on_ack(10, 0, &[]);
        assert_eq!(conn.unacked, [(12, 8)]);
        assert_eq!(conn.finished, 2);
        conn.on_ack(12, 0, &[]);
        assert!(conn.unacked.is_empty());
        assert!(conn.streams.is_empty());
        assert_eq!(conn.finished, 3);
    }

    #[test]
    fn stream_lifecycle_delayed_lower_request_survives_higher_ack() {
        let mut conn = data_connection();
        conn.on_stream(8, 0, b"higher", true).unwrap();
        let (pn, _) = send_data(&mut conn);
        acknowledge(&mut conn, Space::Data, &[(pn, pn)]);
        assert_eq!(conn.finished, 1);
        assert_eq!(conn.base_stream, 0, "unseen lower streams are still open");
        for id in [4, 0] {
            conn.on_stream(id, 0, b"delayed", true).unwrap();
            let (pn, plain) = send_data(&mut conn);
            assert!(frame::Frames::new(&plain).any(|f| matches!(
                f.unwrap(), frame::Frame::Stream { id: got, fin: true, data: RESPONSE, .. } if got == id
            )));
            acknowledge(&mut conn, Space::Data, &[(pn, pn)]);
        }
        assert_eq!(conn.finished, 3);
        assert_eq!(conn.base_stream, 3);
        assert!(conn.streams.is_empty());
    }

    #[test]
    fn stream_lifecycle_completed_slot_cannot_reopen() {
        let mut conn = data_connection();
        conn.on_stream(0, 0, b"unfinished", false).unwrap();
        conn.on_stream(4, 0, b"complete", true).unwrap();
        let (pn, _) = send_data(&mut conn);
        acknowledge(&mut conn, Space::Data, &[(pn, pn)]);
        let seen = conn.data_seen;
        conn.on_stream(4, 0, b"complete", true).unwrap();
        assert!(
            conn.ready.is_empty(),
            "duplicate must not queue another response"
        );
        assert_eq!(conn.data_seen, seen);
        assert_eq!(conn.finished, 1);
    }

    #[test]
    fn stream_lifecycle_retired_duplicate_does_not_grant_data_credit() {
        let mut conn = data_connection();
        conn.on_stream(0, 0, b"complete", true).unwrap();
        let (pn, _) = send_data(&mut conn);
        acknowledge(&mut conn, Space::Data, &[(pn, pn)]);
        let seen = conn.data_seen;
        conn.on_stream(0, 0, b"complete", true).unwrap();
        assert_eq!(conn.data_seen, seen);
        assert_eq!(conn.finished, 1);
        assert!(conn.ready.is_empty());
    }

    #[test]
    fn stream_lifecycle_cancellation_is_idempotent_and_clears_queued_response() {
        let mut conn = data_connection();
        conn.on_stream(0, 0, b"unfinished", false).unwrap();
        conn.on_stream(4, 0, b"cancel", true).unwrap();
        receive_stop(&mut conn, 4).unwrap();
        receive_reset(&mut conn, 4, 6).unwrap();
        receive_stop(&mut conn, 4).unwrap();
        assert_eq!(conn.finished, 0, "our reset still needs an ACK");
        assert!(conn.ready.is_empty());
        assert_eq!(conn.resets.len(), 1);
        let (pn, plain) = send_data(&mut conn);
        assert_reset(&plain, 4, 0);
        acknowledge(&mut conn, Space::Data, &[(pn, pn)]);
        assert_eq!(conn.finished, 1);
        conn.on_stream(4, 0, b"cancel", true).unwrap();
        receive_stop(&mut conn, 4).unwrap();
        receive_reset(&mut conn, 4, 6).unwrap();
        assert!(conn.ready.is_empty());
        assert!(conn.resets.is_empty());
        assert_eq!(conn.data_seen, 16);
        assert_eq!(conn.finished, 1);
    }

    #[test]
    fn stream_lifecycle_other_stream_types_cannot_cancel_requests() {
        let mut conn = connection();
        conn.on_stream(0, 0, b"unfinished", false).unwrap();
        for id in [1, 2, 3] {
            conn.on_frame(
                &frame::Frame::StopSending {
                    id,
                    error_code: 0x10c,
                },
                Space::Data,
            )
            .unwrap();
            conn.on_frame(
                &frame::Frame::ResetStream {
                    id,
                    error_code: 0x10c,
                    final_size: 0,
                },
                Space::Data,
            )
            .unwrap();
        }
        assert_eq!(conn.finished, 0);
        conn.on_stream(0, 10, b"end", true).unwrap();
        assert_eq!(conn.ready, [0]);
        assert_eq!(conn.data_seen, 13);
    }

    #[test]
    fn stream_lifecycle_uses_advertised_absolute_stream_limit() {
        let mut conn = connection();
        conn.on_stream(252, 0, b"allowed", true).unwrap();
        conn.on_stream(256, 0, b"over limit", true).unwrap();
        assert_eq!(conn.ready, [252]);
        assert_eq!(conn.data_seen, 7);
        assert_eq!(conn.streams.len(), 64);
    }

    #[test]
    fn stream_lifecycle_cancel_before_request_keeps_lower_slots_open() {
        let mut conn = data_connection();
        receive_reset(&mut conn, 8, 9).unwrap();
        receive_stop(&mut conn, 8).unwrap();
        assert_eq!(conn.finished, 0);
        let (pn, plain) = send_data(&mut conn);
        assert_reset(&plain, 8, 0);
        acknowledge(&mut conn, Space::Data, &[(pn, pn)]);
        assert_eq!(conn.finished, 1);
        assert_eq!(conn.base_stream, 0);
        conn.on_stream(8, 0, b"cancelled", true).unwrap();
        assert!(conn.ready.is_empty());
        assert_eq!(conn.data_seen, 9);
        for id in [4, 0] {
            receive_reset(&mut conn, id, 0).unwrap();
        }
        assert_eq!(conn.finished, 1);
        let (pn, _) = send_data(&mut conn);
        acknowledge(&mut conn, Space::Data, &[(pn, pn)]);
        assert_eq!(conn.finished, 3);
        assert_eq!(conn.base_stream, 3);
        assert!(conn.streams.is_empty());
        receive_reset(&mut conn, 8, 9).unwrap();
        assert_eq!(conn.finished, 3);
    }

    #[test]
    fn stream_lifecycle_cancel_in_flight_ignores_late_ack_and_pto() {
        let mut conn = data_connection();
        conn.on_stream(0, 0, b"unfinished", false).unwrap();
        conn.on_stream(4, 0, b"cancel", true).unwrap();
        let (pn, _) = send_data(&mut conn);
        acknowledge(&mut conn, Space::Data, &[(pn, pn)]);
        // Keep controls acknowledged, then send a separate cancellable reply.
        conn.on_stream(8, 0, b"cancel", true).unwrap();
        let (pn, _) = send_data(&mut conn);
        let timeout = conn.timeout().unwrap();
        conn.on_frame(
            &frame::Frame::StopSending {
                id: 8,
                error_code: 0x10c,
            },
            Space::Data,
        )
        .unwrap();
        assert_eq!(conn.finished, 1);
        assert!(conn.unacked.is_empty());
        assert!(conn.timeout().is_none());
        conn.on_timeout(timeout);
        assert!(conn.ready.is_empty());
        for _ in 0..2 {
            acknowledge(&mut conn, Space::Data, &[(pn, pn)]);
            assert_eq!(conn.finished, 1);
        }
        let (reset_pn, plain) = send_data(&mut conn);
        assert_reset(&plain, 8, RESPONSE.len() as u64);
        acknowledge(&mut conn, Space::Data, &[(reset_pn, reset_pn)]);
        assert_eq!(conn.finished, 2);
        conn.on_stream(0, 10, b"end", true).unwrap();
        let (pn, _) = send_data(&mut conn);
        acknowledge(&mut conn, Space::Data, &[(pn, pn)]);
        assert_eq!(conn.finished, 3);
        assert_eq!(conn.base_stream, 3);
    }

    #[test]
    fn stream_lifecycle_cancel_preserves_other_response_recovery() {
        let mut conn = data_connection();
        conn.on_stream(0, 0, b"keep", true).unwrap();
        let (first, _) = send_data(&mut conn);
        conn.on_stream(4, 0, b"cancel", true).unwrap();
        send_data(&mut conn);
        receive_stop(&mut conn, 4).unwrap();
        assert_eq!(conn.unacked, [(first, 0)]);
        conn.on_timeout(conn.timeout().unwrap());
        assert_eq!(conn.ready, [0]);
        let (retry, _) = send_data(&mut conn);
        acknowledge(&mut conn, Space::Data, &[(retry, retry)]);
        assert_eq!(conn.finished, 2);
        assert_eq!(conn.base_stream, 2);
        assert!(conn.timeout().is_none());
    }

    #[test]
    fn stream_lifecycle_sparse_ack_and_retransmission_keep_unseen_gap() {
        let mut conn = data_connection();
        for id in [8, 16] {
            conn.on_stream(id, 0, b"request", true).unwrap();
            send_data(&mut conn);
        }
        acknowledge(&mut conn, Space::Data, &[(1, 1)]);
        assert_eq!(conn.finished, 1);
        assert_eq!(conn.base_stream, 0);
        conn.on_timeout(conn.timeout().unwrap());
        assert_eq!(conn.ready, [8]);
        let (retry, _) = send_data(&mut conn);
        acknowledge(&mut conn, Space::Data, &[(retry, retry), (0, 0)]);
        acknowledge(&mut conn, Space::Data, &[(retry, retry), (0, 0)]);
        assert_eq!(conn.finished, 2);
        for id in [12, 0, 4] {
            conn.on_stream(id, 0, b"delayed", true).unwrap();
            let (pn, _) = send_data(&mut conn);
            acknowledge(&mut conn, Space::Data, &[(pn, pn)]);
        }
        assert_eq!(conn.finished, 5);
        assert_eq!(conn.base_stream, 5);
        assert_eq!(conn.data_seen, 35);
        assert!(conn.streams.is_empty());
    }

    #[test]
    fn stream_lifecycle_new_ids_wait_for_advertised_credit() {
        let mut conn = data_connection();
        for id in (0..32).map(|n| n * 4) {
            conn.on_stream(id, 0, b"request", true).unwrap();
        }
        let (pn, _) = send_data(&mut conn);
        acknowledge(&mut conn, Space::Data, &[(pn, pn)]);
        assert_eq!(conn.streams_limit(), 96);
        assert_eq!(conn.streams_credit.told, 64);
        conn.on_stream(256, 0, b"over limit", true).unwrap();
        assert!(conn.ready.is_empty());
        let (_, plain) = send_data(&mut conn);
        assert!(frame::Frames::new(&plain).any(|f| matches!(
            f.unwrap(),
            frame::Frame::MaxStreams {
                bidi: true,
                limit: 96
            }
        )));
        conn.on_stream(256, 0, b"allowed", true).unwrap();
        assert_eq!(conn.ready, [256]);
        assert_eq!(conn.data_seen, 32 * 7 + 7);
    }

    fn receive_reset(conn: &mut Connection, id: u64, final_size: u64) -> Result<()> {
        let mut bytes = vec![0x04];
        put_varint(&mut bytes, id);
        put_varint(&mut bytes, 0x10c);
        put_varint(&mut bytes, final_size);
        conn.on_frame(&frame::Frames::new(&bytes).next().unwrap()?, Space::Data)
    }

    fn receive_stop(conn: &mut Connection, id: u64) -> Result<()> {
        let mut bytes = vec![0x05];
        put_varint(&mut bytes, id);
        put_varint(&mut bytes, 0x10c);
        conn.on_frame(&frame::Frames::new(&bytes).next().unwrap()?, Space::Data)
    }

    fn assert_reset(plain: &[u8], id: u64, final_size: u64) {
        assert!(frame::Frames::new(plain).any(|f| f.unwrap()
            == frame::Frame::ResetStream {
                id,
                error_code: 0x10c,
                final_size,
            }));
        assert!(!frame::Frames::new(plain).any(|f| matches!(f.unwrap(),
            frame::Frame::Stream { id: stream, .. } if stream == id)));
    }

    #[test]
    fn reset_recovery_ack_before_receive_final_size_keeps_accounting() {
        for peer_reset in [false, true] {
            let mut conn = data_connection();
            receive_stop(&mut conn, 8).unwrap();
            let (pn, plain) = send_data(&mut conn);
            assert_reset(&plain, 8, 0);
            acknowledge(&mut conn, Space::Data, &[(pn, pn)]);
            assert_eq!(conn.finished, 0);
            assert!(conn.resets.is_empty());
            assert!(conn.timeout().is_none());
            conn.on_stream(8, 32, b"received", false).unwrap();
            assert_eq!(conn.data_seen, 40);
            if peer_reset {
                receive_reset(&mut conn, 8, 64).unwrap();
            } else {
                conn.on_stream(8, 64, b"", true).unwrap();
            }
            assert_eq!(conn.data_seen, 64);
            assert_eq!(conn.finished, 1);
            assert_eq!(conn.base_stream, 0);
            assert!(conn.ready.is_empty());
            assert!(conn.resets.is_empty());
        }
    }

    #[test]
    fn reset_recovery_sparse_ack_pto_and_late_original_ack() {
        let mut conn = data_connection();
        receive_reset(&mut conn, 8, 128).unwrap();
        let (first, plain) = send_data(&mut conn);
        assert_reset(&plain, 8, 0);
        assert_eq!(conn.finished, 0);
        // A real higher packet ACK leaves the original reset missing.
        conn.on_stream(12, 0, b"request", true).unwrap();
        conn.spaces[Space::Data as usize].next_pn = first + 3;
        let (later, _) = send_data(&mut conn);
        acknowledge(&mut conn, Space::Data, &[(later, later)]);
        assert_eq!(conn.finished, 1);
        assert!(conn.resets[0].flight.pending);
        let (retry, plain) = send_data(&mut conn);
        assert!(retry > later);
        assert_reset(&plain, 8, 0);
        conn.on_timeout(conn.timeout().unwrap());
        let (_, plain) = send_data(&mut conn);
        assert_reset(&plain, 8, 0);
        conn.on_timeout(conn.timeout().unwrap());
        assert!(conn.resets[0].flight.pending);
        // A delayed ACK for the first copy also cancels the queued probe.
        acknowledge(&mut conn, Space::Data, &[(first, first)]);
        assert_eq!(conn.finished, 2);
        assert_eq!(conn.base_stream, 0);
        assert!(conn.resets.is_empty());
        assert!(conn.timeout().is_none());
        assert!(!conn.wants_send());
        acknowledge(&mut conn, Space::Data, &[(retry, retry)]);
        assert_eq!(conn.finished, 2);
    }

    #[test]
    fn reset_recovery_respects_packet_room_and_original_error() {
        let mut conn = credit_connection();
        receive_stop(&mut conn, 8).unwrap();
        conn.stop_sending(8, 0x1234);
        let mut body = vec![frame::PING as u8];
        conn.write_data(&mut body, 5, 10);
        assert_eq!(body, [frame::PING as u8]);
        assert!(conn.resets[0].flight.pending);
        assert!(conn.resets[0].flight.sent_in.is_empty());
        conn.write_data(&mut body, 6, 11);
        assert_eq!(body.len(), 6);
        assert_reset(&body, 8, 0);
        assert_eq!(conn.resets[0].flight.sent_in, [11]);
    }

    #[test]
    fn reset_accounting_fin_reset_order_and_late_data() {
        for id in [8, 2] {
            for reset_first in [false, true] {
                let mut conn = connection();
                conn.on_stream(id, 0, b"prefix", false).unwrap();
                if reset_first {
                    receive_reset(&mut conn, id, 64).unwrap();
                }
                conn.on_stream(id, 64, b"", true).unwrap();
                receive_reset(&mut conn, id, 64).unwrap();
                conn.on_stream(id, 32, b"late", false).unwrap();
                assert_eq!(conn.data_seen, 64);
                assert!(receive_reset(&mut conn, id, 63).is_err());
                assert!(receive_reset(&mut conn, id, 65).is_err());
                assert!(conn.on_stream(id, 64, b"beyond", false).is_err());
                assert!(conn.on_stream(id, 32, b"", true).is_err());
                assert_eq!(conn.data_seen, 64);
                if reset_first || id == 2 {
                    assert!(conn.ready.is_empty());
                } else {
                    assert_eq!(conn.ready, [8], "FIN queued an independent response");
                }
            }
        }
    }

    #[test]
    fn reset_accounting_encrypted_replay_and_exact_credit() {
        let mut conn = credit_connection();
        let mut body = vec![0x04];
        for value in [8, 0x10c, 64] {
            put_varint(&mut body, value);
        }
        for pn in [10, 10, 11] {
            conn.recv(&mut peer_data_packet(&conn, pn, &body)).unwrap();
            assert_eq!(conn.data_seen, 64);
            assert_eq!(conn.resets.len(), 1);
            assert_eq!(conn.finished, 0);
        }
        let (pn, plain) = send_data(&mut conn);
        assert_reset(&plain, 8, 0);
        assert!(frame::Frames::new(&plain).any(|f| f.unwrap() == frame::Frame::MaxData(192)));
        acknowledge(&mut conn, Space::Data, &[(pn, pn)]);
        assert_eq!(conn.finished, 1);
        conn.recv(&mut peer_data_packet(&conn, 12, &body)).unwrap();
        assert_eq!(conn.data_seen, 64);
        assert!(conn.resets.is_empty());
    }

    #[test]
    fn reset_accounting_charges_missing_tail_once() {
        let mut conn = connection();
        conn.on_stream(8, 24, b"received", false).unwrap();
        for _ in 0..3 {
            receive_reset(&mut conn, 8, 128).unwrap();
            assert_eq!(conn.data_seen, 128);
            assert!(conn.ready.is_empty());
            assert_eq!(conn.base_stream, 0, "lower unseen streams stay open");
        }
    }

    #[test]
    fn reset_accounting_before_any_data() {
        let mut conn = connection();
        receive_reset(&mut conn, 8, 128).unwrap();
        conn.on_stream(8, 0, b"late", false).unwrap();
        assert_eq!(conn.data_seen, 128);
        assert!(conn.ready.is_empty());
        assert_eq!(conn.base_stream, 0);
    }

    #[test]
    fn reset_accounting_uni_final_size_and_duplicates() {
        let mut conn = connection();
        conn.on_stream(2, 24, b"received", false).unwrap();
        for id in [2, 6, 2, 6] {
            receive_reset(&mut conn, id, 128).unwrap();
        }
        conn.on_stream(2, 0, b"late", false).unwrap();
        assert_eq!(conn.data_seen, 256);
        assert_eq!(conn.finished, 0);
        assert!(conn.ready.is_empty());
    }

    #[test]
    fn reset_accounting_stop_retains_receive_direction() {
        let mut conn = connection();
        conn.on_stream(8, 0, b"received", false).unwrap();
        receive_stop(&mut conn, 8).unwrap();
        assert_eq!(conn.finished, 0, "receive side has no final size yet");
        conn.on_stream(8, 56, b"received", false).unwrap();
        assert_eq!(conn.data_seen, 64);
        receive_reset(&mut conn, 8, 128).unwrap();
        assert_eq!(conn.data_seen, 128);
        assert!(conn.ready.is_empty());
    }

    #[test]
    fn reset_accounting_preserves_independent_queued_response() {
        let mut conn = connection();
        conn.on_stream(8, 0, b"complete", true).unwrap();
        receive_reset(&mut conn, 8, 8).unwrap();
        assert_eq!(conn.ready, [8]);
        assert_eq!(conn.finished, 0);
    }

    #[test]
    fn reset_accounting_rejects_changed_or_smaller_final_size() {
        for fin in [false, true] {
            let mut conn = connection();
            conn.on_stream(8, 56, b"received", fin).unwrap();
            assert!(receive_reset(&mut conn, 8, 63).is_err());
            if fin {
                assert!(receive_reset(&mut conn, 8, 65).is_err());
            }
            assert_eq!(conn.data_seen, 64);
        }
    }

    #[test]
    fn reset_accounting_rejects_stream_byte_limit() {
        for id in [0, 2] {
            let mut conn = connection();
            assert!(receive_reset(&mut conn, id, (1 << 24) + 1).is_err());
            assert_eq!(conn.data_seen, 0);
            assert_eq!(conn.finished, 0);
        }
    }

    #[test]
    fn reset_accounting_rejects_unadvertised_connection_bytes() {
        let mut conn = connection();
        conn.data_credit.told = 64;
        receive_reset(&mut conn, 0, 32).unwrap();
        assert!(receive_reset(&mut conn, 4, 33).is_err());
        assert_eq!(conn.data_seen, 32);
    }

    fn acknowledge(conn: &mut Connection, space: Space, ranges: &[(u64, u64)]) {
        let mut bytes = Vec::new();
        frame::put_ack(&mut bytes, ranges, 0);
        let ack = frame::Frames::new(&bytes).next().unwrap().unwrap();
        conn.on_frame(&ack, space).unwrap();
    }

    fn send_crypto(conn: &mut Connection) -> Vec<(u64, Vec<u8>)> {
        let pn = conn.spaces[Space::Initial as usize].next_pn;
        let mut packet = Vec::new();
        assert!(conn.poll_transmit(&mut packet).unwrap());
        let header = packet::parse(&packet, 0).unwrap();
        assert_eq!(header.end, packet.len());
        let keys = conn.local_keys(Space::Initial).unwrap();
        let (_, pn_len) =
            unprotect_header(keys.header.as_ref(), &mut packet, header.pn_offset).unwrap();
        let (head, body) = packet.split_at_mut(header.pn_offset + pn_len);
        let plain = keys.packet.decrypt_in_place(pn, head, body).unwrap();
        frame::Frames::new(plain)
            .filter_map(|f| match f.unwrap() {
                frame::Frame::Crypto { offset, data } => Some((offset, data.to_vec())),
                frame::Frame::Ack { .. } | frame::Frame::Padding => None,
                other => panic!("unexpected frame: {other:?}"),
            })
            .collect()
    }

    fn crypto_connection() -> Connection {
        let mut conn = connection();
        conn.spaces[Space::Initial as usize].next_pn = 10;
        for data in [b"first".as_slice(), b"middle", b"last"] {
            conn.spaces[Space::Initial as usize]
                .crypto_out
                .extend_from_slice(data);
            send_crypto(&mut conn);
        }
        conn
    }

    #[test]
    fn sparse_crypto_ack_keeps_gaps_and_rtt_probe() {
        let mut conn = crypto_connection();
        let probe = conn.rtt_probe;
        let rtt = (conn.srtt, conn.rttvar);
        acknowledge(&mut conn, Space::Initial, &[(12, 12)]);
        assert_eq!(conn.spaces[0].crypto_flight.len(), 2);
        assert_eq!(conn.rtt_probe, probe);
        assert_eq!((conn.srtt, conn.rttvar), rtt);
        conn.on_timeout(conn.timeout().unwrap());
        assert_eq!(send_crypto(&mut conn), [(0, b"first".to_vec())]);
        assert_eq!(send_crypto(&mut conn), [(5, b"middle".to_vec())]);
    }

    #[test]
    fn crypto_pto_preserves_holes_and_unsent_offsets() {
        let mut conn = crypto_connection();
        acknowledge(&mut conn, Space::Initial, &[(11, 11)]);
        conn.spaces[0].crypto_out.extend_from_slice(b"new");
        conn.on_timeout(conn.timeout().unwrap());
        assert_eq!(send_crypto(&mut conn), [(0, b"first".to_vec())]);
        assert_eq!(send_crypto(&mut conn), [(11, b"last".to_vec())]);
        assert_eq!(send_crypto(&mut conn), [(15, b"new".to_vec())]);
        assert!(!conn.wants_send());
    }

    #[test]
    fn duplicate_crypto_ack_does_not_reset_pto() {
        let mut conn = crypto_connection();
        acknowledge(&mut conn, Space::Initial, &[(11, 11)]);
        conn.on_timeout(conn.timeout().unwrap());
        send_crypto(&mut conn);
        let deadline = conn.timeout();
        assert_eq!(conn.pto_count, 1);
        acknowledge(&mut conn, Space::Initial, &[(11, 11)]);
        assert_eq!(conn.pto_count, 1);
        assert_eq!(conn.timeout(), deadline);
    }

    #[test]
    fn late_crypto_ack_retires_retransmitted_and_queued_copies() {
        let mut conn = crypto_connection();
        conn.on_timeout(conn.timeout().unwrap());
        send_crypto(&mut conn);
        // The original pn10 and queued pn12 are covered, but pn11 is not.
        acknowledge(&mut conn, Space::Initial, &[(12, 12), (10, 10)]);
        assert_eq!(conn.spaces[0].crypto_flight.len(), 1);
        assert_eq!(send_crypto(&mut conn), [(5, b"middle".to_vec())]);
        acknowledge(&mut conn, Space::Initial, &[(11, 11)]);
        assert!(conn.spaces[0].crypto_flight.is_empty());
        assert!(!conn.wants_send());
        assert!(conn.timeout().is_none());
    }

    #[test]
    fn crypto_probe_split_keeps_original_transmission_and_offset() {
        let mut conn = connection();
        let data: Vec<_> = (0..2000).map(|i| (i % 251) as u8).collect();
        conn.spaces[0].crypto_out.extend_from_slice(&data);
        let original = send_crypto(&mut conn);
        let original_len = original[0].1.len();
        conn.on_timeout(conn.timeout().unwrap());
        // A larger ACK leaves less room than the original CRYPTO packet had.
        for pn in (100..116).step_by(2) {
            conn.spaces[0].ack.record(pn, true);
        }
        let first = send_crypto(&mut conn);
        let split = first[0].1.len();
        assert!(split < original_len);
        assert_eq!(first, [(0, data[..split].to_vec())]);
        // ACK the new, smaller packet. Only its prefix is delivered.
        acknowledge(&mut conn, Space::Initial, &[(1, 1)]);
        assert_eq!(
            send_crypto(&mut conn),
            [(split as u64, data[split..original_len].to_vec())]
        );
        // A late ACK of the original also covers its retransmitted tail.
        acknowledge(&mut conn, Space::Initial, &[(0, 0)]);
        assert!(conn.spaces[0].crypto_flight.is_empty());
        assert_eq!(
            send_crypto(&mut conn),
            [(original_len as u64, data[original_len..].to_vec())]
        );
    }

    #[test]
    fn crypto_repeated_pto_and_ack_of_retransmission() {
        let mut conn = crypto_connection();
        let deadline = conn.timeout().unwrap();
        conn.on_timeout(deadline - Duration::from_nanos(1));
        assert_eq!(conn.pto_count, 0);
        assert!(!conn.wants_send());
        conn.on_timeout(deadline);
        assert_eq!(send_crypto(&mut conn), [(0, b"first".to_vec())]);
        conn.on_timeout(conn.timeout().unwrap());
        assert_eq!(conn.pto_count, 2);
        assert_eq!(send_crypto(&mut conn), [(0, b"first".to_vec())]);
        // The first probe is still sufficient, even after the second probe.
        acknowledge(&mut conn, Space::Initial, &[(13, 13)]);
        assert_eq!(conn.pto_count, 0);
        assert_eq!(conn.spaces[0].crypto_flight.len(), 2);
        assert_eq!(send_crypto(&mut conn), [(5, b"middle".to_vec())]);
        assert_eq!(send_crypto(&mut conn), [(11, b"last".to_vec())]);
        acknowledge(&mut conn, Space::Initial, &[(15, 16)]);
        assert!(conn.timeout().is_none());
        assert!(!conn.wants_send());
    }

    #[test]
    fn crypto_ack_is_scoped_to_its_packet_number_space() {
        let mut conn = crypto_connection();
        let probe = conn.rtt_probe;
        let deadline = conn.timeout();
        acknowledge(&mut conn, Space::Handshake, &[(10, 12)]);
        assert_eq!(conn.spaces[0].crypto_flight.len(), 3);
        assert_eq!(conn.rtt_probe, probe);
        assert_eq!(conn.timeout(), deadline);
        acknowledge(&mut conn, Space::Initial, &[(10, 12)]);
        assert!(conn.spaces[0].crypto_flight.is_empty());
        assert!(conn.timeout().is_none());
    }

    #[test]
    fn crypto_rtt_sample_requires_the_largest_acknowledged_packet() {
        let mut conn = crypto_connection();
        let rtt = (conn.srtt, conn.rttvar);
        acknowledge(&mut conn, Space::Initial, &[(12, 12), (10, 10)]);
        assert!(conn.rtt_probe.is_none());
        assert_eq!((conn.srtt, conn.rttvar), rtt);
        conn.spaces[0].crypto_out.extend_from_slice(b"new");
        send_crypto(&mut conn);
        acknowledge(&mut conn, Space::Initial, &[(13, 13)]);
        assert_ne!((conn.srtt, conn.rttvar), rtt);
        let rtt = (conn.srtt, conn.rttvar);
        acknowledge(&mut conn, Space::Initial, &[(13, 13)]);
        assert_eq!((conn.srtt, conn.rttvar), rtt);
    }

    #[test]
    fn discard_cancels_queued_crypto_probes() {
        let mut conn = crypto_connection();
        conn.spaces[0].crypto_out.extend_from_slice(b"unsent");
        conn.on_timeout(conn.timeout().unwrap());
        assert!(conn.wants_send());
        conn.discard(Space::Initial);
        assert!(!conn.wants_send());
        assert!(conn.timeout().is_none());
        assert!(conn.spaces[0].crypto_flight.is_empty());
        let mut out = Vec::new();
        assert!(!conn.poll_transmit(&mut out).unwrap());
    }

    #[test]
    fn duplicate_data_ack_does_not_postpone_recovery() {
        let mut conn = connection();
        for id in [0, 4, 8] {
            conn.on_stream(id, 0, b"request", true).unwrap();
        }
        conn.ready.clear();
        conn.unacked = [(10, 0), (11, 4), (12, 8)].into();
        acknowledge(&mut conn, Space::Data, &[(12, 12)]);
        let deadline = conn.timeout();
        conn.pto_count = 2;
        acknowledge(&mut conn, Space::Data, &[(12, 12)]);
        assert_eq!(conn.pto_count, 2);
        conn.pto_count = 0;
        assert_eq!(conn.timeout(), deadline);
        assert_eq!(conn.unacked, [(10, 0), (11, 4)]);
    }

    #[test]
    fn acknowledgement_ranges_grow_from_the_newest_end() {
        let mut a = AckState::default();
        for pn in [0u64, 1, 2, 3] {
            a.record(pn, true);
        }
        assert_eq!(a.ranges, [(0, 3)], "one run, extended in place");
        assert!(a.owed);
        // A gap opens a range in front of it
        a.record(6, true);
        assert_eq!(a.ranges, [(6, 6), (0, 3)]);
        // And the gap filling in makes a third
        a.record(5, true);
        assert_eq!(a.ranges, [(5, 6), (0, 3)]);
    }

    /// A packet that arrives twice, or out of order behind what we have, must
    /// not open a range that overlaps one already there
    #[test]
    fn a_repeat_changes_nothing() {
        let mut a = AckState::default();
        for pn in [0u64, 1, 2] {
            a.record(pn, true);
        }
        a.record(1, true);
        a.record(0, true);
        assert_eq!(a.ranges, [(0, 2)]);
    }

    /// An ACK frame that reaches back for ever costs more than it is worth
    #[test]
    fn the_ranges_remembered_are_bounded() {
        let mut a = AckState::default();
        for pn in (0..40u64).step_by(2) {
            a.record(pn, true);
        }
        assert!(a.ranges.len() <= 8, "{} ranges", a.ranges.len());
        assert_eq!(a.ranges[0], (38, 38), "the newest is kept");
    }

    /// Only a packet that asks to be acknowledged makes one owed
    #[test]
    fn an_ack_only_packet_owes_nothing_back() {
        let mut a = AckState::default();
        a.record(0, false);
        assert!(!a.owed);
        assert_eq!(a.ranges, [(0, 0)]);
        a.record(1, true);
        assert!(a.owed);
    }
}
