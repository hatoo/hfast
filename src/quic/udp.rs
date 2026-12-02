//! Reusable datagram batches for the endpoint's IPv4 socket.

use std::io;
use std::net::{SocketAddr, SocketAddrV4, UdpSocket};
use std::os::fd::AsRawFd;

use super::MAX_DATAGRAM;

const BATCH: usize = 32;
const SEND_BATCH: usize = 8;
const RECEIVE_SIZE: usize = 65536;

// The union provides cmsghdr alignment and space for its padded u16 payload.
const SEGMENT_CONTROL_SIZE: usize = unsafe { libc::CMSG_SPACE(2) as usize };
union SegmentControl {
    _alignment: libc::cmsghdr,
    bytes: [u8; SEGMENT_CONTROL_SIZE],
}

// Linux returns UDP_GRO's segment size as an int (UDP_SEGMENT uses a u16).
const RECEIVE_CONTROL_SIZE: usize = unsafe { libc::CMSG_SPACE(4) as usize };
union ReceiveControl {
    _alignment: libc::cmsghdr,
    bytes: [u8; RECEIVE_CONTROL_SIZE],
}

impl ReceiveControl {
    fn segment_size(
        &self,
        msg: &libc::msghdr,
        length: usize,
        addr: &libc::sockaddr_in,
    ) -> Option<usize> {
        if msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0
            || length > RECEIVE_SIZE
            || msg.msg_namelen as usize != std::mem::size_of::<libc::sockaddr_in>()
            || addr.sin_family != libc::AF_INET as _
            || msg.msg_controllen > RECEIVE_CONTROL_SIZE
        {
            return None;
        }
        if msg.msg_controllen == 0 {
            return Some(length.max(1));
        }
        let header_len = unsafe { libc::CMSG_LEN(0) as usize };
        if msg.msg_controllen < header_len {
            return None;
        }
        // This buffer can hold at most one cmsg. All bytes are initialized and
        // the union supplies header alignment; check lengths before the payload.
        let header = unsafe { &self._alignment };
        if header.cmsg_len < header_len || header.cmsg_len > msg.msg_controllen {
            return None;
        }
        if header.cmsg_level != libc::IPPROTO_UDP || header.cmsg_type != libc::UDP_GRO {
            return Some(length.max(1));
        }
        if header.cmsg_len != unsafe { libc::CMSG_LEN(4) as usize } || length == 0 {
            return None;
        }
        let size = i32::from_ne_bytes(
            unsafe { &self.bytes[header_len..header_len + 4] }
                .try_into()
                .unwrap(),
        );
        (size > 0 && size <= u16::MAX as i32).then_some(size as usize)
    }
}

/// Optional kernel optimization. A failed setsockopt leaves ordinary UDP
/// delivery in place; both receive paths always understand ancillary metadata.
pub(super) fn enable_gro(socket: &UdpSocket) -> io::Result<()> {
    let one: libc::c_int = 1;
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_UDP,
            libc::UDP_GRO,
            (&one as *const libc::c_int).cast(),
            std::mem::size_of_val(&one) as _,
        )
    };
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// DPLPMTUD owns the payload limit: set DF while ignoring cached ICMP PMTU.
/// If this fails, the endpoint must leave discovery disabled.
pub(super) fn enable_path_mtu_discovery(socket: &UdpSocket) -> io::Result<()> {
    let mode: libc::c_int = libc::IP_PMTUDISC_PROBE;
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_IP,
            libc::IP_MTU_DISCOVER,
            (&mode as *const libc::c_int).cast(),
            std::mem::size_of_val(&mode) as _,
        )
    };
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub(super) struct ReceiveBatch {
    buffers: [Box<[u8]>; BATCH],
    addresses: [libc::sockaddr_in; BATCH],
    lengths: [usize; BATCH],
    segment_sizes: [Option<usize>; BATCH],
    limit: usize,
}

impl ReceiveBatch {
    pub fn new() -> Self {
        Self {
            buffers: std::array::from_fn(|_| vec![0; RECEIVE_SIZE].into_boxed_slice()),
            // All-zero sockaddr_in is valid storage for an output address.
            addresses: unsafe { std::mem::zeroed() },
            lengths: [0; BATCH],
            segment_sizes: [None; BATCH],
            limit: BATCH,
        }
    }

    pub fn receive(&mut self, socket: &UdpSocket, single: bool) -> io::Result<usize> {
        if single {
            self.receive_into::<1>(socket)
        } else {
            self.receive_into::<BATCH>(socket)
        }
    }

    fn receive_into<const N: usize>(&mut self, socket: &UdpSocket) -> io::Result<usize> {
        let limit = self.limit.min(N);
        let mut iovecs: [libc::iovec; N] = unsafe { std::mem::zeroed() };
        let mut messages: [libc::mmsghdr; N] = unsafe { std::mem::zeroed() };
        let mut controls: [ReceiveControl; N] = std::array::from_fn(|_| ReceiveControl {
            bytes: [0; RECEIVE_CONTROL_SIZE],
        });
        for i in 0..limit {
            iovecs[i].iov_base = self.buffers[i].as_mut_ptr().cast();
            iovecs[i].iov_len = RECEIVE_SIZE;
            messages[i].msg_hdr.msg_name =
                (&mut self.addresses[i] as *mut libc::sockaddr_in).cast();
            messages[i].msg_hdr.msg_namelen = std::mem::size_of::<libc::sockaddr_in>() as _;
            messages[i].msg_hdr.msg_iov = &mut iovecs[i];
            messages[i].msg_hdr.msg_iovlen = 1;
            messages[i].msg_hdr.msg_control = (&mut controls[i] as *mut ReceiveControl).cast();
            messages[i].msg_hdr.msg_controllen = RECEIVE_CONTROL_SIZE;
        }
        // WAITFORONE blocks only for the first datagram (subject to SO_RCVTIMEO).
        // After that it drains what is available without waiting to fill a batch.
        // All buffers, addresses and iovecs remain live and exclusive for this call.
        let count = if N == 1 {
            // recv_from cannot recover GRO boundaries, even with only one peer.
            let n = unsafe { libc::recvmsg(socket.as_raw_fd(), &mut messages[0].msg_hdr, 0) };
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            messages[0].msg_len = n as _;
            1
        } else {
            unsafe {
                libc::recvmmsg(
                    socket.as_raw_fd(),
                    messages.as_mut_ptr(),
                    limit as _,
                    libc::MSG_WAITFORONE,
                    std::ptr::null_mut(),
                )
            }
        };
        if count < 0 {
            return Err(io::Error::last_os_error());
        }
        for (i, msg) in messages[..count as usize].iter().enumerate() {
            self.lengths[i] = msg.msg_len as usize;
            self.segment_sizes[i] =
                controls[i].segment_size(&msg.msg_hdr, self.lengths[i], &self.addresses[i]);
        }
        // Grow quickly when there is a backlog, but prepare only a small
        // prefix when the socket is keeping up with the clients.
        if N != 1 {
            self.limit = (count as usize * 2).clamp(2, BATCH);
        }
        Ok(count as usize)
    }

    pub fn datagrams(&mut self, index: usize) -> (impl Iterator<Item = &mut [u8]>, SocketAddr) {
        let addr = self.addresses[index];
        let from = SocketAddrV4::new(
            addr.sin_addr.s_addr.to_ne_bytes().into(),
            u16::from_be(addr.sin_port),
        );
        let size = self.segment_sizes[index];
        let mut remaining = size.map(|_| &mut self.buffers[index][..self.lengths[index]]);
        let datagrams = std::iter::from_fn(move || {
            let data = remaining.take()?;
            let (head, tail) = data.split_at_mut(size.unwrap().min(data.len()));
            if !tail.is_empty() {
                remaining = Some(tail);
            }
            // An ordinary zero-length datagram is yielded exactly once.
            Some(head)
        });
        (datagrams, from.into())
    }
}

pub(super) struct SendBatch {
    buffers: [Vec<u8>; SEND_BATCH],
    addresses: [libc::sockaddr_in; SEND_BATCH],
    len: usize,
    segmentation: bool,
}

impl SendBatch {
    pub fn new() -> Self {
        Self {
            buffers: std::array::from_fn(|_| Vec::with_capacity(MAX_DATAGRAM)),
            addresses: unsafe { std::mem::zeroed() },
            len: 0,
            segmentation: true,
        }
    }

    pub fn buffer(&mut self) -> &mut Vec<u8> {
        let buf = &mut self.buffers[self.len];
        buf.clear();
        buf
    }

    pub fn push(&mut self, to: SocketAddr, socket: &UdpSocket) -> io::Result<()> {
        let SocketAddr::V4(to) = to else {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "IPv4 endpoint"));
        };
        self.addresses[self.len] = libc::sockaddr_in {
            sin_family: libc::AF_INET as _,
            sin_port: to.port().to_be(),
            sin_addr: libc::in_addr {
                s_addr: u32::from_ne_bytes(to.ip().octets()),
            },
            sin_zero: [0; 8],
        };
        self.len += 1;
        if self.len == SEND_BATCH {
            self.flush(socket)
        } else {
            Ok(())
        }
    }

    pub fn flush(&mut self, socket: &UdpSocket) -> io::Result<()> {
        if self.len == 1 {
            self.len = 0;
            let addr = self.addresses[0];
            let to = SocketAddrV4::new(
                addr.sin_addr.s_addr.to_ne_bytes().into(),
                u16::from_be(addr.sin_port),
            );
            return socket.send_to(&self.buffers[0], to).map(|_| ());
        }
        self.flush_with(|messages| {
            // All referenced storage remains live until the synchronous call returns.
            let n = unsafe {
                libc::sendmmsg(
                    socket.as_raw_fd(),
                    messages.as_mut_ptr(),
                    messages.len() as _,
                    0,
                )
            };
            if n < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(n as usize)
            }
        })
    }

    // Group only consecutive datagrams with identical destinations. Linux splits
    // the concatenated iovecs at segment_size boundaries, so only the last
    // datagram may be shorter. Empty datagrams must remain separate messages.
    fn group_end(&self, start: usize, count: usize) -> usize {
        let size = self.buffers[start].len();
        let mut end = start + 1;
        if !self.segmentation || size == 0 || size > u16::MAX as usize {
            return end;
        }
        let addr = &self.addresses[start];
        let mut total = size;
        while end < count {
            let next_size = self.buffers[end].len();
            let next_addr = &self.addresses[end];
            if next_addr.sin_addr.s_addr != addr.sin_addr.s_addr
                || next_addr.sin_port != addr.sin_port
                || next_size == 0
                || next_size > size
                // Stay within the IPv4 UDP payload limit, even on older kernels.
                || total + next_size > 65507
            {
                break;
            }
            total += next_size;
            end += 1;
            if next_size < size {
                break;
            }
        }
        end
    }

    fn flush_with(
        &mut self,
        mut send: impl FnMut(&mut [libc::mmsghdr]) -> io::Result<usize>,
    ) -> io::Result<()> {
        let count = std::mem::take(&mut self.len);
        if count == 0 {
            return Ok(());
        }
        let mut iovecs: [libc::iovec; SEND_BATCH] = unsafe { std::mem::zeroed() };
        let mut messages: [libc::mmsghdr; SEND_BATCH] = unsafe { std::mem::zeroed() };
        let mut controls: [SegmentControl; SEND_BATCH] = std::array::from_fn(|_| SegmentControl {
            bytes: [0; SEGMENT_CONTROL_SIZE],
        });
        for (iov, buf) in iovecs.iter_mut().zip(&mut self.buffers).take(count) {
            iov.iov_base = buf.as_mut_ptr().cast();
            iov.iov_len = buf.len();
        }
        let iovec_ptr = iovecs.as_mut_ptr();

        let mut first = 0;
        while first < count {
            // Map kernel message boundaries back to original datagram offsets.
            let mut starts = [0; SEND_BATCH + 1];
            let mut groups = 0;
            let mut start = first;
            while start < count {
                let end = self.group_end(start, count);
                starts[groups] = start;
                let msg = &mut messages[groups].msg_hdr;
                msg.msg_name = (&mut self.addresses[start] as *mut libc::sockaddr_in).cast();
                msg.msg_namelen = std::mem::size_of::<libc::sockaddr_in>() as _;
                // Derive from the whole array: a group references end-start iovecs.
                msg.msg_iov = unsafe { iovec_ptr.add(start) };
                msg.msg_iovlen = end - start;
                msg.msg_control = std::ptr::null_mut();
                msg.msg_controllen = 0;
                if end - start > 1 {
                    msg.msg_control = (&mut controls[groups] as *mut SegmentControl).cast();
                    msg.msg_controllen = SEGMENT_CONTROL_SIZE;
                    // Storage has cmsghdr alignment and CMSG_SPACE(u16) bytes.
                    // Both the header and native-endian payload live through send.
                    unsafe {
                        let cmsg = libc::CMSG_FIRSTHDR(msg);
                        (*cmsg).cmsg_level = libc::IPPROTO_UDP;
                        (*cmsg).cmsg_type = libc::UDP_SEGMENT;
                        (*cmsg).cmsg_len = libc::CMSG_LEN(2) as _;
                        libc::CMSG_DATA(cmsg)
                            .cast::<u16>()
                            .write(self.buffers[start].len() as u16);
                    }
                }
                groups += 1;
                start = end;
            }
            starts[groups] = count;

            let mut sent = 0;
            while sent < groups {
                match send(&mut messages[sent..groups]) {
                    Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                    Ok(n) => sent += n,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(error)
                        if messages[sent].msg_hdr.msg_controllen != 0
                            && matches!(
                                error.raw_os_error(),
                                Some(
                                    libc::EINVAL | libc::EIO | libc::ENOPROTOOPT | libc::EOPNOTSUPP
                                )
                            ) =>
                    {
                        // Unsupported cmsg, checksumming or route offload. Rebuild
                        // only the unsent suffix as ordinary datagrams. Cache the
                        // fallback for this endpoint rather than retry every batch.
                        self.segmentation = false;
                        break;
                    }
                    // As with a failed send_to, QUIC loss recovery owns these packets.
                    Err(error) => return Err(error),
                }
            }
            first = starts[sent];
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn socket() -> UdpSocket {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(20)))
            .unwrap();
        socket
    }

    #[test]
    fn gro_metadata_checks_lengths_flags_and_addresses() {
        let mut control = ReceiveControl {
            bytes: [0; RECEIVE_CONTROL_SIZE],
        };
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        addr.sin_family = libc::AF_INET as _;
        msg.msg_namelen = std::mem::size_of_val(&addr) as _;
        assert_eq!(control.segment_size(&msg, 0, &addr), Some(1));
        assert_eq!(control.segment_size(&msg, 65507, &addr), Some(65507));
        msg.msg_controllen = RECEIVE_CONTROL_SIZE;
        control._alignment = libc::cmsghdr {
            cmsg_level: libc::IPPROTO_UDP,
            cmsg_type: libc::UDP_GRO,
            cmsg_len: unsafe { libc::CMSG_LEN(4) as _ },
        };
        let offset = unsafe { libc::CMSG_LEN(0) as usize };
        for size in [1i32, 1200, 65535, 0, -1, 65536] {
            unsafe {
                control.bytes[offset..offset + 4].copy_from_slice(&size.to_ne_bytes());
            }
            assert_eq!(
                control.segment_size(&msg, 2401, &addr),
                (size > 0 && size <= 65535).then_some(size as usize)
            );
        }
        unsafe {
            control.bytes[offset..offset + 4].copy_from_slice(&1200i32.to_ne_bytes());
        }
        assert_eq!(control.segment_size(&msg, 0, &addr), None);
        assert_eq!(control.segment_size(&msg, RECEIVE_SIZE + 1, &addr), None);
        for flags in [
            libc::MSG_TRUNC,
            libc::MSG_CTRUNC,
            libc::MSG_TRUNC | libc::MSG_CTRUNC,
        ] {
            msg.msg_flags = flags;
            assert_eq!(control.segment_size(&msg, 2400, &addr), None);
        }
        msg.msg_flags = 0;
        for len in [1, offset - 1, offset, offset + 3, RECEIVE_CONTROL_SIZE + 1] {
            msg.msg_controllen = len;
            assert_eq!(control.segment_size(&msg, 2400, &addr), None);
        }
        msg.msg_controllen = RECEIVE_CONTROL_SIZE;
        for len in [0, offset - 1, offset + 2, RECEIVE_CONTROL_SIZE + 1] {
            control._alignment.cmsg_len = len;
            assert_eq!(control.segment_size(&msg, 2400, &addr), None);
        }
        control._alignment.cmsg_len = unsafe { libc::CMSG_LEN(4) as _ };
        msg.msg_namelen -= 1;
        assert_eq!(control.segment_size(&msg, 2400, &addr), None);
        msg.msg_namelen += 1;
        addr.sin_family = libc::AF_INET6 as _;
        assert_eq!(control.segment_size(&msg, 2400, &addr), None);
        addr.sin_family = libc::AF_INET as _;
        assert_eq!(control.segment_size(&msg, 2400, &addr), Some(1200));
    }

    #[test]
    fn maximum_gso_group_preserves_every_segment_and_short_tail() {
        for gro in [false, true] {
            let receiver = socket();
            if gro {
                enable_gro(&receiver).unwrap();
            }
            let sender = socket();
            sender.connect(receiver.local_addr().unwrap()).unwrap();
            let mut rx = ReceiveBatch::new();
            for (single, last_size) in [(true, 1000), (false, 1), (true, 1000)] {
                let expected: Vec<Vec<u8>> = (0..64)
                    .map(|i| vec![i; if i == 63 { last_size } else { 1000 }])
                    .collect();
                let mut payload = expected.concat();
                let mut iovec = libc::iovec {
                    iov_base: payload.as_mut_ptr().cast(),
                    iov_len: payload.len(),
                };
                let mut control = SegmentControl {
                    bytes: [0; SEGMENT_CONTROL_SIZE],
                };
                control._alignment = libc::cmsghdr {
                    cmsg_level: libc::IPPROTO_UDP,
                    cmsg_type: libc::UDP_SEGMENT,
                    cmsg_len: unsafe { libc::CMSG_LEN(2) as usize },
                };
                let offset = unsafe { libc::CMSG_LEN(0) as usize };
                unsafe {
                    control.bytes[offset..offset + 2].copy_from_slice(&1000u16.to_ne_bytes());
                }
                let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
                msg.msg_iov = &mut iovec;
                msg.msg_iovlen = 1;
                msg.msg_control = (&mut control as *mut SegmentControl).cast();
                msg.msg_controllen = SEGMENT_CONTROL_SIZE;
                assert_eq!(
                    unsafe { libc::sendmsg(sender.as_raw_fd(), &msg, 0) },
                    payload.len() as isize
                );
                let mut actual = Vec::new();
                let mut messages = 0;
                while actual.len() < 64 {
                    let count = rx.receive(&receiver, single).unwrap();
                    messages += count;
                    for i in 0..count {
                        let (parts, from) = rx.datagrams(i);
                        assert_eq!(from, sender.local_addr().unwrap());
                        actual.extend(parts.map(|part| part.to_vec()));
                    }
                }
                assert_eq!(actual, expected);
                assert_eq!(messages, if gro { 1 } else { 64 });
                sender.send(&[]).unwrap();
                assert_eq!(rx.receive(&receiver, single).unwrap(), 1);
                assert_eq!(rx.datagrams(0).0.map(|d| d.len()).collect::<Vec<_>>(), [0]);
                assert_eq!(
                    rx.receive(&receiver, single).unwrap_err().kind(),
                    io::ErrorKind::WouldBlock
                );
            }
        }
    }

    #[test]
    fn gro_splitting_preserves_tail_empty_and_mutable_payload_boundaries() {
        let mut rx = ReceiveBatch::new();
        for (len, size, expected) in [
            (0, Some(1), vec![0]),
            (1, Some(3), vec![1]),
            (6, Some(3), vec![3, 3]),
            (7, Some(3), vec![3, 3, 1]),
            (65536, Some(32768), vec![32768, 32768]),
            (usize::MAX, None, vec![]),
        ] {
            rx.lengths[0] = len;
            rx.segment_sizes[0] = size;
            let mut lengths = Vec::new();
            for (i, datagram) in rx.datagrams(0).0.enumerate() {
                lengths.push(datagram.len());
                datagram.fill(i as u8);
            }
            assert_eq!(lengths, expected);
            let mut offset = 0;
            for (i, n) in lengths.into_iter().enumerate() {
                assert_eq!(&rx.buffers[0][offset..offset + n], vec![i as u8; n]);
                offset += n;
            }
        }
    }

    #[test]
    fn gro_rejects_kernel_control_truncation_then_reuses_the_receive_slot() {
        let receiver = socket();
        enable_gro(&receiver).unwrap();
        let sender = socket();
        let mut rx = ReceiveBatch::new();
        for single in [true, false, true] {
            let timestamp = |enabled: libc::c_int| {
                assert_eq!(
                    unsafe {
                        libc::setsockopt(
                            receiver.as_raw_fd(),
                            libc::SOL_SOCKET,
                            libc::SO_TIMESTAMPNS,
                            (&enabled as *const libc::c_int).cast(),
                            std::mem::size_of_val(&enabled) as _,
                        )
                    },
                    0
                );
            };
            timestamp(1);
            sender
                .send_to(b"discard", receiver.local_addr().unwrap())
                .unwrap();
            assert_eq!(rx.receive(&receiver, single).unwrap(), 1);
            assert_eq!(rx.lengths[0], 7);
            assert_eq!(rx.segment_sizes[0], None);
            assert_eq!(rx.datagrams(0).0.count(), 0);
            timestamp(0);
            // EAGAIN must not make stale metadata observable on the next receive.
            assert_eq!(
                rx.receive(&receiver, single).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
            sender
                .send_to(b"plain", receiver.local_addr().unwrap())
                .unwrap();
            assert_eq!(rx.receive(&receiver, single).unwrap(), 1);
            let (datagrams, from) = rx.datagrams(0);
            assert_eq!(from, sender.local_addr().unwrap());
            assert_eq!(datagrams.collect::<Vec<_>>(), [b"plain".as_slice()]);
        }
    }

    #[test]
    fn gro_and_plain_receives_preserve_peers_payloads_and_buffer_reuse() {
        for gro in [false, true] {
            let receiver = socket();
            if gro {
                enable_gro(&receiver).unwrap();
            }
            let senders = [socket(), socket()];
            let mut rx = ReceiveBatch::new();
            let mut tx = SendBatch::new();
            for single in [true, false, true] {
                let mut expected = Vec::new();
                // Different peers, a shorter final segment, then an empty
                // ordinary packet. A later round reuses all the same storage.
                for sender in &senders {
                    for data in [b"aaa".as_slice(), b"bbb", b"c"] {
                        tx.buffer().extend_from_slice(data);
                        tx.push(receiver.local_addr().unwrap(), sender).unwrap();
                        expected.push((data.to_vec(), sender.local_addr().unwrap()));
                    }
                    tx.flush(sender).unwrap();
                    sender.send_to(&[], receiver.local_addr().unwrap()).unwrap();
                    expected.push((vec![], sender.local_addr().unwrap()));
                }
                let mut actual = Vec::new();
                let mut messages = 0;
                while actual.len() < expected.len() {
                    let count = rx.receive(&receiver, single).unwrap();
                    messages += count;
                    for i in 0..count {
                        let (datagrams, from) = rx.datagrams(i);
                        actual.extend(datagrams.map(|data| (data.to_vec(), from)));
                    }
                }
                assert_eq!(actual, expected);
                assert_eq!(messages, if gro { 4 } else { 8 });
                assert!(rx.receive(&receiver, single).is_err());
            }
        }
    }

    fn batch(spec: &[(usize, u16)]) -> SendBatch {
        assert!(spec.len() <= SEND_BATCH);
        let mut tx = SendBatch::new();
        for (i, &(len, port)) in spec.iter().enumerate() {
            tx.buffers[i].resize(len, i as u8);
            tx.addresses[i] = libc::sockaddr_in {
                sin_family: libc::AF_INET as _,
                sin_port: port.to_be(),
                sin_addr: libc::in_addr {
                    s_addr: u32::from_ne_bytes([127, 0, 0, 1]),
                },
                sin_zero: [0; 8],
            };
        }
        tx.len = spec.len();
        tx
    }

    // Decode the actual scatter/gather descriptors like a UDP receiver would.
    // This checks control layout, datagram boundaries and every payload byte.
    fn decode(messages: &[libc::mmsghdr]) -> Vec<(u16, Vec<u8>)> {
        let mut out = Vec::new();
        for message in messages {
            let msg = &message.msg_hdr;
            unsafe {
                assert_eq!(
                    msg.msg_namelen as usize,
                    std::mem::size_of::<libc::sockaddr_in>()
                );
                let addr = &*msg.msg_name.cast::<libc::sockaddr_in>();
                let port = u16::from_be(addr.sin_port);
                let iovecs = std::slice::from_raw_parts(msg.msg_iov, msg.msg_iovlen);
                let data: Vec<u8> = iovecs
                    .iter()
                    .flat_map(|iov| {
                        std::slice::from_raw_parts(iov.iov_base.cast::<u8>(), iov.iov_len)
                    })
                    .copied()
                    .collect();
                if msg.msg_controllen == 0 {
                    assert_eq!(msg.msg_iovlen, 1);
                    out.push((port, data));
                } else {
                    assert_eq!(msg.msg_controllen, SEGMENT_CONTROL_SIZE);
                    let cmsg = libc::CMSG_FIRSTHDR(msg);
                    assert_eq!((*cmsg).cmsg_level, libc::IPPROTO_UDP);
                    assert_eq!((*cmsg).cmsg_type, libc::UDP_SEGMENT);
                    assert_eq!((*cmsg).cmsg_len, libc::CMSG_LEN(2) as usize);
                    let size = libc::CMSG_DATA(cmsg).cast::<u16>().read() as usize;
                    assert!(msg.msg_iovlen > 1);
                    assert_eq!(data.len().div_ceil(size), msg.msg_iovlen);
                    out.extend(data.chunks(size).map(|chunk| (port, chunk.to_vec())));
                }
            }
        }
        out
    }

    #[test]
    fn segmentation_respects_lengths_peers_and_udp_limit() {
        let cases: &[(&[(usize, u16)], &[usize])] = &[
            (&[(3, 1), (3, 1), (2, 1), (1, 1)], &[3, 1]),
            (&[(2, 1), (3, 1), (3, 1), (1, 1)], &[1, 3]),
            (&[(3, 1), (0, 1), (3, 1), (2, 1)], &[1, 1, 2]),
            (&[(0, 1), (0, 1)], &[1, 1]),
            (&[(3, 1), (3, 2), (2, 2), (1, 1)], &[1, 2, 1]),
            (&[(32754, 1), (32754, 1)], &[1, 1]),
            (&[(32754, 1), (32753, 1)], &[2]),
            (&[(3, 1); SEND_BATCH], &[SEND_BATCH]),
        ];
        for &(spec, groups) in cases {
            let mut tx = batch(spec);
            tx.flush_with(|messages| {
                assert_eq!(
                    messages
                        .iter()
                        .map(|m| m.msg_hdr.msg_iovlen)
                        .collect::<Vec<_>>(),
                    groups
                );
                assert_eq!(
                    decode(messages),
                    spec.iter()
                        .enumerate()
                        .map(|(i, &(n, p))| (p, vec![i as u8; n]))
                        .collect::<Vec<_>>()
                );
                Ok(messages.len())
            })
            .unwrap();
        }
        let mut tx = batch(&[(3, 1), (3, 1)]);
        tx.addresses[1].sin_addr.s_addr = u32::from_ne_bytes([127, 0, 0, 2]);
        tx.flush_with(|messages| {
            assert_eq!(messages.len(), 2);
            assert!(messages.iter().all(|m| m.msg_hdr.msg_controllen == 0));
            Ok(2)
        })
        .unwrap();
    }

    #[test]
    fn fallback_after_partial_group_send_retries_only_unsent_datagrams() {
        let spec = [(3, 1), (2, 1), (4, 2), (4, 2), (2, 2), (5, 1), (2, 1)];
        for errno in [libc::EINVAL, libc::EIO, libc::ENOPROTOOPT, libc::EOPNOTSUPP] {
            let mut tx = batch(&spec);
            let mut delivered = Vec::new();
            let mut calls = 0;
            tx.flush_with(|messages| {
                calls += 1;
                match calls {
                    1 => {
                        assert_eq!(messages.len(), 3);
                        delivered.extend(decode(&messages[..1]));
                        Ok(1)
                    }
                    2 => Err(io::ErrorKind::Interrupted.into()),
                    3 => Err(io::Error::from_raw_os_error(errno)),
                    4 => {
                        assert_eq!(messages.len(), 5);
                        assert!(messages.iter().all(|m| m.msg_hdr.msg_controllen == 0));
                        delivered.extend(decode(&messages[..2]));
                        Ok(2)
                    }
                    5 => {
                        delivered.extend(decode(messages));
                        Ok(messages.len())
                    }
                    _ => panic!("unexpected retry"),
                }
            })
            .unwrap();
            assert_eq!(calls, 5);
            assert_eq!(
                delivered,
                spec.iter()
                    .enumerate()
                    .map(|(i, &(n, p))| (p, vec![i as u8; n]))
                    .collect::<Vec<_>>()
            );
            assert!(!tx.segmentation);
            assert_eq!(tx.len, 0);
            tx.len = spec.len();
            tx.flush_with(|messages| {
                assert_eq!(messages.len(), spec.len());
                assert!(messages.iter().all(|m| m.msg_hdr.msg_controllen == 0));
                Ok(messages.len())
            })
            .unwrap();
        }
    }

    #[test]
    fn pmtu_probe_data_and_fallback_lengths_preserve_gso_boundaries() {
        let spec = [
            (1200, 1),
            (1400, 1),
            (1400, 1),
            (1371, 1),
            (1200, 1),
            (1190, 1),
        ];
        for fallback in [false, true] {
            let mut tx = batch(&spec);
            let mut calls = 0;
            let mut received = Vec::new();
            tx.flush_with(|messages| {
                calls += 1;
                if fallback && calls == 1 {
                    // The first base probe is a normal message; only the
                    // following same-size large datagrams use UDP_SEGMENT.
                    received.extend(decode(&messages[..1]));
                    return Ok(1);
                }
                if fallback && calls == 2 {
                    return Err(io::Error::from_raw_os_error(libc::EOPNOTSUPP));
                }
                received.extend(decode(messages));
                Ok(messages.len())
            })
            .unwrap();
            assert_eq!(
                received,
                spec.iter()
                    .enumerate()
                    .map(|(i, &(len, port))| (port, vec![i as u8; len]))
                    .collect::<Vec<_>>()
            );
            assert_eq!(calls, if fallback { 3 } else { 1 });
        }
    }

    #[test]
    fn pmtu_socket_forbids_fragmentation_and_sends_mixed_sizes_with_gso_or_fallback() {
        for segmentation in [false, true] {
            let sender = socket();
            let receiver = socket();
            enable_path_mtu_discovery(&sender).unwrap();
            let mut mode: libc::c_int = -1;
            let mut length = std::mem::size_of_val(&mode) as libc::socklen_t;
            assert_eq!(
                unsafe {
                    libc::getsockopt(
                        sender.as_raw_fd(),
                        libc::IPPROTO_IP,
                        libc::IP_MTU_DISCOVER,
                        (&mut mode as *mut libc::c_int).cast(),
                        &mut length,
                    )
                },
                0
            );
            assert_eq!(mode, libc::IP_PMTUDISC_PROBE);
            let mut tx = SendBatch::new();
            tx.segmentation = segmentation;
            let sizes = [1200, 1400, 1400, 1330, 1200, 1111];
            for (i, n) in sizes.into_iter().enumerate() {
                tx.buffer().resize(n, i as u8);
                tx.push(receiver.local_addr().unwrap(), &sender).unwrap();
            }
            tx.flush(&sender).unwrap();
            for (i, n) in sizes.into_iter().enumerate() {
                let mut bytes = [0; 1500];
                let got = receiver.recv(&mut bytes).unwrap();
                assert_eq!(got, n);
                assert!(bytes[..got].iter().all(|&b| b == i as u8));
            }
        }
    }

    #[test]
    fn other_errors_and_failed_fallback_are_propagated() {
        for errno in [libc::EAGAIN, libc::ENOBUFS, libc::EMSGSIZE, libc::EPERM] {
            let mut tx = batch(&[(3, 1), (2, 1)]);
            let err = tx
                .flush_with(|_| Err(io::Error::from_raw_os_error(errno)))
                .unwrap_err();
            assert_eq!(err.raw_os_error(), Some(errno));
            assert!(tx.segmentation);
            assert_eq!(tx.len, 0);
        }
        let mut tx = batch(&[(3, 1), (2, 1)]);
        let mut calls = 0;
        let err = tx
            .flush_with(|_| {
                calls += 1;
                Err(io::Error::from_raw_os_error(libc::EINVAL))
            })
            .unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EINVAL));
        assert_eq!(calls, 2);
        assert!(!tx.segmentation);

        let mut tx = batch(&[(3, 1), (3, 2), (2, 2)]);
        let mut calls = 0;
        tx.flush_with(|_| {
            calls += 1;
            Err(io::Error::from_raw_os_error(libc::EINVAL))
        })
        .unwrap_err();
        assert_eq!(
            calls, 1,
            "ordinary-send errors must not trigger GSO fallback"
        );
        assert!(tx.segmentation);

        let mut tx = batch(&[(3, 1), (2, 1)]);
        assert_eq!(
            tx.flush_with(|_| Ok(0)).unwrap_err().kind(),
            io::ErrorKind::WriteZero
        );
    }

    #[test]
    fn segmented_batches_preserve_wire_payloads_across_flush_and_reuse() {
        let sender = socket();
        let receivers = [socket(), socket()];
        let sizes = [1200, 1200, 954, 954, 1200, 0, 0, 600, 600, 1, 1200];
        let mut tx = SendBatch::new();
        for round in 0..2 {
            let mut expected = [Vec::new(), Vec::new()];
            for (i, &len) in sizes.iter().enumerate() {
                let peer = (i / 3) % 2;
                let data = vec![(i + round * sizes.len()) as u8; len];
                tx.buffer().extend_from_slice(&data);
                tx.push(receivers[peer].local_addr().unwrap(), &sender)
                    .unwrap();
                expected[peer].push(data);
            }
            tx.flush(&sender).unwrap();
            for (receiver, packets) in receivers.iter().zip(expected) {
                let mut buf = [0; 1500];
                for data in packets {
                    let (n, from) = receiver.recv_from(&mut buf).unwrap();
                    assert_eq!(from, sender.local_addr().unwrap());
                    assert_eq!(&buf[..n], data);
                }
                assert!(receiver.recv(&mut buf).is_err(), "unexpected duplicate");
            }
        }
    }

    #[test]
    fn disabled_checksums_trigger_real_kernel_fallback_after_sent_prefix() {
        let sender = socket();
        let receivers = [socket(), socket()];
        let value: libc::c_int = 1;
        // UDP_SEGMENT requires checksums; ordinary IPv4 sends permit SO_NO_CHECK.
        assert_eq!(
            unsafe {
                libc::setsockopt(
                    sender.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_NO_CHECK,
                    (&value as *const libc::c_int).cast(),
                    std::mem::size_of_val(&value) as _,
                )
            },
            0
        );
        let mut tx = SendBatch::new();
        for (data, peer) in [
            (b"prefix".as_slice(), 0),
            (b"full segment", 1),
            (b"short", 1),
        ] {
            tx.buffer().extend_from_slice(data);
            tx.push(receivers[peer].local_addr().unwrap(), &sender)
                .unwrap();
        }
        tx.flush(&sender).unwrap();
        assert!(!tx.segmentation);
        let mut buf = [0; 64];
        for (data, peer) in [
            (b"prefix".as_slice(), 0),
            (b"full segment", 1),
            (b"short", 1),
        ] {
            let n = receivers[peer].recv(&mut buf).unwrap();
            assert_eq!(&buf[..n], data);
        }
        for receiver in &receivers {
            assert!(receiver.recv(&mut buf).is_err());
        }
    }

    #[test]
    fn failure_after_sent_segment_group_does_not_replay_it() {
        let sender = socket();
        let receiver = socket();
        let to = receiver.local_addr().unwrap();
        let mut tx = SendBatch::new();
        for (data, to) in [
            (b"first".as_slice(), to),
            (b"two", to),
            (b"bad", "127.0.0.1:0".parse().unwrap()),
        ] {
            tx.buffer().extend_from_slice(data);
            tx.push(to, &sender).unwrap();
        }
        assert!(tx.flush(&sender).is_err());
        tx.buffer().extend_from_slice(b"next");
        tx.push(to, &sender).unwrap();
        tx.flush(&sender).unwrap();
        let mut buf = [0; 64];
        for data in [b"first".as_slice(), b"two", b"next"] {
            let n = receiver.recv(&mut buf).unwrap();
            assert_eq!(&buf[..n], data);
        }
        assert!(receiver.recv(&mut buf).is_err());
    }

    #[test]
    fn batches_preserve_payloads_addresses_and_reuse() {
        let sender = socket();
        let receivers = [socket(), socket()];
        let mut tx = SendBatch::new();
        let mut rx = ReceiveBatch::new();
        for round in 0..2 {
            // Cross the capacity boundary and explicitly flush a partial batch.
            for i in 0..BATCH + 3 {
                tx.buffer().extend_from_slice(&[round, i as u8]);
                tx.push(receivers[i % 2].local_addr().unwrap(), &sender)
                    .unwrap();
            }
            tx.flush(&sender).unwrap();
            tx.flush(&sender).unwrap();
            for (which, receiver) in receivers.iter().enumerate() {
                let mut expected = which;
                while expected < BATCH + 3 {
                    let count = rx.receive(receiver, false).unwrap();
                    for i in 0..count {
                        let (mut datagrams, from) = rx.datagrams(i);
                        let data = datagrams.next().unwrap();
                        assert!(datagrams.next().is_none());
                        assert_eq!(data, &[round, expected as u8]);
                        assert_eq!(from, sender.local_addr().unwrap());
                        expected += 2;
                    }
                }
            }
        }
    }

    #[test]
    fn partial_send_error_does_not_resend_prefix_or_poison_next_batch() {
        let sender = socket();
        let receiver = socket();
        let mut tx = SendBatch::new();
        tx.buffer().extend_from_slice(b"first");
        tx.push(receiver.local_addr().unwrap(), &sender).unwrap();
        tx.buffer().extend_from_slice(b"invalid destination");
        tx.push("127.0.0.1:0".parse().unwrap(), &sender).unwrap();
        // Linux sends the first message and returns a short count. Retrying
        // the suffix exposes the invalid destination's error.
        assert!(tx.flush(&sender).is_err());
        tx.buffer().extend_from_slice(b"next batch");
        tx.push(receiver.local_addr().unwrap(), &sender).unwrap();
        tx.flush(&sender).unwrap();
        let mut buf = [0; 64];
        let n = receiver.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"first");
        let n = receiver.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"next batch");
        assert!(receiver.recv(&mut buf).is_err());
    }

    #[test]
    fn receive_handles_full_batches_large_and_empty_datagrams() {
        let sender = socket();
        let receiver = socket();
        let to = receiver.local_addr().unwrap();
        let mut rx = ReceiveBatch::new();
        for i in 0..BATCH {
            sender.send_to(&[i as u8], to).unwrap();
        }
        assert_eq!(rx.receive(&receiver, false).unwrap(), BATCH);
        for i in 0..BATCH {
            assert_eq!(rx.datagrams(i).0.next().unwrap(), &[i as u8]);
        }
        sender.send_to(&[], to).unwrap();
        sender.send_to(&vec![7; 65000], to).unwrap();
        assert_eq!(rx.receive(&receiver, false).unwrap(), 2);
        assert!(rx.datagrams(0).0.next().unwrap().is_empty());
        assert_eq!(rx.datagrams(1).0.next().unwrap(), &[7; 65000]);
    }

    #[test]
    fn receive_mode_changes_preserve_every_payload_and_sender() {
        let senders = [socket(), socket()];
        let receiver = socket();
        receiver.set_nonblocking(true).unwrap();
        let to = receiver.local_addr().unwrap();
        let mut rx = ReceiveBatch::new();
        for (round, single) in [true, false, true, false, false, true]
            .into_iter()
            .enumerate()
        {
            let count = if single { 1 } else { BATCH + 3 };
            let expected: Vec<_> = (0..count)
                .map(|i| {
                    let size = [0, 1, 127, 2048][(round + i) % 4];
                    let payload = vec![(round * 37 + i) as u8; size];
                    let sender = &senders[i % senders.len()];
                    sender.send_to(&payload, to).unwrap();
                    (payload, sender.local_addr().unwrap())
                })
                .collect();
            let mut received = Vec::new();
            while received.len() < expected.len() {
                let messages = rx.receive(&receiver, single).unwrap();
                assert!(messages > 0, "queued datagrams must make progress");
                for i in 0..messages {
                    let (datagrams, from) = rx.datagrams(i);
                    received.extend(datagrams.map(|data| (data.to_vec(), from)));
                }
            }
            assert_eq!(received, expected, "round {round}");
            assert_eq!(
                rx.receive(&receiver, single).unwrap_err().kind(),
                io::ErrorKind::WouldBlock,
                "no duplicate or stale datagrams after round {round}",
            );
        }
    }

    #[test]
    fn receive_mode_changes_recover_after_empty_socket_errors() {
        let sender = socket();
        let receiver = socket();
        receiver.set_nonblocking(true).unwrap();
        let mut rx = ReceiveBatch::new();
        for (round, single) in [true, false, true, false].into_iter().enumerate() {
            // An empty-socket error in either mode must leave the receiver
            // ready to return the next datagram with its full payload.
            assert_eq!(
                rx.receive(&receiver, single).unwrap_err().kind(),
                io::ErrorKind::WouldBlock,
            );
            let payload = vec![round as u8; 65_000];
            sender
                .send_to(&payload, receiver.local_addr().unwrap())
                .unwrap();
            assert_eq!(rx.receive(&receiver, single).unwrap(), 1);
            let (mut datagrams, from) = rx.datagrams(0);
            assert_eq!(datagrams.next().unwrap(), payload);
            assert!(datagrams.next().is_none());
            assert_eq!(from, sender.local_addr().unwrap());
        }
    }

    #[test]
    fn receive_returns_partial_batch_and_idle_timeout() {
        let sender = socket();
        let receiver = socket();
        let mut rx = ReceiveBatch::new();
        sender
            .send_to(b"one", receiver.local_addr().unwrap())
            .unwrap();
        assert_eq!(rx.receive(&receiver, false).unwrap(), 1);
        assert_eq!(rx.datagrams(0).0.next().unwrap(), b"one");
        let start = Instant::now();
        let err = rx.receive(&receiver, false).unwrap_err();
        assert!(matches!(
            err.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
        ));
        assert!(start.elapsed() < Duration::from_secs(2));
    }
}
