// SPDX-License-Identifier: GPL-2.0-or-later

//! Small Linux packet socket interface shared by the client taps and FT relay.
//! Install the filter before binding so even the first frame is filtered.

use std::{
    io,
    mem::size_of,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    sync::Arc,
    thread::{self, JoinHandle},
};

pub const ALL: u16 = 3; // ETH_P_ALL
pub const OUTGOING: u32 = 4;
pub const fn bpf(code: u16, k: u32, jt: u8, jf: u8) -> libc::sock_filter {
    libc::sock_filter { code, jt, jf, k }
}

pub struct Packet(pub(crate) OwnedFd);
#[derive(Debug)]
pub struct OpenError(pub &'static str, pub io::Error);

fn socklen<T>() -> libc::socklen_t {
    libc::socklen_t::try_from(size_of::<T>()).unwrap_or_default()
}

fn address(index: u32) -> libc::sockaddr_ll {
    libc::sockaddr_ll {
        sll_family: u16::try_from(libc::AF_PACKET).unwrap_or_default(),
        sll_protocol: 0,
        sll_ifindex: i32::try_from(index).unwrap_or(-1),
        sll_hatype: 0,
        sll_pkttype: 0,
        sll_halen: 0,
        sll_addr: [0; 8],
    }
}

impl Packet {
    #[expect(unsafe_code, reason = "AF_PACKET and the classic BPF socket option require libc")]
    pub fn open(index: u32, protocol: u16, filter: &[libc::sock_filter]) -> Result<Self, OpenError> {
        // SAFETY: socket takes integer arguments. On success it returns a fresh descriptor.
        let raw = unsafe {
            libc::socket(libc::AF_PACKET, libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC, 0)
        };
        if raw < 0 {
            return Err(OpenError("packet socket", io::Error::last_os_error()));
        }
        // SAFETY: raw is a newly created socket with no other owner.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let socket = Self(fd);
        if !filter.is_empty() {
            socket.filter(filter).map_err(|e| OpenError("socket filter", e))?;
        }
        let mut addr = address(index);
        addr.sll_protocol = protocol.to_be();
        // SAFETY: The pointer and length describe the initialized sockaddr_ll.
        if unsafe { libc::bind(raw, std::ptr::from_ref(&addr).cast(), socklen::<libc::sockaddr_ll>()) } < 0 {
            return Err(OpenError("bind", io::Error::last_os_error()));
        }
        Ok(socket)
    }

    /// Replaces the filter. Frames that wait already are still delivered.
    #[expect(unsafe_code, reason = "the classic BPF socket option requires libc")]
    pub(crate) fn filter(&self, filter: &[libc::sock_filter]) -> io::Result<()> {
        let len = filter.len().try_into().map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        let prog = libc::sock_fprog { len, filter: filter.as_ptr().cast_mut() };
        // SAFETY: SO_ATTACH_FILTER only copies prog and its len instructions. Both
        // are alive for the call, and the length above fits the ABI.
        let rc = unsafe {
            libc::setsockopt(
                self.0.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_ATTACH_FILTER,
                std::ptr::from_ref(&prog).cast(),
                socklen::<libc::sock_fprog>(),
            )
        };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    #[expect(unsafe_code, reason = "raw Ethernet sendto uses sockaddr_ll")]
    pub fn send(&self, index: u32, frame: &[u8]) -> io::Result<()> {
        let mut addr = address(index);
        addr.sll_halen = 6;
        // SAFETY: Both pointers remain valid for the specified lengths during sendto.
        let rc = unsafe {
            libc::sendto(
                self.0.as_raw_fd(),
                frame.as_ptr().cast(),
                frame.len(),
                0,
                std::ptr::from_ref(&addr).cast(),
                socklen::<libc::sockaddr_ll>(),
            )
        };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    #[expect(unsafe_code, reason = "recvfrom reports the packet direction in sockaddr_ll")]
    pub fn recv(&self, buf: &mut [u8]) -> io::Result<(usize, bool)> {
        let mut addr = address(0);
        let mut len = socklen::<libc::sockaddr_ll>();
        // SAFETY: The kernel writes at most buf.len() bytes of payload and len
        // bytes of source address. No MSG_TRUNC, so n is the copied length.
        let n = unsafe {
            libc::recvfrom(
                self.0.as_raw_fd(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                0,
                std::ptr::from_mut(&mut addr).cast(),
                &raw mut len,
            )
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        if len < 12 || i32::from(addr.sll_family) != libc::AF_PACKET {
            return Ok((0, false));
        }
        Ok((n.unsigned_abs(), u32::from(addr.sll_pkttype) == OUTGOING))
    }

    #[expect(unsafe_code, reason = "packet statistics require getsockopt")]
    pub(crate) fn dropped(&self) -> bool {
        // tpacket_stats is two native u32s, packets followed by drops.
        let mut stats = [0u32; 2];
        let mut len = socklen::<[u32; 2]>();
        // SAFETY: stats is writable up to the supplied length and len is writable.
        let rc = unsafe {
            libc::getsockopt(
                self.0.as_raw_fd(),
                libc::SOL_PACKET,
                libc::PACKET_STATISTICS,
                stats.as_mut_ptr().cast(),
                &raw mut len,
            )
        };
        let [_, drops] = stats;
        rc == 0 && drops > 0
    }
}

/// A reader owns the stop signal. Closing the reader waits for the thread
/// before releasing its socket, even when the interface has no traffic.
pub struct Reader {
    wake: Arc<OwnedFd>,
    handle: Option<JoinHandle<()>>,
}

impl Reader {
    #[expect(unsafe_code, reason = "eventfd wakes the reader without periodic polling")]
    pub fn spawn(run: impl FnOnce(Stop) + Send + 'static) -> io::Result<Self> {
        // SAFETY: eventfd has no pointer arguments.
        let fd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: eventfd created this descriptor and transferred sole ownership.
        let wake = Arc::new(unsafe { OwnedFd::from_raw_fd(fd) });
        let stop = Stop(wake.clone());
        let handle = thread::Builder::new().stack_size(128 * 1024).spawn(move || run(stop))?;
        Ok(Self { wake, handle: Some(handle) })
    }
    pub fn ended(&self) -> bool {
        self.handle.as_ref().is_none_or(JoinHandle::is_finished)
    }
    #[expect(unsafe_code, reason = "an eventfd is signalled by an eight-byte write")]
    pub fn close(&mut self) {
        let Some(handle) = self.handle.take() else { return };
        let word = 1u64.to_ne_bytes();
        loop {
            // SAFETY: word is the eight-byte native-endian value required by eventfd.
            let n = unsafe { libc::write(self.wake.as_raw_fd(), word.as_ptr().cast(), word.len()) };
            if n >= 0 || io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                break;
            }
        }
        base::ignore(handle.join());
    }
}
impl Drop for Reader {
    fn drop(&mut self) {
        self.close();
    }
}

pub struct Stop(Arc<OwnedFd>);
impl Stop {
    #[expect(unsafe_code, reason = "poll waits for a packet or shutdown together")]
    fn wait(&self, fd: i32, timeout: i32) -> io::Result<bool> {
        let entry = |fd| libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
        let mut fds = [entry(self.0.as_raw_fd()), entry(fd)];
        loop {
            // SAFETY: fds contains exactly two valid pollfd records. A negative fd is ignored.
            let rc = unsafe { libc::poll(fds.as_mut_ptr(), 2, timeout) };
            if rc >= 0 {
                let [wake, _] = fds;
                return Ok(wake.revents == 0);
            }
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(err);
            }
        }
    }
    pub fn pause(&self) -> bool {
        self.wait(-1, 1000).unwrap_or(false)
    }
    pub fn read<'a>(&self, socket: &Packet, buf: &'a mut [u8]) -> io::Result<Option<(&'a [u8], bool)>> {
        while self.wait(socket.0.as_raw_fd(), -1)? {
            match socket.recv(buf) {
                Ok((n, out)) => return Ok(Some((buf.get(..n).unwrap_or_default(), out))),
                Err(e) if matches!(e.kind(), io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(None)
    }
}
