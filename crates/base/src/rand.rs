// SPDX-License-Identifier: GPL-2.0-or-later

use crate::error::{Error, Result};

#[expect(unsafe_code, reason = "the standard library has no random numbers")]
/// Random bytes of the kernel, for keys and tokens. There is no fallback: A
/// caller without them has to stop what it does.
pub fn fill(buf: &mut [u8]) -> Result<()> {
    let mut rest = buf;
    while !rest.is_empty() {
        // SAFETY: rest is valid for writes of its length.
        let n = unsafe { libc::getrandom(rest.as_mut_ptr().cast(), rest.len(), 0) };
        let Ok(n) = usize::try_from(n) else {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(Error::from(e).context("getrandom"));
        };
        rest = rest.get_mut(n..).unwrap_or_default();
    }
    Ok(())
}

pub fn bytes<const N: usize>() -> Result<[u8; N]> {
    let mut b = [0; N];
    fill(&mut b)?;
    Ok(b)
}

#[cfg(test)]
mod tests {
    #[test]
    fn differs() {
        assert_ne!(super::bytes::<16>().unwrap(), super::bytes::<16>().unwrap());
    }
}
