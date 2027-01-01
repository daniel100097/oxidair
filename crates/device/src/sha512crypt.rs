// SPDX-License-Identifier: GPL-2.0-or-later

use sha2::{Digest, Sha512};
use subtle::ConstantTimeEq;

/// Reports whether password matches hash, a SHA-512 crypt string
/// ("$6$salt$hash" or "$6$rounds=N$salt$hash"), the form in which the
/// controller sends the site's device password. Any other form is refused.
pub fn check_sha512_crypt(password: &str, hash: &str) -> bool {
    let Some(mut rest) = hash.strip_prefix("$6$") else { return false };
    let mut rounds = 5000;
    if let Some((n, after)) = rest.strip_prefix("rounds=").and_then(|r| r.split_once('$')) {
        // a hash from the controller's config must not buy unlimited work
        rounds = match n.parse::<u32>() {
            Ok(n @ 1000..=1_000_000) => n,
            _ => return false,
        };
        rest = after;
    }
    let Some((salt, want)) = rest.split_once('$') else { return false };
    if salt.is_empty() || salt.len() > 16 || want.len() != 86 || password.len() > 256 {
        return false;
    }
    sha512_crypt(password.as_bytes(), salt.as_bytes(), rounds).as_bytes().ct_eq(want.as_bytes()).into()
}

fn sum(parts: &[&[u8]]) -> [u8; 64] {
    let mut h = Sha512::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// The hash part of Ulrich Drepper's SHA-512 crypt
/// ("Unix crypt using SHA-256 and SHA-512", public domain).
fn sha512_crypt(key: &[u8], salt: &[u8], rounds: u32) -> String {
    let alt = sum(&[key, salt, key]);
    let mut a = Sha512::new();
    a.update(key);
    a.update(salt);
    a.update(repeat_to(&alt, key.len()));
    let mut n = key.len();
    while n > 0 {
        a.update(if n & 1 != 0 { &alt } else { key });
        n >>= 1;
    }
    let mut result: [u8; 64] = a.finalize().into();

    let p = repeat_to(&sum(&vec![key; key.len()]), key.len());
    let [first, ..] = result;
    let s = repeat_to(&sum(&vec![salt; 16 + first as usize]), salt.len());

    for i in 0..rounds {
        let odd = i % 2 != 0;
        let mut c = Sha512::new();
        c.update(if odd { p.as_slice() } else { &result });
        if i % 3 != 0 {
            c.update(&s);
        }
        if i % 7 != 0 {
            c.update(&p);
        }
        c.update(if odd { &result } else { p.as_slice() });
        result = c.finalize().into();
    }

    const ALPHABET: &[u8; 64] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let at = |i: usize| u32::from(result.get(i).copied().unwrap_or(0));
    let mut out = String::with_capacity(86);
    let mut emit = |mut w: u32, n: usize| {
        for _ in 0..n {
            out.extend(ALPHABET.get((w & 0x3f) as usize).map(|c| *c as char));
            w >>= 6;
        }
    };
    // Each group starts one step of 22 after the last, in a ring of 63
    for i in 0..21_usize {
        let x = i.wrapping_mul(22) % 63;
        emit(at(x) << 16 | at((x.wrapping_add(21)) % 63) << 8 | at((x.wrapping_add(42)) % 63), 4);
    }
    emit(at(63), 2);
    out
}

/// The first n bytes of d repeated.
fn repeat_to(d: &[u8], n: usize) -> Vec<u8> {
    d.iter().copied().cycle().take(n).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    // The vectors are those of the specification (Drepper, "Unix crypt using
    // SHA-256 and SHA-512"); the first two were checked against openssl passwd -6.
    #[test]
    fn specification() {
        for (pass, hash) in [
            ("Hello world!", "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1"),
            ("Hello world!", "$6$rounds=10000$saltstringsaltst$OW1/O6BYHV6BcXZu8QVeXbDWra3Oeqh0sbHbbMCVNSnCM/UrjmM0Dp8vOuZeHBy/YTBmSK6H9qs/y3RnOaw5v."),
            ("This is just a test", "$6$rounds=5000$toolongsaltstrin$lQ8jolhgVRVhY4b5pZKaysCLi0QBxGoNeKQzQ3glMhwllF7oGDZxUhx1yxdYcz/e1JSbq3y6JMxxl8audkUEm0"),
            ("a very much longer text to encrypt.  This one even stretches over morethan one line.", "$6$rounds=1400$anotherlongsalts$POfYwTEok97VWcjxIiSOjiykti.o/pQs.wPvMxQ6Fm7I6IoYN3CmLs66x9t0oSwbtEW7o7UmJEiDwGqd8p4ur1"),
        ] {
            assert!(check_sha512_crypt(pass, hash), "{pass:?} does not match {hash}");
            assert!(!check_sha512_crypt(&format!("{pass}x"), hash) && !check_sha512_crypt("", hash), "{hash}");
        }
        let zeros = "\0".repeat(86);
        for bad in [
            "",
            "x",
            "$1$salt$hash",
            "$6$$",
            "$6$salt$short",
            "$6$rounds=99",
            "$6$rounds=x$salt$",
            &format!("$6$rounds=99999999$salt${zeros}"),
            &format!("$6$rounds=1$salt${zeros}"),
            &format!("$6$rounds=-1000$salt${zeros}"),
            &format!("$6$${zeros}"),
            &format!("$6$saltsaltsaltsalts${zeros}"),
        ] {
            assert!(!check_sha512_crypt("x", bad), "{bad:?} was accepted");
        }
        assert!(!check_sha512_crypt(&"x".repeat(257), &format!("$6$salt${zeros}")));
    }
}
