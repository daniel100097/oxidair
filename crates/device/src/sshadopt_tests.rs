// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;
use crate::testutil::{TempDir, NEW_KEY};
use base::golden;
use crossbeam_channel::{bounded, Receiver};
use russh::client::{self, AuthResult};
use russh::keys::PublicKeyOrCertificate;
use russh::{ChannelMsg, Disconnect};
use std::io::{Read, Write};
use std::sync::Mutex;

#[derive(Default)]
struct TestGate(AtomicBool);

impl TestGate {
    fn open() -> Arc<TestGate> {
        Arc::new(TestGate(AtomicBool::new(true)))
    }
}
impl GuestGate for TestGate {
    fn admit(&self, _: &str) -> bool {
        self.0.load(Ordering::SeqCst)
    }
    fn claim(&self) -> bool {
        self.0.swap(false, Ordering::SeqCst)
    }
}

/// An endpoint that takes nobody, with the host keys of a router that ran
/// unifi-openwrt.
fn endpoint(dir: &TempDir) -> (SshAdopt, Receiver<AdoptRequest>) {
    let (requests, got) = bounded(8);
    for c in golden::cases("device/host_keys.jsonl") {
        let name = if c.name == "rsa" { "host_rsa.pem" } else { "host.pem" };
        std::fs::write(dir.join(name), c.input.as_str().unwrap()).unwrap();
    }
    let s = SshAdopt {
        listen: "127.0.0.1:0".into(),
        allow_from: Vec::new(),
        allow_func: None,
        host_key: dir.join("host.pem"),
        requests,
        guests: None,
        verify: None,
    };
    (s, got)
}

fn known(dir: &TempDir) -> (SshAdopt, Receiver<AdoptRequest>) {
    let (s, got) = endpoint(dir);
    (SshAdopt { allow_from: vec!["127.0.0.1".into()], ..s }, got)
}

/// An SSH client.
struct Client {
    rt: tokio::runtime::Runtime,
    ssh: client::Handle<AnyKey>,
    key: Arc<Mutex<String>>,
}

struct AnyKey(Arc<Mutex<String>>);
#[expect(clippy::unused_async_trait_impl, reason = "the trait is asynchronous")]
impl client::Handler for AnyKey {
    type Error = russh::Error;
    async fn check_server_key(&mut self, key: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        let PublicKeyOrCertificate::PublicKey { key, .. } = key else { return Ok(false) };
        *self.0.lock().unwrap() = key.fingerprint(HashAlg::Sha256).to_string();
        Ok(true)
    }
}

impl Client {
    fn with(addr: SocketAddr, user: &str, password: &str, preferred: Preferred) -> Option<Client> {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let mut config = client::Config::default();
        config.preferred = preferred;
        let config = Arc::new(config);
        let key = Arc::new(Mutex::new(String::new()));
        let dial = async {
            let mut ssh = client::connect(config, addr, AnyKey(key.clone())).await.ok()?;
            let login = ssh.authenticate_password(user, password).await.ok()?;
            matches!(login, AuthResult::Success).then_some(ssh)
        };
        let ssh = rt.block_on(async { tokio::time::timeout(Duration::from_secs(20), dial).await }).ok()??;
        Some(Client { rt, ssh, key })
    }
    fn dial(addr: SocketAddr) -> Option<Client> {
        Client::with(addr, "ubnt", "ubnt", Preferred::DEFAULT)
    }
    /// Runs a command and returns its exit status.
    fn run(&self, cmd: &str) -> Option<u32> {
        self.rt.block_on(async {
            let mut ch = self.ssh.channel_open_session().await.ok()?;
            ch.exec(true, cmd).await.ok()?;
            let mut status = None;
            while let Some(m) = ch.wait().await {
                if let ChannelMsg::ExitStatus { exit_status } = m {
                    status = Some(exit_status);
                }
            }
            status
        })
    }
}

fn got(r: &Receiver<AdoptRequest>) -> Option<AdoptRequest> {
    r.recv_timeout(Duration::from_millis(300)).ok()
}

const KEY_A: &str = "0123456789abcdef0123456789abcdef";
const KEY_B: &str = "fedcba9876543210fedcba9876543210";

fn set_adopt(host: &str, key: &str) -> String {
    format!("/usr/bin/syswrapper.sh set-adopt http://{host}:8080/inform {key}")
}

#[test]
fn set_adopt_parse() {
    let dir = TempDir::new();
    let (s, _got) = endpoint(&dir);
    let run = |cmd: &str| log::capture(|| s.command(cmd, "192.168.1.1", false, false));
    let (r, log) = run(&set_adopt("192.168.1.1", NEW_KEY));
    let want = AdoptRequest {
        url: "http://192.168.1.1:8080/inform".into(),
        key: NEW_KEY.into(),
        peer: "192.168.1.1".into(),
        verified: false,
    };
    assert_eq!(r, Some(want.clone()));
    assert!(!log.contains(NEW_KEY));
    assert_eq!(run(&set_adopt("192.168.1.1", &NEW_KEY.to_uppercase())).0, Some(want));
    let (r, log) = run("syswrapper.sh set-inform http://192.0.2.9:8080/inform");
    assert_eq!(r.map(|r| (r.url, r.key)), Some(("http://192.0.2.9:8080/inform".into(), String::new())));
    assert_eq!(log, "ssh-adopt: set-inform url=http://192.0.2.9:8080/inform\n");
    // Everything else is ignored, and no key gets into the log
    for cmd in
        ["", "set-adopt", "set-adopt http://x/ 0123", "rm -rf /", "a\0\u{1b}[2J", &format!("x {KEY_A}")]
    {
        let (r, log) = run(cmd);
        assert!(r.is_none() && log.starts_with("ssh-adopt: command ignored: \""), "{cmd:?}: {log}");
        assert!(!log.contains(KEY_A) && !log.contains('\u{1b}'), "{log}");
    }
}

#[test]
fn allowed_sources() {
    let dir = TempDir::new();
    let (s, _got) = endpoint(&dir);
    assert!(!s.allowed("192.168.0.14"), "empty allow list accepted a host");
    let current: AllowFn = Arc::new(|h| h == "192.168.0.14");
    let s = SshAdopt { allow_from: vec!["192.168.1.1".into()], allow_func: Some(current), ..s };
    for (host, want) in [("192.168.1.1", true), ("192.168.0.14", true), ("192.168.0.99", false)] {
        assert_eq!(s.allowed(host), want, "{host}");
    }
}

#[test]
fn device_login() {
    let dir = TempDir::new();
    let (s, r) = known(&dir);
    let verify: VerifyFn = Arc::new(|u, p| u == "site" && p == "secret");
    let server = SshAdopt { verify: Some(verify), ..s }.start().unwrap();
    for (user, pass, verified) in
        [("ubnt", "ubnt", false), ("site", "wrong", false), ("site", "secret", true)]
    {
        let c = Client::with(server.addr(), user, pass, Preferred::DEFAULT).unwrap();
        assert_eq!(c.run(&set_adopt("192.168.1.1", NEW_KEY)), Some(0));
        let r = r.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(
            (r.verified, r.key.as_str(), r.peer.as_str()),
            (verified, NEW_KEY, "127.0.0.1"),
            "{user}/{pass}"
        );
    }
}

// A LAN host connects while the AP announces itself and holds the connection
// open. The controller then adopts. The held connection must not be able to
// replace that adoption, and no new guest gets in.
#[test]
fn guest_held_connection_cannot_replace_adoption() {
    let dir = TempDir::new();
    let (s, r) = endpoint(&dir);
    let server = SshAdopt { guests: Some(TestGate::open()), ..s }.start().unwrap();
    let held = Client::dial(server.addr()).unwrap(); // the other host, waiting
    let controller = Client::dial(server.addr()).unwrap(); // the controller, also a guest here
    controller.run(&set_adopt("192.0.2.1", KEY_A));
    assert_eq!(got(&r).map(|r| r.key).as_deref(), Some(KEY_A), "the controller's set-adopt was not taken");
    assert_eq!(held.run(&set_adopt("203.0.113.9", KEY_B)), Some(0));
    assert_eq!(got(&r), None, "a held connection replaced the adoption");
    assert!(Client::dial(server.addr()).is_none(), "a new guest connected after the adoption");
}

// A set-adopt from the known controller closes the guests' window too.
#[test]
fn known_controller_closes_guest_window() {
    let dir = TempDir::new();
    let (s, r) = endpoint(&dir);
    let gate = TestGate::open();
    // Another instance with the same gate takes the place of the controller
    let (known, _) = endpoint(&dir);
    let known = SshAdopt { guests: Some(gate.clone()), ..known };
    let server = SshAdopt { guests: Some(gate.clone()), ..s }.start().unwrap();
    let held = Client::dial(server.addr()).unwrap();
    let taken = known.command(&set_adopt("192.0.2.1", KEY_A), "192.0.2.1", false, false);
    assert_eq!(taken.map(|r| r.key).as_deref(), Some(KEY_A));
    assert!(!gate.admit(""), "window open after the controller's set-adopt");
    held.run(&set_adopt("203.0.113.9", KEY_B));
    assert_eq!(got(&r), None, "a held connection replaced the adoption");
}

// A guest can adopt, and nothing else: set-inform would make it the inform
// host for good.
#[test]
fn guest_set_inform_refused() {
    let dir = TempDir::new();
    let (s, r) = endpoint(&dir);
    let gate = TestGate::open();
    let server = SshAdopt { guests: Some(gate.clone()), ..s }.start().unwrap();
    Client::dial(server.addr()).unwrap().run("syswrapper.sh set-inform http://203.0.113.9:8080/inform");
    assert_eq!(got(&r), None, "set-inform from a guest taken");
    assert!(gate.admit(""), "a refused set-inform closed the window");
}

#[test]
fn guest_connection_limit() {
    let dir = TempDir::new();
    let (s, _r) = endpoint(&dir);
    let server = SshAdopt { guests: Some(TestGate::open()), ..s }.start().unwrap();
    let mut held: Vec<Client> = (0..MAX_GUESTS).map(|_| Client::dial(server.addr()).unwrap()).collect();
    assert!(Client::dial(server.addr()).is_none(), "more than {MAX_GUESTS} guest connections at once");
    // One that ends makes room for another
    held.pop();
    let start = std::time::Instant::now();
    while Client::dial(server.addr()).is_none() {
        assert!(start.elapsed() < Duration::from_secs(10), "the slot of an ended connection is not free");
        std::thread::sleep(Duration::from_millis(50));
    }
}

// Without a gate nothing changes: A host that is not allowed is refused.
#[test]
fn no_guests_without_gate() {
    let dir = TempDir::new();
    let (s, _r) = endpoint(&dir);
    let server = s.start().unwrap();
    assert!(Client::dial(server.addr()).is_none(), "connected without being allowed");
}

#[test]
fn refusal_log() {
    let mut r = RefusalLog::default();
    let start = Time::unix(1_800_000_000);
    let ((), log) = log::capture(|| {
        r.record(start, "192.0.2.1", "not the console");
        for _ in 0..200 {
            r.record(start + clock::SECOND * 59, "192.0.2.2", "too many at once");
        }
        assert_eq!(r.skipped, 200);
        r.record(start + clock::MINUTE, "192.0.2.1", "not the console");
    });
    assert!(r.skipped == 0 && r.next == start + clock::MINUTE * 2, "next interval: {r:?}");
    assert_eq!(
        log,
        "ssh-adopt: refused connection from 192.0.2.1 (not the console, 0 earlier refusals omitted)\n\
         ssh-adopt: refused connection from 192.0.2.1 (not the console, 200 earlier refusals omitted)\n"
    );
}

/// A router that ran unifi-openwrt keeps its host keys: The files are read and
/// have the same fingerprint, also as a client sees it.
#[test]
fn golden_host_keys() {
    let dir = TempDir::new();
    let (s, _r) = known(&dir);
    let server = s.start().unwrap();
    for c in golden::cases("device/host_keys.jsonl") {
        let path = dir.join("one.pem");
        std::fs::write(&path, c.input.as_str().unwrap()).unwrap();
        let key = key_in(&path);
        let want = c.output.as_str().unwrap();
        assert_eq!(key.fingerprint(HashAlg::Sha256).to_string(), want, "{}", c.name);
        let algorithm = if c.name == "rsa" { Algorithm::Rsa { hash: None } } else { Algorithm::Ed25519 };
        let only = Preferred { key: Cow::Owned(vec![algorithm]), ..Preferred::DEFAULT };
        let client = Client::with(server.addr(), "ubnt", "ubnt", only).unwrap();
        assert_eq!(*client.key.lock().unwrap(), want, "{}", c.name);
    }
}

#[test]
fn new_host_keys_stay() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new();
    let path = dir.join("ssh_host_ed25519.pem");
    assert_eq!(rsa_path(&path), dir.join("ssh_host_ed25519_rsa.pem"));
    let key = load_or_create_host_key(&path).unwrap();
    assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(load_or_create_host_key(&path).unwrap().public_key(), key.public_key());
    // What is no cut off key stays, and the endpoint runs with another key
    let ecdsa = "-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----\n";
    for other in ["x", "my notes", ecdsa] {
        std::fs::write(&path, other).unwrap();
        let (k, log) = log::capture(|| load_or_create_host_key(&path));
        assert!(
            k.unwrap().public_key() != key.public_key() && log.contains("for this run"),
            "{other}: {log}"
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), other);
    }
    // Neither does a flash that takes no file
    let (k, log) = log::capture(|| load_or_create_host_key(&dir.join("no/such")));
    assert!(k.is_ok() && log.contains("no such file or directory: a new host key for this run"), "{log}");
}

fn key_in(path: &Path) -> PrivateKey {
    match load_host_key(path) {
        KeyFile::Key(k) => *k,
        KeyFile::None => panic!("no key in {}", path.display()),
        KeyFile::Other(e) => panic!("{e}"),
    }
}

/// A power cut while unifi-openwrt wrote the first keys of a router.
#[test]
fn cut_off_host_keys() {
    let dir = TempDir::new();
    let path = dir.join("host.pem");
    for c in golden::cases("device/host_keys.jsonl") {
        let whole = c.input.as_str().unwrap();
        // Without a part of its last line the key can still be read
        let cuts = (0..whole.find("-----END").unwrap()).step_by(37).map(|n| whole.as_bytes()[..n].to_vec());
        for cut in cuts.chain([b"\n".to_vec(), vec![0; 4096], [&whole.as_bytes()[..64], &[0; 100]].concat()])
        {
            std::fs::write(&path, &cut).unwrap();
            let (key, log) = log::capture(|| load_or_create_host_key(&path).unwrap());
            assert!(log.contains("cut off") && !log.contains("for this run"), "{} bytes: {log}", cut.len());
            assert_eq!(key_in(&path).public_key(), key.public_key());
        }
        // One that can be read is never replaced, also without the last line break
        for good in [whole, whole.trim_end()] {
            std::fs::write(&path, good).unwrap();
            let (key, log) = log::capture(|| load_or_create_host_key(&path).unwrap());
            assert_eq!(key.fingerprint(HashAlg::Sha256).to_string(), c.output.as_str().unwrap());
            assert!(log.is_empty() && std::fs::read_to_string(&path).unwrap() == good, "{log}");
        }
    }
    let left: Vec<_> = std::fs::read_dir(&*dir).unwrap().flatten().map(|e| e.file_name()).collect();
    assert_eq!(left, ["host.pem"]);
}

/// The first start of a router. With OXIDAIR_KEYS=DIR the keys stay there, for a
/// look with other programs.
#[test]
fn a_new_rsa_key() {
    let dir = TempDir::new();
    let path =
        std::env::var("OXIDAIR_KEYS").map_or_else(|_| dir.to_path_buf(), PathBuf::from).join("host.pem");
    let ed25519 = load_or_create_host_key(&path).unwrap();
    let rsa = load_or_create_rsa_host_key(&rsa_path(&path)).unwrap();
    for (key, path) in [(&ed25519, path.clone()), (&rsa, rsa_path(&path))] {
        assert_eq!(key_in(&path).public_key(), key.public_key());
        println!("{} {}", path.display(), key.fingerprint(HashAlg::Sha256));
    }
    let KeypairData::Rsa(pair) = rsa.key_data() else { panic!("no RSA key") };
    assert_eq!(pair.key_size(), 2048);
}

/// Every algorithm that the server offers, one at a time with the oldest of the
/// others, as the controller's library has them.
#[test]
fn algorithms_of_old_clients() {
    let dir = TempDir::new();
    let (s, r) = known(&dir);
    let server = s.start().unwrap();
    let old = || Preferred {
        kex: Cow::Borrowed(&[kex::DH_G14_SHA1]),
        key: Cow::Borrowed(&[Algorithm::Rsa { hash: None }]),
        cipher: Cow::Borrowed(&[cipher::AES_128_CTR]),
        mac: Cow::Borrowed(&[mac::HMAC_SHA1]),
        ..Preferred::DEFAULT
    };
    let offered = config(Vec::new()).preferred;
    let mut all = vec![old()];
    let kex =
        offered.kex.iter().filter(|k| !k.as_ref().starts_with("ext-") && !k.as_ref().starts_with("kex-"));
    all.extend(kex.map(|k| Preferred { kex: Cow::Owned(vec![*k]), ..old() }));
    all.extend(offered.key.iter().map(|k| Preferred { key: Cow::Owned(vec![k.clone()]), ..old() }));
    all.extend(offered.cipher.iter().map(|c| Preferred { cipher: Cow::Owned(vec![*c]), ..old() }));
    all.extend(offered.mac.iter().map(|m| Preferred { mac: Cow::Owned(vec![*m]), ..old() }));
    assert_eq!(all.len(), 1 + 8 + 4 + 6 + 5);
    std::thread::scope(|scope| {
        for p in all {
            let addr = server.addr();
            scope.spawn(move || {
                let text = format!("{p:?}");
                let c =
                    Client::with(addr, "ubnt", "ubnt", p).unwrap_or_else(|| panic!("no login with {text}"));
                assert_eq!(c.run("info"), Some(0), "{text}");
            });
        }
    });
    assert!(r.try_recv().is_err());
}

/// What a client can ask for besides a command.
#[test]
fn sessions() {
    let dir = TempDir::new();
    let (s, r) = known(&dir);
    let server = s.start().unwrap();
    let c = Client::dial(server.addr()).unwrap();
    c.rt.block_on(async {
        let mut ch = c.ssh.channel_open_session().await.unwrap();
        ch.request_pty(true, "xterm", 80, 24, 0, 0, &[]).await.unwrap();
        assert!(matches!(ch.wait().await, Some(ChannelMsg::Success)));
        ch.set_env(true, "LANG", "C").await.unwrap();
        assert!(matches!(ch.wait().await, Some(ChannelMsg::Success)));
        ch.request_subsystem(true, "sftp").await.unwrap();
        assert!(matches!(ch.wait().await, Some(ChannelMsg::Failure)));
        ch.request_shell(true).await.unwrap();
        assert!(matches!(ch.wait().await, Some(ChannelMsg::Success)));
        let text =
            format!("info\n\n  \n{}\nset-inform http://192.0.2.2:8080/inform", set_adopt("192.0.2.1", KEY_A));
        for part in text.as_bytes().chunks(7) {
            ch.data(part).await.unwrap();
        }
        ch.eof().await.unwrap();
        let mut status = None;
        while let Some(m) = ch.wait().await {
            if let ChannelMsg::ExitStatus { exit_status } = m {
                status = Some(exit_status);
            }
        }
        assert_eq!(status, Some(0));
        // No tunnel, and no more sessions than a client can need
        assert!(c.ssh.channel_open_direct_tcpip("192.0.2.1", 80, "127.0.0.1", 1).await.is_err());
        let mut open = Vec::new();
        for _ in 0..MAX_CHANNELS {
            open.push(c.ssh.channel_open_session().await.unwrap());
        }
        assert!(c.ssh.channel_open_session().await.is_err());
        // A shell that loses its connection
        let last = open.pop().unwrap();
        last.request_shell(false).await.unwrap();
        last.data(set_adopt("192.0.2.3", KEY_B).as_bytes()).await.unwrap();
        last.eof().await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        ignore(c.ssh.disconnect(Disconnect::ByApplication, "", "").await);
    });
    let urls: Vec<String> = std::iter::from_fn(|| got(&r)).map(|r| r.url).collect();
    let want =
        ["http://192.0.2.1:8080/inform", "http://192.0.2.2:8080/inform", "http://192.0.2.3:8080/inform"];
    assert_eq!(urls, want);
}

/// Requests of unusual sizes get an answer or end their own connection, and
/// nothing fails on the thread of the endpoint.
#[test]
fn unusual_requests() {
    static FAILED: AtomicUsize = AtomicUsize::new(0);
    let before = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if std::thread::current().name() == Some("ssh-adopt") {
            FAILED.fetch_add(1, Ordering::SeqCst);
        }
        before(info);
    }));
    let dir = TempDir::new();
    let (s, _r) = known(&dir);
    let server = s.start().unwrap();
    let long = "x".repeat(20_000);
    std::thread::scope(|scope| {
        for n in [0_usize, 1, 129, 130, 131, 200, 1000] {
            let (addr, long) = (server.addr(), long.as_str());
            scope.spawn(move || {
                let c = Client::dial(addr).unwrap();
                let modes = vec![(russh::Pty::VINTR, 1_u32); n];
                c.rt.block_on(async {
                    let mut ch = c.ssh.channel_open_session().await.unwrap();
                    ch.request_pty(true, long, u32::MAX, 0, 0, u32::MAX, &modes).await.unwrap();
                    ignore(tokio::time::timeout(Duration::from_secs(5), ch.wait()).await);
                });
            });
        }
    });
    let c = Client::dial(server.addr()).unwrap();
    assert_eq!(c.run(&long), Some(0));
    assert_eq!(FAILED.load(Ordering::SeqCst), 0);
}

/// Nothing that comes before the encryption ends the endpoint: the first
/// bytes of a client cut and changed in many places.
#[test]
fn damaged_handshakes() {
    let dir = TempDir::new();
    let (s, _r) = known(&dir);
    let server = s.start().unwrap();
    let hello = b"SSH-2.0-JSCH-0.1.54\r\n".to_vec();
    let mut raws: Vec<Vec<u8>> =
        vec![Vec::new(), b"\n".to_vec(), b"GET / HTTP/1.1\r\n\r\n".to_vec(), vec![b'x'; 70_000]];
    // Packets of every small size, with all kinds of message numbers
    for size in 0..40_u8 {
        for kind in [1, 2, 20, 21, 30, 50, 90, 255] {
            let mut p = hello.clone();
            p.extend([0, 0, 0, size, 4, kind]);
            p.extend(std::iter::repeat_n(size, 60));
            raws.push(p);
        }
    }
    raws.push([hello.as_slice(), &[0xff; 64]].concat());
    raws.extend((0..hello.len()).map(|i| hello[..i].to_vec()));
    std::thread::scope(|scope| {
        for part in raws.chunks(raws.len().div_ceil(16)) {
            let addr = server.addr();
            scope.spawn(move || {
                for raw in part {
                    let mut c = std::net::TcpStream::connect(addr).unwrap();
                    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                    ignore(c.write_all(raw));
                    ignore(c.shutdown(std::net::Shutdown::Write));
                    ignore(c.read_to_end(&mut Vec::new()));
                }
            });
        }
    });
    assert_eq!(Client::dial(server.addr()).unwrap().run("info"), Some(0));
}

/// A client cannot hold a connection longer than it may.
#[test]
fn deadline() {
    use tokio::io::AsyncReadExt;
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let _client = TcpStream::connect(ln.local_addr().unwrap()).await.unwrap();
        let (sock, _) = ln.accept().await.unwrap();
        let mut d = Deadline { sock, end: Box::pin(tokio::time::sleep(Duration::from_millis(50))) };
        let e = d.read(&mut [0; 9]).await.unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::TimedOut);
        assert!(d.read(&mut [0; 9]).await.is_err());
    });
}

#[test]
fn listens_and_ends() {
    let dir = TempDir::new();
    let (s, _r) = known(&dir);
    let server = s.start().unwrap();
    let addr = server.addr();
    let (s, _r) = known(&dir);
    let e = SshAdopt { listen: addr.to_string(), ..s }.start().err().unwrap();
    assert_eq!(e.to_string(), format!("listen tcp {addr}: bind: address already in use"));
    let held = Client::dial(addr).unwrap();
    let start = std::time::Instant::now();
    drop(server);
    assert!(start.elapsed() < Duration::from_secs(2));
    assert!(std::net::TcpStream::connect(addr).is_err());
    drop(held);
    // Only a port: both kinds of addresses, and an IPv4 peer has its own form
    let (s, _r) = known(&dir);
    let server = SshAdopt { listen: ":0".into(), ..s }.start().unwrap();
    let addr = SocketAddr::from(([127, 0, 0, 1], server.addr().port()));
    assert_eq!(Client::dial(addr).unwrap().run("info"), Some(0));
    assert_eq!(plain("[::ffff:192.0.2.1]:22".parse().unwrap()).to_string(), "192.0.2.1:22");
    assert_eq!(plain("[fe80::1%1]:22".parse().unwrap()).to_string(), "[fe80::1%1]:22");
    assert_eq!(peer_host("[::ffff:192.0.2.1]:22".parse().unwrap()), "192.0.2.1");
    assert_eq!(peer_host("[fe80::1%1]:22".parse().unwrap()), "fe80::1%lo");
    assert_eq!(peer_host("[2001:db8::1]:22".parse().unwrap()), "2001:db8::1");
}
