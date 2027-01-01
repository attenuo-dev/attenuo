//! The proxy variables of the environment (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`,
//! `NO_PROXY` and their lower-case forms): a request to a loopback host never goes through a
//! proxy, whatever they say, and a request to any other host goes where they say.
//!
//! The server and the proxy here are plain sockets that note the first line each connection
//! sends and answer `{}`, so what counts is who was asked, not whether the command succeeds.

mod common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::Stdio;
use std::sync::{Arc, Mutex};

use common::attenuo;

const PROXY_VARIABLES: [&str; 8] = [
    "HTTP_PROXY",
    "http_proxy",
    "HTTPS_PROXY",
    "https_proxy",
    "ALL_PROXY",
    "all_proxy",
    "NO_PROXY",
    "no_proxy",
];

/// A host that no resolver knows (RFC 6761): only a proxy can be asked for it.
const REMOTE: &str = "http://attenuo.invalid";

/// An approval token that decodes; its signature is never reached.
const APPROVAL: &str = "eyJhbGciOiJFZERTQSJ9.e30.AA";

/// A socket on 127.0.0.1 and the first line of each connection it took.
struct Asked {
    address: SocketAddr,
    lines: Arc<Mutex<Vec<String>>>,
}

impl Asked {
    fn listen() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let lines = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&lines);
        // Ends with the test process.
        std::thread::spawn(move || {
            for sock in listener.incoming() {
                answer(sock.unwrap(), &seen);
            }
        });
        Self { address, lines }
    }

    fn url(&self) -> String {
        format!("http://{}", self.address)
    }

    /// The lines noted since the last call.
    fn take(&self) -> Vec<String> {
        std::mem::take(&mut *self.lines.lock().unwrap())
    }
}

/// Note what `sock` sends first, up to a line's end, and answer it.
fn answer(mut sock: TcpStream, seen: &Mutex<Vec<String>>) {
    let mut buf = [0u8; 8192];
    let n = sock.read(&mut buf).unwrap_or(0);
    let first = String::from_utf8_lossy(&buf[..n]);
    let first = first.lines().next().unwrap_or_default().to_owned();
    seen.lock().unwrap().push(first);
    let _ = sock.write_all(
        b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}",
    );
}

/// Run `attenuo` with `args`, only the proxy variables in `env`, and one MCP request on stdin
/// for `connect` to relay.
fn run(args: &[&str], env: &[(&str, &str)]) {
    let mut cmd = attenuo();
    for var in PROXY_VARIABLES {
        cmd.env_remove(var);
    }
    let mut child = cmd
        .env("ATTENUO_ADMIN_TOKEN", "adm")
        .env("ATTENUO_TOKEN", "J.W.T")
        .envs(env.iter().copied())
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let request = b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n";
    // A command that does not read its stdin may be gone already.
    let _ = child.stdin.take().unwrap().write_all(request);
    child.wait().unwrap();
}

/// Every command that sends something, for each variable that can name a proxy: a server on a
/// loopback host is asked directly.
#[test]
fn a_loopback_server_is_never_reached_through_a_proxy() {
    let (server, proxy) = (Asked::listen(), Asked::listen());
    let (at, via) = (server.url(), proxy.url());
    let by_name = at.replace("127.0.0.1", "localhost");
    let tls = at.replace("http://", "https://");
    let init = tempfile::tempdir().unwrap();
    let dir = init.path().to_str().unwrap();
    let upstream = format!("files={at}/mcp");
    let show = ["lease", "show", "L"];
    let verify = ["approval", "verify", APPROVAL, "--jwks"];
    let commands: [&[&str]; 9] = [
        &[&["--server", at.as_str()], show.as_slice()].concat(),
        &[&["--server", by_name.as_str()], show.as_slice()].concat(),
        &[&["--server", tls.as_str()], show.as_slice()].concat(),
        // The admin listener and the keys have clients of their own.
        &[
            &["--server", REMOTE, "--admin-server", at.as_str()],
            show.as_slice(),
        ]
        .concat(),
        &[verify.as_slice(), &[at.as_str()]].concat(),
        &[
            &["--server", REMOTE],
            verify.as_slice(),
            &[by_name.as_str()],
        ]
        .concat(),
        &[
            &["--server", "not a url"],
            verify.as_slice(),
            &[at.as_str()],
        ]
        .concat(),
        &["--server", &at, "connect", "--upstream", "files"],
        &["init", "--upstream", &upstream, "--dir", dir],
    ];
    for command in commands {
        for var in &PROXY_VARIABLES[..6] {
            run(command, &[(var, &via)]);
            assert_eq!(proxy.take(), [""; 0], "{var} {command:?}");
            assert_ne!(server.take(), [""; 0], "{var} {command:?}");
        }
    }
}

/// The control of the test above: the variables do reach the command.
#[test]
fn another_host_is_reached_as_the_variables_say() {
    let (server, proxy) = (Asked::listen(), Asked::listen());
    let via = proxy.url();
    let remote_tls = REMOTE.replace("http://", "https://");
    for (server_url, var, line) in [
        (REMOTE, "HTTP_PROXY", "GET http://attenuo.invalid/"),
        (REMOTE, "http_proxy", "GET http://attenuo.invalid/"),
        (REMOTE, "ALL_PROXY", "GET http://attenuo.invalid/"),
        (REMOTE, "all_proxy", "GET http://attenuo.invalid/"),
        (&remote_tls, "HTTPS_PROXY", "CONNECT attenuo.invalid:443 "),
        (&remote_tls, "https_proxy", "CONNECT attenuo.invalid:443 "),
        (&remote_tls, "ALL_PROXY", "CONNECT attenuo.invalid:443 "),
    ] {
        let show = ["--server", server_url, "lease", "show", "L"];
        run(&show, &[(var, &via)]);
        let asked = proxy.take();
        assert_eq!(asked.len(), 1, "{var}: {asked:?}");
        assert!(asked[0].starts_with(line), "{var}: {asked:?}");
        for no in ["NO_PROXY", "no_proxy"] {
            run(&show, &[(var, &via), (no, "attenuo.invalid")]);
            assert_eq!(proxy.take(), [""; 0], "{var} {no}");
        }
    }
    // A loopback `--server` does not change that for the admin listener or the keys.
    let at = server.url();
    let admin = ["--server", &at, "--admin-server", REMOTE];
    let keys = ["--server", &at, "approval", "verify", APPROVAL, "--jwks"];
    for command in [
        [admin.as_slice(), &["lease", "show", "L"]].concat(),
        [keys.as_slice(), &[REMOTE]].concat(),
    ] {
        run(&command, &[("HTTP_PROXY", &via)]);
        assert_eq!(proxy.take().len(), 1, "{command:?}");
    }
}
