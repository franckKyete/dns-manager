//! What a browser does, and the apps behind the Routes.

use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, channel};
use std::thread;
use std::time::Duration;

use crate::lan::{HOST, Machine};

/// The certificate of the local authority of Caddy. Only the clients here are told of it: no trust
/// store learns it.
const ROOT_CERTIFICATE: &str = "/var/lib/caddy/pki/authorities/local/root.crt";
const REQUEST_LIMIT: Duration = Duration::from_secs(10);

/// An answer to a request.
#[derive(Debug, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub body: String,
}

/// Loads `url` as a machine of the LAN would: the name is resolved by dnsmasq, and a certificate
/// has to be one of the local authority. An `Err` is a request without an answer.
pub fn fetch(from: Machine, url: &str) -> Result<Response, String> {
    fetch_with(from, url, &[])
}

pub fn fetch_with(from: Machine, url: &str, extra: &[&str]) -> Result<Response, String> {
    let mut command = match from {
        Machine::Host => Command::new("curl"),
        Machine::Device | Machine::DistantDevice => {
            // `ip netns exec` gives it the resolver of the device, see `resolve_names`.
            let mut command = Command::new("ip");
            command.args(["netns", "exec", "device", "curl"]);
            command
        }
    };
    let limit = REQUEST_LIMIT.as_secs().to_string();
    let output = command
        // No `.curlrc` and no proxy of whoever runs the suite.
        .args(["-q", "--silent", "--show-error", "--noproxy", "*"])
        .args(["--max-time", &limit, "--cacert", ROOT_CERTIFICATE])
        .args(["--write-out", "\n%{http_code}"])
        .args(extra)
        .arg(url)
        .env_clear()
        .env("PATH", "/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    if !output.status.success() {
        let error = String::from_utf8_lossy(&output.stderr);
        return Err(format!("{url} for {from:?}: {}", error.trim_end()));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let (body, status) = text.rsplit_once('\n').unwrap();
    Ok(Response {
        status: status.parse().unwrap(),
        body: body.to_owned(),
    })
}

/// An app behind a Route. It names itself and the `Host` it was asked for, and it echoes what
/// arrives on a WebSocket.
pub struct App {
    address: SocketAddr,
    stopped: Arc<AtomicBool>,
}

impl App {
    pub fn start(port: u16, name: &'static str) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).unwrap();
        let address = listener.local_addr().unwrap();
        let stopped = Arc::new(AtomicBool::new(false));
        let stop = Arc::clone(&stopped);
        thread::spawn(move || {
            for stream in listener.incoming() {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                let stream = stream.unwrap();
                // A client that goes away is not the app's problem.
                thread::spawn(move || serve(stream, name));
            }
        });
        Self { address, stopped }
    }
}

impl Drop for App {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::Relaxed);
        // Wakes the thread that waits for a connection.
        let _ = TcpStream::connect(self.address);
    }
}

fn serve(stream: TcpStream, name: &str) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut writer = stream;
    let mut host = String::new();
    let mut upgrade = false;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
            return Err(ErrorKind::UnexpectedEof.into());
        }
        let line = line.trim_end();
        if line.is_empty() {
            break;
        }
        if let Some((header, value)) = line.split_once(':') {
            if header.eq_ignore_ascii_case("host") {
                value.trim().clone_into(&mut host);
            }
            upgrade |= header.eq_ignore_ascii_case("upgrade");
        }
    }
    if upgrade {
        writer.write_all(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
        )?;
        // The frames do not matter: what goes in has to come out.
        let mut line = String::new();
        while reader.read_line(&mut line)? > 0 {
            writer.write_all(line.as_bytes())?;
            line.clear();
        }
    } else {
        let body = format!("{name} saw {host}");
        write!(
            writer,
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )?;
    }
    // Lets the client read everything before the connection goes.
    writer.shutdown(Shutdown::Write)?;
    let _ = reader.read_to_end(&mut Vec::new());
    Ok(())
}

/// An open WebSocket over TLS, from this host.
pub struct WebSocket {
    client: Child,
    input: ChildStdin,
    lines: Receiver<String>,
}

impl WebSocket {
    pub fn open(hostname: &str) -> Self {
        let mut client = Command::new("openssl")
            .args(["s_client", "-quiet", "-verify_return_error"])
            .args(["-CAfile", ROOT_CERTIFICATE])
            .args(["-servername", hostname, "-verify_hostname", hostname])
            .args(["-connect", &format!("{HOST}:443")])
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let input = client.stdin.take().unwrap();
        let output = BufReader::new(client.stdout.take().unwrap());
        let (sender, lines) = channel();
        thread::spawn(move || {
            for line in output.lines().map_while(Result::ok) {
                if sender.send(line).is_err() {
                    break;
                }
            }
        });
        let mut socket = Self {
            client,
            input,
            lines,
        };
        write!(
            socket.input,
            "GET / HTTP/1.1\r\nHost: {hostname}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
             Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
        )
        .unwrap();
        let status = socket.line();
        assert!(status.contains(" 101 "), "[WebSocket: {hostname}] {status}");
        while !socket.line().is_empty() {}
        socket
    }

    /// Sends one line, and requires the same line back.
    pub fn assert_echoes(&mut self, text: &str) {
        writeln!(self.input, "{text}").unwrap();
        assert_eq!(self.line(), text, "[WebSocket] no echo");
    }

    fn line(&mut self) -> String {
        let line = self.lines.recv_timeout(REQUEST_LIMIT);
        line.expect("[WebSocket] the connection is closed, or nothing came")
    }
}

impl Drop for WebSocket {
    fn drop(&mut self) {
        let _ = self.client.kill();
        let _ = self.client.wait();
    }
}
