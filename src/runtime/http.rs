//! Minimal HTTP/1.1 request parsing and response writing for the rendezvous endpoint.
//!
//! The relay only serves a handful of shapes (`/healthz`, `/readyz`, the WebSocket
//! rendezvous upgrade and the internal peer locate endpoint), so a focused parser keeps
//! exact control over status codes and headers instead of pulling in a full server stack.

use std::io;

use base64::{Engine as _, engine::general_purpose};
use sha1::{Digest, Sha1};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;

pub const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
pub const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_HEADER_LINES: usize = 64;

#[derive(Debug)]
pub enum HttpError {
    BadRequest,
    HeadersTooLarge,
    Disconnected,
    Io(io::Error),
}

impl From<io::Error> for HttpError {
    fn from(error: io::Error) -> Self {
        HttpError::Io(error)
    }
}

#[derive(Debug)]
pub struct ParsedRequest {
    pub method: String,
    /// Path without query string.
    pub path: String,
    pub query: Option<String>,
    /// Header names lowercased for lookup.
    pub headers: Vec<(String, String)>,
    /// Bytes read past the header terminator; handed to the WebSocket stream so no
    /// pipelined frame bytes are lost.
    pub trailing: Vec<u8>,
}

impl ParsedRequest {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }
}

/// Reads one HTTP request, returning the parsed request plus any bytes read past the
/// header terminator.
pub async fn read_request(stream: &mut TcpStream) -> Result<ParsedRequest, HttpError> {
    let mut buffer = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let header_end;
    loop {
        if let Some(position) = find_header_end(&buffer) {
            if position > MAX_HEADER_BYTES {
                return Err(HttpError::HeadersTooLarge);
            }
            header_end = position;
            break;
        }
        if buffer.len() >= MAX_HEADER_BYTES {
            return Err(HttpError::HeadersTooLarge);
        }
        // Never read past the header budget: the previous implementation could accept
        // MAX_HEADER_BYTES + one 4 KiB read before noticing the terminator was too far.
        let want = (MAX_HEADER_BYTES - buffer.len()).min(chunk.len());
        let read = stream.read(&mut chunk[..want]).await?;
        if read == 0 {
            return Err(HttpError::Disconnected);
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
    let head = &buffer[..header_end];
    let trailing = buffer[header_end..].to_vec();
    let text = std::str::from_utf8(head).map_err(|_| HttpError::BadRequest)?;
    let mut lines = text.split("\r\n");
    let request_line = lines
        .next()
        .filter(|line| !line.is_empty())
        .ok_or(HttpError::BadRequest)?;
    let mut parts = request_line.split(' ');
    let method = parts.next().ok_or(HttpError::BadRequest)?;
    let target = parts.next().ok_or(HttpError::BadRequest)?;
    let version = parts.next().ok_or(HttpError::BadRequest)?;
    if parts.next().is_some() || !version.starts_with("HTTP/1.") {
        return Err(HttpError::BadRequest);
    }
    if method.is_empty()
        || !method
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
    {
        return Err(HttpError::BadRequest);
    }
    let (path, query) = match target.split_once('?') {
        Some((path, query)) => (path.to_string(), Some(query.to_string())),
        None => (target.to_string(), None),
    };
    let mut headers = Vec::new();
    let mut line_count = 0;
    for line in lines {
        if line.is_empty() {
            break;
        }
        line_count += 1;
        if line_count > MAX_HEADER_LINES {
            return Err(HttpError::HeadersTooLarge);
        }
        let (name, value) = line.split_once(':').ok_or(HttpError::BadRequest)?;
        headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
    }
    Ok(ParsedRequest {
        method: method.to_string(),
        path,
        query,
        headers,
        trailing,
    })
}

fn find_header_end(buffer: &[u8]) -> Option<usize> {
    buffer
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|position| position + 4)
}

/// A stream that first replays bytes read past the HTTP headers, then the TCP socket.
/// This lets the WebSocket handshake start exactly at the first frame boundary even when
/// the request and the first frames arrived in one read.
pub struct PushbackStream {
    tcp: TcpStream,
    leftover: Vec<u8>,
    offset: usize,
}

impl PushbackStream {
    pub fn new(tcp: TcpStream, leftover: Vec<u8>) -> Self {
        Self {
            tcp,
            leftover,
            offset: 0,
        }
    }
}

impl AsyncRead for PushbackStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.offset < this.leftover.len() {
            let available = &this.leftover[this.offset..];
            let take = std::cmp::min(available.len(), buf.remaining());
            buf.put_slice(&available[..take]);
            this.offset += take;
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut this.tcp).poll_read(cx, buf)
    }
}

impl AsyncWrite for PushbackStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::pin::Pin::new(&mut self.get_mut().tcp).poll_write(cx, buf)
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().tcp).poll_flush(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().tcp).poll_shutdown(cx)
    }
}

/// `Sec-WebSocket-Accept` for a client key.
pub fn ws_accept_key(key: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(key.as_bytes());
    hasher.update(WS_GUID.as_bytes());
    general_purpose::STANDARD.encode(hasher.finalize())
}

/// RFC 6455 requires `Sec-WebSocket-Key` to be a base64-encoded 16-byte nonce.
pub fn is_valid_ws_key(key: &str) -> bool {
    general_purpose::STANDARD
        .decode(key.trim())
        .is_ok_and(|bytes| bytes.len() == 16)
}

pub async fn write_response(stream: &mut TcpStream, status: u16, body: &str) -> io::Result<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        426 => "Upgrade Required",
        429 => "Too Many Requests",
        503 => "Service Unavailable",
        _ => "Unknown",
    };
    let response = format!(
        "HTTP/1.1 {status} {reason}\r\ncontent-type: text/plain\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(response.as_bytes()).await?;
    stream.flush().await
}

pub async fn write_json(stream: &mut TcpStream, status: u16, body: &str) -> io::Result<()> {
    let reason = if status == 200 {
        "OK"
    } else {
        "Service Unavailable"
    };
    let response = format!(
        "HTTP/1.1 {status} {reason}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(response.as_bytes()).await?;
    stream.flush().await
}

/// Writes the `101 Switching Protocols` response, optionally selecting a subprotocol.
pub async fn write_ws_upgrade(
    stream: &mut TcpStream,
    key: &str,
    subprotocol: Option<&str>,
) -> io::Result<()> {
    let mut response = format!(
        "HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: Upgrade\r\nsec-websocket-accept: {}\r\n",
        ws_accept_key(key)
    );
    if let Some(subprotocol) = subprotocol {
        response.push_str("sec-websocket-protocol: ");
        response.push_str(subprotocol);
        response.push_str("\r\n");
    }
    response.push_str("\r\n");
    stream.write_all(response.as_bytes()).await?;
    stream.flush().await
}
