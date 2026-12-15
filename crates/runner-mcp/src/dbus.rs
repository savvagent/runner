//! A minimal D-Bus client: just enough of the wire protocol for the runner to talk to the
//! session bus's Secret Service ([`crate::secret_service`]) without a GUI prompter and without
//! spawning a helper whose argv could carry a password. It connects to a `unix:path=` or
//! `unix:abstract=` address, authenticates with `EXTERNAL` (the caller's uid), and makes method
//! calls one at a time, ignoring signals while it waits for a reply.
//!
//! Only the types the Secret Service calls use are supported: `y b u i t s o g v ay a (...)
//! {..}`.

use std::io::{self, Read as _, Write as _};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

/// The most a message from the bus may hold. The Secret Service's replies are small.
const MAX_MESSAGE: usize = 1 << 20;
/// How deep values may nest (variants inside variants included).
const MAX_DEPTH: usize = 32;

/// Why a D-Bus call failed.
#[derive(Debug, thiserror::Error)]
pub enum DbusError {
    /// No session bus address is known.
    #[error(
        "no session bus: DBUS_SESSION_BUS_ADDRESS is unset and $XDG_RUNTIME_DIR/bus is missing"
    )]
    NoBus,
    #[error("the session bus: {0}")]
    Io(#[from] io::Error),
    #[error("the session bus spoke unexpectedly: {0}")]
    Protocol(String),
    /// The callee answered with an error.
    #[error("{name}: {message}")]
    Remote { name: String, message: String },
}

/// A D-Bus value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    Byte(u8),
    Bool(bool),
    U32(u32),
    I32(i32),
    U64(u64),
    Str(String),
    Path(String),
    Sig(String),
    Variant(Box<Value>),
    /// `ay`.
    Bytes(Vec<u8>),
    /// An array of `elem`, any element type but `y`.
    Array {
        elem: String,
        items: Vec<Value>,
    },
    Struct(Vec<Value>),
    Entry(Box<Value>, Box<Value>),
}

impl Value {
    /// The value's signature.
    pub fn signature(&self) -> String {
        match self {
            Value::Byte(_) => "y".into(),
            Value::Bool(_) => "b".into(),
            Value::U32(_) => "u".into(),
            Value::I32(_) => "i".into(),
            Value::U64(_) => "t".into(),
            Value::Str(_) => "s".into(),
            Value::Path(_) => "o".into(),
            Value::Sig(_) => "g".into(),
            Value::Variant(_) => "v".into(),
            Value::Bytes(_) => "ay".into(),
            Value::Array { elem, .. } => format!("a{elem}"),
            Value::Struct(fields) => {
                let inner: String = fields.iter().map(Value::signature).collect();
                format!("({inner})")
            }
            Value::Entry(k, v) => format!("{{{}{}}}", k.signature(), v.signature()),
        }
    }

    /// Overwrites every byte array in the value with zeros (a password travels as one).
    pub fn wipe(&mut self) {
        match self {
            Value::Bytes(bytes) => bytes.fill(0),
            Value::Variant(inner) => inner.wipe(),
            Value::Array { items, .. } | Value::Struct(items) => {
                items.iter_mut().for_each(Value::wipe);
            }
            Value::Entry(k, v) => {
                k.wipe();
                v.wipe();
            }
            _ => {}
        }
    }
}

fn alignment(sig: &str) -> usize {
    match sig.as_bytes().first() {
        Some(b'b' | b'u' | b'i' | b's' | b'o' | b'a') => 4,
        Some(b'n' | b'q') => 2,
        Some(b'x' | b't' | b'd' | b'(' | b'{') => 8,
        _ => 1,
    }
}

/// Splits the first complete type off `sig`.
fn split_type(sig: &str) -> Result<(&str, &str), DbusError> {
    let bytes = sig.as_bytes();
    let bad = || DbusError::Protocol(format!("bad signature {sig:?}"));
    let end = match bytes.first().ok_or_else(bad)? {
        b'a' => {
            let (elem, _) = split_type(&sig[1..])?;
            1 + elem.len()
        }
        open @ (b'(' | b'{') => {
            let close = if *open == b'(' { b')' } else { b'}' };
            let mut depth = 0usize;
            let mut end = None;
            for (i, c) in bytes.iter().enumerate() {
                if *c == b'(' || *c == b'{' {
                    depth += 1;
                } else if *c == b')' || *c == b'}' {
                    depth = depth.checked_sub(1).ok_or_else(bad)?;
                    if depth == 0 {
                        if *c != close {
                            return Err(bad());
                        }
                        end = Some(i + 1);
                        break;
                    }
                }
            }
            end.ok_or_else(bad)?
        }
        _ => 1,
    };
    Ok(sig.split_at(end))
}

/// Writes values with D-Bus alignment, relative to the start of its buffer (which must be
/// 8-aligned in the message).
#[derive(Default)]
struct Encoder {
    buf: Vec<u8>,
}

impl Encoder {
    fn pad(&mut self, to: usize) {
        while !self.buf.len().is_multiple_of(to) {
            self.buf.push(0);
        }
    }

    fn u32(&mut self, n: u32) {
        self.pad(4);
        self.buf.extend_from_slice(&n.to_le_bytes());
    }

    fn string(&mut self, s: &str) -> Result<(), DbusError> {
        let len =
            u32::try_from(s.len()).map_err(|_| DbusError::Protocol("string too long".into()))?;
        self.u32(len);
        self.buf.extend_from_slice(s.as_bytes());
        self.buf.push(0);
        Ok(())
    }

    fn put(&mut self, value: &Value) -> Result<(), DbusError> {
        match value {
            Value::Byte(b) => self.buf.push(*b),
            Value::Bool(b) => self.u32(u32::from(*b)),
            Value::U32(n) => self.u32(*n),
            Value::I32(n) => {
                self.pad(4);
                self.buf.extend_from_slice(&n.to_le_bytes());
            }
            Value::U64(n) => {
                self.pad(8);
                self.buf.extend_from_slice(&n.to_le_bytes());
            }
            Value::Str(s) | Value::Path(s) => self.string(s)?,
            Value::Sig(s) => {
                let len = u8::try_from(s.len())
                    .map_err(|_| DbusError::Protocol("signature too long".into()))?;
                self.buf.push(len);
                self.buf.extend_from_slice(s.as_bytes());
                self.buf.push(0);
            }
            Value::Variant(inner) => {
                self.put(&Value::Sig(inner.signature()))?;
                self.put(inner)?;
            }
            Value::Bytes(bytes) => {
                let len = u32::try_from(bytes.len())
                    .map_err(|_| DbusError::Protocol("array too long".into()))?;
                self.u32(len);
                self.buf.extend_from_slice(bytes);
            }
            Value::Array { elem, items } => {
                self.u32(0);
                let at = self.buf.len() - 4;
                self.pad(alignment(elem));
                let start = self.buf.len();
                for item in items {
                    if item.signature() != *elem {
                        return Err(DbusError::Protocol(format!(
                            "an `{}` in an array of `{elem}`",
                            item.signature()
                        )));
                    }
                    self.put(item)?;
                }
                let len = u32::try_from(self.buf.len() - start)
                    .map_err(|_| DbusError::Protocol("array too long".into()))?;
                self.buf[at..at + 4].copy_from_slice(&len.to_le_bytes());
            }
            Value::Struct(fields) => {
                self.pad(8);
                for field in fields {
                    self.put(field)?;
                }
            }
            Value::Entry(k, v) => {
                self.pad(8);
                self.put(k)?;
                self.put(v)?;
            }
        }
        Ok(())
    }
}

/// Reads values from `buf`, with alignment relative to its start.
struct Decoder<'a> {
    buf: &'a [u8],
    pos: usize,
    little: bool,
}

impl<'a> Decoder<'a> {
    fn short() -> DbusError {
        DbusError::Protocol("a value runs past the end of its message".into())
    }

    fn align(&mut self, to: usize) -> Result<(), DbusError> {
        let next = self.pos.next_multiple_of(to);
        if next > self.buf.len() {
            return Err(Self::short());
        }
        self.pos = next;
        Ok(())
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], DbusError> {
        let end = self.pos.checked_add(n).ok_or_else(Self::short)?;
        let bytes = self.buf.get(self.pos..end).ok_or_else(Self::short)?;
        self.pos = end;
        Ok(bytes)
    }

    fn u32(&mut self) -> Result<u32, DbusError> {
        self.align(4)?;
        let b: [u8; 4] = self.take(4)?.try_into().map_err(|_| Self::short())?;
        Ok(if self.little {
            u32::from_le_bytes(b)
        } else {
            u32::from_be_bytes(b)
        })
    }

    fn text(&mut self, len: usize) -> Result<String, DbusError> {
        let bytes = self.take(len)?;
        if self.take(1)? != [0] {
            return Err(DbusError::Protocol(
                "a string without its terminating nul".into(),
            ));
        }
        String::from_utf8(bytes.to_vec())
            .map_err(|_| DbusError::Protocol("a string that is not UTF-8".into()))
    }

    fn get(&mut self, sig: &str, depth: usize) -> Result<Value, DbusError> {
        if depth > MAX_DEPTH {
            return Err(DbusError::Protocol("values nested too deep".into()));
        }
        let unsupported = || DbusError::Protocol(format!("unsupported type {sig:?}"));
        Ok(match sig.as_bytes().first().ok_or_else(unsupported)? {
            b'y' => Value::Byte(self.take(1)?[0]),
            b'b' => Value::Bool(self.u32()? != 0),
            b'u' => Value::U32(self.u32()?),
            b'i' => Value::I32(self.u32()?.cast_signed()),
            b't' => {
                self.align(8)?;
                let b: [u8; 8] = self.take(8)?.try_into().map_err(|_| Self::short())?;
                Value::U64(if self.little {
                    u64::from_le_bytes(b)
                } else {
                    u64::from_be_bytes(b)
                })
            }
            b's' => {
                let len = self.u32()? as usize;
                Value::Str(self.text(len)?)
            }
            b'o' => {
                let len = self.u32()? as usize;
                Value::Path(self.text(len)?)
            }
            b'g' => {
                let len = usize::from(self.take(1)?[0]);
                Value::Sig(self.text(len)?)
            }
            b'v' => {
                let len = usize::from(self.take(1)?[0]);
                let inner = self.text(len)?;
                let (one, rest) = split_type(&inner)?;
                if !rest.is_empty() {
                    return Err(DbusError::Protocol(
                        "a variant of more than one type".into(),
                    ));
                }
                Value::Variant(Box::new(self.get(one, depth + 1)?))
            }
            b'a' => {
                let len = self.u32()? as usize;
                let elem = &sig[1..];
                self.align(alignment(elem))?;
                let end = self.pos.checked_add(len).ok_or_else(Self::short)?;
                if end > self.buf.len() {
                    return Err(Self::short());
                }
                if elem == "y" {
                    Value::Bytes(self.take(len)?.to_vec())
                } else {
                    let mut items = Vec::new();
                    while self.pos < end {
                        items.push(self.get(elem, depth + 1)?);
                    }
                    if self.pos != end {
                        return Err(DbusError::Protocol("an array's length is wrong".into()));
                    }
                    Value::Array {
                        elem: elem.to_owned(),
                        items,
                    }
                }
            }
            b'(' => {
                self.align(8)?;
                let mut inner = &sig[1..sig.len() - 1];
                let mut fields = Vec::new();
                while !inner.is_empty() {
                    let (one, rest) = split_type(inner)?;
                    fields.push(self.get(one, depth + 1)?);
                    inner = rest;
                }
                Value::Struct(fields)
            }
            b'{' => {
                self.align(8)?;
                let (k, rest) = split_type(&sig[1..sig.len() - 1])?;
                let key = self.get(k, depth + 1)?;
                let value = self.get(rest, depth + 1)?;
                Value::Entry(Box::new(key), Box::new(value))
            }
            _ => return Err(unsupported()),
        })
    }

    /// Every value of `sig`, a sequence of complete types.
    fn all(&mut self, mut sig: &str) -> Result<Vec<Value>, DbusError> {
        let mut values = Vec::new();
        while !sig.is_empty() {
            let (one, rest) = split_type(sig)?;
            values.push(self.get(one, 0)?);
            sig = rest;
        }
        Ok(values)
    }
}

const METHOD_CALL: u8 = 1;
const METHOD_RETURN: u8 = 2;
const ERROR: u8 = 3;

/// A received message, its body still encoded.
#[derive(Debug)]
struct Message {
    kind: u8,
    /// Read by the tests' fake bus, which answers calls.
    #[cfg_attr(not(test), allow(dead_code))]
    serial: u32,
    path: String,
    member: String,
    reply_serial: Option<u32>,
    error_name: Option<String>,
    signature: String,
    body: Vec<u8>,
    little: bool,
}

impl Message {
    fn values(&self) -> Result<Vec<Value>, DbusError> {
        let mut dec = Decoder {
            buf: &self.body,
            pos: 0,
            little: self.little,
        };
        let values = dec.all(&self.signature)?;
        if dec.pos != self.body.len() {
            return Err(DbusError::Protocol(
                "a body longer than its signature".into(),
            ));
        }
        Ok(values)
    }
}

/// Encodes a method call. The returned buffer may hold a secret: wipe it after use.
fn encode_call(
    serial: u32,
    destination: Option<&str>,
    path: &str,
    interface: &str,
    member: &str,
    args: &[Value],
) -> Result<Vec<u8>, DbusError> {
    let mut body = Encoder::default();
    let mut signature = String::new();
    for arg in args {
        body.put(arg)?;
        signature.push_str(&arg.signature());
    }
    let field = |code: u8, value: Value| {
        Value::Struct(vec![Value::Byte(code), Value::Variant(Box::new(value))])
    };
    let mut fields = vec![
        field(1, Value::Path(path.to_owned())),
        field(2, Value::Str(interface.to_owned())),
        field(3, Value::Str(member.to_owned())),
    ];
    if let Some(destination) = destination {
        fields.push(field(6, Value::Str(destination.to_owned())));
    }
    if !signature.is_empty() {
        fields.push(field(8, Value::Sig(signature)));
    }
    let body_len =
        u32::try_from(body.buf.len()).map_err(|_| DbusError::Protocol("body too long".into()))?;
    let mut out = Encoder::default();
    out.buf.extend_from_slice(&[b'l', METHOD_CALL, 0, 1]);
    out.u32(body_len);
    out.u32(serial);
    out.put(&Value::Array {
        elem: "(yv)".into(),
        items: fields,
    })?;
    out.pad(8);
    out.buf.extend_from_slice(&body.buf);
    body.buf.fill(0);
    Ok(out.buf)
}

/// Reads one message from `stream`.
fn read_message(stream: &mut impl io::Read) -> Result<Message, DbusError> {
    let mut fixed = [0u8; 16];
    stream.read_exact(&mut fixed)?;
    let little = match fixed[0] {
        b'l' => true,
        b'B' => false,
        _ => {
            return Err(DbusError::Protocol(
                "a message in neither byte order".into(),
            ));
        }
    };
    let word = |at: usize| {
        let b = [fixed[at], fixed[at + 1], fixed[at + 2], fixed[at + 3]];
        (if little {
            u32::from_le_bytes(b)
        } else {
            u32::from_be_bytes(b)
        }) as usize
    };
    let (body_len, fields_len) = (word(4), word(12));
    let header_len = (16 + fields_len).next_multiple_of(8);
    if header_len + body_len > MAX_MESSAGE {
        return Err(DbusError::Protocol("a message too large".into()));
    }
    let mut header = vec![0u8; header_len];
    header[..16].copy_from_slice(&fixed);
    stream.read_exact(&mut header[16..])?;
    let mut body = vec![0u8; body_len];
    stream.read_exact(&mut body)?;
    let mut dec = Decoder {
        buf: &header[..16 + fields_len],
        pos: 12,
        little,
    };
    let Value::Array { items, .. } = dec.get("a(yv)", 0)? else {
        return Err(DbusError::Protocol("bad header fields".into()));
    };
    let mut message = Message {
        kind: fixed[1],
        serial: word(8) as u32,
        path: String::new(),
        member: String::new(),
        reply_serial: None,
        error_name: None,
        signature: String::new(),
        body,
        little,
    };
    for item in items {
        let Value::Struct(pair) = item else { continue };
        match (pair.first(), pair.get(1)) {
            (Some(Value::Byte(1)), Some(Value::Variant(v))) => {
                if let Value::Path(path) = &**v {
                    message.path.clone_from(path);
                }
            }
            (Some(Value::Byte(3)), Some(Value::Variant(v))) => {
                if let Value::Str(member) = &**v {
                    message.member.clone_from(member);
                }
            }
            (Some(Value::Byte(4)), Some(Value::Variant(v))) => {
                if let Value::Str(name) = &**v {
                    message.error_name = Some(name.clone());
                }
            }
            (Some(Value::Byte(5)), Some(Value::Variant(v))) => {
                if let Value::U32(n) = **v {
                    message.reply_serial = Some(n);
                }
            }
            (Some(Value::Byte(8)), Some(Value::Variant(v))) => {
                if let Value::Sig(sig) = &**v {
                    message.signature.clone_from(sig);
                }
            }
            _ => {}
        }
    }
    Ok(message)
}

/// Decodes a `unix:` address's escaped value.
fn unescape(value: &str) -> Option<Vec<u8>> {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = std::str::from_utf8(bytes.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    Some(out)
}

/// Where a bus address points.
#[derive(Debug, PartialEq, Eq)]
enum Endpoint {
    Path(Vec<u8>),
    Abstract(Vec<u8>),
}

/// The `unix:path=` and `unix:abstract=` endpoints of a bus address, in order.
fn endpoints(address: &str) -> Vec<Endpoint> {
    let mut found = Vec::new();
    for one in address.split(';') {
        let Some(params) = one.strip_prefix("unix:") else {
            continue;
        };
        for param in params.split(',') {
            if let Some(path) = param.strip_prefix("path=").and_then(unescape) {
                found.push(Endpoint::Path(path));
            } else if let Some(name) = param.strip_prefix("abstract=").and_then(unescape) {
                found.push(Endpoint::Abstract(name));
            }
        }
    }
    found
}

fn connect_endpoint(endpoint: &Endpoint) -> io::Result<UnixStream> {
    use std::os::unix::ffi::OsStrExt as _;
    match endpoint {
        Endpoint::Path(path) => UnixStream::connect(std::ffi::OsStr::from_bytes(path)),
        Endpoint::Abstract(name) => {
            use std::os::linux::net::SocketAddrExt as _;
            let addr = std::os::unix::net::SocketAddr::from_abstract_name(name)?;
            UnixStream::connect_addr(&addr)
        }
    }
}

/// A connection to a message bus.
pub struct Connection {
    stream: UnixStream,
    serial: u32,
}

impl std::fmt::Debug for Connection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Connection").finish_non_exhaustive()
    }
}

impl Connection {
    /// The session bus: `DBUS_SESSION_BUS_ADDRESS`, else `$XDG_RUNTIME_DIR/bus`. Every read and
    /// write gives up after `timeout`.
    pub fn session(timeout: Duration) -> Result<Self, DbusError> {
        let address = match std::env::var("DBUS_SESSION_BUS_ADDRESS") {
            Ok(address) if !address.trim().is_empty() => address,
            _ => {
                let runtime = std::env::var_os("XDG_RUNTIME_DIR").ok_or(DbusError::NoBus)?;
                let bus = Path::new(&runtime).join("bus");
                if !bus.exists() {
                    return Err(DbusError::NoBus);
                }
                use std::os::unix::ffi::OsStrExt as _;
                let mut address = String::from("unix:path=");
                for b in bus.as_os_str().as_bytes() {
                    if b.is_ascii_alphanumeric() || b"-_/.\\*".contains(b) {
                        address.push(char::from(*b));
                    } else {
                        address.push_str(&format!("%{b:02x}"));
                    }
                }
                address
            }
        };
        Self::open(&address, timeout)
    }

    /// Connects to the bus at `address`, authenticates and says hello.
    pub fn open(address: &str, timeout: Duration) -> Result<Self, DbusError> {
        let mut last = None;
        for endpoint in endpoints(address) {
            match connect_endpoint(&endpoint) {
                Ok(stream) => {
                    stream.set_read_timeout(Some(timeout))?;
                    stream.set_write_timeout(Some(timeout))?;
                    let mut connection = Self { stream, serial: 0 };
                    connection.authenticate()?;
                    connection.call(
                        Some("org.freedesktop.DBus"),
                        "/org/freedesktop/DBus",
                        "org.freedesktop.DBus",
                        "Hello",
                        &[],
                    )?;
                    return Ok(connection);
                }
                Err(err) => last = Some(err),
            }
        }
        Err(last.map_or(DbusError::NoBus, DbusError::Io))
    }

    /// `EXTERNAL` authentication as this process's uid.
    fn authenticate(&mut self) -> Result<(), DbusError> {
        let uid = rustix::process::getuid().as_raw().to_string();
        let hex: String = uid.bytes().map(|b| format!("{b:02x}")).collect();
        self.stream.write_all(b"\0")?;
        self.stream
            .write_all(format!("AUTH EXTERNAL {hex}\r\n").as_bytes())?;
        let line = self.read_line()?;
        if !line.starts_with("OK ") {
            return Err(DbusError::Protocol(format!(
                "the bus refused EXTERNAL authentication ({})",
                line.trim_end()
            )));
        }
        self.stream.write_all(b"BEGIN\r\n")?;
        Ok(())
    }

    fn read_line(&mut self) -> Result<String, DbusError> {
        let mut line = Vec::new();
        let mut byte = [0u8; 1];
        while !line.ends_with(b"\r\n") {
            if line.len() > 512 {
                return Err(DbusError::Protocol(
                    "an authentication line too long".into(),
                ));
            }
            self.stream.read_exact(&mut byte)?;
            line.push(byte[0]);
        }
        Ok(String::from_utf8_lossy(&line).into_owned())
    }

    /// Calls `interface.member` on `path` at `destination` and waits for its reply. A secret in
    /// `args` is wiped from the encoded message once it is sent; the caller wipes `args`.
    pub fn call(
        &mut self,
        destination: Option<&str>,
        path: &str,
        interface: &str,
        member: &str,
        args: &[Value],
    ) -> Result<Vec<Value>, DbusError> {
        self.serial = self.serial.wrapping_add(1).max(1);
        let serial = self.serial;
        let mut message = encode_call(serial, destination, path, interface, member, args)?;
        let sent = self.stream.write_all(&message);
        message.fill(0);
        sent?;
        loop {
            let reply = read_message(&mut self.stream)?;
            if reply.reply_serial != Some(serial) {
                continue;
            }
            match reply.kind {
                METHOD_RETURN => return reply.values(),
                ERROR => {
                    let message = match reply.values().ok().as_deref() {
                        Some([Value::Str(text), ..]) => text.clone(),
                        _ => String::new(),
                    };
                    return Err(DbusError::Remote {
                        name: reply.error_name.unwrap_or_default(),
                        message,
                    });
                }
                _ => {}
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn roundtrip(value: &Value) -> Value {
        let mut enc = Encoder::default();
        enc.put(value).expect("encodes");
        let mut dec = Decoder {
            buf: &enc.buf,
            pos: 0,
            little: true,
        };
        let back = dec.get(&value.signature(), 0).expect("decodes");
        assert_eq!(dec.pos, enc.buf.len());
        back
    }

    #[test]
    fn values_survive_encoding() {
        let secret = Value::Struct(vec![
            Value::Path("/org/freedesktop/secrets/session/s1".into()),
            Value::Bytes(Vec::new()),
            Value::Bytes(b"hunter2".to_vec()),
            Value::Str("text/plain".into()),
        ]);
        assert_eq!(secret.signature(), "(oayays)");
        assert_eq!(roundtrip(&secret), secret);
        let props = Value::Array {
            elem: "{sv}".into(),
            items: vec![Value::Entry(
                Box::new(Value::Str("org.freedesktop.Secret.Collection.Label".into())),
                Box::new(Value::Variant(Box::new(Value::Str("Login".into())))),
            )],
        };
        assert_eq!(props.signature(), "a{sv}");
        assert_eq!(roundtrip(&props), props);
        for value in [
            Value::Bool(true),
            Value::Variant(Box::new(Value::Bool(false))),
            Value::U64(7),
            Value::Array {
                elem: "o".into(),
                items: vec![Value::Path("/a".into()), Value::Path("/b".into())],
            },
            Value::Array {
                elem: "(yv)".into(),
                items: vec![],
            },
        ] {
            assert_eq!(roundtrip(&value), value);
        }
    }

    #[test]
    fn signatures_split_into_complete_types() {
        assert_eq!(split_type("a{sv}o").expect("ok"), ("a{sv}", "o"));
        assert_eq!(split_type("(oayays)").expect("ok"), ("(oayays)", ""));
        assert_eq!(split_type("aa(yv)s").expect("ok"), ("aa(yv)", "s"));
        assert!(split_type("(o").is_err());
        assert!(split_type("(o}").is_err());
    }

    #[test]
    fn truncated_input_is_an_error_not_a_panic() {
        let mut enc = Encoder::default();
        enc.put(&Value::Str("hello".into())).expect("encodes");
        for cut in 0..enc.buf.len() {
            let mut dec = Decoder {
                buf: &enc.buf[..cut],
                pos: 0,
                little: true,
            };
            assert!(dec.get("s", 0).is_err());
        }
    }

    #[test]
    fn addresses_name_their_sockets() {
        assert_eq!(
            endpoints("unix:path=/run/user/1000/bus,guid=abc"),
            vec![Endpoint::Path(b"/run/user/1000/bus".to_vec())]
        );
        assert_eq!(
            endpoints("tcp:host=x;unix:abstract=/tmp/dbus-%41b"),
            vec![Endpoint::Abstract(b"/tmp/dbus-Ab".to_vec())]
        );
        assert!(endpoints("unix:path=%zz").is_empty());
    }

    /// The encoded call has the layout a bus expects, and a sent secret is wiped.
    #[test]
    fn a_call_decodes_as_what_was_sent() {
        let args = [Value::Str("default".into())];
        let bytes = encode_call(
            3,
            Some("org.freedesktop.secrets"),
            "/org/freedesktop/secrets",
            "org.freedesktop.Secret.Service",
            "ReadAlias",
            &args,
        )
        .expect("encodes");
        let call = read_message(&mut bytes.as_slice()).expect("decodes");
        assert_eq!(call.kind, METHOD_CALL);
        assert_eq!(call.signature, "s");
        assert_eq!(call.values().expect("body"), args);
    }

    /// A [`fake::serve`]d bus at a fresh socket, kept while this lives.
    pub(crate) struct FakeBus {
        pub address: String,
        pub _dir: tempfile::TempDir,
    }

    pub(crate) fn fake_bus(
        answer: impl FnMut(&str, &str, Vec<Value>) -> fake::Answer + Send + 'static,
    ) -> FakeBus {
        let dir = tempfile::tempdir().expect("tempdir");
        let address = fake::serve(&dir.path().join("bus"), answer);
        FakeBus { address, _dir: dir }
    }
}

/// A bus for tests: answers method calls on a socket the way a test scripts (here and, with the
/// `testkit` feature, in other crates' tests).
#[cfg(any(test, feature = "testkit"))]
pub mod fake {
    use std::io::{BufRead as _, BufReader, Read as _, Write as _};
    use std::os::unix::net::UnixListener;
    use std::path::Path;

    use super::{ERROR, Encoder, METHOD_RETURN, Value, encode_call, read_message};

    /// A scripted answer: the reply's body, or an error's name and message.
    pub type Answer = Result<Vec<Value>, (String, String)>;

    /// Serves a bus at `socket`, one connection after another: authentication, `Hello`, then
    /// each further call answered by `answer(path, member, args)`, with a signal sent before
    /// every reply. Returns the bus's address.
    pub fn serve(
        socket: &Path,
        mut answer: impl FnMut(&str, &str, Vec<Value>) -> Answer + Send + 'static,
    ) -> String {
        let listener = UnixListener::bind(socket).expect("bind the fake bus");
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { return };
                let Ok(reader) = stream.try_clone() else {
                    return;
                };
                let mut reader = BufReader::new(reader);
                let mut out = stream;
                let mut nul = [0u8; 1];
                let mut line = String::new();
                if reader.read_exact(&mut nul).is_err() || reader.read_line(&mut line).is_err() {
                    continue;
                }
                assert!(line.starts_with("AUTH EXTERNAL "), "{line}");
                if out
                    .write_all(b"OK 0123456789abcdef0123456789abcdef\r\n")
                    .is_err()
                {
                    continue;
                }
                line.clear();
                if reader.read_line(&mut line).is_err() || line != "BEGIN\r\n" {
                    continue;
                }
                let mut serial = 100;
                while let Ok(call) = read_message(&mut reader) {
                    let Ok(body) = call.values() else { break };
                    let result = if call.member == "Hello" {
                        Ok(vec![Value::Str(":1.1".into())])
                    } else {
                        answer(&call.path, &call.member, body)
                    };
                    serial += 2;
                    if out.write_all(&signal(serial - 1)).is_err()
                        || out.write_all(&reply(serial, call.serial, result)).is_err()
                    {
                        break;
                    }
                }
            }
        });
        format!("unix:path={},guid=x", socket.display())
    }
    fn signal(serial: u32) -> Vec<u8> {
        let mut bytes = encode_call(serial, None, "/x", "org.example", "Ping", &[]).expect("enc");
        bytes[1] = 4;
        bytes
    }

    fn reply(serial: u32, to: u32, result: Result<Vec<Value>, (String, String)>) -> Vec<u8> {
        let field = |code: u8, value: Value| {
            Value::Struct(vec![Value::Byte(code), Value::Variant(Box::new(value))])
        };
        let (kind, mut fields, values) = match result {
            Ok(values) => (METHOD_RETURN, vec![field(5, Value::U32(to))], values),
            Err((name, message)) => (
                ERROR,
                vec![field(5, Value::U32(to)), field(4, Value::Str(name))],
                vec![Value::Str(message)],
            ),
        };
        let mut body = Encoder::default();
        let mut sig = String::new();
        for v in &values {
            body.put(v).expect("body");
            sig.push_str(&v.signature());
        }
        if !sig.is_empty() {
            fields.push(field(8, Value::Sig(sig)));
        }
        let mut out = Encoder::default();
        out.buf.extend_from_slice(&[b'l', kind, 0, 1]);
        out.u32(u32::try_from(body.buf.len()).expect("len"));
        out.u32(serial);
        out.put(&Value::Array {
            elem: "(yv)".into(),
            items: fields,
        })
        .expect("fields");
        out.pad(8);
        out.buf.extend_from_slice(&body.buf);
        out.buf
    }
}
