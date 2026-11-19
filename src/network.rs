//! Best-effort outbound network evidence from strace, not packet capture.
//! A successful connect is a syscall result (especially for UDP), not proof of delivery.

use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
};

use serde::Serialize;

use crate::{
    parser::Action,
    trace_text::{arguments, quoted_bytes, return_value},
};

const MAX_ROWS: usize = 10_000;
const MAX_SOCKETS: usize = 4_096;
const MAX_PAYLOAD: usize = 65_537;
const MAX_TEXT: usize = 262_144;
const MAX_IOVECS: usize = 1_024;

pub(crate) const NETWORK_LIMITATIONS: &str = "Syscall evidence only: connect success does not prove application connectivity or UDP delivery; pending connects are not confirmed. DNS rows are outbound plaintext query attempts, not responses or resolution results. Encrypted DNS (DoH/DoT) is unavailable. Only complete captured DNS messages are decoded; truncated buffers, split TCP writes, unrecognized destinations, and inherited/shared descriptors without usable annotations may be omitted. FD tracking is conservative; row and tracking limits are disclosed by truncated.";

#[derive(Debug, Default, Serialize)]
pub(crate) struct NetworkSummary {
    pub dns_queries: Vec<DnsQuery>,
    pub connections: Vec<Connection>,
    pub truncated: bool,
    #[serde(skip)]
    sockets: HashMap<(Option<u32>, i32), Socket>,
    #[serde(skip)]
    next_socket_id: u64,
}

#[derive(Debug, Serialize)]
pub(crate) struct Connection {
    pub timestamp: Option<String>,
    pub pid: Option<u32>,
    pub ip: String,
    pub port: u16,
    pub syscall: String,
    pub status: String,
    pub result: String,
    pub transport: Option<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct DnsQuery {
    pub timestamp: Option<String>,
    pub pid: Option<u32>,
    pub name: String,
    pub query_type: String,
    pub server: String,
    pub transport: String,
    pub status: String,
    pub syscall: String,
    pub result: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Transport {
    Tcp,
    Udp,
}

impl Transport {
    fn name(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Endpoint {
    ip: IpAddr,
    port: u16,
}

impl Endpoint {
    fn server(&self) -> String {
        match self.ip {
            IpAddr::V4(ip) => format!("{ip}:{}", self.port),
            IpAddr::V6(ip) => format!("[{ip}]:{}", self.port),
        }
    }
}

#[derive(Clone, Debug, Default)]
struct Socket {
    transport: Option<Transport>,
    peer: Option<Endpoint>,
    identity: Option<u64>,
}

impl NetworkSummary {
    pub(crate) fn observe(&mut self, action: &Action) {
        if action.arguments.len() > MAX_TEXT {
            self.sockets.clear();
            self.truncated = true;
            return;
        }
        let args = arguments(&action.arguments);
        let returned = return_value(&action.result).0;
        let first_fd = args.first().and_then(|arg| fd(arg));
        let socket = args
            .first()
            .map(|arg| self.socket(action.pid, arg))
            .unwrap_or_default();

        // Invalidate across tracees, conservatively covering CLONE_FILES without
        // pretending that all PID/TID descriptor tables are independent.
        match action.syscall.as_str() {
            "close" => {
                if let Some(fd) = first_fd {
                    self.invalidate(fd);
                }
            }
            "close_range" | "execve" | "execveat" | "exit" | "exit_group"
                if returned == Some(0)
                    || matches!(action.syscall.as_str(), "exit" | "exit_group") =>
            {
                self.sockets.clear();
            }
            "socket" => self.observe_socket(action, &args, returned),
            "socketpair" | "pipe" | "pipe2" if returned == Some(0) => {
                let pair = if action.syscall == "socketpair" {
                    args.get(3)
                } else {
                    args.first()
                };
                if let Some(pair) = pair.and_then(|text| enclosed(text, '[', ']')) {
                    for item in arguments(pair) {
                        if let Some(fd) = fd(item) {
                            self.invalidate(fd);
                        }
                    }
                }
            }
            "dup" | "dup2" | "dup3" | "fcntl" | "fcntl64" => {
                self.observe_dup(action, &args, returned, socket);
            }
            "open" | "openat" | "openat2" | "creat" | "accept" | "accept4" => {
                if let Some(new_fd) = returned
                    .and_then(|value| i32::try_from(value).ok())
                    .filter(|fd| *fd >= 0)
                {
                    self.invalidate(new_fd);
                }
            }
            "connect" => self.observe_connect(action, &args, returned, &socket),
            "sendto" | "send" | "write" | "writev" | "sendmsg" => {
                self.observe_send(action, &args, &socket);
            }
            "sendmmsg" => self.observe_batch(action, &args, returned, &socket),
            _ => {}
        }
    }

    fn observe_socket(&mut self, action: &Action, args: &[&str], returned: Option<i64>) {
        let Some(new_fd) = returned
            .and_then(|value| i32::try_from(value).ok())
            .filter(|fd| *fd >= 0)
        else {
            return;
        };
        self.invalidate(new_fd);
        if matches!(
            args.first().map(|arg| arg.trim()),
            Some("AF_INET" | "AF_INET6")
        ) {
            let transport = args.get(1).and_then(|kind| {
                let protocol = args.get(2).map(|value| value.trim());
                if kind.split('|').any(|flag| flag.trim() == "SOCK_STREAM")
                    && matches!(protocol, Some("0" | "IPPROTO_IP" | "IPPROTO_TCP"))
                {
                    Some(Transport::Tcp)
                } else if kind.split('|').any(|flag| flag.trim() == "SOCK_DGRAM")
                    && matches!(protocol, Some("0" | "IPPROTO_IP" | "IPPROTO_UDP"))
                {
                    Some(Transport::Udp)
                } else {
                    None
                }
            });
            self.remember(
                action.pid,
                new_fd,
                Socket {
                    transport,
                    ..Socket::default()
                },
            );
        }
    }

    fn observe_dup(
        &mut self,
        action: &Action,
        args: &[&str],
        returned: Option<i64>,
        socket: Socket,
    ) {
        let is_dup = action.syscall.starts_with("dup")
            || args
                .get(1)
                .is_some_and(|arg| matches!(arg.trim(), "F_DUPFD" | "F_DUPFD_CLOEXEC"));
        if is_dup
            && let Some(new_fd) = returned
                .and_then(|value| i32::try_from(value).ok())
                .filter(|fd| *fd >= 0)
        {
            self.invalidate(new_fd);
            self.remember(action.pid, new_fd, socket);
        }
    }

    fn observe_connect(
        &mut self,
        action: &Action,
        args: &[&str],
        returned: Option<i64>,
        socket: &Socket,
    ) {
        let first_fd = args.first().and_then(|arg| fd(arg));
        if let Some(fd) = first_fd {
            self.invalidate_aliases(fd);
            self.remember(
                action.pid,
                fd,
                Socket {
                    peer: None,
                    ..socket.clone()
                },
            );
        }
        let Some(peer) = args.get(1).and_then(|text| sockaddr(text)) else {
            return;
        };
        if let Some(fd) = first_fd
            && returned == Some(0)
        {
            self.remember(
                action.pid,
                fd,
                Socket {
                    peer: Some(peer.clone()),
                    ..socket.clone()
                },
            );
        }
        if self.row_available() {
            self.connections.push(Connection {
                timestamp: action.timestamp.clone(),
                pid: action.pid,
                ip: peer.ip.to_string(),
                port: peer.port,
                syscall: action.syscall.clone(),
                status: connect_status(&action.result).to_owned(),
                result: action.result.clone(),
                transport: socket.transport.map(|kind| kind.name().to_owned()),
            });
        }
    }

    fn observe_send(&mut self, action: &Action, args: &[&str], socket: &Socket) {
        let destination = |explicit: Option<&str>| -> Option<Endpoint> {
            match explicit.map(str::trim) {
                Some("NULL") | None => socket.peer.clone(),
                Some(text) => sockaddr(text),
            }
        };
        match action.syscall.as_str() {
            "sendto" | "send" | "write" => {
                let explicit = if action.syscall == "sendto" {
                    args.get(4).copied()
                } else {
                    None
                };
                let Some(peer) = destination(explicit).filter(|peer| peer.port == 53) else {
                    return;
                };
                let Some(payload) = args
                    .get(1)
                    .zip(args.get(2))
                    .and_then(|(data, len)| buffer(data, len))
                else {
                    return;
                };
                self.record_dns(
                    action,
                    &peer,
                    socket.transport,
                    &payload,
                    send_status(&action.result, payload.len()),
                );
            }
            "writev" => {
                let Some(peer) = destination(None).filter(|peer| peer.port == 53) else {
                    return;
                };
                let Some(payload) = args
                    .get(1)
                    .zip(args.get(2))
                    .and_then(|(data, count)| iovecs(data, count))
                else {
                    return;
                };
                self.record_dns(
                    action,
                    &peer,
                    socket.transport,
                    &payload,
                    send_status(&action.result, payload.len()),
                );
            }
            "sendmsg" => {
                let Some((explicit, payload)) = args.get(1).and_then(|text| message(text)) else {
                    return;
                };
                let Some(peer) = destination(Some(explicit)).filter(|peer| peer.port == 53) else {
                    return;
                };
                self.record_dns(
                    action,
                    &peer,
                    socket.transport,
                    &payload,
                    send_status(&action.result, payload.len()),
                );
            }
            _ => {}
        }
    }

    fn observe_batch(
        &mut self,
        action: &Action,
        args: &[&str],
        returned: Option<i64>,
        socket: &Socket,
    ) {
        let Some(items) = args
            .get(1)
            .and_then(|text| enclosed(text, '[', ']'))
            .map(arguments)
        else {
            return;
        };
        if items.len() > MAX_IOVECS
            || args.get(2).and_then(|text| number(text)) != Some(items.len())
        {
            return;
        }
        if returned
            .is_some_and(|count| i64::try_from(items.len()).is_ok_and(|length| count > length))
        {
            return;
        }
        let completed = returned.and_then(|count| usize::try_from(count).ok());
        for (index, item) in items.iter().enumerate() {
            let Some(fields) = fields(item) else { continue };
            let Some((explicit, payload)) = field(&fields, "msg_hdr").and_then(message) else {
                continue;
            };
            let peer = if explicit.trim() == "NULL" {
                socket.peer.clone()
            } else {
                sockaddr(explicit)
            };
            let Some(peer) = peer.filter(|peer| peer.port == 53) else {
                continue;
            };
            let status = match completed {
                Some(count) if index >= count => "not_sent",
                Some(_) => {
                    let Some(sent) = field(&fields, "msg_len").and_then(number) else {
                        continue;
                    };
                    if sent > payload.len() {
                        continue;
                    }
                    if sent == payload.len() {
                        "sent"
                    } else {
                        "partial"
                    }
                }
                None => send_status(&action.result, payload.len()),
            };
            self.record_dns(action, &peer, socket.transport, &payload, status);
        }
    }

    fn socket(&mut self, pid: Option<u32>, text: &str) -> Socket {
        let Some(fd) = fd(text) else {
            return Socket::default();
        };
        if text.contains('<') {
            let mut socket = annotated_socket(text).unwrap_or_default();
            if let Some(previous) = self.sockets.get(&(pid, fd))
                && previous.transport == socket.transport
                && previous.peer == socket.peer
            {
                socket.identity = previous.identity;
            } else {
                self.invalidate_aliases(fd);
            }
            // An explicit annotation is authoritative, even if it describes a file
            // or a socket with no peer. Never reuse a stale cached destination.
            self.invalidate(fd);
            self.remember(pid, fd, socket);
            self.sockets.get(&(pid, fd)).cloned().unwrap_or_default()
        } else {
            self.sockets.get(&(pid, fd)).cloned().unwrap_or_default()
        }
    }

    fn invalidate(&mut self, fd: i32) {
        self.sockets.retain(|(_, candidate), _| *candidate != fd);
    }

    fn invalidate_aliases(&mut self, fd: i32) {
        let identities: HashSet<_> = self
            .sockets
            .iter()
            .filter(|((_, candidate), _)| *candidate == fd)
            .filter_map(|(_, socket)| socket.identity)
            .collect();
        self.sockets.retain(|(_, candidate), socket| {
            *candidate != fd && !socket.identity.is_some_and(|id| identities.contains(&id))
        });
    }

    fn remember(&mut self, pid: Option<u32>, fd: i32, mut socket: Socket) {
        if socket.peer.is_none() && socket.transport.is_none() {
            self.sockets.remove(&(pid, fd));
            return;
        }
        if self.sockets.len() >= MAX_SOCKETS && !self.sockets.contains_key(&(pid, fd)) {
            self.sockets.clear();
            self.truncated = true;
        }
        if socket.identity.is_none() {
            if self.next_socket_id == u64::MAX {
                self.sockets.clear();
                self.truncated = true;
                self.next_socket_id = 0;
            }
            socket.identity = Some(self.next_socket_id);
            self.next_socket_id += 1;
        }
        self.sockets.insert((pid, fd), socket);
    }

    fn row_available(&mut self) -> bool {
        if self.connections.len() + self.dns_queries.len() >= MAX_ROWS {
            self.truncated = true;
            false
        } else {
            true
        }
    }

    fn record_dns(
        &mut self,
        action: &Action,
        peer: &Endpoint,
        transport: Option<Transport>,
        payload: &[u8],
        status: &str,
    ) {
        let queries = match transport {
            Some(Transport::Tcp) => tcp_questions(payload),
            Some(Transport::Udp) => dns_questions(payload),
            None => dns_questions(payload).or_else(|| tcp_questions(payload)),
        };
        let Some(queries) = queries else { return };
        for (name, query_type) in queries {
            if !self.row_available() {
                break;
            }
            self.dns_queries.push(DnsQuery {
                timestamp: action.timestamp.clone(),
                pid: action.pid,
                name,
                query_type,
                server: peer.server(),
                transport: transport.map_or("unknown", Transport::name).to_owned(),
                status: status.to_owned(),
                syscall: action.syscall.clone(),
                result: action.result.clone(),
            });
        }
    }
}

fn connect_status(result: &str) -> &'static str {
    let (value, detail) = return_value(result);
    if value == Some(0) {
        "success"
    } else if detail
        .split_whitespace()
        .next()
        .is_some_and(|error| matches!(error, "EINPROGRESS" | "EALREADY"))
    {
        "pending"
    } else if value.is_some_and(|value| value < 0) {
        "failure"
    } else {
        "unknown"
    }
}

fn send_status(result: &str, length: usize) -> &'static str {
    let (value, detail) = return_value(result);
    match value {
        Some(value) if usize::try_from(value) == Ok(length) => "sent",
        Some(value) if usize::try_from(value).is_ok_and(|sent| sent < length) => "partial",
        Some(value) if value < 0 => {
            if detail
                .split_whitespace()
                .next()
                .is_some_and(|error| matches!(error, "EINPROGRESS" | "EALREADY"))
            {
                "pending"
            } else {
                "failed"
            }
        }
        _ => "unknown",
    }
}

fn fd(text: &str) -> Option<i32> {
    let text = text.trim();
    let end = text.find('<').unwrap_or(text.len());
    let value = text[..end].parse::<i32>().ok()?;
    (value >= 0).then_some(value)
}

fn number(text: &str) -> Option<usize> {
    let text = text.trim();
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

fn enclosed(text: &str, opening: char, closing: char) -> Option<&str> {
    text.trim().strip_prefix(opening)?.strip_suffix(closing)
}

fn fields(text: &str) -> Option<Vec<&str>> {
    let fields = arguments(enclosed(text, '{', '}')?);
    if fields.iter().any(|field| field.trim() == "...") {
        return None;
    }
    Some(fields)
}

fn field<'a>(fields: &[&'a str], key: &str) -> Option<&'a str> {
    let mut matches = fields.iter().filter_map(|item| {
        let (name, value) = item.split_once('=')?;
        (name.trim() == key).then_some(value.trim())
    });
    let value = matches.next()?;
    matches.next().is_none().then_some(value)
}

fn port(text: &str) -> Option<u16> {
    let text = text.trim().strip_prefix("htons(")?.strip_suffix(')')?;
    u16::try_from(number(text)?).ok()
}

fn quoted_ip(text: &str) -> Option<IpAddr> {
    let (bytes, rest) = quoted_bytes(text)?;
    if !rest.trim().is_empty() {
        return None;
    }
    std::str::from_utf8(&bytes).ok()?.parse().ok()
}

fn sockaddr(text: &str) -> Option<Endpoint> {
    let fields = fields(text)?;
    match field(&fields, "sa_family")? {
        "AF_INET" => {
            let address = field(&fields, "sin_addr")?
                .strip_prefix("inet_addr(")?
                .strip_suffix(')')?;
            let ip = quoted_ip(address)?;
            if !ip.is_ipv4() {
                return None;
            }
            Some(Endpoint {
                ip,
                port: port(field(&fields, "sin_port")?)?,
            })
        }
        "AF_INET6" => {
            let call = fields
                .iter()
                .find_map(|item| item.trim().strip_prefix("inet_pton(")?.strip_suffix(')'))?;
            let args = arguments(call);
            if args.len() != 3 || args[0].trim() != "AF_INET6" || args[2].trim() != "&sin6_addr" {
                return None;
            }
            let ip = quoted_ip(args[1])?;
            if !ip.is_ipv6() {
                return None;
            }
            Some(Endpoint {
                ip,
                port: port(field(&fields, "sin6_port")?)?,
            })
        }
        _ => None,
    }
}

fn annotated_socket(text: &str) -> Option<Socket> {
    let (_, annotation) = text.trim().split_once('<')?;
    let annotation = annotation.strip_suffix('>')?;
    let (kind, address) = annotation
        .split_once(": [")
        .or_else(|| annotation.split_once(":["))?;
    let transport = match kind {
        "TCP" | "TCPv6" => Transport::Tcp,
        "UDP" | "UDPv6" => Transport::Udp,
        _ => return None,
    };
    let address = address.strip_suffix(']')?;
    let peer = address.split_once("->").and_then(|(_, peer)| {
        let (ip, port) = peer.rsplit_once(':')?;
        let ip = ip
            .strip_prefix('[')
            .and_then(|ip| ip.strip_suffix(']'))
            .unwrap_or(ip);
        Some(Endpoint {
            ip: ip.parse().ok()?,
            port: u16::try_from(number(port)?).ok()?,
        })
    });
    Some(Socket {
        transport: Some(transport),
        peer,
        ..Socket::default()
    })
}

fn buffer(text: &str, length: &str) -> Option<Vec<u8>> {
    let length = number(length)?;
    if length > MAX_PAYLOAD {
        return None;
    }
    let (bytes, rest) = quoted_bytes(text)?;
    (rest.trim().is_empty() && bytes.len() == length).then_some(bytes)
}

fn iovecs(text: &str, count: &str) -> Option<Vec<u8>> {
    let count = number(count)?;
    if count > MAX_IOVECS {
        return None;
    }
    let items = arguments(enclosed(text, '[', ']')?);
    if items.len() != count {
        return None;
    }
    let mut payload = Vec::new();
    for item in items {
        let fields = fields(item)?;
        let length = field(&fields, "iov_len")?;
        let base = field(&fields, "iov_base")?;
        let bytes = if number(length) == Some(0) && base == "NULL" {
            Vec::new()
        } else {
            buffer(base, length)?
        };
        if payload.len().checked_add(bytes.len())? > MAX_PAYLOAD {
            return None;
        }
        payload.extend_from_slice(&bytes);
    }
    Some(payload)
}

fn message(text: &str) -> Option<(&str, Vec<u8>)> {
    let fields = fields(text)?;
    let destination = field(&fields, "msg_name")?;
    let payload = iovecs(field(&fields, "msg_iov")?, field(&fields, "msg_iovlen")?)?;
    Some((destination, payload))
}

fn word(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_be_bytes([
        *bytes.get(offset)?,
        *bytes.get(offset + 1)?,
    ]))
}

fn dns_questions(bytes: &[u8]) -> Option<Vec<(String, String)>> {
    if !(12..=65_535).contains(&bytes.len()) {
        return None;
    }
    let flags = word(bytes, 2)?;
    // Standard, non-truncated questions only: no responses, update opcodes,
    // reserved Z bit, or response error codes. AD/CD and EDNS remain supported.
    if flags & (0x8000 | 0x7800 | 0x0200 | 0x0040 | 0x000f) != 0 {
        return None;
    }
    let question_count = usize::from(word(bytes, 4)?);
    if question_count == 0 || question_count > 128 {
        return None;
    }
    let record_count =
        usize::from(word(bytes, 6)?) + usize::from(word(bytes, 8)?) + usize::from(word(bytes, 10)?);
    if record_count > bytes.len() / 11 {
        return None;
    }
    let mut offset = 12;
    let mut labels = HashSet::new();
    let mut queries = Vec::new();
    for _ in 0..question_count {
        let name = dns_name(bytes, &mut offset, &mut labels)?;
        let kind = word(bytes, offset)?;
        let class = word(bytes, offset + 2)?;
        if kind == 0 || class == 0 {
            return None;
        }
        offset += 4;
        queries.push((name, query_type(kind)));
    }
    for _ in 0..record_count {
        let owner = dns_name(bytes, &mut offset, &mut labels)?;
        let kind = word(bytes, offset)?;
        let class = word(bytes, offset + 2)?;
        if kind == 0 || class == 0 {
            return None;
        }
        let length = usize::from(word(bytes, offset + 8)?);
        let start = offset.checked_add(10)?;
        offset = start.checked_add(length)?;
        let data = bytes.get(start..offset)?;
        if kind == 41 {
            if owner != "." {
                return None;
            }
            let mut option = 0;
            while option < data.len() {
                let length = usize::from(word(data, option + 2)?);
                option = option.checked_add(4)?.checked_add(length)?;
                if option > data.len() {
                    return None;
                }
            }
        }
    }
    (offset == bytes.len()).then_some(queries)
}

fn dns_name(bytes: &[u8], offset: &mut usize, labels: &mut HashSet<usize>) -> Option<String> {
    let mut cursor = *offset;
    let mut end = None;
    let mut seen = HashSet::new();
    let mut expanded_length = 1;
    let mut parts = Vec::new();
    loop {
        if seen.len() >= 128 || !seen.insert(cursor) {
            return None;
        }
        let length = *bytes.get(cursor)?;
        if length & 0xc0 == 0xc0 {
            let pointer = usize::from(word(bytes, cursor)? & 0x3fff);
            if pointer >= cursor || pointer < 12 || !labels.contains(&pointer) {
                return None;
            }
            labels.insert(cursor);
            end.get_or_insert(cursor + 2);
            cursor = pointer;
        } else if length & 0xc0 != 0 {
            return None;
        } else {
            labels.insert(cursor);
            cursor += 1;
            if length == 0 {
                *offset = end.unwrap_or(cursor);
                return Some(if parts.is_empty() {
                    ".".to_owned()
                } else {
                    parts.join(".")
                });
            }
            expanded_length += usize::from(length) + 1;
            if expanded_length > 255 {
                return None;
            }
            let label = bytes.get(cursor..cursor + usize::from(length))?;
            let mut rendered = String::new();
            for byte in label {
                if (b'!'..=b'~').contains(byte) && !matches!(byte, b'.' | b'\\') {
                    rendered.push(char::from(*byte));
                } else {
                    use std::fmt::Write;
                    write!(rendered, "\\{byte:03}").ok()?;
                }
            }
            parts.push(rendered);
            cursor += usize::from(length);
        }
    }
}

fn tcp_questions(bytes: &[u8]) -> Option<Vec<(String, String)>> {
    if bytes.is_empty() || bytes.len() > MAX_PAYLOAD {
        return None;
    }
    let mut offset = 0;
    let mut queries = Vec::new();
    while offset < bytes.len() {
        let length = usize::from(word(bytes, offset)?);
        offset += 2;
        let end = offset.checked_add(length)?;
        queries.extend(dns_questions(bytes.get(offset..end)?)?);
        offset = end;
    }
    Some(queries)
}

fn query_type(kind: u16) -> String {
    match kind {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        35 => "NAPTR",
        43 => "DS",
        46 => "RRSIG",
        47 => "NSEC",
        48 => "DNSKEY",
        50 => "NSEC3",
        52 => "TLSA",
        64 => "SVCB",
        65 => "HTTPS",
        251 => "IXFR",
        252 => "AXFR",
        255 => "ANY",
        257 => "CAA",
        _ => return format!("TYPE{kind}"),
    }
    .to_owned()
}

#[cfg(test)]
mod tests {
    use std::fmt::Write;

    use super::*;

    const V4: &str = "{sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr(\"8.8.8.8\")}";
    const V6: &str = "{sa_family=AF_INET6, sin6_port=htons(53), sin6_flowinfo=htonl(0), inet_pton(AF_INET6, \"2001:4860:4860::8888\", &sin6_addr), sin6_scope_id=0}";

    fn observe(
        summary: &mut NetworkSummary,
        pid: Option<u32>,
        syscall: &str,
        args: &str,
        result: &str,
    ) {
        let action = crate::parser_grammar::parse_action(
            pid,
            Some("12:34:56.123456"),
            &format!("{syscall}({args}) = {result}"),
        )
        .unwrap();
        summary.observe(&action);
    }

    fn query(kind: u16) -> Vec<u8> {
        let mut bytes = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        bytes.extend_from_slice(b"\x07example\x03com\0");
        bytes.extend_from_slice(&kind.to_be_bytes());
        bytes.extend_from_slice(&[0, 1]);
        bytes
    }

    fn quoted(bytes: &[u8]) -> String {
        format!(
            "\"{}\"",
            bytes.iter().fold(String::new(), |mut encoded, byte| {
                write!(encoded, "\\{byte:03o}").unwrap();
                encoded
            })
        )
    }

    fn sendto(
        summary: &mut NetworkSummary,
        pid: Option<u32>,
        descriptor: &str,
        payload: &[u8],
        destination: &str,
        result: &str,
    ) {
        observe(
            summary,
            pid,
            "sendto",
            &format!(
                "{descriptor}, {}, {}, MSG_NOSIGNAL, {destination}, 16",
                quoted(payload),
                payload.len()
            ),
            result,
        );
    }

    fn iov(bytes: &[u8]) -> String {
        format!("{{iov_base={}, iov_len={}}}", quoted(bytes), bytes.len())
    }

    fn msg(bytes: &[u8], destination: &str) -> String {
        let split = bytes.len() / 2;
        format!(
            "{{msg_name={destination}, msg_namelen=16, msg_iov=[{}, {}], msg_iovlen=2, msg_controllen=0, msg_flags=0}}",
            iov(&bytes[..split]),
            iov(&bytes[split..])
        )
    }

    #[test]
    fn records_ipv4_ipv6_success_failure_pending_and_unknown_connects() {
        let mut summary = NetworkSummary::default();
        observe(
            &mut summary,
            Some(7),
            "socket",
            "AF_INET6, SOCK_STREAM|SOCK_CLOEXEC, IPPROTO_TCP",
            "3",
        );
        for (addr, result) in [
            (V4, "0"),
            (V6, "-1 ECONNREFUSED (Connection refused)"),
            (V6, "-1 EINPROGRESS (Operation now in progress)"),
            (V4, "-1 EALREADY (Operation already in progress)"),
            (V4, "?"),
        ] {
            observe(
                &mut summary,
                Some(7),
                "connect",
                &format!("3, {addr}, 28"),
                result,
            );
        }
        assert_eq!(
            summary
                .connections
                .iter()
                .map(|row| row.status.as_str())
                .collect::<Vec<_>>(),
            ["success", "failure", "pending", "pending", "unknown"]
        );
        assert_eq!(summary.connections[1].ip, "2001:4860:4860::8888");
        assert_eq!(summary.connections[0].port, 53);
        assert_eq!(summary.connections[0].pid, Some(7));
        assert_eq!(
            summary.connections[0].timestamp.as_deref(),
            Some("12:34:56.123456")
        );
        assert_eq!(summary.connections[0].transport.as_deref(), Some("tcp"));
        assert_eq!(
            summary.connections[2].result,
            "-1 EINPROGRESS (Operation now in progress)"
        );
        assert!(summary.dns_queries.is_empty());
    }

    #[test]
    fn ignores_non_ip_and_malformed_sockaddrs_and_non_connect_network_calls() {
        let mut summary = NetworkSummary::default();
        for addr in [
            "{sa_family=AF_UNIX, sun_path=\"/run/socket\"}",
            "{sa_family=AF_INET, sin_port=htons(99999), sin_addr=inet_addr(\"8.8.8.8\")}",
            "{sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr(\"not an IP\")}",
            "{sa_family=AF_INET, sin_port=htons(53), ...}",
            "NULL",
        ] {
            observe(
                &mut summary,
                None,
                "connect",
                &format!("3, {addr}, 16"),
                "-1 EINVAL (Invalid argument)",
            );
        }
        observe(&mut summary, None, "bind", &format!("3, {V4}, 16"), "0");
        sendto(&mut summary, None, "3", &query(1), V4, "29");
        assert!(summary.connections.is_empty());
        assert_eq!(summary.dns_queries.len(), 1);
        assert_eq!(summary.dns_queries[0].transport, "unknown");
    }

    #[test]
    fn extracts_udp_questions_and_distinguishes_send_outcomes() {
        let mut summary = NetworkSummary::default();
        observe(
            &mut summary,
            Some(11),
            "socket",
            "AF_INET, SOCK_DGRAM|SOCK_NONBLOCK, IPPROTO_UDP",
            "3",
        );
        for result in [
            "29",
            "-1 EAGAIN (Resource temporarily unavailable)",
            "10",
            "?",
            "-1 EINPROGRESS (Operation now in progress)",
        ] {
            sendto(&mut summary, Some(11), "3", &query(28), V6, result);
        }
        assert_eq!(
            summary
                .dns_queries
                .iter()
                .map(|row| row.status.as_str())
                .collect::<Vec<_>>(),
            ["sent", "failed", "partial", "unknown", "pending"]
        );
        let row = &summary.dns_queries[0];
        assert_eq!(row.name, "example.com");
        assert_eq!(row.query_type, "AAAA");
        assert_eq!(row.server, "[2001:4860:4860::8888]:53");
        assert_eq!(row.transport, "udp");
        assert_eq!(row.syscall, "sendto");
        assert_eq!(row.result, "29");
        assert!(summary.connections.is_empty());
    }

    #[test]
    fn connected_write_requires_successful_connect_or_peer_annotation() {
        let payload = query(1);
        let args = format!("3, {}, {}", quoted(&payload), payload.len());
        let mut summary = NetworkSummary::default();
        observe(
            &mut summary,
            Some(10),
            "connect",
            &format!("3, {V4}, 16"),
            "-1 EINPROGRESS (Operation now in progress)",
        );
        observe(&mut summary, Some(10), "write", &args, "29");
        assert!(summary.dns_queries.is_empty());
        observe(
            &mut summary,
            Some(10),
            "connect",
            &format!("3, {V4}, 16"),
            "0",
        );
        observe(&mut summary, Some(11), "write", &args, "29");
        assert!(summary.dns_queries.is_empty());
        observe(&mut summary, Some(10), "write", &args, "29");
        sendto(
            &mut summary,
            Some(10),
            "9<UDP:[127.0.0.1:43210->8.8.8.8:53]>",
            &payload,
            "NULL",
            "29",
        );
        assert_eq!(summary.dns_queries.len(), 2);
        assert_eq!(summary.dns_queries[1].transport, "udp");
    }

    #[test]
    fn extracts_ipv6_annotations_without_confusing_local_port_with_destination() {
        let mut summary = NetworkSummary::default();
        for descriptor in [
            "3<UDPv6:[[::1]:43210->[2001:4860:4860::8888]:53]>",
            "3<UDPv6:[::1:43210->2001:4860:4860::8888:53]>",
        ] {
            sendto(&mut summary, None, descriptor, &query(1), "NULL", "29");
        }
        for descriptor in [
            "3<UDP:[127.0.0.1:53->8.8.8.8:40000]>",
            "3<UDP:[127.0.0.1:53]>",
            "3</path/to/file>",
        ] {
            sendto(&mut summary, None, descriptor, &query(1), "NULL", "29");
        }
        assert_eq!(summary.dns_queries.len(), 2);
        assert!(
            summary
                .dns_queries
                .iter()
                .all(|row| row.server == "[2001:4860:4860::8888]:53")
        );
    }

    #[test]
    fn explicit_send_destination_wins_and_unknown_explicit_destination_fails_closed() {
        let mut summary = NetworkSummary::default();
        observe(&mut summary, None, "connect", &format!("3, {V4}, 16"), "0");
        sendto(&mut summary, None, "3", &query(1), V6, "29");
        sendto(
            &mut summary,
            None,
            "3",
            &query(1),
            "{sa_family=AF_UNIX, sun_path=\"socket\"}",
            "29",
        );
        sendto(
            &mut summary,
            None,
            "3",
            &query(1),
            &V4.replace("htons(53)", "htons(5353)"),
            "29",
        );
        assert_eq!(summary.dns_queries.len(), 1);
        assert_eq!(summary.dns_queries[0].server, "[2001:4860:4860::8888]:53");
    }

    #[test]
    fn decodes_hex_octal_and_mixed_c_escapes_but_not_truncated_strings() {
        let payload = query(1);
        let hex = format!(
            "\"{}\"",
            payload.iter().fold(String::new(), |mut encoded, byte| {
                write!(encoded, "\\x{byte:02x}").unwrap();
                encoded
            })
        );
        let mixed = "\"\\22\\64\\1\\0\\0\\1\\0\\0\\0\\0\\0\\0\\7example\\3com\\0\\0\\1\\0\\1\"";
        let mut summary = NetworkSummary::default();
        for encoded in [quoted(&payload), hex, mixed.to_owned()] {
            observe(
                &mut summary,
                None,
                "sendto",
                &format!("3, {encoded}, 29, 0, {V4}, 16"),
                "29",
            );
        }
        assert_eq!(summary.dns_queries.len(), 3);
        for encoded in [
            format!("{}...", quoted(&payload)),
            quoted(&payload[..20]),
            "\"\\q\"".to_owned(),
            "0x1234".to_owned(),
        ] {
            observe(
                &mut summary,
                None,
                "sendto",
                &format!("3, {encoded}, 29, 0, {V4}, 16"),
                "29",
            );
        }
        assert_eq!(summary.dns_queries.len(), 3);
    }

    #[test]
    fn sendmsg_reassembles_iovecs_and_rejects_omitted_or_mismatched_buffers() {
        let payload = query(65);
        let message = msg(&payload, V4);
        let mut summary = NetworkSummary::default();
        observe(
            &mut summary,
            None,
            "sendmsg",
            &format!("3, {message}, MSG_NOSIGNAL"),
            "29",
        );
        assert_eq!(summary.dns_queries[0].query_type, "HTTPS");
        for bad in [
            message.replace("msg_iovlen=2", "msg_iovlen=3"),
            message.replace("iov_len=14", "iov_len=15"),
            message.replace("iov_len=15}", "iov_len=15}, ..."),
            message.replace("msg_iovlen=2", "msg_iovlen=2, ..."),
        ] {
            observe(&mut summary, None, "sendmsg", &format!("3, {bad}, 0"), "29");
        }
        assert_eq!(summary.dns_queries.len(), 1);
    }

    #[test]
    fn sendmmsg_tracks_each_datagram_result_not_the_batch_count_as_bytes() {
        let payload = query(1);
        let message = msg(&payload, V4);
        let batch =
            format!("[{{msg_hdr={message}, msg_len=29}}, {{msg_hdr={message}, msg_len=0}}]");
        let mut summary = NetworkSummary::default();
        observe(
            &mut summary,
            None,
            "sendmmsg",
            &format!("3, {batch}, 2, 0"),
            "1",
        );
        assert_eq!(summary.dns_queries[0].status, "sent");
        assert_eq!(summary.dns_queries[1].status, "not_sent");
        observe(
            &mut summary,
            None,
            "sendmmsg",
            &format!("3, {batch}, 2, 0"),
            "-1 ENETUNREACH (Network is unreachable)",
        );
        assert!(
            summary.dns_queries[2..]
                .iter()
                .all(|row| row.status == "failed")
        );
        observe(
            &mut summary,
            None,
            "sendmmsg",
            &format!("3, {batch}, 3, 0"),
            "1",
        );
        assert_eq!(summary.dns_queries.len(), 4);
    }

    #[test]
    fn tcp_writev_reassembles_length_framing_and_multiple_messages() {
        let mut payload = Vec::new();
        for kind in [1, 28] {
            let query = query(kind);
            payload.extend_from_slice(&u16::try_from(query.len()).unwrap().to_be_bytes());
            payload.extend_from_slice(&query);
        }
        let mut summary = NetworkSummary::default();
        let annotation = "3<TCP:[127.0.0.1:43210->8.8.8.8:53]>";
        observe(
            &mut summary,
            None,
            "writev",
            &format!(
                "{annotation}, [{}, {}, {}], 3",
                iov(&payload[..1]),
                iov(&payload[1..20]),
                iov(&payload[20..])
            ),
            "62",
        );
        assert_eq!(summary.dns_queries.len(), 2);
        assert_eq!(summary.dns_queries[1].query_type, "AAAA");
        assert!(
            summary
                .dns_queries
                .iter()
                .all(|row| row.transport == "tcp" && row.status == "sent")
        );
        for bad in [&payload[..1], &payload[..payload.len() - 1], &query(1)] {
            observe(
                &mut summary,
                None,
                "write",
                &format!("{annotation}, {}, {}", quoted(bad), bad.len()),
                &bad.len().to_string(),
            );
        }
        assert_eq!(summary.dns_queries.len(), 2);
    }

    #[test]
    fn handles_valid_compression_and_rejects_cycles_forward_and_non_label_pointers() {
        let mut bytes = query(1);
        bytes[5] = 2;
        bytes.extend_from_slice(&[0xc0, 12, 0, 28, 0, 1]);
        let queries = dns_questions(&bytes).unwrap();
        assert_eq!(
            queries,
            [
                ("example.com".to_owned(), "A".to_owned()),
                ("example.com".to_owned(), "AAAA".to_owned())
            ]
        );
        for target in [0, 13, 29, 31, 255] {
            let mut bad = bytes.clone();
            bad[30] = target;
            assert!(dns_questions(&bad).is_none(), "target {target}");
        }
        let mut cycle = vec![0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        cycle.extend_from_slice(&[1, b'a', 0xc0, 12, 0, 1, 0, 1]);
        assert!(dns_questions(&cycle).is_none());
    }

    #[test]
    fn validates_complete_dns_wire_format_and_edns() {
        let base = query(1);
        for end in 0..base.len() {
            assert!(dns_questions(&base[..end]).is_none());
        }
        for (offset, value) in [
            (2, 0x81),
            (2, 3),
            (2, 9),
            (3, 0x40),
            (3, 1),
            (5, 0),
            (5, 2),
            (11, 1),
            (12, 0x40),
            (12, 0x80),
        ] {
            let mut bytes = base.clone();
            bytes[offset] = value;
            assert!(dns_questions(&bytes).is_none(), "byte {offset} = {value}");
        }
        let mut trailing = base.clone();
        trailing.push(0);
        assert!(dns_questions(&trailing).is_none());
        let mut edns = base;
        edns[11] = 1;
        edns.extend_from_slice(&[0, 0, 41, 0x10, 0, 0, 0, 0x80, 0, 0, 0]);
        assert_eq!(dns_questions(&edns).unwrap().len(), 1);
        let mut options = edns.clone();
        *options.last_mut().unwrap() = 5;
        options.extend_from_slice(&[0, 10, 0, 1, 42]);
        assert_eq!(dns_questions(&options).unwrap().len(), 1);
        options[edns.len() + 3] = 2;
        assert!(dns_questions(&options).is_none());
        edns.pop();
        assert!(dns_questions(&edns).is_none());
    }

    #[test]
    fn names_are_ascii_safe_and_unknown_types_are_numeric() {
        let mut bytes = vec![0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        bytes.extend_from_slice(&[5, b'a', b'.', b'\\', b'\n', 255, 0, 0xfd, 0xe8, 0, 1]);
        assert_eq!(
            dns_questions(&bytes).unwrap(),
            [("a\\046\\092\\010\\255".to_owned(), "TYPE65000".to_owned())]
        );
        let mut root = vec![0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        root.extend_from_slice(&[0, 0, 2, 0, 1]);
        assert_eq!(dns_questions(&root).unwrap()[0].0, ".");
    }

    #[test]
    fn close_reuse_disconnect_and_annotations_prevent_stale_destination_attribution() {
        let payload = query(1);
        let write = format!("3, {}, 29", quoted(&payload));
        for (syscall, args, result) in [
            ("close", "3".to_owned(), "0"),
            (
                "close",
                "3".to_owned(),
                "-1 EINTR (Interrupted system call)",
            ),
            ("socket", "AF_UNIX, SOCK_STREAM, 0".to_owned(), "3"),
            ("openat", "AT_FDCWD, \"file\", O_WRONLY".to_owned(), "3"),
            ("connect", "3, {sa_family=AF_UNSPEC}, 16".to_owned(), "0"),
            (
                "connect",
                format!("3, {V6}, 28"),
                "-1 ECONNREFUSED (Connection refused)",
            ),
            ("write", format!("3</file>, {}, 29", quoted(&payload)), "29"),
            (
                "write",
                format!("3<UDP:[127.0.0.1:5555]>, {}, 29", quoted(&payload)),
                "29",
            ),
            ("close_range", "0, 4294967295, 0".to_owned(), "0"),
        ] {
            let mut summary = NetworkSummary::default();
            observe(
                &mut summary,
                Some(1),
                "connect",
                &format!("3, {V4}, 16"),
                "0",
            );
            observe(&mut summary, Some(1), syscall, &args, result);
            observe(&mut summary, Some(1), "write", &write, "29");
            assert!(summary.dns_queries.is_empty(), "{syscall}({args})");
        }
    }

    #[test]
    fn successful_dup_variants_keep_destinations_and_failed_dup_does_not_replace_target() {
        let payload = query(1);
        for (syscall, args) in [
            ("dup", "3"),
            ("dup2", "3, 4"),
            ("dup3", "3, 4, O_CLOEXEC"),
            ("fcntl", "3, F_DUPFD_CLOEXEC, 0"),
        ] {
            let mut summary = NetworkSummary::default();
            observe(&mut summary, None, "connect", &format!("3, {V4}, 16"), "0");
            observe(&mut summary, None, syscall, args, "4");
            observe(&mut summary, None, "close", "3", "0");
            observe(
                &mut summary,
                None,
                "write",
                &format!("4, {}, 29", quoted(&payload)),
                "29",
            );
            assert_eq!(summary.dns_queries.len(), 1, "{syscall}");
            observe(
                &mut summary,
                None,
                "dup2",
                "99, 4",
                "-1 EBADF (Bad file descriptor)",
            );
            observe(
                &mut summary,
                None,
                "write",
                &format!("4, {}, 29", quoted(&payload)),
                "29",
            );
            assert_eq!(summary.dns_queries.len(), 2);
        }
    }

    #[test]
    fn invalidation_is_conservative_for_shared_fds_across_threads() {
        let mut summary = NetworkSummary::default();
        observe(
            &mut summary,
            Some(1),
            "connect",
            &format!("3, {V4}, 16"),
            "0",
        );
        observe(&mut summary, Some(2), "close", "3", "0");
        observe(
            &mut summary,
            Some(1),
            "write",
            &format!("3, {}, 29", quoted(&query(1))),
            "29",
        );
        assert!(summary.dns_queries.is_empty());
    }

    #[test]
    fn rejects_encrypted_dns_and_plaintext_on_other_ports() {
        let mut summary = NetworkSummary::default();
        for port in [443, 853, 5353] {
            sendto(
                &mut summary,
                None,
                "3",
                &query(1),
                &V4.replace("htons(53)", &format!("htons({port})")),
                "29",
            );
        }
        sendto(
            &mut summary,
            None,
            "3",
            b"\x16\x03\x01encrypted TLS",
            V4,
            "16",
        );
        assert!(summary.dns_queries.is_empty());
        assert!(NETWORK_LIMITATIONS.contains("Encrypted DNS"));
    }

    #[test]
    fn bounds_rows_and_socket_bookkeeping_and_skips_internal_state_in_json() {
        let mut summary = NetworkSummary::default();
        for index in 0..MAX_ROWS + 2 {
            if index % 2 == 0 {
                observe(&mut summary, None, "connect", &format!("3, {V4}, 16"), "0");
            } else {
                sendto(&mut summary, None, "3", &query(1), V4, "29");
            }
        }
        assert_eq!(
            summary.connections.len() + summary.dns_queries.len(),
            MAX_ROWS
        );
        assert!(summary.truncated);
        let mut summary = NetworkSummary::default();
        for fd in 0..=MAX_SOCKETS {
            observe(
                &mut summary,
                None,
                "socket",
                "AF_INET, SOCK_DGRAM, 0",
                &fd.to_string(),
            );
        }
        assert!(summary.sockets.len() <= MAX_SOCKETS);
        assert!(summary.truncated);
        let json = serde_json::to_value(&summary).unwrap();
        assert_eq!(json.as_object().unwrap().len(), 3);
        assert!(json.get("sockets").is_none());
    }

    #[test]
    fn reconnecting_or_disconnecting_invalidates_duplicated_socket_peers() {
        for (destination, result) in [
            (V6, "0"),
            ("{sa_family=AF_UNSPEC}", "0"),
            (V4, "-1 ECONNREFUSED (Connection refused)"),
        ] {
            let mut summary = NetworkSummary::default();
            observe(
                &mut summary,
                Some(1),
                "connect",
                &format!("3, {V4}, 16"),
                "0",
            );
            observe(&mut summary, Some(1), "dup", "3", "4");
            observe(
                &mut summary,
                Some(1),
                "connect",
                &format!("5, {V4}, 16"),
                "0",
            );
            observe(
                &mut summary,
                Some(1),
                "connect",
                &format!("3, {destination}, 28"),
                result,
            );
            observe(
                &mut summary,
                Some(1),
                "write",
                &format!("4, {}, 29", quoted(&query(1))),
                "29",
            );
            assert!(summary.dns_queries.is_empty());
            observe(
                &mut summary,
                Some(1),
                "write",
                &format!("5, {}, 29", quoted(&query(1))),
                "29",
            );
            assert_eq!(summary.dns_queries.len(), 1);
        }
    }

    #[test]
    fn connected_sendmsg_and_udp_writev_work_but_receive_calls_never_emit_queries() {
        let mut summary = NetworkSummary::default();
        let payload = query(1);
        let descriptor = "3<UDP:[127.0.0.1:43210->8.8.8.8:53]>";
        observe(
            &mut summary,
            None,
            "read",
            &format!("{descriptor}, {}, 29", quoted(&payload)),
            "29",
        );
        observe(
            &mut summary,
            None,
            "recvfrom",
            &format!("{descriptor}, {}, 29, 0, {V4}, [16]", quoted(&payload)),
            "29",
        );
        assert!(summary.dns_queries.is_empty());
        observe(
            &mut summary,
            None,
            "sendmsg",
            &format!("3, {}, 0", msg(&payload, "NULL")),
            "29",
        );
        observe(
            &mut summary,
            None,
            "writev",
            &format!("3, [{{iov_base=NULL, iov_len=0}}, {}], 2", iov(&payload)),
            "29",
        );
        assert_eq!(summary.dns_queries.len(), 2);
        assert!(
            summary
                .dns_queries
                .iter()
                .all(|row| row.transport == "udp" && row.status == "sent")
        );
    }

    #[test]
    fn transport_is_not_guessed_from_sock_stream_or_sendto_alone() {
        let mut summary = NetworkSummary::default();
        observe(
            &mut summary,
            None,
            "socket",
            "AF_INET, SOCK_STREAM, IPPROTO_SCTP",
            "3",
        );
        observe(&mut summary, None, "connect", &format!("3, {V4}, 16"), "0");
        assert!(summary.connections[0].transport.is_none());
        sendto(&mut summary, None, "3", &query(1), V4, "29");
        assert_eq!(summary.dns_queries[0].transport, "unknown");
    }

    #[test]
    fn compressed_suffixes_and_maximum_length_names_are_validated() {
        let mut bytes = query(1);
        bytes[5] = 2;
        bytes.extend_from_slice(&[3, b'w', b'w', b'w', 0xc0, 12, 0, 1, 0, 1]);
        assert_eq!(dns_questions(&bytes).unwrap()[1].0, "www.example.com");
        for last_length in [61, 62] {
            let mut bytes = vec![0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
            for length in [63, 63, 63, last_length] {
                bytes.push(length);
                bytes.extend(std::iter::repeat_n(b'a', usize::from(length)));
            }
            bytes.extend_from_slice(&[0, 0, 1, 0, 1]);
            assert_eq!(dns_questions(&bytes).is_some(), last_length == 61);
        }
    }

    #[test]
    fn oversized_trace_text_clears_tracking_and_discloses_omissions() {
        let mut summary = NetworkSummary::default();
        observe(&mut summary, None, "connect", &format!("3, {V4}, 16"), "0");
        observe(
            &mut summary,
            None,
            "write",
            &format!("3, \"{}\", 262145", "a".repeat(MAX_TEXT + 1)),
            "262145",
        );
        assert!(summary.truncated);
        assert!(summary.sockets.is_empty());
    }

    #[test]
    fn arbitrary_payloads_do_not_panic() {
        let mut seed = 0x1234_5678_u32;
        for length in 0..512 {
            let mut bytes = Vec::new();
            for _ in 0..length {
                seed ^= seed << 13;
                seed ^= seed >> 17;
                seed ^= seed << 5;
                bytes.push(seed.to_le_bytes()[0]);
            }
            dns_questions(&bytes);
            tcp_questions(&bytes);
        }
    }
}
