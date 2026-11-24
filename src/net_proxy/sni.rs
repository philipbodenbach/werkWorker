//! Bounded TLS ClientHello parser that extracts only the SNI host name. No TLS library.

/// Largest TLS record body accepted for the first record.
pub const MAX_RECORD: usize = 16_384;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Sni {
    /// More bytes are needed.
    Incomplete,
    /// ClientHello with a host name (lowercased, trailing dot stripped).
    Name(String),
    /// ClientHello without a server_name extension.
    Missing,
    /// ClientHello carries `encrypted_client_hello`; the outer SNI cannot be trusted.
    Ech,
    /// Not a (single-record) ClientHello or malformed.
    NotTls,
}

struct Cursor<'a>(&'a [u8]);
impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Some(a)
    }
    fn u8(&mut self) -> Option<usize> {
        self.take(1).map(|b| b[0] as usize)
    }
    fn u16(&mut self) -> Option<usize> {
        self.take(2)
            .map(|b| u16::from_be_bytes([b[0], b[1]]) as usize)
    }
    fn u24(&mut self) -> Option<usize> {
        self.take(3)
            .map(|b| ((b[0] as usize) << 16) | ((b[1] as usize) << 8) | b[2] as usize)
    }
}

pub fn parse_client_hello(buf: &[u8]) -> Sni {
    if buf.first().is_some_and(|b| *b != 0x16) || buf.get(1).is_some_and(|b| *b != 3) {
        return Sni::NotTls;
    }
    if buf.len() < 5 {
        return Sni::Incomplete;
    }
    let len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if len == 0 || len > MAX_RECORD {
        return Sni::NotTls;
    }
    if buf.len() < 5 + len {
        return Sni::Incomplete;
    }
    parse_handshake(&buf[5..5 + len]).unwrap_or(Sni::NotTls)
}

fn parse_handshake(record: &[u8]) -> Option<Sni> {
    let mut c = Cursor(record);
    if c.u8()? != 1 {
        return None;
    }
    let hs_len = c.u24()?;
    let mut h = Cursor(c.take(hs_len)?); // fragmented hellos are rejected
    h.take(2 + 32)?;
    let sid = h.u8()?;
    h.take(sid)?;
    let suites = h.u16()?;
    h.take(suites)?;
    let comp = h.u8()?;
    h.take(comp)?;
    if h.0.is_empty() {
        return Some(Sni::Missing);
    }
    let ext_len = h.u16()?;
    let mut exts = Cursor(h.take(ext_len)?);
    let (mut name, mut ech) = (None, false);
    while !exts.0.is_empty() {
        let ty = exts.u16()?;
        let len = exts.u16()?;
        let mut body = Cursor(exts.take(len)?);
        if ty == 0xfe0d {
            ech = true;
        }
        if ty != 0 || name.is_some() {
            continue;
        }
        let list_len = body.u16()?;
        let mut list = Cursor(body.take(list_len)?);
        while !list.0.is_empty() {
            let name_type = list.u8()?;
            let n = list.u16()?;
            let raw = list.take(n)?;
            if name_type == 0 {
                let raw = std::str::from_utf8(raw).ok()?;
                if !raw.is_ascii() || raw.is_empty() {
                    return None;
                }
                let raw = raw.strip_suffix('.').unwrap_or(raw);
                name = Some(raw.to_ascii_lowercase());
                break;
            }
        }
    }
    Some(if ech {
        Sni::Ech
    } else {
        name.map_or(Sni::Missing, Sni::Name)
    })
}

/// Minimal ClientHello with an optional SNI, for tests.
#[cfg(test)]
pub fn build_client_hello(sni: Option<&str>) -> Vec<u8> {
    build_hello(sni, false)
}

#[cfg(test)]
pub fn build_hello(sni: Option<&str>, ech: bool) -> Vec<u8> {
    let mut ext = Vec::new();
    if ech {
        ext.extend(0xfe0du16.to_be_bytes());
        ext.extend(3u16.to_be_bytes());
        ext.extend([1, 2, 3]);
    }
    if let Some(name) = sni {
        let n = name.as_bytes();
        let mut list = vec![0u8];
        list.extend((n.len() as u16).to_be_bytes());
        list.extend(n);
        let mut body = (list.len() as u16).to_be_bytes().to_vec();
        body.extend(list);
        ext.extend(0u16.to_be_bytes());
        ext.extend((body.len() as u16).to_be_bytes());
        ext.extend(body);
    }
    let mut hello = vec![3, 3];
    hello.extend([7u8; 32]);
    hello.push(0);
    hello.extend(2u16.to_be_bytes());
    hello.extend([0x13, 0x01]);
    hello.extend([1, 0]);
    hello.extend((ext.len() as u16).to_be_bytes());
    hello.extend(ext);
    let mut hs = vec![1u8];
    hs.extend(&(hello.len() as u32).to_be_bytes()[1..]);
    hs.extend(hello);
    let mut rec = vec![0x16, 3, 1];
    rec.extend((hs.len() as u16).to_be_bytes());
    rec.extend(hs);
    rec
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_name_and_handles_edges() {
        let hello = build_client_hello(Some("Index.Crates.IO."));
        assert_eq!(
            parse_client_hello(&hello),
            Sni::Name("index.crates.io".into())
        );
        assert_eq!(parse_client_hello(&build_client_hello(None)), Sni::Missing);
        assert_eq!(
            parse_client_hello(&build_hello(Some("a.test"), true)),
            Sni::Ech
        );
        assert_eq!(
            parse_client_hello(&hello[..hello.len() - 1]),
            Sni::Incomplete
        );
        assert_eq!(parse_client_hello(&hello[..3]), Sni::Incomplete);
        assert_eq!(parse_client_hello(b"GET / HTTP/1.1\r\n\r\n"), Sni::NotTls);
        assert_eq!(parse_client_hello(b"\x16\x03\x01\xff\xff"), Sni::NotTls);
        // Corrupted inner structure inside a complete record is malformed.
        let mut bad = hello.clone();
        bad[7] = 0xff;
        assert_eq!(parse_client_hello(&bad), Sni::NotTls);
    }
}
