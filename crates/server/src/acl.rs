//! Address-prefix access control lists.

use std::net::IpAddr;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Acl {
    nets: Vec<(IpAddr, u8)>,
}

impl Acl {
    /// Parses entries such as `10.0.0.0/8`, `::1/128` or a bare address.
    pub fn parse<S: AsRef<str>>(entries: &[S]) -> Result<Acl, String> {
        let mut nets = Vec::new();
        for entry in entries {
            let entry = entry.as_ref().trim();
            let (addr, len) = match entry.split_once('/') {
                Some((a, l)) => (a, Some(l)),
                None => (entry, None),
            };
            let ip: IpAddr = addr
                .parse()
                .map_err(|_| format!("invalid address in ACL entry {entry:?}"))?;
            let max = if ip.is_ipv4() { 32 } else { 128 };
            let len = match len {
                Some(l) => l
                    .parse::<u8>()
                    .ok()
                    .filter(|l| *l <= max)
                    .ok_or_else(|| format!("invalid prefix length in ACL entry {entry:?}"))?,
                None => max,
            };
            // Clients are compared in canonical form (IPv4-mapped IPv6 as
            // IPv4), so store mapped entries that way too.
            let (ip, len) = match ip {
                IpAddr::V6(v6) if len >= 96 => match v6.to_ipv4_mapped() {
                    Some(v4) => (IpAddr::V4(v4), len - 96),
                    None => (ip, len),
                },
                _ => (ip, len),
            };
            nets.push((ip, len));
        }
        Ok(Acl { nets })
    }

    pub fn allows(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        self.nets
            .iter()
            .any(|(net, len)| prefix_match(*net, *len, ip))
    }
}

#[cfg(test)]
mod mapped_tests {
    use super::*;

    #[test]
    fn ipv4_mapped_entries_match_ipv4_clients() {
        let acl = Acl::parse(&["::ffff:10.0.0.0/104"]).unwrap();
        assert!(acl.allows("10.1.2.3".parse().unwrap()));
        assert!(acl.allows("::ffff:10.1.2.3".parse().unwrap()));
        assert!(!acl.allows("11.0.0.1".parse().unwrap()));
    }
}

fn prefix_match(net: IpAddr, len: u8, ip: IpAddr) -> bool {
    match (net, ip) {
        (IpAddr::V4(n), IpAddr::V4(i)) => {
            let mask = if len == 0 { 0 } else { u32::MAX << (32 - len) };
            u32::from(n) & mask == u32::from(i) & mask
        }
        (IpAddr::V6(n), IpAddr::V6(i)) => {
            let mask = if len == 0 {
                0
            } else {
                u128::MAX << (128 - len)
            };
            u128::from(n) & mask == u128::from(i) & mask
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_prefixes() {
        let acl = Acl::parse(&["10.0.0.0/8", "192.168.1.5", "fd00::/8"]).unwrap();
        assert!(acl.allows("10.20.30.40".parse().unwrap()));
        assert!(acl.allows("192.168.1.5".parse().unwrap()));
        assert!(!acl.allows("192.168.1.6".parse().unwrap()));
        assert!(acl.allows("fd12::1".parse().unwrap()));
        assert!(!acl.allows("2001:db8::1".parse().unwrap()));
        // IPv4-mapped IPv6 addresses match IPv4 entries.
        assert!(acl.allows("::ffff:10.1.1.1".parse().unwrap()));
        assert!(
            Acl::parse(&["0.0.0.0/0"])
                .unwrap()
                .allows("8.8.8.8".parse().unwrap())
        );
        assert!(!Acl::default().allows("127.0.0.1".parse().unwrap()));
    }

    #[test]
    fn rejects_bad_entries() {
        assert!(Acl::parse(&["10.0.0.0/33"]).is_err());
        assert!(Acl::parse(&["not-an-ip"]).is_err());
    }
}
