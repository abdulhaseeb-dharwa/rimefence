//! Address classes used to tell lateral movement from command and control.

use std::net::IpAddr;

/// Where an outbound connection goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddrClass {
    Loopback,
    /// Cloud metadata endpoint (169.254.169.254 and the IPv6 form).
    Metadata,
    /// Private ranges: cluster services, pods and nodes.
    Private,
    Public,
    /// Not an IP literal (a socket path or a name).
    Other,
}

/// Classifies an address string.
pub fn classify(addr: &str) -> AddrClass {
    let Ok(ip) = addr.parse::<IpAddr>() else {
        return AddrClass::Other;
    };
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_loopback() {
                AddrClass::Loopback
            } else if v4.octets() == [169, 254, 169, 254] {
                AddrClass::Metadata
            } else if v4.is_private() || v4.is_link_local() || is_cgnat(v4.octets()) {
                AddrClass::Private
            } else {
                AddrClass::Public
            }
        }
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            if v6.is_loopback() {
                AddrClass::Loopback
            } else if v6.segments() == [0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254] {
                AddrClass::Metadata
            } else if (first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80 {
                AddrClass::Private
            } else {
                AddrClass::Public
            }
        }
    }
}

fn is_cgnat(o: [u8; 4]) -> bool {
    o[0] == 100 && (64..128).contains(&o[1])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classes() {
        assert_eq!(classify("127.0.0.1"), AddrClass::Loopback);
        assert_eq!(classify("169.254.169.254"), AddrClass::Metadata);
        assert_eq!(classify("10.96.0.10"), AddrClass::Private);
        assert_eq!(classify("172.18.0.2"), AddrClass::Private);
        assert_eq!(classify("100.64.1.1"), AddrClass::Private);
        assert_eq!(classify("203.0.113.9"), AddrClass::Public);
        assert_eq!(classify("fd00::1"), AddrClass::Private);
        assert_eq!(classify("2001:db8::1"), AddrClass::Public);
        assert_eq!(classify("/run/x.sock"), AddrClass::Other);
    }
}
