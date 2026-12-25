use std::net::{IpAddr, Ipv6Addr};

use axum::http::HeaderMap;

/// The address to apply limits to.
///
/// The header is believed only when the connection comes from a trusted proxy, and only
/// its last entry, which is the one that proxy added. The rest can be made up.
pub fn client_address(peer: IpAddr, headers: &HeaderMap, trusted_proxies: &[IpAddr]) -> IpAddr {
    let peer = peer.to_canonical();
    let forwarded = headers
        .get_all("x-forwarded-for")
        .iter()
        .next_back()
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.rsplit(',').next())
        .and_then(|value| value.trim().parse::<IpAddr>().ok());

    let address = match forwarded {
        Some(address) if trusted_proxies.contains(&peer) => address.to_canonical(),
        _ => peer,
    };
    group(address)
}

/// One person usually controls a whole IPv6 `/64`.
fn group(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V4(_) => address,
        IpAddr::V6(address) => {
            let prefix = u128::from(address) & !u128::from(u64::MAX);
            Ipv6Addr::from(prefix).into()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn address(peer: &str, forwarded: &str, trusted: &str) -> String {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", forwarded.parse().unwrap());
        client_address(peer.parse().unwrap(), &headers, &[trusted.parse().unwrap()]).to_string()
    }

    #[test]
    fn only_a_trusted_proxy_can_set_the_address() {
        assert_eq!(address("9.9.9.9", "1.1.1.1", "127.0.0.1"), "9.9.9.9");
        assert_eq!(address("127.0.0.1", "1.1.1.1", "127.0.0.1"), "1.1.1.1");
        assert_eq!(
            address("::ffff:127.0.0.1", "8.8.8.8, 1.1.1.1", "127.0.0.1"),
            "1.1.1.1"
        );
        assert_eq!(address("127.0.0.1", "nothing", "127.0.0.1"), "127.0.0.1");
    }

    #[test]
    fn ipv6_addresses_share_their_prefix() {
        assert_eq!(address("2001:db8::1", "", "127.0.0.1"), "2001:db8::");
        assert_eq!(address("2001:db8:0:0:9::1", "", "127.0.0.1"), "2001:db8::");
        assert_eq!(
            address("2001:db8:0:1::1", "", "127.0.0.1"),
            "2001:db8:0:1::"
        );
    }
}
