//! Which address the depot listens on.
//!
//! A depot must not be reachable from the internet. By default it binds to
//! this machine's Tailscale address (the first IPv4 address in Tailscale's
//! `100.64.0.0/10` range on any interface), so only the person's tailnet
//! reaches it; without one, to `127.0.0.1`. An unspecified address
//! (`0.0.0.0`, `::`) is refused unless `allow_any_address` is set, which
//! the container needs (inside it, the published port's host address does
//! the limiting; see `deploy/depot/`).

use std::net::{IpAddr, Ipv4Addr};

/// Whether `ip` is in `100.64.0.0/10` (carrier-grade NAT space, which
/// Tailscale uses for node addresses).
#[must_use]
pub fn is_tailscale_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 100 && (o[1] & 0xC0) == 64
}

/// This machine's Tailscale IPv4 address, if an interface has one.
#[must_use]
pub fn tailscale_address() -> Option<IpAddr> {
    let addrs = if_addrs::get_if_addrs().ok()?;
    let mut found: Vec<Ipv4Addr> = addrs
        .into_iter()
        .filter_map(|i| match i.ip() {
            IpAddr::V4(v4) if is_tailscale_v4(v4) => Some(v4),
            _ => None,
        })
        .collect();
    found.sort();
    found.first().copied().map(IpAddr::V4)
}

/// The address to bind: `configured` if set (refusing an unspecified
/// address unless `allow_any`), else `detected` (the Tailscale address),
/// else loopback.
pub fn choose_bind(
    configured: Option<IpAddr>,
    allow_any: bool,
    detected: Option<IpAddr>,
) -> Result<IpAddr, String> {
    match configured {
        Some(ip) if ip.is_unspecified() && !allow_any => Err(format!(
            "refusing to listen on {ip}: that reaches every network this machine is on. \
             Bind to the Tailscale address, or set allow_any_address if something else \
             (a container's published port) limits who can connect"
        )),
        Some(ip) => Ok(ip),
        None => Ok(detected.unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))),
    }
}

/// `http://<ip>:<port>` (IPv6 in brackets).
#[must_use]
pub fn base_url(ip: IpAddr, port: u16) -> String {
    match ip {
        IpAddr::V4(v4) => format!("http://{v4}:{port}"),
        IpAddr::V6(v6) => format!("http://[{v6}]:{port}"),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn tailscale_range() {
        assert!(is_tailscale_v4("100.64.0.1".parse().unwrap()));
        assert!(is_tailscale_v4("100.127.255.254".parse().unwrap()));
        assert!(!is_tailscale_v4("100.128.0.1".parse().unwrap()));
        assert!(!is_tailscale_v4("100.63.255.255".parse().unwrap()));
        assert!(!is_tailscale_v4("192.168.1.1".parse().unwrap()));
    }

    #[test]
    fn binding_rules() {
        let ts: IpAddr = "100.100.1.2".parse().unwrap();
        assert_eq!(choose_bind(None, false, Some(ts)).unwrap(), ts);
        assert_eq!(
            choose_bind(None, false, None).unwrap(),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        );
        assert!(choose_bind(Some("0.0.0.0".parse().unwrap()), false, Some(ts)).is_err());
        assert!(choose_bind(Some("::".parse().unwrap()), false, None).is_err());
        assert!(choose_bind(Some("0.0.0.0".parse().unwrap()), true, None).is_ok());
        let lan: IpAddr = "192.168.1.5".parse().unwrap();
        assert_eq!(choose_bind(Some(lan), false, Some(ts)).unwrap(), lan);
        assert_eq!(base_url("::1".parse().unwrap(), 8740), "http://[::1]:8740");
    }
}
