//! The local network this machine is on, for `--my-network`.

use std::net::{IpAddr, Ipv4Addr, UdpSocket};

#[derive(Debug, Clone)]
pub struct Interface {
    pub name: String,
    pub ip: Ipv4Addr,
    pub prefix: u8,
    /// A tunnel: a VPN, not the network around this machine.
    pub point_to_point: bool,
}

/// Bridges to containers and virtual machines, and tunnels by their usual names.
const NOT_LOCAL: [&str; 8] = [
    "docker",
    "br-",
    "veth",
    "virbr",
    "tun",
    "wg",
    "tailscale",
    "zt",
];

/// The network of the first private card, or of the one `from` belongs to. Never
/// wider than /24: that is the part around this machine.
pub fn choose(cards: &[Interface], from: Option<Ipv4Addr>) -> Option<String> {
    let local: Vec<&Interface> = cards
        .iter()
        .filter(|card| card.ip.is_private() && !card.point_to_point)
        .filter(|card| !NOT_LOCAL.iter().any(|p| card.name.starts_with(p)))
        .collect();
    let card = local
        .iter()
        .find(|card| Some(card.ip) == from)
        .or(local.first())?;
    let prefix = card.prefix.clamp(24, 32);
    let network = u32::from(card.ip) & (u32::MAX << (32 - prefix));
    Some(format!("{}/{prefix}", Ipv4Addr::from(network)))
}

/// The IPv4 cards that are up.
fn cards() -> Vec<Interface> {
    let mut cards = Vec::new();
    let mut list = std::ptr::null_mut();
    // SAFETY: getifaddrs fills `list` with a linked list that stays valid until
    // freeifaddrs; the addresses are read only when present and marked AF_INET.
    unsafe {
        if libc::getifaddrs(&mut list) != 0 {
            return cards;
        }
        let mut next = list;
        while let Some(entry) = next.as_ref() {
            next = entry.ifa_next;
            let flags = entry.ifa_flags as i32;
            if flags & libc::IFF_UP == 0
                || entry.ifa_addr.is_null()
                || entry.ifa_netmask.is_null()
                || i32::from((*entry.ifa_addr).sa_family) != libc::AF_INET
            {
                continue;
            }
            let read = |addr: *const libc::sockaddr| {
                let addr = &*addr.cast::<libc::sockaddr_in>();
                u32::from_be(addr.sin_addr.s_addr)
            };
            cards.push(Interface {
                name: std::ffi::CStr::from_ptr(entry.ifa_name)
                    .to_string_lossy()
                    .into_owned(),
                ip: Ipv4Addr::from(read(entry.ifa_addr)),
                prefix: read(entry.ifa_netmask).count_ones() as u8,
                point_to_point: flags & libc::IFF_POINTOPOINT != 0,
            });
        }
        libc::freeifaddrs(list);
    }
    cards
}

/// The source address of the default route. Sends nothing.
fn route_source() -> Option<Ipv4Addr> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("192.0.2.1:9").ok()?;
    match socket.local_addr().ok()?.ip() {
        IpAddr::V4(ip) => Some(ip),
        IpAddr::V6(_) => None,
    }
}

pub fn mine() -> Option<String> {
    choose(&cards(), route_source())
}
