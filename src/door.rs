use std::{
    net::{IpAddr, Ipv6Addr, Shutdown, TcpStream},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

/// The most connections at a time whose client certificate isn't verified yet.
const STRANGERS: usize = 64;
/// The most connections at a time whose client certificate is verified.
const KNOWN: usize = 32;

#[derive(Default)]
struct Inside {
    next: u64,
    strangers: Vec<(u64, IpAddr, Arc<TcpStream>)>,
    known: usize,
}

/// Strangers and devices have places of their own. One stranger too many ends the oldest of the network that has the
/// most, so whoever waits without a word makes room for whoever comes.
#[derive(Clone, Default)]
pub struct Door(Arc<Mutex<Inside>>);

pub struct Guest {
    door: Door,
    id: u64,
    known: bool,
}

/// Whoever has one IPv6 address has all of its /64.
fn network(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(ip) => Ipv6Addr::from_bits(ip.to_bits() >> 64 << 64).into(),
        ip => ip,
    }
}

/// The first of those that occur most often.
fn crowded(sources: &[IpAddr]) -> usize {
    let count = |at: &usize| sources.iter().filter(|ip| **ip == sources[*at]).count();
    (0..sources.len()).rev().max_by_key(count).unwrap_or(0)
}

impl Door {
    fn inside(&self) -> MutexGuard<'_, Inside> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn enter(&self, socket: &Arc<TcpStream>, ip: IpAddr) -> Guest {
        let mut inside = self.inside();
        if inside.strangers.len() >= STRANGERS {
            let sources: Vec<_> = inside.strangers.iter().map(|(_, from, _)| *from).collect();
            let (_, _, oldest) = inside.strangers.remove(crowded(&sources));
            // Its thread waits for this socket, and ends with it.
            let _ = oldest.shutdown(Shutdown::Both);
        }
        let id = inside.next;
        inside.next += 1;
        inside.strangers.push((id, network(ip), socket.clone()));
        Guest {
            door: self.clone(),
            id,
            known: false,
        }
    }
}

impl Guest {
    /// Takes the place of a device, once the certificate is verified. False if there is none, or it was sent away.
    pub fn admit(&mut self) -> bool {
        let mut inside = self.door.inside();
        let count = inside.strangers.len();
        inside.strangers.retain(|(id, ..)| *id != self.id);
        if inside.strangers.len() < count && inside.known < KNOWN {
            inside.known += 1;
            self.known = true;
        }
        self.known
    }
}

impl Drop for Guest {
    fn drop(&mut self) {
        let mut inside = self.door.inside();
        if self.known {
            inside.known -= 1;
        } else {
            inside.strangers.retain(|(id, ..)| *id != self.id);
        }
    }
}

#[test]
fn strangers_take_places_from_each_other_and_none_from_devices() -> std::io::Result<()> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let socket = Arc::new(TcpStream::connect(listener.local_addr()?)?);
    let door = Door::default();
    let enter = |ip: &str| door.enter(&socket, ip.parse().unwrap());
    let mut first = enter("10.0.0.1");
    let mut crowd: Vec<_> = (0..STRANGERS).map(|_| enter("10.0.0.2")).collect();
    assert_eq!(door.inside().strangers.len(), STRANGERS);
    assert!(!crowd[0].admit(), "the oldest of the crowd is gone");
    assert!(first.admit(), "older, but alone");
    let mut devices: Vec<_> = (0..KNOWN)
        .map(|_| {
            let mut device = enter("10.0.0.1");
            (device.admit(), device)
        })
        .collect();
    let admitted = devices.iter().filter(|(is_in, _)| *is_in).count();
    assert_eq!(admitted, KNOWN - 1, "one place is taken by the first");
    crowd.extend((0..2 * STRANGERS).map(|_| enter("10.0.0.2")));
    assert_eq!(door.inside().known, KNOWN);
    devices.clear();
    drop((first, crowd));
    let inside = door.inside();
    assert_eq!((inside.known, inside.strangers.len()), (0, 0));
    Ok(())
}

#[test]
fn the_oldest_of_the_most_crowded_network_goes_first() {
    let ips = |all: &str| -> Vec<IpAddr> {
        all.split(' ')
            .map(|ip| network(ip.parse().unwrap()))
            .collect()
    };
    for (all, at) in [
        ("10.0.0.1 10.0.0.2 10.0.0.2", 1),
        ("10.0.0.1 10.0.0.2 10.0.0.3", 0),
        ("2001:db8::1 2001:db8:0:1::1 2001:db8:0:1::2", 1),
        ("10.0.0.2 10.0.0.1 ::ffff:10.0.0.1", 1),
    ] {
        assert_eq!(crowded(&ips(all)), at, "{all}");
    }
}
