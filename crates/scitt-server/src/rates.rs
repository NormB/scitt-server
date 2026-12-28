// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! How much one address can ask for, how many connections and how much memory for
//! answers it can hold, and how much one issuer can register (SRV-408, SRV-411).
//!
//! Requests and entries are limited by a number for each minute. Who has not asked
//! for a minute can send that many at once, and gets them back evenly. All that is
//! kept of a client is one point in time: when it will have its whole number again.

use std::collections::HashMap;
use std::fmt;
use std::hash::{BuildHasher as _, RandomState};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroU32;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use hyper::HeaderMap;
use scitt::tree::Hash;

use crate::metrics::RateNumbers;
use crate::{Error, Refusal};

/// The places for addresses are in groups. A random hash says which group is
/// that of an address, so nobody can choose one to fill.
const GROUPS: usize = 8192;
const PLACES: usize = 8;

const FORWARDED_FOR: &str = "x-forwarded-for";

const MINUTE: Duration = Duration::from_secs(60);

/// What [`serve`](crate::serve) lets one client take from the others. `None` as a
/// number is no limit. Of these, [`serve_witness`](crate::serve_witness) has only the
/// limit of [`connections`](Self::connections_per_address) and the
/// [`trusted_proxy`](Self::trusted_proxy).
///
/// An IPv6 address counts together with all others of its /64. A loopback address is
/// that of a program on this machine and has no limits, unless it is that of a
/// [`trusted_proxy`](Self::trusted_proxy).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientLimits {
    address: Option<NonZeroU32>,
    networks: Vec<(Network, Option<NonZeroU32>)>,
    issuer: Option<NonZeroU32>,
    issuers: HashMap<String, Option<NonZeroU32>>,
    connections: PerAddress,
    proxies: Vec<Network>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PerAddress {
    /// A quarter of all that the service takes.
    Quarter,
    Number(Option<NonZeroU32>),
}

impl ClientLimits {
    /// Requests a minute from one address, if nothing else is said: 200 a second.
    ///
    /// A registration and a receipt take the most time of the processor, about half
    /// a millisecond each with ML-DSA-65 (measured on a 14-core arm64 at 2.6 GHz). So
    /// one address that uses all of this keeps a tenth of one core busy.
    pub const REQUESTS_PER_MINUTE: NonZeroU32 = NonZeroU32::new(12_000).unwrap();
    /// New entries a minute of one issuer, if nothing else is said: 100 a second.
    ///
    /// This is about the disk, because entries stay for ever. One takes 4 to 5 KB
    /// with ML-DSA-65, so an issuer that uses all of this for a whole day adds about
    /// 40 GB.
    pub const ENTRIES_PER_MINUTE: NonZeroU32 = NonZeroU32::new(6000).unwrap();

    /// Takes this many requests a minute from one address, whatever they ask for.
    /// Those over it get 429 with `Retry-After`.
    #[must_use]
    pub const fn requests_per_minute(mut self, requests: Option<NonZeroU32>) -> Self {
        self.address = requests;
        self
    }

    /// Takes another number from each address of a network. Of several networks that
    /// have an address, the smallest counts.
    ///
    /// # Errors
    ///
    /// [`Error`] if the network has a number already, or if it is smaller than an IPv6
    /// /64, whose addresses all count as one.
    pub fn requests_per_minute_from(
        mut self,
        network: Network,
        requests: Option<NonZeroU32>,
    ) -> Result<Self, Error> {
        if !is_ipv4(network.first) && network.mask.count_ones() > 64 {
            let text =
                format!("{network}: the addresses of an IPv6 /64 count as one, so name that");
            return Err(Error::new(text));
        }
        if self.networks.iter().any(|(known, _)| *known == network) {
            return Err(Error::new(format!("there are two limits for {network}")));
        }
        self.networks.push((network, requests));
        Ok(self)
    }

    /// Registers this many new entries a minute of one issuer. The others get 429
    /// with `Retry-After`.
    #[must_use]
    pub const fn entries_per_minute(mut self, entries: Option<NonZeroU32>) -> Self {
        self.issuer = entries;
        self
    }

    /// Registers another number of entries of the issuer `name`.
    #[must_use]
    pub fn entries_per_minute_of(mut self, name: &str, entries: Option<NonZeroU32>) -> Self {
        self.issuers.insert(name.to_owned(), entries);
        self
    }

    /// Lets one address have this many connections at a time. One more is closed
    /// without an answer. If nothing is said, it is a quarter of all that the
    /// service takes.
    #[must_use]
    pub const fn connections_per_address(mut self, connections: Option<NonZeroU32>) -> Self {
        self.connections = PerAddress::Number(connections);
        self
    }

    /// The connections that one address can have, of `total`.
    pub(crate) fn connections_of(&self, total: u32) -> Option<NonZeroU32> {
        match self.connections {
            PerAddress::Quarter => NonZeroU32::new((total / 4).max(1)),
            PerAddress::Number(number) => number,
        }
    }

    /// Believes what the proxies of this network say in `X-Forwarded-For`: a
    /// request from one counts for the last address there that is not one of a
    /// trusted proxy. **A proxy has to add the address of its client itself, and no
    /// client may have an address of the network**: it could name any other one. The
    /// connections of the proxies are not limited.
    #[must_use]
    pub fn trusted_proxy(mut self, proxies: Network) -> Self {
        self.proxies.push(proxies);
        self
    }
}

impl Default for ClientLimits {
    fn default() -> Self {
        Self {
            address: Some(Self::REQUESTS_PER_MINUTE),
            networks: Vec::new(),
            issuer: Some(Self::ENTRIES_PER_MINUTE),
            issuers: HashMap::new(),
            connections: PerAddress::Quarter,
            proxies: Vec::new(),
        }
    }
}

/// The addresses that begin with the same bits, written as `192.0.2.0/24` or
/// `2001:db8::/32`. An address alone is a network with only that one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Network {
    /// In the IPv6 form, as all addresses here.
    first: u128,
    mask: u128,
}

fn bits_of(address: IpAddr) -> u128 {
    match address.to_canonical() {
        IpAddr::V4(address) => address.to_ipv6_mapped().to_bits(),
        IpAddr::V6(address) => address.to_bits(),
    }
}

impl Network {
    /// The addresses that begin with the first `prefix` bits of `address`.
    ///
    /// # Errors
    ///
    /// [`Error`] if the address has fewer bits.
    pub fn new(address: IpAddr, prefix: u8) -> Result<Self, Error> {
        let address = address.to_canonical();
        let longest = if address.is_ipv4() { 32 } else { 128 };
        let Some(free) = u32::checked_sub(longest, prefix.into()) else {
            let text = format!("{address}/{prefix}: the prefix has at most {longest} bits");
            return Err(Error::new(text));
        };
        let mask = u128::MAX.checked_shl(free).unwrap_or(0);
        Ok(Self { first: bits_of(address) & mask, mask })
    }

    /// Whether only programs on this machine have the addresses of the network, or of
    /// the /64 that it is in.
    #[must_use]
    pub fn is_loopback(&self) -> bool {
        let loopback = Ipv4Addr::LOCALHOST.to_ipv6_mapped().to_bits() >> 24;
        let is_64 = self.mask.count_ones() >= 64;
        (is_64 && self.first >> 64 == 0 && !is_ipv4(self.first))
            || (self.mask.count_ones() >= 104 && self.first >> 24 == loopback)
    }

    fn has(&self, address: u128) -> bool {
        // ::/0 has the IPv4 addresses in their IPv6 form too, and does not mean them.
        address & self.mask == self.first && is_ipv4(address) == is_ipv4(self.first)
    }
}

impl From<IpAddr> for Network {
    fn from(address: IpAddr) -> Self {
        Self { first: bits_of(address), mask: u128::MAX }
    }
}

impl FromStr for Network {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self, Error> {
        let wrong = || Error::new("a network is an address, or an address, a slash and a number");
        let Some((address, prefix)) = text.split_once('/') else {
            return text.parse::<IpAddr>().map(Self::from).map_err(|_| wrong());
        };
        let address = address.parse().map_err(|_| wrong())?;
        Self::new(address, prefix.parse().map_err(|_| wrong())?)
    }
}

impl fmt::Display for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let before = if is_ipv4(self.first) { 96 } else { 0 };
        let address = Ipv6Addr::from_bits(self.first).to_canonical();
        write!(f, "{address}/{}", self.mask.count_ones() - before)
    }
}

fn is_one_of(networks: &[Network], address: IpAddr) -> bool {
    networks.iter().any(|network| network.has(bits_of(address)))
}

/// How many bits of a time are parts of a nanosecond: with 4,294,967,295 a minute,
/// one comes back after 13.97 nanoseconds.
const PARTS: u32 = 32;

/// A time in nanoseconds since the start, with room for its parts.
fn since_start(nanoseconds: u64) -> u128 {
    u128::from(nanoseconds) << PARTS
}

/// A number for each minute.
#[derive(Debug, Clone, Copy)]
struct Rate {
    number: NonZeroU32,
    /// The time in which one comes back, rounded up, so that it is never more than
    /// the number.
    step: u128,
}

/// One more would be over this number. It would be taken after `wait`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Over {
    number: NonZeroU32,
    wait: Duration,
}

impl Rate {
    fn new(number: NonZeroU32) -> Self {
        let step = (MINUTE.as_nanos() << PARTS).div_ceil(number.get().into());
        Self { number, step }
    }

    /// `whole_at` after one more, for a client that has its whole number again at
    /// `whole_at`.
    fn after_one(self, whole_at: u128, now: u64) -> u128 {
        whole_at.max(since_start(now)) + self.step
    }

    fn check(self, whole_at: u128, now: u64) -> Result<(), Over> {
        let latest = since_start(now) + self.step * u128::from(self.number.get());
        match self.after_one(whole_at, now).saturating_sub(latest) {
            0 => Ok(()),
            wait => {
                let wait = u64::try_from(wait.div_ceil(1 << PARTS)).unwrap_or(u64::MAX);
                Err(Over { number: self.number, wait: Duration::from_nanos(wait) })
            }
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct Place {
    client: u128,
    /// 0 for a place that nobody had yet.
    whole_at: u128,
}

/// What addresses asked for, in a table that never grows.
#[derive(Debug)]
struct Addresses {
    usual: Option<NonZeroU32>,
    networks: Vec<(Network, Option<NonZeroU32>)>,
    hasher: RandomState,
    /// Empty if there is no limit at all.
    groups: Mutex<Box<[[Place; PLACES]]>>,
}

/// What counts as one client: an IPv4 address, or the first 64 bits of an IPv6
/// address, because a single machine can have all addresses that begin with them.
fn client_of(address: IpAddr) -> u128 {
    let bits = bits_of(address);
    if is_ipv4(bits) { bits } else { bits >> 64 << 64 }
}

/// Whether an address in its IPv6 form is one for IPv4.
const fn is_ipv4(address: u128) -> bool {
    address >> 32 == 0xffff
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // Each change is a single assignment, so nothing is ever half done.
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Addresses {
    fn new(usual: Option<NonZeroU32>, networks: Vec<(Network, Option<NonZeroU32>)>) -> Self {
        let is_limited = usual.is_some() || networks.iter().any(|(_, own)| own.is_some());
        let groups = if is_limited { GROUPS } else { 0 };
        Self {
            usual,
            networks,
            hasher: RandomState::new(),
            groups: Mutex::new(vec![[Place::default(); PLACES]; groups].into_boxed_slice()),
        }
    }

    /// The limit of a client: that of the smallest network that has it.
    fn rate_of(&self, client: u128) -> Option<Rate> {
        let own = self.networks.iter().filter(|(network, _)| network.has(client));
        let own = own.max_by_key(|(network, _)| network.mask.count_ones());
        own.map_or(self.usual, |(_, requests)| *requests).map(Rate::new)
    }

    /// Counts a request, or refuses it. A refused one is not counted.
    fn take(&self, address: IpAddr, now: u64, numbers: &RateNumbers) -> Result<(), Over> {
        let client = client_of(address);
        let Some(rate) = self.rate_of(client) else { return Ok(()) };
        #[expect(clippy::cast_possible_truncation, reason = "any bits of the hash will do")]
        let group = self.hasher.hash_one(client) as usize % GROUPS;
        let mut groups = lock(&self.groups);
        let places = &mut groups[group];
        // Its own place, or else that of the client that used the least.
        let mut found = 0;
        for (number, place) in places.iter().enumerate() {
            if place.client == client {
                found = number;
                break;
            }
            if place.whole_at < places[found].whole_at {
                found = number;
            }
        }
        let place = &mut places[found];
        if place.client != client {
            // Who loses a place has its whole number again: that shuts nobody out.
            if place.whole_at > since_start(now) {
                numbers.forgotten.fetch_add(1, Relaxed);
            }
            *place = Place { client, whole_at: 0 };
        }
        rate.check(place.whole_at, now)?;
        place.whole_at = rate.after_one(place.whole_at, now);
        Ok(())
    }
}

/// Issuers, by name. Only those are here whose signature on a statement was good,
/// so there are never more than the policy has.
#[derive(Debug)]
struct Issuers {
    usual: Option<NonZeroU32>,
    own: HashMap<String, Option<NonZeroU32>>,
    whole_at: Mutex<HashMap<String, u128>>,
    pending: Pending,
}

impl Issuers {
    fn rate_of(&self, issuer: &str) -> Option<Rate> {
        self.own.get(issuer).copied().unwrap_or(self.usual).map(Rate::new)
    }

    /// Counts a statement that may become an entry, or refuses it.
    fn take(&self, issuer: &str, now: u64) -> Result<(), Over> {
        let Some(rate) = self.rate_of(issuer) else { return Ok(()) };
        let mut all = lock(&self.whole_at);
        if let Some(whole_at) = all.get_mut(issuer) {
            rate.check(*whole_at, now)?;
            *whole_at = rate.after_one(*whole_at, now);
        } else {
            all.insert(issuer.to_owned(), rate.after_one(0, now));
        }
        Ok(())
    }

    fn give_back(&self, issuer: &str) {
        let Some(rate) = self.rate_of(issuer) else { return };
        if let Some(whole_at) = lock(&self.whole_at).get_mut(issuer) {
            *whole_at = whole_at.saturating_sub(rate.step);
        }
    }
}

/// The statements that are on their way into the log: how many requests brought
/// each, and whether it became an entry.
type Pending = Mutex<HashMap<Hash, (u32, bool)>>;

/// A request with a statement that counts for its issuer. Requests with the same
/// statement count once together, and not at all if it becomes no new entry.
#[derive(Debug)]
pub(crate) struct Reserved {
    issuers: Arc<Issuers>,
    issuer: String,
    id: Hash,
    is_new: bool,
}

impl Reserved {
    fn take(issuers: &Arc<Issuers>, issuer: &str, id: &Hash, now: u64) -> Result<Self, Over> {
        let mut pending = lock(&issuers.pending);
        if let Some((requests, _)) = pending.get_mut(id) {
            *requests += 1;
        } else {
            issuers.take(issuer, now)?;
            pending.insert(*id, (1, false));
        }
        let issuers = Arc::clone(issuers);
        Ok(Self { issuers, issuer: issuer.to_owned(), id: *id, is_new: false })
    }

    /// This request made the entry.
    pub(crate) fn keep(mut self) {
        self.is_new = true;
    }
}

impl Drop for Reserved {
    fn drop(&mut self) {
        let mut pending = lock(&self.issuers.pending);
        let Some((requests, is_new)) = pending.get_mut(&self.id) else { return };
        *requests -= 1;
        *is_new |= self.is_new;
        if *requests == 0 {
            if !*is_new {
                self.issuers.give_back(&self.issuer);
            }
            pending.remove(&self.id);
        }
    }
}

/// The number of places of each client that has one.
type Open = Mutex<HashMap<u128, u32>>;

/// Places that count for their address until this is dropped, or some that do not
/// count. A connection has one, and a long answer one for each KiB.
#[derive(Debug, Default)]
pub(crate) struct Seat(Option<(Arc<Open>, u128, u32)>);

impl Seat {
    /// `None` if the client would have more than `most` places. One that needs
    /// more than that at once gets all of them, if it has no other.
    fn take(open: &Arc<Open>, client: u128, places: u32, most: NonZeroU32) -> Option<Self> {
        let places = places.min(most.get());
        let mut all = lock(open);
        let count = all.entry(client).or_insert(0);
        // An entry that was just made has room for `places`, so it is counted.
        if places > most.get() - *count {
            return None;
        }
        *count += places;
        Some(Self(Some((Arc::clone(open), client, places))))
    }
}

impl Drop for Seat {
    fn drop(&mut self) {
        let Some((open, client, places)) = self.0.take() else { return };
        let mut all = lock(&open);
        if let Some(count) = all.get_mut(&client) {
            *count -= places;
            if *count == 0 {
                all.remove(&client);
            }
        }
    }
}

/// What each address has of the connections of a log or a witness, or of its room
/// for long answers.
#[derive(Debug, Default)]
pub(crate) struct Seats {
    /// Places of one address at a time, `None` for no limit.
    pub(crate) most: Option<NonZeroU32>,
    proxies: Vec<Network>,
    open: Arc<Open>,
    /// How often an address was refused because it had so many already.
    pub(crate) refused: AtomicU64,
}

impl Seats {
    /// Those of a program that takes `total` connections at a time.
    pub(crate) fn new(limits: ClientLimits, total: u32) -> Self {
        Self { most: limits.connections_of(total), proxies: limits.proxies, ..Self::default() }
    }

    /// Those of a program with room for `total` KiB of long answers: a quarter for
    /// each address. A copy of a log asks for 8 bundles of 256 statements at once. With
    /// the 48 KiB for each that `init` allows they are 96 MiB, and fit into 128 of 512.
    pub(crate) fn of_answers(limits: &ClientLimits, total: u32) -> Self {
        let most = NonZeroU32::new((total / 4).max(1));
        Self { most, proxies: limits.proxies.clone(), ..Self::default() }
    }

    /// Counts a new connection from `peer`, or refuses it. Behind a proxy that is
    /// trusted, and on this machine, are many clients.
    pub(crate) fn take(&self, peer: IpAddr) -> Option<Seat> {
        let peer = peer.to_canonical();
        let is_one_client = !peer.is_loopback() && !is_one_of(&self.proxies, peer);
        self.take_for(is_one_client.then_some(peer), 1)
    }

    /// The address that a request counts for, see [`client`].
    pub(crate) fn client(&self, peer: IpAddr, headers: &HeaderMap) -> Option<IpAddr> {
        client(&self.proxies, peer, headers)
    }

    /// Counts `places` more for an address, or refuses them. `None` has no limit.
    pub(crate) fn take_for(&self, client: Option<IpAddr>, places: u32) -> Option<Seat> {
        let (Some(client), Some(most)) = (client, self.most) else { return Some(Seat::default()) };
        let seat = Seat::take(&self.open, client_of(client), places, most);
        if seat.is_none() {
            self.refused.fetch_add(1, Relaxed);
        }
        seat
    }
}

/// The address that a request counts for, `None` for a program on this machine.
fn client(proxies: &[Network], peer: IpAddr, headers: &HeaderMap) -> Option<IpAddr> {
    let peer = peer.to_canonical();
    if !is_one_of(proxies, peer) {
        return (!peer.is_loopback()).then_some(peer);
    }
    // Each proxy adds the address that it sees at the end. Before the first
    // that is not a proxy of ours stands what anybody can have written.
    let lines = headers.get_all(FORWARDED_FOR).iter().rev();
    let hops = lines.flat_map(|line| line.to_str().unwrap_or_default().rsplit(','));
    let mut client = peer;
    for hop in hops {
        let Some(address) = read_address(hop.trim()) else { break };
        client = address;
        if !is_one_of(proxies, client) {
            break;
        }
    }
    Some(client)
}

/// The limits, and what was used of them since the start.
#[derive(Debug)]
pub(crate) struct Rates {
    start: Instant,
    proxies: Vec<Network>,
    addresses: Addresses,
    issuers: Arc<Issuers>,
    numbers: RateNumbers,
}

impl Rates {
    pub(crate) fn new(limits: ClientLimits) -> Self {
        let ClientLimits { address, networks, issuer, issuers, proxies, connections: _ } = limits;
        let numbers = RateNumbers {
            address,
            networks: networks.len(),
            issuer,
            issuers: issuers.len(),
            ..RateNumbers::default()
        };
        Self {
            start: Instant::now(),
            proxies,
            addresses: Addresses::new(address, networks),
            issuers: Arc::new(Issuers {
                usual: issuer,
                own: issuers,
                whole_at: Mutex::default(),
                pending: Mutex::default(),
            }),
            numbers,
        }
    }

    pub(crate) const fn numbers(&self) -> &RateNumbers {
        &self.numbers
    }

    fn now(&self) -> u64 {
        // Enough for 584 years.
        u64::try_from(self.start.elapsed().as_nanos()).unwrap_or(u64::MAX)
    }

    /// Counts a request from `peer`, unless that is over the limit of its client.
    pub(crate) fn request(&self, peer: IpAddr, headers: &HeaderMap) -> Result<(), Over> {
        let Some(client) = client(&self.proxies, peer, headers) else { return Ok(()) };
        self.addresses.take(client, self.now(), &self.numbers)
    }

    /// The refusal for an address that has to wait.
    pub(crate) fn refuse_address(&self, Over { number, wait }: Over) -> Refusal {
        self.numbers.by_address.fetch_add(1, Relaxed);
        let detail = format!("rate: only {number} requests a minute are taken from this address");
        Refusal::too_many(detail, wait)
    }

    /// Counts one more statement of an issuer, which is not in the log, or refuses
    /// it.
    pub(crate) fn reserve(&self, issuer: &str, id: &Hash) -> Result<Reserved, Over> {
        Reserved::take(&self.issuers, issuer, id, self.now())
    }

    /// The refusal for an issuer that has to wait.
    pub(crate) fn refuse_issuer(&self, Over { number, wait }: Over) -> Refusal {
        self.numbers.by_issuer.fetch_add(1, Relaxed);
        let detail = format!("rate: only {number} new entries a minute are taken from this issuer");
        Refusal::too_many(detail, wait)
    }
}

/// An address as proxies write it: some put IPv6 in brackets, or add the port.
fn read_address(text: &str) -> Option<IpAddr> {
    let inner = text.strip_prefix('[').and_then(|text| text.strip_suffix(']'));
    let address =
        inner.unwrap_or(text).parse().or_else(|_| text.parse().map(|full: SocketAddr| full.ip()));
    address.ok().map(|address| address.to_canonical())
}

#[cfg(test)]
mod tests {
    use hyper::header::HeaderValue;

    use super::*;

    const SECOND: u64 = 1_000_000_000;

    fn number(number: u32) -> NonZeroU32 {
        NonZeroU32::new(number).expect("not 0")
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().expect("an address")
    }

    fn network(text: &str) -> Network {
        text.parse().expect("a network")
    }

    /// The limit of one address, asked at times that the test names.
    struct Table(Addresses, RateNumbers);

    impl Table {
        fn new(a_minute: u32) -> Self {
            Self(Addresses::new(Some(number(a_minute)), Vec::new()), RateNumbers::default())
        }

        fn take(&self, address: &str, now: u64) -> Result<(), Duration> {
            self.0.take(ip(address), now, &self.1).map_err(|over| over.wait)
        }
    }

    #[test]
    fn a_client_gets_its_number_and_then_one_by_one() {
        let table = Table::new(6);
        let now = 5 * SECOND;
        for _ in 0..6 {
            assert_eq!(table.take("192.0.2.1", now), Ok(()));
        }
        let wait = table.take("192.0.2.1", now).expect_err("the seventh");
        assert_eq!(wait, Duration::from_secs(10), "a sixth of a minute");
        // Who asks meanwhile does not wait longer for it.
        let early = now + 10 * SECOND - 1;
        assert_eq!(table.take("192.0.2.1", early), Err(Duration::from_nanos(1)));
        assert_eq!(table.take("192.0.2.1", early + 1), Ok(()), "after the time it was told");
        let wait = table.take("192.0.2.1", early + 1).expect_err("only one came back");
        assert_eq!(wait, Duration::from_secs(10));
        // However long it was silent, it does not get more than its number.
        let taken = (0..100).filter(|_| table.take("192.0.2.1", 3600 * SECOND).is_ok());
        assert_eq!(taken.count(), 6);
    }

    #[test]
    fn over_an_hour_nobody_gets_more_than_the_limit() {
        let table = Table::new(7);
        let asked =
            (0..36_000).filter(|tenth| table.take("192.0.2.1", tenth * SECOND / 10).is_ok());
        assert_eq!(asked.count(), 7 + 7 * 60 - 1, "the last comes back at the end of the hour");
    }

    #[test]
    fn a_client_is_an_address_or_a_64() {
        let table = Table::new(1);
        for (address, is_new) in [
            ("192.0.2.1", true),
            ("192.0.2.1", false),
            ("192.0.2.2", true),
            ("::ffff:192.0.2.2", false),
            ("::ffff:192.0.2.3", true),
            ("2001:db8:0:1::1", true),
            ("2001:db8:0:1:ffff:ffff:ffff:ffff", false),
            ("2001:db8:0:2::1", true),
        ] {
            assert_eq!(table.take(address, SECOND).is_ok(), is_new, "{address}");
        }
    }

    /// More addresses than there are places: the table stays as large as it is, a
    /// client over its limit stays limited, and nobody new is shut out.
    #[test]
    fn many_addresses_take_no_more_memory_and_free_nobody() {
        let table = Table::new(10);
        let places = || lock(&table.0.groups).as_flattened().len();
        let before = places();
        for _ in 0..10 {
            assert_eq!(table.take("192.0.2.1", SECOND), Ok(()));
        }
        for bits in 0..300_000_u32 {
            let address = IpAddr::V4(Ipv4Addr::from_bits(0x0a00_0000 + bits));
            assert_eq!(table.0.take(address, SECOND, &table.1), Ok(()), "{address}");
        }
        assert!(table.take("192.0.2.1", SECOND).is_err(), "it is not forgotten");
        assert_eq!(places(), before);
        assert_eq!(size_of::<Place>() * before, 2 << 20, "the 2 MiB of the specification");
        let forgotten = table.1.forgotten.load(Relaxed);
        assert!(forgotten >= 300_000 - before as u64, "the operator sees it: {forgotten}");
        // Places of clients that have their whole number again are free.
        for bits in 0..1000_u32 {
            let address = IpAddr::V4(Ipv4Addr::from_bits(0x0b00_0000 + bits));
            assert_eq!(table.0.take(address, 120 * SECOND, &table.1), Ok(()), "{address}");
        }
        assert_eq!(table.1.forgotten.load(Relaxed), forgotten);
    }

    /// How many of 1,000 requests at once are taken.
    fn taken(addresses: &Addresses, address: &str) -> usize {
        let numbers = RateNumbers::default();
        (0..1000).filter(|_| addresses.take(ip(address), SECOND, &numbers).is_ok()).count()
    }

    #[test]
    fn the_smallest_network_gives_the_number() {
        let mut limits = ClientLimits::default().requests_per_minute(Some(number(3)));
        for (name, requests) in [
            ("192.0.2.0/24", Some(number(5))),
            // Whatever is written after the prefix does not count.
            ("192.0.2.77/28", None),
            ("192.0.2.200", Some(number(7))),
            ("2001:db8::/32", None),
            ("2001:db8:0:1::9/64", Some(number(9))),
            ("::/0", Some(number(4))),
        ] {
            limits = limits.requests_per_minute_from(network(name), requests).expect("a network");
        }
        for same in ["192.0.2.0/24", "192.0.2.77/24", "192.0.2.200/32", "::ffff:192.0.2.200"] {
            let refused = limits.clone().requests_per_minute_from(network(same), None);
            let error = refused.expect_err(same).to_string();
            assert!(error.contains("two limits"), "{same}: {error}");
        }
        let addresses = Addresses::new(limits.address, limits.networks);
        for (address, expected) in [
            ("198.51.100.1", 3),
            ("192.0.2.1", 5),
            ("192.0.2.2", 5),
            ("192.0.2.64", 1000),
            ("192.0.2.79", 1000),
            ("192.0.2.80", 5),
            ("192.0.2.200", 7),
            ("2001:db8::1", 1000),
            ("2001:db8:0:1::1", 9),
            ("2001:db9::1", 4),
        ] {
            assert_eq!(taken(&addresses, address), expected, "{address}");
        }
        for small in ["2001:db8::1", "2001:db8::/65"] {
            let refused = ClientLimits::default().requests_per_minute_from(network(small), None);
            assert!(refused.is_err(), "a part of one client: {small}");
        }
    }

    #[test]
    fn a_network_is_written_in_one_way() {
        for (text, written) in [
            ("192.0.2.77/24", "192.0.2.0/24"),
            ("192.0.2.77", "192.0.2.77/32"),
            ("::ffff:192.0.2.77/24", "192.0.2.0/24"),
            ("0.0.0.0/0", "0.0.0.0/0"),
            ("2001:db8:0:1::9/64", "2001:db8:0:1::/64"),
            ("2001:db8::9", "2001:db8::9/128"),
            ("::/0", "::/0"),
        ] {
            assert_eq!(network(text).to_string(), written);
        }
        for wrong in ["", "/", "192.0.2.1/", "192.0.2.1/33", "2001:db8::/129", "::/-1", "a/8"] {
            assert!(wrong.parse::<Network>().is_err(), "{wrong}");
        }
        for (text, is_loopback) in [
            ("127.0.0.1", true),
            ("127.0.0.0/8", true),
            ("127.0.0.0/7", false),
            ("::1", true),
            ("::1/64", true),
            ("::/0", false),
            ("0.0.0.0/0", false),
            ("192.0.2.1", false),
        ] {
            assert_eq!(network(text).is_loopback(), is_loopback, "{text}");
        }
    }

    #[test]
    fn every_number_of_32_bits_is_a_limit_and_none_takes_no_memory() {
        for most in [1, 7, 999_999, u32::MAX - 1, u32::MAX] {
            let rate = Rate::new(number(most));
            // As many as that at once, and not one more.
            let whole = since_start(SECOND) + rate.step * u128::from(most);
            assert_eq!(rate.check(whole - rate.step, SECOND), Ok(()));
            assert!(rate.check(whole, SECOND).is_err());
            // And in a minute not one more comes back.
            let back = since_start(60 * SECOND) / rate.step;
            assert!((most - 1..=most).contains(&u32::try_from(back).expect("a number")), "{most}");
        }
        let none = Addresses::new(None, Vec::new());
        assert_eq!(taken(&none, "192.0.2.1"), 1000);
        assert!(lock(&none.groups).is_empty());
    }

    #[test]
    fn an_address_has_its_share_of_the_connections() {
        let seats = Seats::new(ClientLimits::default().trusted_proxy(network("198.51.100.1")), 8);
        let seat = |address| seats.take(ip(address));
        let first = (seat("2001:db8::1").expect("one"), seat("2001:db8::2").expect("two"));
        assert!(seat("2001:db8::3").is_none(), "a quarter of 8 for a /64");
        assert!(seat("2001:db8:0:1::1").is_some(), "another client");
        assert_eq!(seats.refused.load(Relaxed), 1);
        for address in ["127.0.0.1", "::1", "::ffff:127.0.0.1", "198.51.100.1"] {
            let many: Vec<_> = (0..9).map_while(|_| seat(address)).collect();
            assert_eq!(many.len(), 9, "{address} has many clients");
        }
        drop(first.0);
        let again = seat("2001:db8::3").expect("the place of the first");
        assert!(seat("2001:db8::4").is_none());
        drop((again, first.1));
        assert!(lock(&seats.open).is_empty(), "nothing is kept of who has gone");

        for (limits, total, most) in [
            (ClientLimits::default(), 256, 64),
            (ClientLimits::default(), 1, 1),
            (ClientLimits::default().connections_per_address(Some(number(3))), 256, 3),
            (ClientLimits::default().connections_per_address(None), 256, 300),
        ] {
            let seats = Seats::new(limits, total);
            let taken: Vec<_> = (0..300).map_while(|_| seats.take(ip("192.0.2.1"))).collect();
            assert_eq!(taken.len(), most, "of {total}");
        }
    }

    #[test]
    fn an_address_has_its_share_of_the_room_for_long_answers() {
        let limits = ClientLimits::default().trusted_proxy(network("127.0.0.1"));
        let seats = Seats::of_answers(&limits, 400);
        let take = |address: &str, places| seats.take_for(Some(ip(address)), places);
        let first = (take("2001:db8::1", 60).expect("one"), take("2001:db8::2", 40).expect("two"));
        assert!(take("2001:db8::3", 1).is_none(), "a quarter of 400 for a /64");
        let other = take("2001:db8:0:1::1", 100).expect("another client has a quarter too");
        assert_eq!(seats.refused.load(Relaxed), 1);
        drop(first.0);
        assert!(take("2001:db8::3", 61).is_none(), "only what the first had is free");
        let again = take("2001:db8::3", 60).expect("the room of the first");
        drop((again, first.1, other));

        let long = take("192.0.2.1", 300).expect("one that is longer than the share, alone");
        assert!(take("192.0.2.1", 1).is_none(), "and nothing beside it");
        drop(long);
        let short = take("192.0.2.1", 1).expect("there is room again");
        assert!(take("192.0.2.1", 300).is_none(), "not beside another");
        drop(short);
        let here: Vec<_> = (0..9).map_while(|_| seats.take_for(None, 100)).collect();
        assert_eq!(here.len(), 9, "a program on this machine has no limit");
        assert!(lock(&seats.open).is_empty(), "nothing is kept of who has no answer");

        // Many at once: never more than the share, and none is lost.
        let held = AtomicU64::new(0);
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    for _ in 0..2000 {
                        let Some(seat) = take("192.0.2.1", 30) else { continue };
                        assert!(held.fetch_add(30, Relaxed) <= 60, "three at a time");
                        held.fetch_sub(30, Relaxed);
                        drop(seat);
                    }
                });
            }
        });
        assert!(lock(&seats.open).is_empty());
    }

    #[test]
    fn only_a_trusted_proxy_says_who_the_client_is() {
        let limits = ClientLimits::default()
            .trusted_proxy(network("127.0.0.1"))
            .trusted_proxy(network("::ffff:198.51.100.1"))
            .trusted_proxy(network("203.0.113.128/25"))
            .trusted_proxy(network("2001:db8:0:1::1"));
        let rates = Rates::new(limits);
        for (peer, lines, client) in [
            ("192.0.2.1", &[][..], Some("192.0.2.1")),
            ("::ffff:192.0.2.1", &[], Some("192.0.2.1")),
            // Anybody can send the header.
            ("192.0.2.1", &["203.0.113.1"], Some("192.0.2.1")),
            // A program on this machine that is no proxy.
            ("127.0.0.2", &["203.0.113.1"], None),
            ("::1", &[], None),
            ("::ffff:127.0.0.2", &[], None),
            ("127.0.0.1", &["203.0.113.1"], Some("203.0.113.1")),
            ("::ffff:127.0.0.1", &["203.0.113.1"], Some("203.0.113.1")),
            // What stands before the last address is the word of the client.
            ("127.0.0.1", &["192.0.2.9, 203.0.113.1"], Some("203.0.113.1")),
            ("127.0.0.1", &["192.0.2.9", "203.0.113.1"], Some("203.0.113.1")),
            // Two proxies.
            ("127.0.0.1", &["192.0.2.9, 203.0.113.1, 198.51.100.1"], Some("203.0.113.1")),
            ("127.0.0.1", &["203.0.113.1:4711"], Some("203.0.113.1")),
            ("127.0.0.1", &["[2001:db8::1]:4711"], Some("2001:db8::1")),
            ("127.0.0.1", &["::ffff:203.0.113.1"], Some("203.0.113.1")),
            ("127.0.0.1", &["[2001:db8::1]"], Some("2001:db8::1")),
            // A pool of proxies, and what a client wrote before.
            ("203.0.113.129", &["192.0.2.9, 192.0.2.1"], Some("192.0.2.1")),
            ("127.0.0.1", &["192.0.2.9, 192.0.2.1, 203.0.113.200"], Some("192.0.2.1")),
            // Only one address of an IPv6 /64 is a proxy.
            ("2001:db8:0:1::1", &["192.0.2.1"], Some("192.0.2.1")),
            ("2001:db8:0:1::2", &["192.0.2.1"], Some("2001:db8:0:1::2")),
            // Without a word that can be read, all count for the last proxy.
            ("127.0.0.1", &[], Some("127.0.0.1")),
            ("127.0.0.1", &["127.0.0.1"], Some("127.0.0.1")),
            ("127.0.0.1", &["203.0.113.1, unknown"], Some("127.0.0.1")),
            ("127.0.0.1", &["203.0.113.1,"], Some("127.0.0.1")),
            ("127.0.0.1", &["203.0.113.1, unknown, 198.51.100.1"], Some("198.51.100.1")),
        ] {
            let mut headers = HeaderMap::new();
            for line in lines {
                headers.append(FORWARDED_FOR, HeaderValue::from_static(line));
            }
            let found = super::client(&rates.proxies, ip(peer), &headers);
            assert_eq!(found, client.map(ip), "{peer} {lines:?}");
        }
    }

    #[test]
    fn an_issuer_over_its_limit_waits() {
        let own =
            HashMap::from([("urn:c".to_owned(), None), ("urn:d".to_owned(), Some(number(1)))]);
        let (whole_at, pending) = (Mutex::default(), Mutex::default());
        let issuers = Arc::new(Issuers { usual: Some(number(2)), own, whole_at, pending });
        // They count from the time on when they are let in, and not when they are
        // in the log: the third does not wait for the first two to be written.
        assert_eq!(issuers.take("urn:a", SECOND), Ok(()));
        assert_eq!(issuers.take("urn:a", SECOND), Ok(()));
        let over = Err(Over { number: number(2), wait: Duration::from_secs(30) });
        assert_eq!(issuers.take("urn:a", SECOND), over);
        assert_eq!(issuers.take("urn:b", SECOND), Ok(()), "another issuer");
        // The same statement in three requests counts once, and not at all if none
        // of them made the entry.
        let take = |id| Reserved::take(&issuers, "urn:e", &[id; 32], SECOND);
        for makes_entry in [false, true] {
            let mut same: Vec<Reserved> = (0..3).map(|_| take(1).expect("counted once")).collect();
            let other = take(2).expect("the second");
            assert!(take(3).is_err(), "the third");
            drop(other);
            if makes_entry {
                same.remove(1).keep();
            }
        }
        let _second = take(2).expect("one is in the log");
        assert!(take(3).is_err());
        assert_eq!(issuers.take("urn:a", 31 * SECOND), Ok(()));
        // Two with a number of their own.
        for _ in 0..1000 {
            assert_eq!(issuers.take("urn:c", SECOND), Ok(()));
        }
        assert_eq!(issuers.take("urn:d", SECOND), Ok(()));
        let over = Over { number: number(1), wait: Duration::from_secs(60) };
        assert_eq!(issuers.take("urn:d", SECOND), Err(over));
    }

    #[test]
    fn the_time_to_wait_is_in_whole_seconds_and_never_too_short() {
        for (wait, seconds) in [(1, 1), (SECOND, 1), (SECOND + 1, 2), (59 * SECOND + 1, 60)] {
            let refusal = Refusal::too_many("rate: x".to_owned(), Duration::from_nanos(wait));
            assert_eq!(refusal.retry_after(), Some(seconds), "{wait}");
        }
    }
}
