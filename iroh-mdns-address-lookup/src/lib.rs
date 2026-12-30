//! An address lookup service that uses an mdns-like service to discover and lookup the addresses of local endpoints.
//!
//! This allows you to use an mdns-like swarm discovery service to find address information about endpoints that are on your local network, no relay or outside internet needed.
//! See the [`swarm-discovery`](https://crates.io/crates/swarm-discovery) crate for more details.
//!
//! When [`MdnsAddressLookup`] is enabled, it's possible to get a list of the locally discovered endpoints by filtering a list of `RemoteInfo`s.
//!
//! In order to get a list of locally discovered addresses, you must call `MdnsAddressLookup::subscribe` to subscribe
//! to a stream of discovered addresses.
//!
//! ```no_run
//! use iroh::{Endpoint, endpoint::presets};
//! use iroh_mdns_address_lookup::{DiscoveryEvent, MdnsAddressLookup};
//! use n0_future::StreamExt;
//!
//! #[tokio::main]
//! async fn main() {
//!     let endpoint = Endpoint::bind(presets::Minimal).await.unwrap();
//!
//!     // Register the Address Lookupwith the endpoint
//!     let mdns = MdnsAddressLookup::builder().build(endpoint.id()).unwrap();
//!     endpoint.address_lookup().unwrap().add(mdns.clone());
//!
//!     // Subscribe to the mdns discovery events
//!     let mut events = mdns.subscribe().await;
//!     while let Some(event) = events.next().await {
//!         match event {
//!             DiscoveryEvent::Discovered { endpoint_info, .. } => {
//!                 println!("MDNS discovered: {:?}", endpoint_info);
//!             }
//!             DiscoveryEvent::Expired { endpoint_id } => {
//!                 println!("MDNS expired: {endpoint_id}");
//!             }
//!             _ => {}
//!         }
//!     }
//! }
//! ```
//!
//! ## Filtering
//!
//! By default, [`MdnsAddressLookup`] publishes all addresses it receives:
//! direct IP addresses and up to one [`RelayUrl`]. The following constraints apply regardless
//! of any user-supplied filter:
//!
//! - Only the first [`RelayUrl`] in the address set is published.
//! - A [`RelayUrl`] longer than 249 bytes is silently dropped.
//!
//! You can supply an [`AddrFilter`] via [`MdnsAddressLookupBuilder::addr_filter`] to
//! control which addresses are published and in what order. The filter is applied before the
//! constraints above, so for example you can use it to exclude relay URLs entirely or to
//! prioritize certain addresses.
//!
//! [`AddrFilter`]: iroh::address_lookup::AddrFilter
//! [`RelayUrl`]: iroh_base::RelayUrl
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque},
    net::{IpAddr, SocketAddr},
    str::FromStr,
    sync::{Arc, Mutex},
};

use iroh::{
    Endpoint,
    address_lookup::{
        AddrFilter, AddressLookup, AddressLookupBuilder, AddressLookupBuilderError, EndpointData,
        EndpointInfo, Error as AddressLookupError, Item as AddressLookupItem,
    },
};
use iroh_base::{EndpointId, PublicKey};
use n0_future::{
    Stream,
    boxed::BoxStream,
    task::{self, AbortOnDropHandle, JoinSet},
    time::{self, Duration},
};
use n0_watcher::{Watchable, Watcher as _};
use swarm_discovery::{Discoverer, DropGuard, IpClass, Peer};
use tokio::sync::{Notify, mpsc, watch};
use tracing::{Instrument, debug, error, info_span, trace, warn};

/// The n0 local service name.
const N0_SERVICE_NAME: &str = "irohv1";

/// Name of this address lookup service.
///
/// Used as the `provenance` field in [`AddressLookupItem`]s.
pub const NAME: &str = "mdns";

/// The key of the attribute under which the `UserData` is stored in
/// the TXT record supported by swarm-discovery.
const USER_DATA_ATTRIBUTE: &str = "user-data";

/// Minimum time to wait while resolving an endpoint ID to an address.
const MIN_LOOKUP_DURATION: Duration = Duration::from_secs(10);

/// The key of the attribute under which the `RelayUrl` is stored in
/// the TXT record supported by swarm-discovery.
const RELAY_URL_ATTRIBUTE: &str = "relay";

/// Address Lookup using `swarm-discovery`, a variation on mdns.
#[derive(Debug, Clone)]
pub struct MdnsAddressLookup {
    #[allow(dead_code)]
    handle: Arc<AbortOnDropHandle<()>>,
    sender: mpsc::Sender<Message>,
    advertise: bool,
    /// When `local_addrs` changes, we re-publish our info.
    local_addrs: Watchable<Option<EndpointData>>,
    /// What the discoverer callback calls, for the tests to call as it does.
    #[cfg(test)]
    report: Report,
}

/// Hands one record or expiry of the discoverer callback to the actor.
#[derive(Clone)]
struct Report(Arc<dyn Fn(Message) + Send + Sync>);

impl std::fmt::Debug for Report {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Report")
    }
}

impl Report {
    /// The send does not wait, so the actor gets the records of a peer in the order of the
    /// calls. A task for each call gave them in any order.
    fn new(sender: mpsc::UnboundedSender<Message>) -> Self {
        Self(Arc::new(move |message| {
            // The actor may be gone.
            sender.send(message).ok();
        }))
    }
}

#[derive(Debug)]
enum Message {
    Discovered(AddressLookupItem),
    Expired(EndpointId),
    /// The resolve reads the last record of the peer, however late it reads.
    Resolve(EndpointId, watch::Sender<Option<AddressLookupItem>>),
    Timeout(EndpointId, usize),
    Subscribe(mpsc::Sender<DiscoveryEvent>),
    #[cfg(test)]
    TimeoutCount(tokio::sync::oneshot::Sender<usize>),
    /// The record of a peer that the actor holds when it handles this request.
    #[cfg(test)]
    Cached(
        EndpointId,
        tokio::sync::oneshot::Sender<Option<AddressLookupItem>>,
    ),
}

/// The events that a subscriber did not take yet: the last one of each peer.
///
/// A slow subscriber loses no event, and the size stays near the number of peers. A lost
/// [`DiscoveryEvent::Expired`] would keep a gone peer for the subscriber for good.
#[derive(Debug, Default)]
struct Mailbox {
    order: VecDeque<EndpointId>,
    events: HashMap<EndpointId, DiscoveryEvent>,
    /// The peers that the subscriber took as discovered, and not as expired since.
    told: HashSet<EndpointId>,
}

impl Mailbox {
    fn put(&mut self, event: DiscoveryEvent) {
        let id = match &event {
            DiscoveryEvent::Discovered { endpoint_info, .. } => endpoint_info.endpoint_id,
            DiscoveryEvent::Expired { endpoint_id } => *endpoint_id,
        };
        // The expiry of a peer that the subscriber never heard of says nothing.
        if matches!(event, DiscoveryEvent::Expired { .. }) && !self.told.contains(&id) {
            if self.events.remove(&id).is_some() {
                self.order.retain(|queued| *queued != id);
            }
            return;
        }
        if self.events.insert(id, event).is_none() {
            self.order.push_back(id);
        }
    }

    fn take(&mut self) -> Option<DiscoveryEvent> {
        let id = self.order.pop_front()?;
        let event = self.events.remove(&id)?;
        match event {
            DiscoveryEvent::Discovered { .. } => self.told.insert(id),
            DiscoveryEvent::Expired { .. } => self.told.remove(&id),
        };
        Some(event)
    }
}

/// One subscriber: a task moves its mailbox into its channel.
#[derive(Debug)]
struct Subscriber {
    mailbox: Arc<Mutex<Mailbox>>,
    changed: Arc<Notify>,
    forward: AbortOnDropHandle<()>,
}

impl Subscriber {
    fn new(
        sender: mpsc::Sender<DiscoveryEvent>,
        known: impl IntoIterator<Item = DiscoveryEvent>,
    ) -> Self {
        let mut first = Mailbox::default();
        for event in known {
            first.put(event);
        }
        let mailbox = Arc::new(Mutex::new(first));
        let changed = Arc::new(Notify::new());
        let (queued, wake) = (mailbox.clone(), changed.clone());
        let forward = task::spawn(async move {
            loop {
                // An event stays in the mailbox, where a newer one replaces it, until the
                // channel has room.
                let Ok(room) = sender.reserve().await else {
                    return;
                };
                let event = queued.lock().expect("poisoned").take();
                match event {
                    Some(event) => room.send(event),
                    None => {
                        drop(room);
                        tokio::select! {
                            _ = wake.notified() => {}
                            _ = sender.closed() => return,
                        }
                    }
                }
            }
        });
        Self {
            mailbox,
            changed,
            forward: AbortOnDropHandle::new(forward),
        }
    }
}

/// What the service says about its own endpoint.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Announced {
    addrs: BTreeSet<SocketAddr>,
    relay_url: Option<String>,
    user_data: Option<String>,
}

/// One change of [`Announced`], which is one message to `swarm-discovery`.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Change {
    SetTxt(&'static str, String),
    RemoveTxt(&'static str),
    Add(u16, Vec<IpAddr>),
    RemovePort(u16),
    RemoveAddr(IpAddr),
}

/// How often the service says its state again.
const REPAIR_EVERY: Duration = Duration::from_secs(60);

fn announce(announcer: &mut Announcer, changes: Vec<Change>, discoverer: &DropGuard) {
    for change in changes {
        if let Some(key) = change.apply(discoverer) {
            announcer.refused(key);
        }
    }
}

/// What the service says about its endpoint, and how it tells it to `swarm-discovery`.
///
/// `swarm-discovery` drops a message when its mailbox of 128 is full, and a drop is not
/// reported. So the state goes again every [`REPAIR_EVERY`].
#[derive(Debug, Default)]
struct Announcer {
    announced: Announced,
    /// The addresses that were taken away since the last repair.
    removed: BTreeSet<SocketAddr>,
    timer: Option<time::Interval>,
}

impl Announcer {
    /// The messages that make `next` the state.
    fn update(&mut self, next: Announced) -> Vec<Change> {
        let changes = self.announced.changes_to(&next);
        self.removed
            .extend(self.announced.addrs.difference(&next.addrs));
        self.removed.retain(|addr| !next.addrs.contains(addr));
        self.announced = next;
        changes
    }

    /// The value was refused: it is not said, and the next update tries it again.
    fn refused(&mut self, key: &str) {
        match key {
            RELAY_URL_ATTRIBUTE => self.announced.relay_url = None,
            _ => self.announced.user_data = None,
        }
    }

    /// Waits until a repair is due and returns its messages.
    async fn repair_due(&mut self) -> Vec<Change> {
        self.timer
            .get_or_insert_with(|| {
                let mut timer =
                    time::interval_at(time::Instant::now() + REPAIR_EVERY, REPAIR_EVERY);
                // Late repairs do not come in a burst.
                timer.set_missed_tick_behavior(time::MissedTickBehavior::Delay);
                timer
            })
            .tick()
            .await;
        self.repair()
    }

    /// The messages that say the state again. They change nothing if no message was lost, and
    /// they take away no address that stays, with the exception of `changes_to`.
    fn repair(&mut self) -> Vec<Change> {
        let current = &self.announced;
        // As if the service still said the removed addresses, and no TXT value.
        let before = Announced {
            addrs: &current.addrs | &self.removed,
            ..Announced::default()
        };
        let mut changes = before.changes_to(current);
        for (key, value) in [
            (RELAY_URL_ATTRIBUTE, &current.relay_url),
            (USER_DATA_ATTRIBUTE, &current.user_data),
        ] {
            if value.is_none() {
                changes.push(Change::RemoveTxt(key));
            }
        }
        changes.extend(Change::adds(&current.addrs));
        self.removed.clear();
        changes
    }
}

impl Announced {
    fn new(data: &EndpointData) -> Self {
        Self {
            addrs: data.ip_addrs().copied().collect(),
            relay_url: data.relay_urls().next().map(ToString::to_string),
            user_data: data.user_data().map(ToString::to_string),
        }
    }

    /// The changes that turn `self` into `next`. A query can be answered between two of them,
    /// so no step takes away a value that `next` keeps. The TXT values go first: the node sends no
    /// answer while it has no address.
    fn changes_to(&self, next: &Self) -> Vec<Change> {
        let mut changes = Vec::new();
        for (key, old, new) in [
            (RELAY_URL_ATTRIBUTE, &self.relay_url, &next.relay_url),
            (USER_DATA_ATTRIBUTE, &self.user_data, &next.user_data),
        ] {
            if old != new {
                changes.push(match new {
                    Some(value) => Change::SetTxt(key, value.clone()),
                    None => Change::RemoveTxt(key),
                });
            }
        }
        changes.extend(Change::adds(next.addrs.difference(&self.addrs)));
        for stale in self.addrs.difference(&next.addrs) {
            let port = stale.port();
            if !next.addrs.iter().any(|addr| addr.port() == port) {
                changes.push(Change::RemovePort(port));
            } else if !next.addrs.iter().any(|addr| addr.ip() == stale.ip()) {
                changes.push(Change::RemoveAddr(stale.ip()));
            } else {
                // The port and the IP address both stay in use: only the whole port can go.
                changes.push(Change::RemovePort(port));
                let kept = next.addrs.iter().filter(|addr| addr.port() == port);
                changes.push(Change::Add(port, kept.map(SocketAddr::ip).collect()));
            }
        }
        changes
    }
}

impl Change {
    /// 1 `Add` for each port of `addrs`, so that many addresses do not fill the mailbox.
    fn adds<'a>(addrs: impl IntoIterator<Item = &'a SocketAddr>) -> impl Iterator<Item = Self> {
        let mut ports = BTreeMap::<u16, Vec<IpAddr>>::new();
        for addr in addrs {
            ports.entry(addr.port()).or_default().push(addr.ip());
        }
        ports.into_iter().map(|(port, ips)| Self::Add(port, ips))
    }

    /// Returns the TXT key of a value that `swarm-discovery` refused.
    fn apply(self, discoverer: &DropGuard) -> Option<&'static str> {
        match self {
            Change::SetTxt(key, value) => {
                if let Err(err) = discoverer.set_txt_attribute(key.to_string(), Some(value)) {
                    warn!("Failed to set {key} in mDNS: {err:?}");
                    // The old value is wrong now.
                    discoverer.remove_txt_attribute(key.to_string());
                    return Some(key);
                }
            }
            Change::RemoveTxt(key) => discoverer.remove_txt_attribute(key.to_string()),
            Change::Add(port, addrs) => discoverer.add(port, addrs),
            Change::RemovePort(port) => discoverer.remove_port(port),
            Change::RemoveAddr(addr) => discoverer.remove_addr(addr),
        }
        None
    }
}

/// Manages the list of subscribers that are subscribed to this Address Lookup.
#[derive(Debug)]
struct Subscribers(Vec<Subscriber>);

impl Subscribers {
    fn new() -> Self {
        Self(vec![])
    }

    /// Add the subscriber to the list of subscribers. It starts with the peers that are known.
    fn push(
        &mut self,
        subscriber: mpsc::Sender<DiscoveryEvent>,
        known: impl IntoIterator<Item = DiscoveryEvent>,
    ) {
        self.0.push(Subscriber::new(subscriber, known));
    }

    /// Sends the event to each subscriber.
    ///
    /// Cleans up any subscribers that have been dropped.
    fn send(&mut self, item: DiscoveryEvent) {
        self.0
            .retain(|subscriber| !subscriber.forward.is_finished());
        for subscriber in &self.0 {
            subscriber
                .mailbox
                .lock()
                .expect("poisoned")
                .put(item.clone());
            subscriber.changed.notify_one();
        }
    }
}

/// Builder for [`MdnsAddressLookup`].
#[derive(Debug)]
pub struct MdnsAddressLookupBuilder {
    advertise: bool,
    service_name: String,
    filter: AddrFilter,
    cadence: Duration,
}

impl MdnsAddressLookupBuilder {
    /// Creates a new [`MdnsAddressLookupBuilder`] with default settings.
    fn new() -> Self {
        Self {
            advertise: true,
            service_name: N0_SERVICE_NAME.to_string(),
            filter: AddrFilter::default(),
            cadence: Duration::from_millis(700),
        }
    }

    /// Sets whether this endpoint should advertise its presence.
    ///
    /// Default is true.
    pub fn advertise(mut self, advertise: bool) -> Self {
        self.advertise = advertise;
        self
    }

    /// Sets a custom service name.
    ///
    /// The default is `irohv1`, which will show up on a record in the
    /// following form, for example:
    /// `7rutqynuzu65fcdgoerbt4uoh3p62wuto2mp56x3uvhitqzssxga._irohv1._udp.local`
    ///
    /// Any custom service name will take the form, for example:
    /// `7rutqynuzu65fcdgoerbt4uoh3p62wuto2mp56x3uvhitqzssxga._{service_name}._udp.local`
    pub fn service_name(mut self, service_name: impl Into<String>) -> Self {
        self.service_name = service_name.into();
        self
    }

    /// Sets the base interval between mDNS discovery query cycles.
    ///
    /// Queries ask peers on the local network to announce their addresses.
    /// Before sending a query, `swarm-discovery` waits for this interval plus
    /// a random delay that grows with the number of currently known peers.
    /// If another peer sends a query during that wait, it uses that query
    /// instead of sending its own, reducing duplicate traffic.
    ///
    /// The default is 700 ms. Longer intervals reduce background traffic and
    /// also lengthen peer-expiry detection. Must be nonzero.
    /// The address lookup deadline grows with the cadence, so longer intervals
    /// also make unsuccessful lookups take longer.
    ///
    /// # Panics
    /// Panics if the cadence is zero.
    pub fn discovery_cadence(mut self, cadence: Duration) -> Self {
        assert!(!cadence.is_zero());
        self.cadence = cadence;
        self
    }

    /// Sets a filter to control which addresses are published by this service.
    pub fn addr_filter(mut self, filter: AddrFilter) -> Self {
        self.filter = filter;
        self
    }

    /// Builds an [`MdnsAddressLookup`] instance with the configured settings.
    ///
    /// # Errors
    /// Returns an error if the network does not allow ipv4 OR ipv6.
    ///
    /// # Panics
    /// This relies on [`tokio::runtime::Handle::current`] and will panic if called outside of the context of a tokio runtime.
    pub fn build(
        self,
        endpoint_id: EndpointId,
    ) -> Result<MdnsAddressLookup, AddressLookupBuilderError> {
        MdnsAddressLookup::new(
            endpoint_id,
            self.advertise,
            self.service_name,
            self.filter,
            self.cadence,
        )
    }
}

impl Default for MdnsAddressLookupBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl AddressLookupBuilder for MdnsAddressLookupBuilder {
    fn into_address_lookup(
        self,
        endpoint: &Endpoint,
    ) -> Result<impl AddressLookup, AddressLookupBuilderError> {
        self.build(endpoint.id())
    }
}

/// An event emitted from the [`MdnsAddressLookup`] service.
#[derive(Debug, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum DiscoveryEvent {
    /// A peer was discovered or it's information was updated.
    Discovered {
        /// The endpoint info for the endpoint, as discovered.
        endpoint_info: EndpointInfo,
        /// Optional timestamp when this endpoint address info was last updated.
        last_updated: Option<u64>,
    },
    /// A peer was expired due to being inactive, unreachable, or otherwise
    /// unavailable.
    Expired {
        /// The id of the endpoint that expired.
        endpoint_id: EndpointId,
    },
}

impl MdnsAddressLookup {
    /// Returns a [`MdnsAddressLookupBuilder`] used to construct [`MdnsAddressLookup`].
    pub fn builder() -> MdnsAddressLookupBuilder {
        MdnsAddressLookupBuilder::default()
    }

    /// Create a new [`MdnsAddressLookup`] Service.
    ///
    /// This starts a [`Discoverer`] that broadcasts your addresses (if advertise is set to true)
    /// and receives addresses from other endpoints in your local network.
    ///
    /// # Errors
    /// Returns an error if the network does not allow ipv4 OR ipv6.
    ///
    /// # Panics
    /// This relies on [`tokio::runtime::Handle::current`] and will panic if called outside of the context of a tokio runtime.
    fn new(
        endpoint_id: EndpointId,
        advertise: bool,
        service_name: String,
        filter: AddrFilter,
        cadence: Duration,
    ) -> Result<Self, AddressLookupBuilderError> {
        debug!("Creating new Mdns service");
        let lookup_duration = lookup_duration(cadence);
        let (send, mut recv) = mpsc::channel(64);
        let task_sender = send.clone();
        let rt = tokio::runtime::Handle::current();
        let (discoveries, mut discovered) = mpsc::unbounded_channel();
        let report = Report::new(discoveries);
        #[cfg(test)]
        let test_report = report.clone();
        let address_lookup = MdnsAddressLookup::spawn_discoverer(
            endpoint_id,
            advertise,
            report,
            BTreeSet::new(),
            service_name,
            cadence,
            &rt,
        )?;

        let local_addrs: Watchable<Option<EndpointData>> = Watchable::default();
        let mut addrs_change = local_addrs.watch();
        let address_lookup_fut = async move {
            let mut endpoint_addrs: HashMap<PublicKey, AddressLookupItem> = HashMap::default();
            let mut subscribers = Subscribers::new();
            let mut last_id = 0;
            let mut announcer = Announcer::default();
            let mut senders: HashMap<
                PublicKey,
                HashMap<usize, watch::Sender<Option<AddressLookupItem>>>,
            > = HashMap::default();
            let mut timeouts = JoinSet::new();
            loop {
                trace!(?endpoint_addrs, "Mdns Service loop tick");
                let msg = tokio::select! {
                    Some(_) = timeouts.join_next(), if !timeouts.is_empty() => {
                        continue;
                    }
                    msg = recv.recv() => {
                        msg
                    }
                    Some(msg) = discovered.recv() => {
                        Some(msg)
                    }
                    Ok(Some(data)) = addrs_change.updated() => {
                        tracing::trace!(?data, "Mdns address changed");
                        // apply user-supplied filter
                        let data = data.apply_filter(&filter).into_owned();

                        let next = Announced::new(&data);
                        let changes = announcer.update(next);
                        announce(&mut announcer, changes, &address_lookup);
                        continue;
                    }
                    changes = announcer.repair_due() => {
                        announce(&mut announcer, changes, &address_lookup);
                        continue;
                    }
                };
                let msg = match msg {
                    None => {
                        error!("Mdns channel closed");
                        error!("closing Mdns");
                        timeouts.abort_all();
                        address_lookup.remove_all();
                        return;
                    }
                    Some(msg) => msg,
                };
                // What the discoverer reported before a request is applied before it. The count
                // is taken now, so later reports cannot delay the request.
                let request = !matches!(msg, Message::Discovered(_) | Message::Expired(_));
                let earlier = if request { discovered.len() } else { 0 };
                let earlier: Vec<_> = (0..earlier)
                    .filter_map(|_| discovered.try_recv().ok())
                    .collect();
                for msg in earlier.into_iter().chain([msg]) {
                    match msg {
                        Message::Expired(expired_endpoint_id) => {
                            if expired_endpoint_id == endpoint_id {
                                continue;
                            }
                            trace!(
                                ?expired_endpoint_id,
                                "removing endpoint from Mdns address book"
                            );
                            endpoint_addrs.remove(&expired_endpoint_id);
                            // A resolve that did not read the record must not get it now.
                            for sender in senders.get(&expired_endpoint_id).into_iter().flatten() {
                                sender.1.send_replace(None);
                            }
                            subscribers.send(DiscoveryEvent::Expired {
                                endpoint_id: expired_endpoint_id,
                            });
                        }
                        Message::Discovered(item) => {
                            let discovered_endpoint_id = item.endpoint_id();
                            trace!(?discovered_endpoint_id, ?item, "Mdns Message::Discovered");
                            if discovered_endpoint_id == endpoint_id {
                                continue;
                            }

                            let changed = cache_discovery(&mut endpoint_addrs, item.clone());
                            if changed {
                                debug!(
                                    ?discovered_endpoint_id,
                                    ?item,
                                    "adding endpoint to Mdns address book"
                                );
                            }
                            if let Some(senders) = senders.get_mut(&discovered_endpoint_id) {
                                trace!(?item, senders = senders.len(), "sending AddressLookupItem");
                                // A holder that does not read keeps the last item only.
                                senders.retain(|_, sender| sender.send(Some(item.clone())).is_ok());
                            }

                            // A subscriber hears of each change, also of a peer that a resolve asked
                            // for. A late subscriber gets the known peers when it subscribes.
                            if changed {
                                subscribers.send(DiscoveryEvent::Discovered {
                                    endpoint_info: item.endpoint_info().clone(),
                                    last_updated: item.last_updated(),
                                });
                            }
                        }
                        Message::Resolve(endpoint_id, sender) => {
                            let id = last_id + 1;
                            last_id = id;
                            trace!(?endpoint_id, "Mdns Message::SendAddrs");
                            if let Some(item) = endpoint_addrs.get(&endpoint_id) {
                                debug!(?item, "sending AddressLookupItem");
                                sender.send(Some(item.clone())).ok();
                            }
                            if let Some(senders_for_endpoint_id) = senders.get_mut(&endpoint_id) {
                                senders_for_endpoint_id.insert(id, sender);
                            } else {
                                let mut senders_for_endpoint_id = HashMap::new();
                                senders_for_endpoint_id.insert(id, sender);
                                senders.insert(endpoint_id, senders_for_endpoint_id);
                            }
                            let timeout_sender = task_sender.clone();
                            timeouts.spawn(async move {
                                time::sleep(lookup_duration).await;
                                trace!(?endpoint_id, "resolution timeout");
                                timeout_sender
                                    .send(Message::Timeout(endpoint_id, id))
                                    .await
                                    .ok();
                            });
                        }
                        Message::Timeout(endpoint_id, id) => {
                            trace!(?endpoint_id, "Mdns Message::Timeout");
                            if let Some(senders_for_endpoint_id) = senders.get_mut(&endpoint_id) {
                                senders_for_endpoint_id.remove(&id);
                                if senders_for_endpoint_id.is_empty() {
                                    senders.remove(&endpoint_id);
                                }
                            }
                        }
                        #[cfg(test)]
                        Message::TimeoutCount(reply) => {
                            reply.send(timeouts.len()).ok();
                        }
                        #[cfg(test)]
                        Message::Cached(endpoint_id, reply) => {
                            reply.send(endpoint_addrs.get(&endpoint_id).cloned()).ok();
                        }
                        Message::Subscribe(subscriber) => {
                            trace!("Mdns Message::Subscribe");
                            let known =
                                endpoint_addrs
                                    .values()
                                    .map(|item| DiscoveryEvent::Discovered {
                                        endpoint_info: item.endpoint_info().clone(),
                                        last_updated: item.last_updated(),
                                    });
                            subscribers.push(subscriber, known);
                        }
                    }
                }
            }
        };
        let handle =
            task::spawn(address_lookup_fut.instrument(info_span!("swarm-discovery.actor")));
        Ok(Self {
            handle: Arc::new(AbortOnDropHandle::new(handle)),
            sender: send,
            advertise,
            local_addrs,
            #[cfg(test)]
            report: test_report,
        })
    }

    /// Subscribe to discovered endpoints.
    pub async fn subscribe(&self) -> impl Stream<Item = DiscoveryEvent> + Unpin + use<> {
        let (sender, recv) = mpsc::channel(20);
        let address_lookup_sender = self.sender.clone();
        address_lookup_sender
            .send(Message::Subscribe(sender))
            .await
            .ok();
        tokio_stream::wrappers::ReceiverStream::new(recv)
    }

    fn spawn_discoverer(
        endpoint_id: PublicKey,
        advertise: bool,
        report: Report,
        socketaddrs: BTreeSet<SocketAddr>,
        service_name: String,
        cadence: Duration,
        rt: &tokio::runtime::Handle,
    ) -> Result<DropGuard, AddressLookupBuilderError> {
        let callback = move |endpoint_id: &str, peer: &Peer| {
            trace!(endpoint_id, ?peer, "Received peer information from Mdns");

            let endpoint_id = match PublicKey::from_str(endpoint_id) {
                Ok(endpoint_id) => endpoint_id,
                Err(e) => {
                    warn!(
                        endpoint_id,
                        "couldn't parse endpoint_id from mdns Address Lookup: {e:?}"
                    );
                    return;
                }
            };
            let message = if peer.is_expiry() {
                Message::Expired(endpoint_id)
            } else {
                Message::Discovered(peer_to_discovery_item(peer, &endpoint_id))
            };
            (report.0)(message);
        };
        let endpoint_id_str = data_encoding::BASE32_NOPAD
            .encode(endpoint_id.as_bytes())
            .to_ascii_lowercase();
        let mut discoverer = Discoverer::new_interactive(service_name, endpoint_id_str)
            .with_cadence(cadence)
            .with_callback(callback)
            .with_ip_class(IpClass::Auto);
        if advertise {
            let addrs = MdnsAddressLookup::socketaddrs_to_addrs(socketaddrs.iter());
            for addr in addrs {
                discoverer = discoverer.with_addrs(addr.0, addr.1);
            }
        }
        discoverer
            .spawn(rt)
            .map_err(|e| AddressLookupBuilderError::from_err("mdns", e))
    }

    fn socketaddrs_to_addrs<'a>(
        socketaddrs: impl Iterator<Item = &'a SocketAddr>,
    ) -> HashMap<u16, Vec<IpAddr>> {
        let mut addrs: HashMap<u16, Vec<IpAddr>> = HashMap::default();
        for socketaddr in socketaddrs {
            addrs
                .entry(socketaddr.port())
                .and_modify(|a| a.push(socketaddr.ip()))
                .or_insert(vec![socketaddr.ip()]);
        }
        addrs
    }
}

/// Computes the lookup timeout from the query cadence.
///
/// Allows for swarm-discovery's worst-case query delay of 1.2 times the cadence,
/// plus five seconds for the response, with a minimum of [`MIN_LOOKUP_DURATION`].
fn lookup_duration(cadence: Duration) -> Duration {
    MIN_LOOKUP_DURATION.max(
        cadence
            .saturating_add(cadence / 5)
            .saturating_add(Duration::from_secs(5)),
    )
}

/// Caches the latest discovery item for an endpoint.
///
/// Returns `true` if the endpoint is new or its advertised content changed.
/// Observation timestamps do not affect the comparison. The cached item is
/// always replaced so later lookups use the latest addresses.
fn cache_discovery(
    cache: &mut HashMap<PublicKey, AddressLookupItem>,
    item: AddressLookupItem,
) -> bool {
    let id = item.endpoint_id();
    let changed = cache
        .get(&id)
        .is_none_or(|old| old.endpoint_info() != item.endpoint_info());
    cache.insert(id, item);
    changed
}

fn peer_to_discovery_item(peer: &Peer, endpoint_id: &EndpointId) -> AddressLookupItem {
    let ip_addrs: BTreeSet<SocketAddr> = peer
        .addrs()
        .iter()
        .map(|(ip, port)| SocketAddr::new(*ip, *port))
        .collect();

    // Get the relay url from the resolved peer info. We expect an attribute that parses as
    // a `RelayUrl`. Otherwise, omit.
    let relay_url = if let Some(Some(relay_url)) = peer.txt_attribute(RELAY_URL_ATTRIBUTE) {
        match relay_url.parse() {
            Err(err) => {
                debug!("failed to parse relay url from TXT attribute: {err}");
                None
            }
            Ok(url) => Some(url),
        }
    } else {
        None
    };

    // Get the user-defined data from the resolved peer info. We expect an attribute with a value
    // that parses as `UserData`. Otherwise, omit.
    let user_data = if let Some(Some(user_data)) = peer.txt_attribute(USER_DATA_ATTRIBUTE) {
        match user_data.parse() {
            Err(err) => {
                debug!("failed to parse user data from TXT attribute: {err}");
                None
            }
            Ok(data) => Some(data),
        }
    } else {
        None
    };

    let mut data = EndpointData::from(ip_addrs);
    if let Some(relay_url) = relay_url {
        data.add_relay_url(relay_url);
    }
    data.set_user_data(user_data);

    let endpoint_info = EndpointInfo::from_parts(*endpoint_id, data);
    AddressLookupItem::new(endpoint_info, NAME, None)
}

impl AddressLookup for MdnsAddressLookup {
    fn resolve(
        &self,
        endpoint_id: EndpointId,
    ) -> Option<BoxStream<Result<AddressLookupItem, AddressLookupError>>> {
        use futures_util::FutureExt;

        let (send, recv) = watch::channel(None);
        let address_lookup_sender = self.sender.clone();
        let stream = async move {
            address_lookup_sender
                .send(Message::Resolve(endpoint_id, send))
                .await
                .ok();
            futures_util::stream::unfold(recv, |mut recv| async move {
                loop {
                    recv.changed().await.ok()?;
                    // `None` is an expiry that took an unread record away.
                    let last = recv.borrow_and_update().clone();
                    if let Some(item) = last {
                        return Some((Ok(item), recv));
                    }
                }
            })
        };
        Some(Box::pin(stream.flatten_stream()))
    }

    fn publish(&self, data: &EndpointData) {
        if self.advertise {
            self.local_addrs.set(Some(data.clone())).ok();
        }
    }
}

#[cfg(test)]
mod tests {
    use n0_future::StreamExt;

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn completed_resolution_timeouts_are_reaped() {
        let local = iroh_base::SecretKey::from_bytes(&[7; 32]).public();
        let remote = iroh_base::SecretKey::from_bytes(&[8; 32]).public();
        let lookup = MdnsAddressLookup::builder()
            .advertise(false)
            .build(local)
            .unwrap();
        for _ in 0..64 {
            let (sender, _receiver) = watch::channel(None);
            lookup
                .sender
                .send(Message::Resolve(remote, sender))
                .await
                .unwrap();
        }
        async fn timeout_count(lookup: &MdnsAddressLookup) -> usize {
            let (sender, receiver) = tokio::sync::oneshot::channel();
            lookup
                .sender
                .send(Message::TimeoutCount(sender))
                .await
                .unwrap();
            receiver.await.unwrap()
        }
        assert_eq!(timeout_count(&lookup).await, 64);
        tokio::time::advance(MIN_LOOKUP_DURATION).await;
        // Querying the actor also lets it process timeout messages and completed tasks.
        for _ in 0..256 {
            if timeout_count(&lookup).await == 0 {
                return;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(timeout_count(&lookup).await, 0);
    }

    #[test]
    fn cache_discovery_reports_a_change_and_keeps_the_newest_addresses() {
        let id = iroh_base::SecretKey::from_bytes(&[7; 32]).public();
        let make = |port| {
            let data = EndpointData::from_iter([iroh_base::TransportAddr::Ip(
                ([192, 168, 1, 8], port).into(),
            )]);
            AddressLookupItem::new(EndpointInfo::from_parts(id, data), NAME, None)
        };
        let mut cache = HashMap::new();
        assert!(cache_discovery(&mut cache, make(1234)));
        assert!(!cache_discovery(&mut cache, make(1234)));
        assert!(cache_discovery(&mut cache, make(5678)));
        assert_eq!(cache[&id].endpoint_info(), make(5678).endpoint_info());
        assert!(!cache_discovery(&mut cache, make(5678)));
        // Expiry forgets the record, so the same peer is announced on return.
        cache.remove(&id);
        assert!(cache_discovery(&mut cache, make(5678)));
    }

    #[test]
    fn relay_and_user_data_changes_are_not_suppressed() {
        let id = iroh_base::SecretKey::from_bytes(&[7; 32]).public();
        let mut cache = HashMap::new();
        let mut data = EndpointData::default();
        for relay in ["https://one.example", "https://two.example"] {
            data.add_relay_url(relay.parse().unwrap());
            assert!(cache_discovery(
                &mut cache,
                AddressLookupItem::new(EndpointInfo::from_parts(id, data.clone()), NAME, None,)
            ));
        }
        data.set_user_data(Some("new metadata".parse().unwrap()));
        assert!(cache_discovery(
            &mut cache,
            AddressLookupItem::new(EndpointInfo::from_parts(id, data), NAME, None,)
        ));
    }

    #[test]
    fn background_cadence_preserves_interactive_default() {
        assert_eq!(
            MdnsAddressLookup::builder().cadence,
            Duration::from_millis(700)
        );
        assert_eq!(
            MdnsAddressLookup::builder()
                .discovery_cadence(Duration::from_secs(30))
                .cadence,
            Duration::from_secs(30)
        );
    }

    #[test]
    #[should_panic]
    fn zero_cadence_is_rejected() {
        MdnsAddressLookup::builder().discovery_cadence(Duration::ZERO);
    }

    #[test]
    fn long_background_cadence_is_accepted() {
        assert_eq!(
            MdnsAddressLookup::builder()
                .discovery_cadence(Duration::from_secs(60))
                .cadence,
            Duration::from_secs(60)
        );
    }

    #[test]
    fn lookup_deadline_tracks_cadence() {
        assert_eq!(
            lookup_duration(Duration::from_millis(700)),
            Duration::from_secs(10)
        );
        assert_eq!(
            lookup_duration(Duration::from_secs(30)),
            Duration::from_secs(41)
        );
        assert_eq!(
            lookup_duration(Duration::from_secs(60)),
            Duration::from_secs(77)
        );
    }

    // These tests send sightings to the actor themselves, so they use no multicast. Each
    // lookup has its own service name, so no other peer reaches it.

    fn quiet_lookup(service_name: &str) -> MdnsAddressLookup {
        MdnsAddressLookup::builder()
            .advertise(false)
            .service_name(service_name)
            .build(iroh_base::SecretKey::from_bytes(&[1; 32]).public())
            .unwrap()
    }

    fn sighting(seed: u8) -> AddressLookupItem {
        sighting_on(seed, 1234)
    }

    fn sighting_on(seed: u8, port: u16) -> AddressLookupItem {
        let id = iroh_base::SecretKey::from_bytes(&[seed; 32]).public();
        let data = EndpointData::from_iter([iroh_base::TransportAddr::Ip(
            ([192, 168, 1, seed], port).into(),
        )]);
        AddressLookupItem::new(EndpointInfo::from_parts(id, data), NAME, None)
    }

    async fn see(lookup: &MdnsAddressLookup, item: &AddressLookupItem) {
        lookup
            .sender
            .send(Message::Discovered(item.clone()))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn a_resolve_that_nobody_reads_does_not_stop_the_actor() {
        let lookup = quiet_lookup("unread-resolve");
        let peer = sighting(2);
        let _unread = {
            let (sender, receiver) = watch::channel(None);
            lookup
                .sender
                .send(Message::Resolve(peer.endpoint_id(), sender))
                .await
                .unwrap();
            receiver
        };
        // Each sighting has new data.
        for port in 1..=25 {
            see(&lookup, &sighting_on(2, port)).await;
        }
        let mut second = lookup.resolve(peer.endpoint_id()).unwrap();
        let item = time::timeout(Duration::from_secs(2), second.next())
            .await
            .expect("the actor does not answer a second resolve")
            .unwrap()
            .unwrap();
        assert_eq!(item.endpoint_id(), peer.endpoint_id());
    }

    async fn discovered_id(
        events: &mut (impl n0_future::Stream<Item = DiscoveryEvent> + Unpin),
    ) -> EndpointId {
        match time::timeout(Duration::from_secs(2), events.next()).await {
            Ok(Some(DiscoveryEvent::Discovered { endpoint_info, .. })) => endpoint_info.endpoint_id,
            other => panic!("no discovery: {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_late_subscriber_gets_the_known_peers_without_a_new_sighting() {
        let lookup = quiet_lookup("late-subscriber");
        let peer = sighting(2);
        let mut early = lookup.subscribe().await;
        see(&lookup, &peer).await;
        assert_eq!(discovered_id(&mut early).await, peer.endpoint_id());

        let mut late = lookup.subscribe().await;
        assert_eq!(discovered_id(&mut late).await, peer.endpoint_id());
    }

    /// An unchanged sighting is no event: the subscriber has the peer already.
    #[tokio::test]
    async fn an_unchanged_sighting_sends_no_event() {
        let lookup = quiet_lookup("unchanged-sighting");
        let peer = sighting(2);
        let mut events = lookup.subscribe().await;
        see(&lookup, &peer).await;
        assert_eq!(discovered_id(&mut events).await, peer.endpoint_id());
        see(&lookup, &peer).await;
        // Another peer is the end mark: events arrive in the order of the peers. A second
        // sighting of the same peer would replace the first one in the mailbox.
        let mark = sighting(3);
        see(&lookup, &mark).await;
        assert_eq!(
            discovered_id(&mut events).await,
            mark.endpoint_id(),
            "the unchanged sighting sent an event"
        );
    }

    #[tokio::test]
    async fn a_full_subscriber_loses_no_discovery() {
        let lookup = quiet_lookup("full-subscriber");
        let mut events = lookup.subscribe().await;
        // The channel of a subscriber holds 20 events, so the 21st is dropped.
        let peers: Vec<_> = (2..23).map(sighting).collect();
        for peer in &peers {
            see(&lookup, peer).await;
        }
        // A resolve of a known peer is answered after all the sightings above.
        let mut barrier = lookup.resolve(peers[0].endpoint_id()).unwrap();
        barrier.next().await.unwrap().unwrap();

        for peer in &peers[..20] {
            assert_eq!(discovered_id(&mut events).await, peer.endpoint_id());
        }
        assert_eq!(discovered_id(&mut events).await, peers[20].endpoint_id());
    }

    #[tokio::test]
    async fn a_peer_first_seen_for_a_resolve_still_reaches_the_subscriber() {
        let lookup = quiet_lookup("pending-resolve");
        let peer = sighting(2);
        let mut events = lookup.subscribe().await;
        let (sender, mut resolved) = watch::channel(None);
        lookup
            .sender
            .send(Message::Resolve(peer.endpoint_id(), sender))
            .await
            .unwrap();
        see(&lookup, &peer).await;
        resolved.changed().await.unwrap();
        let first = resolved.borrow_and_update().clone().unwrap();
        assert_eq!(first.endpoint_id(), peer.endpoint_id());
        assert_eq!(discovered_id(&mut events).await, peer.endpoint_id());
    }

    /// An expiry that finds the channel of a subscriber full still arrives. 21 peers are one
    /// more than the channel holds. The test reads what the channel holds, then sends a new
    /// peer as the end mark: it arrives after every event before it.
    #[tokio::test]
    #[n0_tracing_test::traced_test]
    async fn a_full_subscriber_loses_no_expiry_and_gets_no_warning() {
        let lookup = quiet_lookup("full-subscriber-expiry");
        let mut events = lookup.subscribe().await;
        let peers: Vec<_> = (2..23).map(sighting).collect();
        for peer in &peers {
            see(&lookup, peer).await;
        }
        let gone = peers[0].endpoint_id();
        lookup.sender.send(Message::Expired(gone)).await.unwrap();
        // A resolve of a known peer is answered after all the messages above.
        let mut barrier = lookup.resolve(peers[1].endpoint_id()).unwrap();
        barrier.next().await.unwrap().unwrap();

        let mut present = BTreeSet::new();
        let mut apply = |event| match event {
            Some(DiscoveryEvent::Discovered { endpoint_info, .. }) => {
                present.insert(endpoint_info.endpoint_id);
                Some(endpoint_info.endpoint_id)
            }
            Some(DiscoveryEvent::Expired { endpoint_id }) => {
                present.remove(&endpoint_id);
                None
            }
            None => panic!("the stream ended"),
        };
        for _ in 0..20 {
            apply(events.next().await);
        }
        let end = sighting(99);
        see(&lookup, &end).await;
        time::timeout(Duration::from_secs(10), async {
            while apply(events.next().await) != Some(end.endpoint_id()) {}
        })
        .await
        .expect("the end mark did not arrive");
        assert!(!present.contains(&gone), "the gone peer stays present");
        assert_eq!(present.len(), 21);
        logs_assert(|lines: &[&str]| {
            match lines
                .iter()
                .find(|line| line.contains("WARN") && line.contains("subscriber"))
            {
                Some(line) => Err(format!("a warning for a slow subscriber: {line}")),
                None => Ok(()),
            }
        });
    }

    fn announced(addrs: &[&str], relay_url: Option<&str>) -> Announced {
        Announced {
            addrs: addrs.iter().map(|addr| addr.parse().unwrap()).collect(),
            relay_url: relay_url.map(str::to_string),
            user_data: relay_url.map(|_| "user".to_string()),
        }
    }

    /// Each state that `swarm-discovery` can answer with while the changes arrive.
    fn states(old: &Announced, next: &Announced) -> Vec<Announced> {
        let mut state = old.clone();
        let mut states = Vec::new();
        for change in old.changes_to(next) {
            model(&mut state, change);
            states.push(state.clone());
        }
        states
    }

    /// What `swarm-discovery` does with one message (`update_response` in its `sender.rs`).
    fn model(state: &mut Announced, change: Change) {
        let (key, value) = match change {
            Change::SetTxt(key, value) => (Some(key), Some(value)),
            Change::RemoveTxt(key) => (Some(key), None),
            Change::Add(port, addrs) => {
                let added = addrs.into_iter().map(|ip| SocketAddr::new(ip, port));
                state.addrs.extend(added);
                (None, None)
            }
            Change::RemovePort(port) => {
                state.addrs.retain(|addr| addr.port() != port);
                (None, None)
            }
            Change::RemoveAddr(ip) => {
                state.addrs.retain(|addr| addr.ip() != ip);
                (None, None)
            }
        };
        match key {
            Some(RELAY_URL_ATTRIBUTE) => state.relay_url = value,
            Some(_) => state.user_data = value,
            None => {}
        }
    }

    /// A receiver sees only an answer with an address. No such answer lacks the relay url or
    /// the user data that the endpoint has.
    #[test]
    fn an_announce_never_lacks_the_relay_url_or_the_user_data() {
        let relay = Some("https://relay.example.com/");
        let first = announced(&["10.0.0.1:1"], relay);
        for (old, next) in [
            (Announced::default(), first.clone()),
            (first, announced(&["10.0.0.2:2"], relay)),
        ] {
            for state in states(&old, &next) {
                if !state.addrs.is_empty() {
                    assert_eq!(state.relay_url, next.relay_url, "{state:?}");
                    assert_eq!(state.user_data, next.user_data, "{state:?}");
                }
            }
        }
    }

    /// An address that stays is in each answer, with 1 exception: see the next test.
    #[test]
    fn an_announce_never_lacks_an_address_that_stays() {
        let relay = Some("https://relay.example.com/");
        let cases = [
            announced(&["10.0.0.1:1"], relay),
            announced(&["10.0.0.1:1", "10.0.0.2:2"], relay),
            announced(&["10.0.0.1:1", "10.0.0.3:3"], relay),
            announced(&["10.0.0.2:2"], relay),
        ];
        for old in &cases {
            for next in &cases {
                for state in states(old, next) {
                    for kept in old.addrs.intersection(&next.addrs) {
                        assert!(
                            state.addrs.contains(kept),
                            "{kept} lacks, from {old:?} to {next:?}"
                        );
                    }
                }
            }
        }
    }

    /// `swarm-discovery` removes an address only with its whole port or with its IP address
    /// in each port. If the port and the IP address of a stale address both stay in use, the
    /// port goes and its kept addresses come again: an answer between the 2 messages lacks
    /// them.
    #[test]
    fn an_address_that_shares_its_port_and_its_ip_is_absent_for_one_answer() {
        let old = announced(&["10.0.0.1:1", "10.0.0.2:1", "10.0.0.2:2"], None);
        let next = announced(&["10.0.0.1:1", "10.0.0.2:2"], None);
        let states = states(&old, &next);
        assert!(!states[0].addrs.contains(&"10.0.0.1:1".parse().unwrap()));
        assert_eq!(states.last().unwrap(), &next);
    }

    #[tokio::test(start_paused = true)]
    async fn a_lost_change_is_repaired_within_60_seconds() {
        let relay = Some("https://relay.example.com/");
        let old = announced(&["10.0.0.1:1", "10.0.0.4:1", "10.0.0.2:2"], relay);
        let next = announced(
            &["10.0.0.1:1", "10.0.0.3:3"],
            Some("https://other.example.com/"),
        );
        let mut announcer = Announcer::default();
        let mut state = Announced::default();
        for change in announcer.update(old) {
            model(&mut state, change);
        }
        // A full mailbox drops the new address, the new relay url and the 2 removals.
        for change in announcer.update(next.clone()) {
            let lost = matches!(
                change,
                Change::Add(3, _)
                    | Change::SetTxt(RELAY_URL_ATTRIBUTE, _)
                    | Change::RemovePort(2)
                    | Change::RemoveAddr(_)
            );
            if !lost {
                model(&mut state, change);
            }
        }
        assert_ne!(state, next);

        let dropped = time::Instant::now();
        let repair = announcer.repair_due().await;
        assert!(dropped.elapsed() <= Duration::from_secs(60));
        let held: Vec<_> = state.addrs.intersection(&next.addrs).copied().collect();
        for change in repair {
            model(&mut state, change);
            for addr in &held {
                assert!(state.addrs.contains(addr), "{addr} lacks in the repair");
            }
            assert!(state.relay_url.is_some(), "no relay url in the repair");
        }
        assert_eq!(state, next);
    }

    /// With no lost message a repair changes no answer. The exception is a removal of an
    /// address that shares its port and its IP address with addresses that stay.
    #[test]
    fn a_repair_with_no_loss_changes_no_answer() {
        let relay = Some("https://relay.example.com/");
        let cases = [
            announced(&["10.0.0.1:1", "10.0.0.2:2"], relay),
            announced(&["10.0.0.1:2", "10.0.0.2:1"], relay),
            announced(&["10.0.0.1:2"], None),
            announced(&[], relay),
            announced(&["10.0.0.1:1"], None),
        ];
        for old in &cases {
            for next in &cases {
                let mut announcer = Announcer::default();
                announcer.update(old.clone());
                announcer.update(next.clone());
                let shared = old.addrs.difference(&next.addrs).any(|stale| {
                    next.addrs.iter().any(|addr| addr.port() == stale.port())
                        && next.addrs.iter().any(|addr| addr.ip() == stale.ip())
                });
                let mut state = next.clone();
                for change in announcer.repair() {
                    model(&mut state, change);
                    if !shared {
                        assert_eq!(&state, next, "from {old:?}");
                    }
                }
                assert_eq!(&state, next, "from {old:?}");
            }
        }
    }

    /// `swarm-discovery` drops the messages that do not fit in its mailbox.
    #[test]
    fn many_addresses_on_1_port_are_1_message() {
        let addrs: BTreeSet<SocketAddr> = (0..=255)
            .map(|host| SocketAddr::from(([10, 0, 0, host], 1)))
            .collect();
        let next = Announced {
            addrs: addrs.clone(),
            ..Announced::default()
        };
        let mut announcer = Announcer::default();
        for (made_by, changes) in [
            ("update", announcer.update(next)),
            ("repair", announcer.repair()),
        ] {
            let adds: Vec<_> = changes
                .iter()
                .filter_map(|change| match change {
                    Change::Add(port, ips) => Some((*port, ips)),
                    _ => None,
                })
                .collect();
            assert_eq!(adds.len(), 1, "{made_by}: messages that add");
            let added: BTreeSet<SocketAddr> = adds
                .iter()
                .flat_map(|(port, ips)| ips.iter().map(|ip| SocketAddr::new(*ip, *port)))
                .collect();
            assert_eq!(added, addrs, "{made_by}");
        }
    }

    #[test]
    fn a_refused_value_is_tried_again_with_the_next_update_only() {
        let relay = Some("https://relay.example.com/");
        let mut announcer = Announcer::default();
        announcer.update(announced(&["10.0.0.1:1"], relay));
        announcer.refused(RELAY_URL_ATTRIBUTE);
        let is_set = |change: &Change| matches!(change, Change::SetTxt(RELAY_URL_ATTRIBUTE, _));
        assert!(!announcer.repair().iter().any(is_set));
        let changes = announcer.update(announced(&["10.0.0.1:1"], relay));
        assert!(changes.iter().any(is_set), "{changes:?}");
    }

    #[test]
    fn the_last_announce_holds_exactly_the_new_values() {
        let relay = Some("https://relay.example.com/");
        let cases = [
            announced(&["10.0.0.1:1", "10.0.0.2:2"], relay),
            announced(&["10.0.0.1:2", "10.0.0.2:1"], relay),
            announced(&["10.0.0.1:2"], None),
            announced(&[], relay),
            announced(&["10.0.0.1:1"], None),
        ];
        for old in &cases {
            for next in &cases {
                let last = states(old, next).pop().unwrap_or_else(|| old.clone());
                assert_eq!(&last, next, "from {old:?}");
            }
        }
    }

    /// The order of the records of a peer, from the discoverer callback to a resolve. The tests
    /// call what the callback calls.
    mod record_order {
        use std::sync::{
            Barrier,
            atomic::{AtomicBool, Ordering},
        };

        use futures_util::future::join_all;
        use n0_future::StreamExt;

        use super::{super::*, quiet_lookup};

        /// Few enough that the log of the actor, which holds all peers, stays quick.
        const PEERS: u64 = 64;
        /// Long enough for the actor when it writes a trace log and other tests run.
        const SOON: Duration = Duration::from_secs(2);

        fn peer_id(peer: u64) -> EndpointId {
            let mut seed = [9; 32];
            seed[..8].copy_from_slice(&peer.to_le_bytes());
            iroh_base::SecretKey::from_bytes(&seed).public()
        }

        fn record(peer: u64, port: u16) -> AddressLookupItem {
            let data = EndpointData::from_iter([iroh_base::TransportAddr::Ip(
                ([192, 168, 1, 8], port).into(),
            )]);
            AddressLookupItem::new(EndpointInfo::from_parts(peer_id(peer), data), NAME, None)
        }

        fn seen(lookup: &MdnsAddressLookup, peer: u64, port: u16) {
            (lookup.report.0)(Message::Discovered(record(peer, port)));
        }

        fn expired(lookup: &MdnsAddressLookup, peer: u64) {
            (lookup.report.0)(Message::Expired(peer_id(peer)));
        }

        type Resolved = BoxStream<Result<AddressLookupItem, AddressLookupError>>;

        fn resolve(lookup: &MdnsAddressLookup, peer: u64) -> Resolved {
            lookup.resolve(peer_id(peer)).unwrap()
        }

        /// The next record of a resolve within [`SOON`], if it has one.
        async fn next(stream: &mut Resolved) -> Option<EndpointData> {
            let item = time::timeout(SOON, stream.next()).await.ok()??;
            Some(item.unwrap().endpoint_info().data.clone())
        }

        fn data(port: u16) -> Option<EndpointData> {
            Some(record(0, port).endpoint_info().data.clone())
        }

        /// Lets the actor take what was reported.
        async fn settle() {
            time::sleep(Duration::from_millis(500)).await;
        }

        /// Calls `report` from a task of the runtime, as the discoverer does. From outside the
        /// runtime, spawned tasks mostly run in the order of their spawn.
        async fn report_from_a_task(
            lookup: &MdnsAddressLookup,
            report: impl FnOnce(&MdnsAddressLookup) + Send + 'static,
        ) {
            let lookup = lookup.clone();
            tokio::spawn(async move { report(&lookup) }).await.unwrap();
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn the_records_of_a_peer_arrive_in_callback_order() {
            let lookup = quiet_lookup("order-records");
            for peer in 0..PEERS {
                report_from_a_task(&lookup, move |lookup| {
                    seen(lookup, peer, 1);
                    seen(lookup, peer, 2);
                })
                .await;
            }
            settle().await;
            let last = join_all((0..PEERS).map(|peer| {
                let mut stream = resolve(&lookup, peer);
                async move { next(&mut stream).await }
            }))
            .await;
            let swapped = last.iter().filter(|item| **item != data(2)).count();
            assert_eq!(
                swapped, 0,
                "of {PEERS} peers, resolve did not answer the last record"
            );
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn a_record_and_an_expiry_arrive_in_callback_order() {
            let lookup = quiet_lookup("order-expiry");
            // Even peers end with an expiry, odd peers with a record.
            for peer in 0..PEERS {
                report_from_a_task(&lookup, move |lookup| {
                    if peer % 2 == 0 {
                        seen(lookup, peer, 1);
                        expired(lookup, peer);
                    } else {
                        expired(lookup, peer);
                        seen(lookup, peer, 2);
                    }
                })
                .await;
            }
            settle().await;
            let last = join_all((0..PEERS).map(|peer| {
                let mut stream = resolve(&lookup, peer);
                async move { next(&mut stream).await }
            }))
            .await;
            let back = last.iter().step_by(2).filter(|item| item.is_some()).count();
            let lost = last.iter().skip(1).step_by(2);
            let lost = lost.filter(|item| **item != data(2)).count();
            assert_eq!(
                (back, lost),
                (0, 0),
                "(gone peers that came back, live peers that are gone)"
            );
        }

        /// A record that the callback gave before a resolve is in its first answer.
        #[tokio::test]
        async fn a_resolve_answers_with_the_record_that_came_before_it() {
            let lookup = quiet_lookup("order-resolve");
            seen(&lookup, 1, 1);
            settle().await;
            seen(&lookup, 1, 2);
            assert_eq!(next(&mut resolve(&lookup, 1)).await, data(2));
        }

        /// An expiry that the callback gave before a resolve leaves no record for it.
        #[tokio::test]
        async fn a_resolve_does_not_answer_with_a_record_that_expired_before_it() {
            let lookup = quiet_lookup("order-resolve-expiry");
            seen(&lookup, 1, 1);
            settle().await;
            expired(&lookup, 1);
            assert_eq!(next(&mut resolve(&lookup, 1)).await, None);
        }

        /// A resolve reads the last record however the actor orders it with the reports, so this
        /// test looks at what the actor holds at the moment of a request. Without the drain, the
        /// actor picks the report or the request first by chance: so there are many peers.
        #[tokio::test]
        async fn a_request_finds_the_records_reported_before_it_applied() {
            let lookup = quiet_lookup("order-applied");
            let mut missing = 0;
            for peer in 0..PEERS {
                seen(&lookup, peer, 1);
                let (reply, cached) = tokio::sync::oneshot::channel();
                let request = Message::Cached(peer_id(peer), reply);
                lookup.sender.send(request).await.unwrap();
                missing += u64::from(cached.await.unwrap().is_none());
            }
            assert_eq!(missing, 0, "of {PEERS} requests, ran before their record");
        }

        /// A request takes only the reports that are there at that moment, so reports that
        /// keep coming do not hold a resolve back. An actor that takes reports until there
        /// is none does not answer before the flood ends.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn a_resolve_is_not_held_back_by_later_reports() {
            /// Together they report faster than the actor takes a report.
            const REPORTERS: u64 = 4;
            /// A reporter stops by itself, so the memory of the backlog has a limit. All
            /// reports of an actor that does not answer take more time than [`LIMIT`].
            const REPORTS: u32 = 1_000_000;
            /// Long for the backlog of one moment, also on a slow machine.
            const LIMIT: Duration = Duration::from_secs(3);

            let lookup = quiet_lookup("order-flood");
            seen(&lookup, 0, 1);
            settle().await;
            let stop = Arc::new(AtomicBool::new(false));
            let started = Arc::new(Barrier::new(REPORTERS as usize + 1));
            let reporters: Vec<_> = (1..=REPORTERS)
                .map(|peer| {
                    let report = lookup.report.clone();
                    let (stop, started) = (stop.clone(), started.clone());
                    let id = peer_id(peer);
                    std::thread::spawn(move || {
                        started.wait();
                        for _ in 0..REPORTS {
                            if stop.load(Ordering::Relaxed) {
                                break;
                            }
                            // An expiry holds no heap data, so it is quick to make.
                            (report.0)(Message::Expired(id));
                        }
                    })
                })
                .collect();
            started.wait();
            let mut stream = resolve(&lookup, 0);
            let answer = time::timeout(LIMIT, stream.next()).await;
            stop.store(true, Ordering::Relaxed);
            for reporter in reporters {
                reporter.join().unwrap();
            }
            let item = answer.expect("no answer while the reports keep coming");
            let item = item.expect("the resolve ended").unwrap();
            assert_eq!(Some(item.endpoint_info().data.clone()), data(1));
        }

        #[tokio::test]
        async fn a_subscribe_right_after_a_record_gets_it_one_time() {
            let lookup = quiet_lookup("order-subscribe");
            seen(&lookup, 1, 1);
            let mut events = lookup.subscribe().await;
            let first = time::timeout(SOON, events.next()).await;
            assert!(
                matches!(
                    &first,
                    Ok(Some(DiscoveryEvent::Discovered { endpoint_info, .. }))
                        if endpoint_info.endpoint_id == peer_id(1)
                ),
                "{first:?}"
            );
            let second = time::timeout(SOON, events.next()).await;
            assert!(second.is_err(), "a second event: {second:?}");
        }

        #[tokio::test]
        async fn a_slow_resolve_reader_gets_the_last_record() {
            let lookup = quiet_lookup("order-slow-reader");
            let mut slow = resolve(&lookup, 1);
            let mut active = resolve(&lookup, 1);
            seen(&lookup, 1, 1);
            assert_eq!(next(&mut slow).await, data(1));
            assert_eq!(next(&mut active).await, data(1));
            // More records than a channel of 20 holds, while `slow` does not read.
            for port in 2..=30 {
                seen(&lookup, 1, port);
                assert_eq!(next(&mut active).await, data(port), "the other reader");
            }
            assert_eq!(next(&mut slow).await, data(30), "the slow reader");
        }

        #[tokio::test]
        async fn an_expiry_takes_the_unread_record_from_a_resolve() {
            let lookup = quiet_lookup("order-unread-expiry");
            let mut stream = resolve(&lookup, 1);
            // The poll registers the resolve.
            assert_eq!(next(&mut stream).await, None);
            seen(&lookup, 1, 1);
            settle().await;
            expired(&lookup, 1);
            settle().await;
            assert_eq!(next(&mut stream).await, None, "the record of a gone peer");
            seen(&lookup, 1, 2);
            assert_eq!(next(&mut stream).await, data(2), "the resolve stays open");
        }

        #[tokio::test(start_paused = true)]
        async fn a_resolve_delivers_its_unread_record_and_then_ends() {
            let lookup = quiet_lookup("order-unread-timeout");
            let mut stream = resolve(&lookup, 1);
            assert_eq!(next(&mut stream).await, None);
            seen(&lookup, 1, 1);
            time::sleep(MIN_LOOKUP_DURATION * 2).await;
            assert_eq!(next(&mut stream).await, data(1));
            assert!(time::timeout(SOON, stream.next()).await.unwrap().is_none());
        }

        #[tokio::test]
        async fn a_callback_after_the_actor_stopped_does_not_panic() {
            let lookup = quiet_lookup("order-stopped");
            let report = lookup.report.clone();
            drop(lookup);
            settle().await;
            (report.0)(Message::Discovered(record(1, 1)));
            settle().await;
        }
    }

    /// This module's name signals nextest to run test in a single thread (no other concurrent
    /// tests).
    mod run_in_isolation {
        use iroh::endpoint_info::UserData;
        use iroh_base::{SecretKey, TransportAddr};
        use n0_error::{AnyError as Error, Result, StdResultExt, bail_any};
        use n0_future::StreamExt;
        use n0_tracing_test::traced_test;
        use rand::{CryptoRng, RngExt, SeedableRng};

        use super::super::*;

        #[tokio::test]
        #[traced_test]
        async fn mdns_publish_resolve() -> Result {
            let service = own_service_name();
            let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0u64);

            // Create Address LookupA with advertise=false (only listens)
            let (_, address_lookup_a) = make_address_lookup(&mut rng, false, &service)?;
            // Create Address LookupB with advertise=true (will broadcast)
            let (endpoint_id_b, address_lookup_b) = make_address_lookup(&mut rng, true, &service)?;

            // make addr info for discoverer b
            let user_data: UserData = "foobar".parse()?;
            let endpoint_data =
                EndpointData::from_iter([TransportAddr::Ip("0.0.0.0:11111".parse().unwrap())])
                    .with_user_data(user_data.clone());

            // resolve twice to ensure we can create separate streams for the same endpoint_id
            let mut s1 = address_lookup_a
                .subscribe()
                .await
                .filter(|event| match event {
                    DiscoveryEvent::Discovered { endpoint_info, .. } => {
                        endpoint_info.endpoint_id == endpoint_id_b
                    }
                    _ => false,
                });
            let mut s2 = address_lookup_a
                .subscribe()
                .await
                .filter(|event| match event {
                    DiscoveryEvent::Discovered { endpoint_info, .. } => {
                        endpoint_info.endpoint_id == endpoint_id_b
                    }
                    _ => false,
                });

            tracing::debug!(?endpoint_id_b, "Discovering endpoint id b");
            // publish address_lookup_b's address
            address_lookup_b.publish(&endpoint_data);
            let DiscoveryEvent::Discovered {
                endpoint_info: s1_endpoint_info,
                ..
            } = tokio::time::timeout(Duration::from_secs(5), s1.next())
                .await
                .std_context("timeout")?
                .unwrap()
            else {
                panic!("Received unexpected discovery event");
            };
            let DiscoveryEvent::Discovered {
                endpoint_info: s2_endpoint_info,
                ..
            } = tokio::time::timeout(Duration::from_secs(5), s2.next())
                .await
                .std_context("timeout")?
                .unwrap()
            else {
                panic!("Received unexpected discovery event");
            };
            assert_eq!(s1_endpoint_info.data, endpoint_data);
            assert_eq!(s2_endpoint_info.data, endpoint_data);

            Ok(())
        }

        #[tokio::test]
        #[traced_test]
        async fn mdns_publish_expire() -> Result {
            let service = own_service_name();
            let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0u64);
            let (_, address_lookup_a) = make_address_lookup(&mut rng, false, &service)?;
            let (endpoint_id_b, address_lookup_b) = make_address_lookup(&mut rng, true, &service)?;

            // publish address_lookup_b's address
            let endpoint_data =
                EndpointData::from_iter([TransportAddr::Ip("0.0.0.0:11111".parse().unwrap())])
                    .with_user_data("".parse()?);
            address_lookup_b.publish(&endpoint_data);

            let mut s1 = address_lookup_a.subscribe().await;
            tracing::debug!(?endpoint_id_b, "Discovering endpoint id b");

            // Wait for the specific endpoint to be discovered
            loop {
                let event = tokio::time::timeout(Duration::from_secs(5), s1.next())
                    .await
                    .std_context("timeout")?
                    .expect("Stream should not be closed");

                match event {
                    DiscoveryEvent::Discovered { endpoint_info, .. }
                        if endpoint_info.endpoint_id == endpoint_id_b =>
                    {
                        break;
                    }
                    _ => continue, // Ignore other discovery events
                }
            }

            // Shutdown endpoint B
            drop(address_lookup_b);
            tokio::time::sleep(Duration::from_secs(5)).await;

            // Wait for the expiration event for the specific endpoint
            loop {
                let event = tokio::time::timeout(Duration::from_secs(10), s1.next())
                    .await
                    .std_context("timeout waiting for expiration event")?
                    .expect("Stream should not be closed");

                match event {
                    DiscoveryEvent::Expired {
                        endpoint_id: expired_endpoint_id,
                    } if expired_endpoint_id == endpoint_id_b => {
                        break;
                    }
                    _ => continue, // Ignore other events
                }
            }

            Ok(())
        }

        #[tokio::test]
        #[traced_test]
        async fn mdns_subscribe() -> Result {
            let service = own_service_name();
            let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0u64);

            let num_endpoints = 5;
            let mut endpoint_ids = BTreeSet::new();
            let mut address_lookup_list = vec![];

            let (_, address_lookup) = make_address_lookup(&mut rng, false, &service)?;
            let endpoint_data =
                EndpointData::from_iter([TransportAddr::Ip("0.0.0.0:11111".parse().unwrap())]);

            for i in 0..num_endpoints {
                let (endpoint_id, address_lookup) = make_address_lookup(&mut rng, true, &service)?;
                let user_data: UserData = format!("endpoint{i}").parse()?;
                let endpoint_data = endpoint_data.clone().with_user_data(user_data.clone());
                endpoint_ids.insert((endpoint_id, Some(user_data)));
                address_lookup.publish(&endpoint_data);
                address_lookup_list.push(address_lookup);
            }

            let mut events = address_lookup.subscribe().await;

            let test = async move {
                let mut got_ids = BTreeSet::new();
                while got_ids.len() != num_endpoints {
                    if let Some(DiscoveryEvent::Discovered { endpoint_info, .. }) =
                        events.next().await
                    {
                        let data = endpoint_info.data.user_data().cloned();
                        if endpoint_ids.contains(&(endpoint_info.endpoint_id, data.clone())) {
                            got_ids.insert((endpoint_info.endpoint_id, data));
                        }
                    } else {
                        bail_any!(
                            "no more events, only got {} ids, expected {num_endpoints}\n",
                            got_ids.len()
                        );
                    }
                }
                assert_eq!(got_ids, endpoint_ids);
                Ok::<_, Error>(())
            };
            tokio::time::timeout(Duration::from_secs(5), test)
                .await
                .std_context("timeout")?
        }

        #[tokio::test]
        #[traced_test]
        async fn non_advertising_endpoint_not_discovered() -> Result {
            let service = own_service_name();
            let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0u64);

            let (_, address_lookup_a) = make_address_lookup(&mut rng, false, &service)?;
            let (endpoint_id_b, address_lookup_b) = make_address_lookup(&mut rng, false, &service)?;

            let (endpoint_id_c, address_lookup_c) = make_address_lookup(&mut rng, true, &service)?;
            let endpoint_data_c =
                EndpointData::from_iter([TransportAddr::Ip("0.0.0.0:22222".parse().unwrap())]);
            address_lookup_c.publish(&endpoint_data_c);

            let endpoint_data_b =
                EndpointData::from_iter([TransportAddr::Ip("0.0.0.0:11111".parse().unwrap())]);
            address_lookup_b.publish(&endpoint_data_b);

            let mut stream_c = address_lookup_a.resolve(endpoint_id_c).unwrap();
            let result_c = tokio::time::timeout(Duration::from_secs(2), stream_c.next()).await;
            assert!(
                result_c.is_ok(),
                "Advertising endpoint should be discoverable"
            );

            let mut stream_b = address_lookup_a.resolve(endpoint_id_b).unwrap();
            let result_b = tokio::time::timeout(Duration::from_secs(2), stream_b.next()).await;
            assert!(
                result_b.is_err(),
                "Expected timeout since endpoint b isn't advertising"
            );

            Ok(())
        }

        #[tokio::test]
        #[traced_test]
        async fn test_service_names() -> Result {
            let (service, other_service) = (own_service_name(), own_service_name());
            let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0u64);

            // Create an Address Lookupusing the default
            // service name
            let id_a = SecretKey::from_bytes(&rng.random()).public();
            let address_lookup_a = MdnsAddressLookup::builder()
                .service_name(&service)
                .build(id_a)?;

            // Create a Address Lookupusing a custom
            // service name
            let id_b = SecretKey::from_bytes(&rng.random()).public();
            let address_lookup_b = MdnsAddressLookup::builder()
                .service_name(&other_service)
                .build(id_b)?;

            // Create an Address Lookupusing the same
            // custom service name
            let id_c = SecretKey::from_bytes(&rng.random()).public();
            let address_lookup_c = MdnsAddressLookup::builder()
                .service_name(&other_service)
                .build(id_c)?;

            let endpoint_data_a =
                EndpointData::from_iter([TransportAddr::Ip("0.0.0.0:11111".parse().unwrap())]);
            address_lookup_a.publish(&endpoint_data_a);

            let endpoint_data_b =
                EndpointData::from_iter([TransportAddr::Ip("0.0.0.0:22222".parse().unwrap())]);
            address_lookup_b.publish(&endpoint_data_b);

            let endpoint_data_c =
                EndpointData::from_iter([TransportAddr::Ip("0.0.0.0:33333".parse().unwrap())]);
            address_lookup_c.publish(&endpoint_data_c);

            let mut stream_a = address_lookup_a.resolve(id_b).unwrap();
            let result_a = tokio::time::timeout(Duration::from_secs(2), stream_a.next()).await;
            assert!(
                result_a.is_err(),
                "Endpoint on a different service should NOT be discoverable"
            );

            let mut stream_b = address_lookup_b.resolve(id_c).unwrap();
            let result_b = tokio::time::timeout(Duration::from_secs(2), stream_b.next()).await;
            assert!(
                result_b.is_ok(),
                "Endpoint on the same service should be discoverable"
            );

            let mut stream_b = address_lookup_b.resolve(id_a).unwrap();
            let result_b = tokio::time::timeout(Duration::from_secs(2), stream_b.next()).await;
            assert!(
                result_b.is_err(),
                "Endpoint on a different service should NOT be discoverable"
            );

            Ok(())
        }

        #[tokio::test]
        #[traced_test]
        async fn mdns_publish_relay_url() -> Result {
            let service = own_service_name();
            let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0u64);

            // Create an mdns address lookup A that only listens
            let (_, mdns_a) = make_address_lookup(&mut rng, false, &service)?;

            // Create an mdns address lookup B that includes a relay url for publishing
            let (endpoint_id_b, mdns_b) = make_address_lookup(&mut rng, true, &service)?;
            let relay_url: iroh_base::RelayUrl = "https://relay.example.com".parse().unwrap();
            let endpoint_data = EndpointData::from_iter([
                TransportAddr::Ip("0.0.0.0:11111".parse().unwrap()),
                TransportAddr::Relay(relay_url.clone()),
            ]);

            // Subscribe to discovery events filtered for endpoint B
            let mut events = mdns_a.subscribe().await.filter(|event| match event {
                DiscoveryEvent::Discovered { endpoint_info, .. } => {
                    endpoint_info.endpoint_id == endpoint_id_b
                }
                _ => false,
            });

            // Publish mdns_b's address with relay URL
            mdns_b.publish(&endpoint_data);

            // Wait for discovery
            let DiscoveryEvent::Discovered { endpoint_info, .. } =
                tokio::time::timeout(Duration::from_secs(2), events.next())
                    .await
                    .std_context("timeout")?
                    .unwrap()
            else {
                panic!("Received unexpected discovery event");
            };

            // Verify the relay URL was received
            let discovered_relay_urls: Vec<_> = endpoint_info.data.relay_urls().collect();
            assert_eq!(discovered_relay_urls.len(), 1);
            assert_eq!(discovered_relay_urls[0], &relay_url);

            Ok(())
        }

        /// A resolve answers with the last record of a peer.
        #[tokio::test]
        #[traced_test]
        async fn mdns_resolve_returns_latest_record_after_update() -> Result {
            const UPDATE_TIMEOUT: Duration = Duration::from_secs(10);

            let service = own_service_name();
            let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0u64);
            let (_, mdns_a) = make_address_lookup(&mut rng, false, &service)?;
            let (id_b, mdns_b) = make_address_lookup(&mut rng, true, &service)?;

            let data_a =
                EndpointData::from_iter([TransportAddr::Ip("0.0.0.0:11111".parse().unwrap())]);
            let data_b =
                EndpointData::from_iter([TransportAddr::Ip("0.0.0.0:22222".parse().unwrap())]);

            let mut events = mdns_a.subscribe().await;
            // Refreshes of the old record can come between the two publishes: they are skipped.
            tokio::time::timeout(UPDATE_TIMEOUT, async {
                for data in [&data_a, &data_b] {
                    mdns_b.publish(data);
                    loop {
                        let event = events.next().await.std_context("discovery stream closed")?;
                        if let DiscoveryEvent::Discovered { endpoint_info, .. } = event
                            && endpoint_info.endpoint_id == id_b
                            && endpoint_info.data == *data
                        {
                            break;
                        }
                    }
                }
                Ok::<_, Error>(())
            })
            .await
            .std_context("timed out waiting for the updated record")??;

            let mut stream = mdns_a.resolve(id_b).unwrap();
            let item = tokio::time::timeout(UPDATE_TIMEOUT, stream.next())
                .await
                .std_context("timed out waiting for the resolve answer")?
                .std_context("resolve stream closed without an item")??;
            assert_eq!(item.endpoint_info().data, data_b);
            Ok(())
        }

        /// A name of one test run. With the shared default name each iroh node of the LAN is in
        /// the swarm of the test: fewer answers come from the own nodes, and expiry takes longer.
        fn own_service_name() -> String {
            format!("test-{:016x}", rand::random::<u64>())
        }

        fn make_address_lookup<R: CryptoRng + ?Sized>(
            rng: &mut R,
            advertise: bool,
            service: &str,
        ) -> Result<(PublicKey, MdnsAddressLookup)> {
            let endpoint_id = SecretKey::from_bytes(&rng.random()).public();
            Ok((
                endpoint_id,
                MdnsAddressLookup::builder()
                    .advertise(advertise)
                    .service_name(service)
                    .build(endpoint_id)?,
            ))
        }
    }
}
