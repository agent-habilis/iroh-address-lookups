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
    collections::{BTreeSet, HashMap, VecDeque},
    net::{IpAddr, SocketAddr},
    str::FromStr,
    sync::Arc,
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
use tokio::sync::{
    mpsc::{self, error::TrySendError},
    watch,
};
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

/// How long we will wait before we stop attempting to resolve an endpoint ID to an address.
const LOOKUP_DURATION: Duration = Duration::from_secs(10);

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
}

#[derive(Debug)]
enum Message {
    Resolve(EndpointId, watch::Sender<Option<AddressLookupItem>>),
    Timeout(EndpointId, usize),
    Subscribe(
        mpsc::Sender<DiscoveryEvent>,
        tokio::sync::oneshot::Sender<()>,
    ),
}

enum ActorEvent {
    Control(Option<Message>),
    Discovery(Option<(String, PeerRecord)>),
}

/// Complete snapshot of a peer record extracted from an mDNS discovery callback.
#[derive(Debug, Clone)]
struct PeerRecord {
    addrs: BTreeSet<SocketAddr>,
    relay_url: Option<String>,
    user_data: Option<String>,
}

impl PeerRecord {
    fn is_expiry(&self) -> bool {
        self.addrs.is_empty()
    }
}

impl From<&Peer> for PeerRecord {
    fn from(peer: &Peer) -> Self {
        let addrs = peer
            .addrs()
            .iter()
            .map(|(ip, port)| SocketAddr::new(*ip, *port))
            .collect();
        let relay_url = peer
            .txt_attribute(RELAY_URL_ATTRIBUTE)
            .flatten()
            .map(str::to_owned);
        let user_data = peer
            .txt_attribute(USER_DATA_ATTRIBUTE)
            .flatten()
            .map(str::to_owned);
        Self {
            addrs,
            relay_url,
            user_data,
        }
    }
}

/// Handle to the underlying `swarm-discovery` advertiser, allowing actor tests to run without
/// opening multicast sockets.
trait DiscovererHandle: Send + 'static {
    fn remove_all(&self);
    fn add(&self, port: u16, addrs: Vec<IpAddr>);
    fn set_txt_attribute(&self, key: String, value: Option<String>) -> Result<(), String>;
}

impl DiscovererHandle for DropGuard {
    fn remove_all(&self) {
        DropGuard::remove_all(self);
    }

    fn add(&self, port: u16, addrs: Vec<IpAddr>) {
        DropGuard::add(self, port, addrs);
    }

    fn set_txt_attribute(&self, key: String, value: Option<String>) -> Result<(), String> {
        DropGuard::set_txt_attribute(self, key, value).map_err(|err| format!("{err:?}"))
    }
}

/// Manages the list of subscribers that are subscribed to this Address Lookup.
#[derive(Debug)]
struct Subscribers(Vec<mpsc::Sender<DiscoveryEvent>>);

impl Subscribers {
    fn new() -> Self {
        Self(vec![])
    }

    /// Add the subscriber to the list of subscribers.
    fn push(&mut self, subscriber: mpsc::Sender<DiscoveryEvent>) {
        self.0.push(subscriber);
    }

    /// Sends the `endpoint_id` and `item` to each subscriber.
    ///
    /// Cleans up any subscribers that have been dropped.
    fn send(&mut self, item: DiscoveryEvent) {
        let mut clean_up = vec![];
        for (i, subscriber) in self.0.iter().enumerate() {
            // assume subscriber was dropped
            if let Err(err) = subscriber.try_send(item.clone()) {
                match err {
                    TrySendError::Full(_) => {
                        warn!(?item, idx = i, "mdns subscriber is blocked, dropping item")
                    }
                    TrySendError::Closed(_) => clean_up.push(i),
                }
            }
        }
        for i in clean_up.into_iter().rev() {
            self.0.swap_remove(i);
        }
    }
}

/// Builder for [`MdnsAddressLookup`].
#[derive(Debug)]
pub struct MdnsAddressLookupBuilder {
    advertise: bool,
    service_name: String,
    filter: AddrFilter,
}

impl MdnsAddressLookupBuilder {
    /// Creates a new [`MdnsAddressLookupBuilder`] with default settings.
    fn new() -> Self {
        Self {
            advertise: true,
            service_name: N0_SERVICE_NAME.to_string(),
            filter: AddrFilter::default(),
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
        MdnsAddressLookup::new(endpoint_id, self.advertise, self.service_name, self.filter)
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

/// Callback receiving complete peer snapshots and expirations from `swarm-discovery`.
type DiscoveryCallback = Box<dyn FnMut(&str, PeerRecord) + Send + 'static>;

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
    ) -> Result<Self, AddressLookupBuilderError> {
        Self::start(endpoint_id, advertise, filter, |callback, rt| {
            Self::spawn_discoverer(
                endpoint_id,
                advertise,
                callback,
                BTreeSet::new(),
                service_name,
                rt,
            )
        })
    }

    fn start<D: DiscovererHandle>(
        endpoint_id: EndpointId,
        advertise: bool,
        filter: AddrFilter,
        make_discoverer: impl FnOnce(
            DiscoveryCallback,
            &tokio::runtime::Handle,
        ) -> Result<D, AddressLookupBuilderError>,
    ) -> Result<Self, AddressLookupBuilderError> {
        debug!("Creating new Mdns service");
        let (send, mut recv) = mpsc::channel(64);
        let task_sender = send.clone();
        let (discovery_tx, mut discovery_rx) = mpsc::unbounded_channel();
        let rt = tokio::runtime::Handle::current();
        let callback = Self::discovery_callback(discovery_tx);
        let address_lookup = make_discoverer(callback, &rt)?;

        let local_addrs: Watchable<Option<EndpointData>> = Watchable::default();
        let mut addrs_change = local_addrs.watch();
        let address_lookup_fut = async move {
            let mut endpoint_addrs: HashMap<PublicKey, PeerRecord> = HashMap::default();
            let mut subscribers = Subscribers::new();
            let mut last_id = 0;
            let mut senders: HashMap<
                PublicKey,
                HashMap<usize, watch::Sender<Option<AddressLookupItem>>>,
            > = HashMap::default();
            let mut timeouts = JoinSet::new();
            let mut discovery_open = true;
            let mut received_discoveries: usize = 0;
            let mut pending_resolves: VecDeque<PendingResolve> = VecDeque::new();
            loop {
                trace!(
                    endpoint_count = endpoint_addrs.len(),
                    "Mdns Service loop tick"
                );
                let event = tokio::select! {
                    msg = recv.recv() => ActorEvent::Control(msg),
                    discovered = discovery_rx.recv(), if discovery_open => {
                        ActorEvent::Discovery(discovered)
                    }
                    _ = timeouts.join_next(), if !timeouts.is_empty() => continue,
                    Ok(Some(data)) = addrs_change.updated() => {
                        tracing::trace!(?data, "Mdns address changed");
                        address_lookup.remove_all();

                        // apply user-supplied filter
                        let data = data.apply_filter(&filter).into_owned();


                        let addrs =
                            MdnsAddressLookup::socketaddrs_to_addrs(data.ip_addrs());
                        for addr in addrs {
                            address_lookup.add(addr.0, addr.1)
                        }
                        if let Some(relay) = data.relay_urls().next()
                            && let Err(err) = address_lookup.set_txt_attribute(RELAY_URL_ATTRIBUTE.to_string(), Some(relay.to_string()))  {
                                warn!("Failed to set the relay url in mDNS: {err:?}");
                        }
                        if let Some(user_data) = data.user_data()
                            && let Err(err) = address_lookup.set_txt_attribute(USER_DATA_ATTRIBUTE.to_string(), Some(user_data.to_string())) {
                                warn!("Failed to set the user-defined data in mDNS: {err:?}");
                        }
                        continue;
                    }
                };
                match event {
                    ActorEvent::Control(None) => {
                        error!("Mdns channel closed");
                        error!("closing Mdns");
                        timeouts.abort_all();
                        address_lookup.remove_all();
                        return;
                    }
                    ActorEvent::Discovery(None) => {
                        trace!("Mdns discovery channel closed");
                        discovery_open = false;
                    }
                    ActorEvent::Discovery(Some((discovered_endpoint_id, peer_info))) => {
                        apply_discovery(
                            endpoint_id,
                            discovered_endpoint_id,
                            peer_info,
                            &mut endpoint_addrs,
                            &mut senders,
                            &mut subscribers,
                        );
                        received_discoveries += 1;
                        while pending_resolves
                            .front()
                            .is_some_and(|pending| pending.ready_at <= received_discoveries)
                        {
                            let Some(pending) = pending_resolves.pop_front() else {
                                break;
                            };
                            serve_resolve(
                                pending.target_id,
                                pending.sender,
                                &mut last_id,
                                &endpoint_addrs,
                                &mut senders,
                                &task_sender,
                                &mut timeouts,
                            );
                        }
                    }
                    ActorEvent::Control(Some(Message::Resolve(target_id, sender))) => {
                        if sender.is_closed() {
                            continue;
                        }
                        let queued = discovery_rx.len();
                        if queued == 0 {
                            serve_resolve(
                                target_id,
                                sender,
                                &mut last_id,
                                &endpoint_addrs,
                                &mut senders,
                                &task_sender,
                                &mut timeouts,
                            );
                        } else {
                            pending_resolves.push_back(PendingResolve {
                                ready_at: received_discoveries + queued,
                                target_id,
                                sender,
                            });
                        }
                    }
                    ActorEvent::Control(Some(Message::Timeout(endpoint_id, id))) => {
                        trace!(?endpoint_id, "Mdns Message::Timeout");
                        if let Some(senders_for_endpoint_id) = senders.get_mut(&endpoint_id) {
                            senders_for_endpoint_id.remove(&id);
                            if senders_for_endpoint_id.is_empty() {
                                senders.remove(&endpoint_id);
                            }
                        }
                    }
                    ActorEvent::Control(Some(Message::Subscribe(subscriber, registered))) => {
                        trace!("Mdns Message::Subscribe");
                        subscribers.push(subscriber);
                        let _ = registered.send(());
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
        })
    }

    /// Subscribe to discovered endpoints.
    pub async fn subscribe(&self) -> impl Stream<Item = DiscoveryEvent> + Unpin + use<> {
        let (sender, recv) = mpsc::channel(20);
        let (registered_tx, registered_rx) = tokio::sync::oneshot::channel();
        let address_lookup_sender = self.sender.clone();
        if address_lookup_sender
            .send(Message::Subscribe(sender, registered_tx))
            .await
            .is_ok()
        {
            let _ = registered_rx.await;
        }
        tokio_stream::wrappers::ReceiverStream::new(recv)
    }

    fn discovery_callback(
        sender: mpsc::UnboundedSender<(String, PeerRecord)>,
    ) -> DiscoveryCallback {
        Box::new(move |endpoint_id: &str, peer: PeerRecord| {
            trace!(endpoint_id, ?peer, "Received peer information from Mdns");
            // Send synchronously so peer updates and expirations from swarm-discovery's single
            // updater task reach the actor in callback order; ignore errors if the actor stopped.
            let _ = sender.send((endpoint_id.to_string(), peer));
        })
    }

    fn spawn_discoverer(
        endpoint_id: PublicKey,
        advertise: bool,
        mut callback: DiscoveryCallback,
        socketaddrs: BTreeSet<SocketAddr>,
        service_name: String,
        rt: &tokio::runtime::Handle,
    ) -> Result<DropGuard, AddressLookupBuilderError> {
        let endpoint_id_str = data_encoding::BASE32_NOPAD
            .encode(endpoint_id.as_bytes())
            .to_ascii_lowercase();
        let mut discoverer = Discoverer::new_interactive(service_name, endpoint_id_str)
            .with_callback(move |endpoint_id: &str, peer: &Peer| {
                callback(endpoint_id, PeerRecord::from(peer));
            })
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

/// A resolve waiting for discovery records that were already queued when it arrived.
///
/// States:
/// - `owed R`: queued behind `R` discovery records (`ready_at = received_discoveries + R`).
/// - `served`: `received_discoveries >= ready_at`, served from the updated cache and registered for
///   subsequent discoveries.
/// - `reader gone`: receiver dropped before serving; skipped without registering or spawning a
///   timeout.
///
/// Invariant: `received_discoveries + discovery_rx.len()` equals all records ever enqueued, so
/// `ready_at` is monotonically non-decreasing in FIFO order and every owed record is received
/// before `discovery_rx` closes (`None`).
struct PendingResolve {
    ready_at: usize,
    target_id: EndpointId,
    sender: watch::Sender<Option<AddressLookupItem>>,
}

fn serve_resolve(
    target_id: EndpointId,
    sender: watch::Sender<Option<AddressLookupItem>>,
    last_id: &mut usize,
    endpoint_addrs: &HashMap<PublicKey, PeerRecord>,
    senders: &mut HashMap<PublicKey, HashMap<usize, watch::Sender<Option<AddressLookupItem>>>>,
    task_sender: &mpsc::Sender<Message>,
    timeouts: &mut JoinSet<()>,
) {
    if sender.is_closed() {
        return;
    }
    let id = *last_id + 1;
    *last_id = id;
    trace!(endpoint_id = ?target_id, "Mdns Message::SendAddrs");
    if let Some(peer_info) = endpoint_addrs.get(&target_id) {
        let item = peer_to_discovery_item(peer_info, &target_id);
        debug!(?item, "sending AddressLookupItem");
        if sender.send(Some(item)).is_err() {
            return;
        }
    }
    senders.entry(target_id).or_default().insert(id, sender);
    let timeout_sender = task_sender.clone();
    timeouts.spawn(async move {
        time::sleep(LOOKUP_DURATION).await;
        trace!(endpoint_id = ?target_id, "resolution timeout");
        timeout_sender
            .send(Message::Timeout(target_id, id))
            .await
            .ok();
    });
}

fn apply_discovery(
    own_endpoint_id: EndpointId,
    discovered_endpoint_id: String,
    peer_info: PeerRecord,
    endpoint_addrs: &mut HashMap<PublicKey, PeerRecord>,
    senders: &mut HashMap<PublicKey, HashMap<usize, watch::Sender<Option<AddressLookupItem>>>>,
    subscribers: &mut Subscribers,
) {
    trace!(?discovered_endpoint_id, ?peer_info, "Mdns discovery update");
    let discovered_endpoint_id = match PublicKey::from_str(&discovered_endpoint_id) {
        Ok(endpoint_id) => endpoint_id,
        Err(e) => {
            warn!(
                discovered_endpoint_id,
                "couldn't parse endpoint_id from mdns Address Lookup: {e:?}"
            );
            return;
        }
    };

    if discovered_endpoint_id == own_endpoint_id {
        return;
    }

    if peer_info.is_expiry() {
        trace!(
            ?discovered_endpoint_id,
            "removing endpoint from Mdns address book"
        );
        endpoint_addrs.remove(&discovered_endpoint_id);
        if let Some(senders_for_peer) = senders.get(&discovered_endpoint_id) {
            for sender in senders_for_peer.values() {
                sender.send_replace(None);
            }
        }
        subscribers.send(DiscoveryEvent::Expired {
            endpoint_id: discovered_endpoint_id,
        });
        return;
    }

    debug!(
        ?discovered_endpoint_id,
        ?peer_info,
        "adding endpoint to Mdns address book"
    );

    let mut resolved = false;
    let item = peer_to_discovery_item(&peer_info, &discovered_endpoint_id);
    if let Some(senders_for_peer) = senders.get_mut(&discovered_endpoint_id) {
        trace!(
            ?item,
            senders = senders_for_peer.len(),
            "sending AddressLookupItem"
        );
        senders_for_peer.retain(|_, sender| {
            if sender.send(Some(item.clone())).is_ok() {
                resolved = true;
                true
            } else {
                false
            }
        });
        if senders_for_peer.is_empty() {
            senders.remove(&discovered_endpoint_id);
        }
    }
    endpoint_addrs.insert(discovered_endpoint_id, peer_info);

    // only send endpoints to the `subscriber` if they weren't explicitly resolved
    // in other words, endpoints sent to the `subscribers` should only be the ones that
    // have been "passively" discovered
    if !resolved {
        subscribers.send(DiscoveryEvent::Discovered {
            endpoint_info: item.endpoint_info().clone(),
            last_updated: item.last_updated(),
        });
    }
}

fn peer_to_discovery_item(peer: &PeerRecord, endpoint_id: &EndpointId) -> AddressLookupItem {
    // Get the relay url from the resolved peer info. We expect an attribute that parses as
    // a `RelayUrl`. Otherwise, omit.
    let relay_url = peer
        .relay_url
        .as_deref()
        .and_then(|relay_url| match relay_url.parse() {
            Err(err) => {
                debug!("failed to parse relay url from TXT attribute: {err}");
                None
            }
            Ok(url) => Some(url),
        });

    // Get the user-defined data from the resolved peer info. We expect an attribute with a value
    // that parses as `UserData`. Otherwise, omit.
    let user_data = peer
        .user_data
        .as_deref()
        .and_then(|user_data| match user_data.parse() {
            Err(err) => {
                debug!("failed to parse user data from TXT attribute: {err}");
                None
            }
            Ok(data) => Some(data),
        });

    let mut data = EndpointData::from(peer.addrs.clone());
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
                    let item = recv.borrow_and_update().clone();
                    if let Some(item) = item {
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
            let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0u64);

            // Create Address LookupA with advertise=false (only listens)
            let (_, address_lookup_a) = make_address_lookup(&mut rng, false)?;
            // Create Address LookupB with advertise=true (will broadcast)
            let (endpoint_id_b, address_lookup_b) = make_address_lookup(&mut rng, true)?;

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
            let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0u64);
            let (_, address_lookup_a) = make_address_lookup(&mut rng, false)?;
            let (endpoint_id_b, address_lookup_b) = make_address_lookup(&mut rng, true)?;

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
            let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0u64);

            let num_endpoints = 5;
            let mut endpoint_ids = BTreeSet::new();
            let mut address_lookup_list = vec![];

            let (_, address_lookup) = make_address_lookup(&mut rng, false)?;
            let endpoint_data =
                EndpointData::from_iter([TransportAddr::Ip("0.0.0.0:11111".parse().unwrap())]);

            for i in 0..num_endpoints {
                let (endpoint_id, address_lookup) = make_address_lookup(&mut rng, true)?;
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
            let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0u64);

            let (_, address_lookup_a) = make_address_lookup(&mut rng, false)?;
            let (endpoint_id_b, address_lookup_b) = make_address_lookup(&mut rng, false)?;

            let (endpoint_id_c, address_lookup_c) = make_address_lookup(&mut rng, true)?;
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
            let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0u64);

            // Create an Address Lookupusing the default
            // service name
            let id_a = SecretKey::from_bytes(&rng.random()).public();
            let address_lookup_a = MdnsAddressLookup::builder().build(id_a)?;

            // Create a Address Lookupusing a custom
            // service name
            let id_b = SecretKey::from_bytes(&rng.random()).public();
            let address_lookup_b = MdnsAddressLookup::builder()
                .service_name("different.name")
                .build(id_b)?;

            // Create an Address Lookupusing the same
            // custom service name
            let id_c = SecretKey::from_bytes(&rng.random()).public();
            let address_lookup_c = MdnsAddressLookup::builder()
                .service_name("different.name")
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
            let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0u64);

            // Create an mdns address lookup A that only listens
            let (_, mdns_a) = make_address_lookup(&mut rng, false)?;

            // Create an mdns address lookup B that includes a relay url for publishing
            let (endpoint_id_b, mdns_b) = make_address_lookup(&mut rng, true)?;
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

            let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0u64);
            let service = format!("iroh-test-upd-{}", std::process::id());
            let id_a = SecretKey::from_bytes(&rng.random()).public();
            let mdns_a = MdnsAddressLookup::builder()
                .service_name(service.clone())
                .advertise(false)
                .build(id_a)?;
            let id_b = SecretKey::from_bytes(&rng.random()).public();
            let mdns_b = MdnsAddressLookup::builder()
                .service_name(service)
                .advertise(true)
                .build(id_b)?;

            let data_a =
                EndpointData::from_iter([TransportAddr::Ip("0.0.0.0:11111".parse().unwrap())]);
            let data_b =
                EndpointData::from_iter([TransportAddr::Ip("0.0.0.0:22222".parse().unwrap())]);

            let mut events = mdns_a.subscribe().await;
            mdns_b.publish(&data_a);

            // One outer time limit across both discovery phases; refreshes of the old record
            // may arrive between the two publishes and are skipped until the new record arrives.
            let discovered_update = tokio::time::timeout(UPDATE_TIMEOUT, async {
                loop {
                    let event = events
                        .next()
                        .await
                        .std_context("discovery stream closed before initial record")?;
                    if let DiscoveryEvent::Discovered { endpoint_info, .. } = event
                        && endpoint_info.endpoint_id == id_b
                        && endpoint_info.data == data_a
                    {
                        break;
                    }
                }

                mdns_b.publish(&data_b);

                loop {
                    let event = events
                        .next()
                        .await
                        .std_context("discovery stream closed before updated record")?;
                    if let DiscoveryEvent::Discovered { endpoint_info, .. } = event
                        && endpoint_info.endpoint_id == id_b
                        && endpoint_info.data == data_b
                    {
                        return Ok::<_, Error>(());
                    }
                }
            })
            .await;

            match discovered_update {
                Ok(res) => res?,
                Err(_) => bail_any!("timed out waiting for discovery of the updated record"),
            }

            let mut stream = mdns_a.resolve(id_b).unwrap();
            let item = match tokio::time::timeout(UPDATE_TIMEOUT, stream.next()).await {
                Ok(Some(res)) => res?,
                Ok(None) => bail_any!("resolve stream closed without an item"),
                Err(_) => bail_any!("timed out waiting for resolve answer"),
            };

            assert_eq!(
                item.endpoint_info().data,
                data_b,
                "resolve answered with a stale record instead of the latest record"
            );
            assert_ne!(
                item.endpoint_info().data,
                data_a,
                "resolve answered with the old record"
            );

            Ok(())
        }

        fn make_address_lookup<R: CryptoRng + ?Sized>(
            rng: &mut R,
            advertise: bool,
        ) -> Result<(PublicKey, MdnsAddressLookup)> {
            let endpoint_id = SecretKey::from_bytes(&rng.random()).public();
            Ok((
                endpoint_id,
                MdnsAddressLookup::builder()
                    // An endpoint of another process on the LAN takes part in the default service.
                    .service_name(format!("iroh-test-{}", std::process::id()))
                    .advertise(advertise)
                    .build(endpoint_id)?,
            ))
        }

        fn encode_endpoint_id(endpoint_id: &PublicKey) -> String {
            data_encoding::BASE32_NOPAD
                .encode(endpoint_id.as_bytes())
                .to_ascii_lowercase()
        }

        struct NoopDiscoverer;

        impl DiscovererHandle for NoopDiscoverer {
            fn remove_all(&self) {}
            fn add(&self, _port: u16, _addrs: Vec<IpAddr>) {}
            fn set_txt_attribute(
                &self,
                _key: String,
                _value: Option<String>,
            ) -> std::result::Result<(), String> {
                Ok(())
            }
        }

        fn make_manual_lookup(own_id: PublicKey) -> Result<(MdnsAddressLookup, DiscoveryCallback)> {
            let mut captured = None;
            let lookup =
                MdnsAddressLookup::start(own_id, false, AddrFilter::default(), |callback, _rt| {
                    captured = Some(callback);
                    Ok(NoopDiscoverer)
                })?;
            let callback = captured.std_context("discovery callback was not created")?;
            Ok((lookup, callback))
        }

        fn test_peer_records() -> (PeerRecord, PeerRecord, PeerRecord) {
            let v1 = PeerRecord {
                addrs: BTreeSet::from(["127.0.0.1:11111".parse().unwrap()]),
                relay_url: None,
                user_data: None,
            };
            let v2 = PeerRecord {
                addrs: BTreeSet::from(["127.0.0.1:22222".parse().unwrap()]),
                relay_url: None,
                user_data: None,
            };
            let expired = PeerRecord {
                addrs: BTreeSet::new(),
                relay_url: None,
                user_data: None,
            };
            (v1, v2, expired)
        }

        /// Expire `peers` via `callback` and drain their `Expired` events from `sub` so the actor
        /// map stays small across batches.
        async fn expire_and_drain_sub<S>(
            callback: &mut DiscoveryCallback,
            peer_expired: &PeerRecord,
            peers: &[(PublicKey, String)],
            sub: &mut S,
        ) -> Result
        where
            S: Stream<Item = DiscoveryEvent> + Unpin,
        {
            for part in peers.chunks(16) {
                let ids: BTreeSet<PublicKey> = part.iter().map(|(id, _)| *id).collect();
                for (_, encoded) in part {
                    callback(encoded, peer_expired.clone());
                }
                tokio::time::timeout(Duration::from_secs(10), async {
                    let mut count = 0usize;
                    while count < part.len() {
                        let event = sub
                            .next()
                            .await
                            .std_context("subscriber closed while expiring batch")?;
                        if let DiscoveryEvent::Expired { endpoint_id } = event
                            && ids.contains(&endpoint_id)
                        {
                            count += 1;
                        }
                    }
                    Ok::<_, Error>(())
                })
                .await
                .std_context("timed out expiring batch")??;
            }
            Ok(())
        }

        /// Wait until all earlier `Message::Resolve` calls on `lookup` have been processed by the
        /// actor, and drain the barrier events from `sub` so `sub` is empty on return.
        async fn sync_actor_and_drain_sub<R, S>(
            rng: &mut R,
            lookup: &MdnsAddressLookup,
            callback: &mut DiscoveryCallback,
            peer_v1: &PeerRecord,
            peer_expired: &PeerRecord,
            sub: &mut S,
        ) -> Result
        where
            R: CryptoRng + ?Sized,
            S: Stream<Item = DiscoveryEvent> + Unpin,
        {
            let mut barrier_sub = lookup.subscribe().await;
            let mut barrier_peers = Vec::new();
            let mut barrier_ids = BTreeSet::new();
            let mut sub_seen = BTreeSet::new();
            let seen_barrier = tokio::time::timeout(Duration::from_secs(10), async {
                let mut tick = tokio::time::interval(Duration::from_millis(50));
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    tokio::select! {
                        _ = tick.tick() => {
                            let barrier_id = SecretKey::from_bytes(&rng.random()).public();
                            let barrier_str = encode_endpoint_id(&barrier_id);
                            barrier_ids.insert(barrier_id);
                            callback(&barrier_str, peer_v1.clone());
                            barrier_peers.push((barrier_id, barrier_str));
                        }
                        event = barrier_sub.next() => {
                            let event = event.std_context("barrier subscriber closed")?;
                            if let DiscoveryEvent::Discovered { endpoint_info, .. } = event
                                && barrier_ids.contains(&endpoint_info.endpoint_id)
                            {
                                return Ok::<_, Error>(endpoint_info.endpoint_id);
                            }
                        }
                        event = sub.next() => {
                            let event = event.std_context("subscriber closed during sync barrier")?;
                            if let DiscoveryEvent::Discovered { endpoint_info, .. } = event
                                && barrier_ids.contains(&endpoint_info.endpoint_id)
                            {
                                sub_seen.insert(endpoint_info.endpoint_id);
                            }
                        }
                    }
                }
            })
            .await
            .std_context("timed out waiting for actor sync barrier")??;
            drop(barrier_sub);

            if !sub_seen.contains(&seen_barrier) {
                tokio::time::timeout(Duration::from_secs(10), async {
                    loop {
                        let event = sub
                            .next()
                            .await
                            .std_context("subscriber closed while draining sync barrier")?;
                        if let DiscoveryEvent::Discovered { endpoint_info, .. } = event
                            && endpoint_info.endpoint_id == seen_barrier
                        {
                            return Ok::<_, Error>(());
                        }
                    }
                })
                .await
                .std_context("timed out draining sync barrier from subscriber")??;
            }

            expire_and_drain_sub(callback, peer_expired, &barrier_peers, sub).await?;
            Ok(())
        }

        /// Updates emitted by the `swarm-discovery` callback for a peer reach the actor, its cache,
        /// and its subscribers in callback order.
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn mdns_callback_preserves_update_order() -> Result {
            const BATCHES: usize = 200;
            const BATCH_SIZE: usize = 8;

            let (peer_v1, peer_v2, peer_expired) = test_peer_records();
            let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(1u64);
            let own_id = SecretKey::from_bytes(&rng.random()).public();
            let data_v1 = peer_to_discovery_item(&peer_v1, &own_id)
                .endpoint_info()
                .data
                .clone();
            let data_v2 = peer_to_discovery_item(&peer_v2, &own_id)
                .endpoint_info()
                .data
                .clone();
            assert_ne!(data_v1, data_v2);

            let (lookup, mut callback) = make_manual_lookup(own_id)?;
            let mut sub = lookup.subscribe().await;
            let mut sub_swaps = 0usize;
            let mut cache_swaps = 0usize;

            for _ in 0..BATCHES {
                let batch: Vec<(PublicKey, String)> = (0..BATCH_SIZE)
                    .map(|_| {
                        let id = SecretKey::from_bytes(&rng.random()).public();
                        let encoded = encode_endpoint_id(&id);
                        (id, encoded)
                    })
                    .collect();

                for (_, encoded) in &batch {
                    callback(encoded, peer_v1.clone());
                    callback(encoded, peer_v2.clone());
                }

                let mut seen: HashMap<PublicKey, Vec<EndpointData>> = HashMap::new();
                tokio::time::timeout(Duration::from_secs(10), async {
                    let mut count = 0usize;
                    while count < BATCH_SIZE * 2 {
                        let event = sub
                            .next()
                            .await
                            .std_context("subscriber closed during update order test")?;
                        if let DiscoveryEvent::Discovered { endpoint_info, .. } = event {
                            seen.entry(endpoint_info.endpoint_id)
                                .or_default()
                                .push(endpoint_info.data);
                            count += 1;
                        }
                    }
                    Ok::<_, Error>(())
                })
                .await
                .std_context("timed out waiting for update batch")??;

                for (id, _) in &batch {
                    if seen.get(id).map(Vec::as_slice) != Some(&[data_v1.clone(), data_v2.clone()])
                    {
                        sub_swaps += 1;
                    }
                    let mut stream = lookup.resolve(*id).unwrap();
                    let item = tokio::time::timeout(Duration::from_secs(10), stream.next())
                        .await
                        .std_context("timed out resolving updated peer")?
                        .std_context("resolve stream closed without item")??;
                    if item.endpoint_info().data != data_v2 {
                        cache_swaps += 1;
                    }
                }
                expire_and_drain_sub(&mut callback, &peer_expired, &batch, &mut sub).await?;
            }

            let total_pairs = BATCHES * BATCH_SIZE;
            assert!(
                sub_swaps == 0 && cache_swaps == 0,
                "callback update order swapped across {total_pairs} pairs: sub_swaps={sub_swaps}, cache_swaps={cache_swaps}"
            );
            Ok(())
        }

        /// Expirations and discoveries emitted by the `swarm-discovery` callback for a peer stay
        /// ordered: a record followed by an expiry leaves the peer gone, and an expiry followed by
        /// a record leaves the peer present with the new record.
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn mdns_callback_preserves_expiry_order() -> Result {
            use futures_util::FutureExt as _;

            const BATCHES: usize = 100;
            const BATCH_SIZE: usize = 8;

            let (peer_v1, peer_v2, peer_expired) = test_peer_records();
            let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(2u64);
            let own_id = SecretKey::from_bytes(&rng.random()).public();
            let data_v2 = peer_to_discovery_item(&peer_v2, &own_id)
                .endpoint_info()
                .data
                .clone();

            let (lookup, mut callback) = make_manual_lookup(own_id)?;
            let mut sub = lookup.subscribe().await;
            let mut expire_sub_swaps = 0usize;
            let mut resurrected = 0usize;
            let mut rejoin_sub_swaps = 0usize;
            let mut dropped_live = 0usize;

            // Direction A: record followed by expiry must leave the peer gone.
            for _ in 0..BATCHES {
                let batch: Vec<(PublicKey, String)> = (0..BATCH_SIZE)
                    .map(|_| {
                        let id = SecretKey::from_bytes(&rng.random()).public();
                        let encoded = encode_endpoint_id(&id);
                        (id, encoded)
                    })
                    .collect();
                let batch_ids: BTreeSet<PublicKey> = batch.iter().map(|(id, _)| *id).collect();

                for (_, encoded) in &batch {
                    callback(encoded, peer_v1.clone());
                    callback(encoded, peer_expired.clone());
                }

                // true = Discovered, false = Expired
                let mut seen: HashMap<PublicKey, Vec<bool>> = HashMap::new();
                tokio::time::timeout(Duration::from_secs(10), async {
                    let mut count = 0usize;
                    while count < BATCH_SIZE * 2 {
                        let event = sub
                            .next()
                            .await
                            .std_context("subscriber closed during record-then-expiry test")?;
                        match event {
                            DiscoveryEvent::Discovered { endpoint_info, .. }
                                if batch_ids.contains(&endpoint_info.endpoint_id) =>
                            {
                                seen.entry(endpoint_info.endpoint_id)
                                    .or_default()
                                    .push(true);
                                count += 1;
                            }
                            DiscoveryEvent::Expired { endpoint_id }
                                if batch_ids.contains(&endpoint_id) =>
                            {
                                seen.entry(endpoint_id).or_default().push(false);
                                count += 1;
                            }
                            _ => {}
                        }
                    }
                    Ok::<_, Error>(())
                })
                .await
                .std_context("timed out waiting for record-then-expiry batch")??;

                for (id, _) in &batch {
                    if seen.get(id).map(Vec::as_slice) != Some(&[true, false]) {
                        expire_sub_swaps += 1;
                    }
                }

                let mut pending_streams = Vec::new();
                for (id, _) in &batch {
                    let mut stream = lookup.resolve(*id).unwrap();
                    if let Some(Some(Ok(_))) = stream.next().now_or_never() {
                        resurrected += 1;
                    } else {
                        pending_streams.push(stream);
                    }
                }
                sync_actor_and_drain_sub(
                    &mut rng,
                    &lookup,
                    &mut callback,
                    &peer_v1,
                    &peer_expired,
                    &mut sub,
                )
                .await?;
                for mut stream in pending_streams {
                    if let Some(Some(Ok(_))) = stream.next().now_or_never() {
                        resurrected += 1;
                    }
                }
            }

            // Direction B: expiry followed by a new record must leave the peer present.
            let mut dir_b_pairs = 0usize;
            for _ in 0..BATCHES {
                dir_b_pairs += BATCH_SIZE;
                let batch: Vec<(PublicKey, String)> = (0..BATCH_SIZE)
                    .map(|_| {
                        let id = SecretKey::from_bytes(&rng.random()).public();
                        let encoded = encode_endpoint_id(&id);
                        (id, encoded)
                    })
                    .collect();
                let batch_ids: BTreeSet<PublicKey> = batch.iter().map(|(id, _)| *id).collect();

                for (_, encoded) in &batch {
                    callback(encoded, peer_v1.clone());
                }
                tokio::time::timeout(Duration::from_secs(10), async {
                    let mut count = 0usize;
                    while count < BATCH_SIZE {
                        let event = sub
                            .next()
                            .await
                            .std_context("subscriber closed while seeding expiry-then-record")?;
                        if let DiscoveryEvent::Discovered { endpoint_info, .. } = event
                            && batch_ids.contains(&endpoint_info.endpoint_id)
                        {
                            count += 1;
                        }
                    }
                    Ok::<_, Error>(())
                })
                .await
                .std_context("timed out seeding expiry-then-record batch")??;

                for (_, encoded) in &batch {
                    callback(encoded, peer_expired.clone());
                    callback(encoded, peer_v2.clone());
                }

                let mut seen: HashMap<PublicKey, Vec<bool>> = HashMap::new();
                tokio::time::timeout(Duration::from_secs(10), async {
                    let mut count = 0usize;
                    while count < BATCH_SIZE * 2 {
                        let event = sub
                            .next()
                            .await
                            .std_context("subscriber closed during expiry-then-record test")?;
                        match event {
                            DiscoveryEvent::Discovered { endpoint_info, .. }
                                if batch_ids.contains(&endpoint_info.endpoint_id) =>
                            {
                                seen.entry(endpoint_info.endpoint_id)
                                    .or_default()
                                    .push(true);
                                count += 1;
                            }
                            DiscoveryEvent::Expired { endpoint_id }
                                if batch_ids.contains(&endpoint_id) =>
                            {
                                seen.entry(endpoint_id).or_default().push(false);
                                count += 1;
                            }
                            _ => {}
                        }
                    }
                    Ok::<_, Error>(())
                })
                .await
                .std_context("timed out waiting for expiry-then-record batch")??;

                for (id, _) in &batch {
                    if seen.get(id).map(Vec::as_slice) != Some(&[false, true]) {
                        rejoin_sub_swaps += 1;
                    }
                }

                let results = futures_util::future::join_all(batch.iter().map(|(id, _)| {
                    let mut stream = lookup.resolve(*id).unwrap();
                    async move {
                        tokio::time::timeout(Duration::from_secs(2), stream.next())
                            .await
                            .ok()
                            .flatten()
                            .and_then(Result::ok)
                    }
                }))
                .await;
                for item in results {
                    if item.as_ref().map(|item| &item.endpoint_info().data) != Some(&data_v2) {
                        dropped_live += 1;
                    }
                }
                if dropped_live > 0 {
                    break;
                }
                expire_and_drain_sub(&mut callback, &peer_expired, &batch, &mut sub).await?;
            }

            let dir_a_pairs = BATCHES * BATCH_SIZE;
            assert!(
                expire_sub_swaps == 0
                    && resurrected == 0
                    && rejoin_sub_swaps == 0
                    && dropped_live == 0,
                "callback expiry order swapped across {dir_a_pairs} record-then-expiry and {dir_b_pairs} expiry-then-record pairs: expire_sub_swaps={expire_sub_swaps}, resurrected={resurrected}, rejoin_sub_swaps={rejoin_sub_swaps}, dropped_live={dropped_live}"
            );
            Ok(())
        }

        /// Calling the discovery callback after the actor has stopped does not panic.
        #[tokio::test]
        async fn mdns_callback_after_actor_drop_does_not_panic() -> Result {
            let (peer_v1, _, peer_expired) = test_peer_records();
            let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(3u64);
            let own_id = SecretKey::from_bytes(&rng.random()).public();
            let peer_id = SecretKey::from_bytes(&rng.random()).public();
            let peer_str = encode_endpoint_id(&peer_id);

            let (lookup, mut callback) = make_manual_lookup(own_id)?;
            drop(lookup);
            tokio::task::yield_now().await;

            callback(&peer_str, peer_v1);
            callback(&peer_str, peer_expired);
            Ok(())
        }

        /// A discovery emitted right after `subscribe().await` returns reaches the new subscriber.
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn mdns_subscribe_receives_immediate_callback_after_await() -> Result {
            const ITERATIONS: usize = 200;

            let (peer_v1, _, peer_expired) = test_peer_records();
            let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(4u64);
            let own_id = SecretKey::from_bytes(&rng.random()).public();
            let (lookup, mut callback) = make_manual_lookup(own_id)?;

            for _ in 0..ITERATIONS {
                let peer_id = SecretKey::from_bytes(&rng.random()).public();
                let encoded = encode_endpoint_id(&peer_id);
                let mut sub = lookup.subscribe().await;
                callback(&encoded, peer_v1.clone());
                let event = tokio::time::timeout(Duration::from_secs(2), sub.next())
                    .await
                    .std_context("subscriber missed immediate discovery after subscribe().await")?
                    .std_context("subscriber closed before immediate discovery")?;
                match event {
                    DiscoveryEvent::Discovered { endpoint_info, .. }
                        if endpoint_info.endpoint_id == peer_id => {}
                    other => {
                        bail_any!("unexpected event after subscribe().await: {other:?}")
                    }
                }
                expire_and_drain_sub(
                    &mut callback,
                    &peer_expired,
                    &[(peer_id, encoded)],
                    &mut sub,
                )
                .await?;
            }
            Ok(())
        }

        /// A resolve stream that stops reading must not stall the actor or block `subscribe()`,
        /// and when it later reads it receives the latest record.
        #[tokio::test]
        async fn mdns_resolve_stalled_reader_does_not_block_subscribe() -> Result {
            let (peer_v1, peer_v2, peer_expired) = test_peer_records();
            let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(5u64);
            let own_id = SecretKey::from_bytes(&rng.random()).public();
            let peer_id = SecretKey::from_bytes(&rng.random()).public();
            let encoded = encode_endpoint_id(&peer_id);
            let data_v1 = peer_to_discovery_item(&peer_v1, &peer_id)
                .endpoint_info()
                .data
                .clone();
            let data_v2 = peer_to_discovery_item(&peer_v2, &peer_id)
                .endpoint_info()
                .data
                .clone();

            let (lookup, mut callback) = make_manual_lookup(own_id)?;
            let mut stalled = lookup.resolve(peer_id).unwrap();
            callback(&encoded, peer_v1.clone());
            let first = tokio::time::timeout(Duration::from_secs(2), stalled.next())
                .await
                .std_context("timed out waiting for initial resolve item")?
                .std_context("resolve stream closed early")??;
            assert_eq!(first.endpoint_info().data, data_v1);

            // Stop polling `stalled` and feed more than 20 alternating updates (ending on v2).
            for step in 0..25usize {
                let record = if step % 2 == 0 {
                    peer_v2.clone()
                } else {
                    peer_v1.clone()
                };
                callback(&encoded, record);
            }

            let mut sub = tokio::time::timeout(Duration::from_secs(2), lookup.subscribe())
                .await
                .std_context("subscribe() stalled behind an unread resolve stream")?;
            tokio::time::timeout(
                Duration::from_secs(2),
                sync_actor_and_drain_sub(
                    &mut rng,
                    &lookup,
                    &mut callback,
                    &peer_v1,
                    &peer_expired,
                    &mut sub,
                ),
            )
            .await
            .std_context("actor stalled behind an unread resolve stream")??;

            let latest = tokio::time::timeout(Duration::from_secs(2), stalled.next())
                .await
                .std_context("slow resolver did not receive latest record")?
                .std_context("slow resolver stream closed unexpectedly")??;
            assert_eq!(
                latest.endpoint_info().data,
                data_v2,
                "slow resolver must see the latest record after coalesced updates"
            );
            Ok(())
        }

        /// Dropping a resolve stream prunes it on the next update so passive subscribers
        /// receive subsequent discoveries for that peer.
        #[tokio::test]
        async fn mdns_resolve_dropped_reader_is_pruned_and_subscribers_still_notified() -> Result {
            let (peer_v1, peer_v2, _) = test_peer_records();
            let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(6u64);
            let own_id = SecretKey::from_bytes(&rng.random()).public();
            let peer_id = SecretKey::from_bytes(&rng.random()).public();
            let encoded = encode_endpoint_id(&peer_id);
            let data_v1 = peer_to_discovery_item(&peer_v1, &peer_id)
                .endpoint_info()
                .data
                .clone();
            let data_v2 = peer_to_discovery_item(&peer_v2, &peer_id)
                .endpoint_info()
                .data
                .clone();

            let (lookup, mut callback) = make_manual_lookup(own_id)?;
            let mut stream = lookup.resolve(peer_id).unwrap();
            callback(&encoded, peer_v1);
            let first = tokio::time::timeout(Duration::from_secs(2), stream.next())
                .await
                .std_context("timed out waiting for initial resolve item")?
                .std_context("resolve stream closed early")??;
            assert_eq!(first.endpoint_info().data, data_v1);

            let mut sub = lookup.subscribe().await;
            drop(stream);
            callback(&encoded, peer_v2);

            let event = tokio::time::timeout(Duration::from_secs(2), sub.next())
                .await
                .std_context("subscriber missed discovery after resolve stream was dropped")?
                .std_context("subscriber closed unexpectedly")?;
            match event {
                DiscoveryEvent::Discovered { endpoint_info, .. }
                    if endpoint_info.endpoint_id == peer_id && endpoint_info.data == data_v2 => {}
                other => {
                    bail_any!("unexpected event after dropped resolver: {other:?}")
                }
            }
            Ok(())
        }

        /// A stalled resolve stream does not block a second active reader for the same peer.
        #[tokio::test]
        async fn mdns_resolve_stalled_reader_does_not_block_second_reader() -> Result {
            let (peer_v1, peer_v2, _) = test_peer_records();
            let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(7u64);
            let own_id = SecretKey::from_bytes(&rng.random()).public();
            let peer_id = SecretKey::from_bytes(&rng.random()).public();
            let encoded = encode_endpoint_id(&peer_id);
            let data_v1 = peer_to_discovery_item(&peer_v1, &peer_id)
                .endpoint_info()
                .data
                .clone();
            let data_v2 = peer_to_discovery_item(&peer_v2, &peer_id)
                .endpoint_info()
                .data
                .clone();

            let (lookup, mut callback) = make_manual_lookup(own_id)?;
            let mut slow = lookup.resolve(peer_id).unwrap();
            let mut active = lookup.resolve(peer_id).unwrap();
            callback(&encoded, peer_v1.clone());
            let s1 = tokio::time::timeout(Duration::from_secs(2), slow.next())
                .await
                .std_context("slow reader missed initial item")?
                .std_context("slow stream closed early")??;
            let a1 = tokio::time::timeout(Duration::from_secs(2), active.next())
                .await
                .std_context("active reader missed initial item")?
                .std_context("active stream closed early")??;
            assert_eq!(s1.endpoint_info().data, data_v1);
            assert_eq!(a1.endpoint_info().data, data_v1);

            for step in 0..25usize {
                let (record, expected) = if step % 2 == 0 {
                    (peer_v2.clone(), &data_v2)
                } else {
                    (peer_v1.clone(), &data_v1)
                };
                callback(&encoded, record);
                let item = tokio::time::timeout(Duration::from_secs(2), active.next())
                    .await
                    .std_context("active reader blocked behind stalled reader")?
                    .std_context("active stream closed early")??;
                assert_eq!(item.endpoint_info().data, *expected);
            }

            let slow_latest = tokio::time::timeout(Duration::from_secs(2), slow.next())
                .await
                .std_context("slow reader missed final record")?
                .std_context("slow stream closed early")??;
            assert_eq!(slow_latest.endpoint_info().data, data_v2);
            Ok(())
        }

        /// Re-publishing the same peer record notifies subscribers again, repairing a bounded
        /// subscriber channel that dropped an earlier discovery while full.
        #[tokio::test]
        async fn mdns_republish_of_equal_record_repairs_full_subscriber_channel() -> Result {
            use futures_util::FutureExt as _;

            let (peer_v1, _, _) = test_peer_records();
            let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(9u64);
            let own_id = SecretKey::from_bytes(&rng.random()).public();
            let target_id = SecretKey::from_bytes(&rng.random()).public();
            let target_encoded = encode_endpoint_id(&target_id);
            let target_data = peer_to_discovery_item(&peer_v1, &target_id)
                .endpoint_info()
                .data
                .clone();

            let (lookup, mut callback) = make_manual_lookup(own_id)?;
            let mut sub = lookup.subscribe().await;
            let mut observer = lookup.subscribe().await;

            // Fill `sub`'s 20-slot channel without reading it, draining `observer` after each
            // filler so `observer` never fills and every callback is confirmed processed.
            for _ in 0..20usize {
                let filler_id = SecretKey::from_bytes(&rng.random()).public();
                let filler_encoded = encode_endpoint_id(&filler_id);
                callback(&filler_encoded, peer_v1.clone());
                let event = tokio::time::timeout(Duration::from_secs(2), observer.next())
                    .await
                    .std_context("timed out waiting for observer to see filler")?
                    .std_context("observer closed before filler discovery")?;
                match event {
                    DiscoveryEvent::Discovered { endpoint_info, .. }
                        if endpoint_info.endpoint_id == filler_id => {}
                    other => bail_any!("unexpected observer filler event: {other:?}"),
                }
            }
            callback(&target_encoded, peer_v1.clone());
            let event = tokio::time::timeout(Duration::from_secs(2), observer.next())
                .await
                .std_context("timed out waiting for observer to see target")?
                .std_context("observer closed before target discovery")?;
            match event {
                DiscoveryEvent::Discovered { endpoint_info, .. }
                    if endpoint_info.endpoint_id == target_id => {}
                other => bail_any!("unexpected observer target event: {other:?}"),
            }
            drop(observer);

            // Drain the 20 queued filler events from `sub`; `target_id` was dropped while full.
            for _ in 0..20usize {
                let event = tokio::time::timeout(Duration::from_secs(2), sub.next())
                    .await
                    .std_context("timed out draining filler event")?
                    .std_context("subscriber closed while draining fillers")?;
                if let DiscoveryEvent::Discovered { endpoint_info, .. } = event {
                    assert_ne!(
                        endpoint_info.endpoint_id, target_id,
                        "target must have been dropped while subscriber channel was full"
                    );
                }
            }
            assert!(
                sub.next().now_or_never().is_none(),
                "subscriber channel must be empty after draining 20 filler events"
            );

            // Re-emit the exact same record for `target_id`; the subscriber must now receive it.
            callback(&target_encoded, peer_v1);
            let event = tokio::time::timeout(Duration::from_secs(2), sub.next())
                .await
                .std_context("subscriber missed republish of equal record after channel drained")?
                .std_context("subscriber closed unexpectedly")?;
            match event {
                DiscoveryEvent::Discovered { endpoint_info, .. }
                    if endpoint_info.endpoint_id == target_id
                        && endpoint_info.data == target_data => {}
                other => {
                    bail_any!("unexpected event after republish of equal record: {other:?}")
                }
            }
            Ok(())
        }

        /// A resolve stream with an unread record still yields that record and then ends once
        /// `LOOKUP_DURATION` elapses and the actor drops its watch sender.
        #[tokio::test(start_paused = true)]
        async fn mdns_resolve_delivers_unseen_record_after_timeout_and_closes() -> Result {
            use futures_util::FutureExt as _;

            let (peer_v1, _, _) = test_peer_records();
            let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(10u64);
            let own_id = SecretKey::from_bytes(&rng.random()).public();
            let peer_id = SecretKey::from_bytes(&rng.random()).public();
            let encoded = encode_endpoint_id(&peer_id);
            let data_v1 = peer_to_discovery_item(&peer_v1, &peer_id)
                .endpoint_info()
                .data
                .clone();

            let (lookup, mut callback) = make_manual_lookup(own_id)?;
            let mut sub = lookup.subscribe().await;
            let mut stream = lookup.resolve(peer_id).unwrap();

            // Send `Message::Resolve` and confirm the actor registered it before emitting a record.
            assert!(stream.next().now_or_never().is_none());
            let _ = lookup.subscribe().await;

            // Emit 1 record for `peer_id` without reading `stream`, then wait for a FIFO barrier.
            callback(&encoded, peer_v1.clone());
            let barrier_id = SecretKey::from_bytes(&rng.random()).public();
            let barrier_encoded = encode_endpoint_id(&barrier_id);
            callback(&barrier_encoded, peer_v1);
            loop {
                let event = sub
                    .next()
                    .await
                    .std_context("subscriber closed before barrier")?;
                if let DiscoveryEvent::Discovered { endpoint_info, .. } = event
                    && endpoint_info.endpoint_id == barrier_id
                {
                    break;
                }
            }

            // Advance paused time past `LOOKUP_DURATION` so the timeout drops the watch sender.
            tokio::time::sleep(LOOKUP_DURATION + Duration::from_secs(1)).await;
            let _ = lookup.subscribe().await;

            let item = stream
                .next()
                .await
                .std_context("resolve stream lost unseen record after timeout")??;
            assert_eq!(item.endpoint_info().data, data_v1);
            assert!(
                stream.next().await.is_none(),
                "resolve stream must end after delivering the unseen record on timeout"
            );
            Ok(())
        }

        /// When a peer expires before a registered resolve stream reads the prior record, the
        /// expired record is cleared and not yielded, while the stream stays registered to deliver
        /// a subsequent discovery.
        #[tokio::test(start_paused = true)]
        async fn mdns_resolve_clears_unseen_record_on_expiry_and_delivers_next() -> Result {
            use futures_util::FutureExt as _;

            let (peer_v1, peer_v2, peer_expired) = test_peer_records();
            let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(11u64);
            let own_id = SecretKey::from_bytes(&rng.random()).public();
            let peer_id = SecretKey::from_bytes(&rng.random()).public();
            let encoded = encode_endpoint_id(&peer_id);
            let data_v2 = peer_to_discovery_item(&peer_v2, &peer_id)
                .endpoint_info()
                .data
                .clone();

            let (lookup, mut callback) = make_manual_lookup(own_id)?;
            let mut sub = lookup.subscribe().await;
            let mut stream = lookup.resolve(peer_id).unwrap();

            // Register `Message::Resolve` before any discovery arrives.
            assert!(stream.next().now_or_never().is_none());
            let _ = lookup.subscribe().await;

            // Emit v1 without polling `stream`, confirm the actor processed it via a FIFO barrier,
            // then expire the peer and wait for `Expired` on the subscriber.
            callback(&encoded, peer_v1.clone());
            let barrier_id = SecretKey::from_bytes(&rng.random()).public();
            let barrier_encoded = encode_endpoint_id(&barrier_id);
            callback(&barrier_encoded, peer_v1);
            loop {
                let event = sub
                    .next()
                    .await
                    .std_context("subscriber closed before discovery barrier")?;
                if let DiscoveryEvent::Discovered { endpoint_info, .. } = event
                    && endpoint_info.endpoint_id == barrier_id
                {
                    break;
                }
            }

            callback(&encoded, peer_expired);
            loop {
                let event = sub
                    .next()
                    .await
                    .std_context("subscriber closed before peer expiry")?;
                if let DiscoveryEvent::Expired { endpoint_id } = event
                    && endpoint_id == peer_id
                {
                    break;
                }
            }

            // Polling now must yield no expired v1 item and must not close the stream.
            assert!(
                tokio::time::timeout(Duration::from_millis(50), stream.next())
                    .await
                    .is_err(),
                "resolve stream must not yield an unread pre-expiry record or close after expiry"
            );

            // A subsequent discovery must still be delivered on the same resolve stream.
            callback(&encoded, peer_v2);
            let item = tokio::time::timeout(Duration::from_secs(2), stream.next())
                .await
                .std_context("timed out waiting for post-expiry discovery")?
                .std_context("resolve stream closed before post-expiry discovery")??;
            assert_eq!(item.endpoint_info().data, data_v2);

            // Once `LOOKUP_DURATION` elapses, the resolve stream closes cleanly.
            tokio::time::sleep(LOOKUP_DURATION + Duration::from_secs(1)).await;
            let _ = lookup.subscribe().await;
            assert!(
                stream.next().await.is_none(),
                "resolve stream must close after LOOKUP_DURATION"
            );
            Ok(())
        }

        /// A resolve request must drain discovery updates already queued in the actor channel
        /// before reading the cache, so it never serves a stale cached record when a newer update
        /// or expiry is already pending.
        #[tokio::test]
        async fn mdns_resolve_drains_queued_update_before_reading_cache() -> Result {
            use futures_util::FutureExt as _;

            const UPDATE_PEERS: usize = 64;
            const EXPIRY_PEERS: usize = 32;

            let (peer_v1, peer_v2, peer_expired) = test_peer_records();
            let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(8u64);
            let own_id = SecretKey::from_bytes(&rng.random()).public();
            let data_v2 = peer_to_discovery_item(&peer_v2, &own_id)
                .endpoint_info()
                .data
                .clone();

            let (lookup, mut callback) = make_manual_lookup(own_id)?;
            let mut sub = lookup.subscribe().await;

            // Phase 1: queued update must win over cached v1 on the very first resolve item.
            let mut stale_updates = 0usize;
            for _ in 0..UPDATE_PEERS {
                let peer_id = SecretKey::from_bytes(&rng.random()).public();
                let encoded = encode_endpoint_id(&peer_id);
                callback(&encoded, peer_v1.clone());
                tokio::time::timeout(Duration::from_secs(2), async {
                    loop {
                        let event = sub
                            .next()
                            .await
                            .std_context("subscriber closed while seeding update peer")?;
                        if let DiscoveryEvent::Discovered { endpoint_info, .. } = event
                            && endpoint_info.endpoint_id == peer_id
                        {
                            return Ok::<_, Error>(());
                        }
                    }
                })
                .await
                .std_context("timed out seeding update peer")??;

                // Enqueue v2 synchronously, then immediately resolve without yielding first so
                // both discovery_rx and recv are ready when the actor wakes up.
                callback(&encoded, peer_v2.clone());
                let mut stream = lookup.resolve(peer_id).unwrap();
                let first = tokio::time::timeout(Duration::from_secs(2), stream.next())
                    .await
                    .std_context("timed out resolving queued update")?
                    .std_context("resolve stream closed early")??;
                if first.endpoint_info().data != data_v2 {
                    stale_updates += 1;
                }
                drop(stream);
                expire_and_drain_sub(
                    &mut callback,
                    &peer_expired,
                    &[(peer_id, encoded)],
                    &mut sub,
                )
                .await?;
            }

            // Phase 2: queued expiry must win over cached v1 so resolve does not return stale v1.
            let mut stale_expiries = 0usize;
            for _ in 0..EXPIRY_PEERS {
                let peer_id = SecretKey::from_bytes(&rng.random()).public();
                let encoded = encode_endpoint_id(&peer_id);
                callback(&encoded, peer_v1.clone());
                tokio::time::timeout(Duration::from_secs(2), async {
                    loop {
                        let event = sub
                            .next()
                            .await
                            .std_context("subscriber closed while seeding expiry peer")?;
                        if let DiscoveryEvent::Discovered { endpoint_info, .. } = event
                            && endpoint_info.endpoint_id == peer_id
                        {
                            return Ok::<_, Error>(());
                        }
                    }
                })
                .await
                .std_context("timed out seeding expiry peer")??;

                callback(&encoded, peer_expired.clone());
                let mut stream = lookup.resolve(peer_id).unwrap();
                let immediate = stream.next().now_or_never();
                sync_actor_and_drain_sub(
                    &mut rng,
                    &lookup,
                    &mut callback,
                    &peer_v1,
                    &peer_expired,
                    &mut sub,
                )
                .await?;
                if immediate.is_some() || stream.next().now_or_never().is_some() {
                    stale_expiries += 1;
                }
            }

            assert!(
                stale_updates == 0 && stale_expiries == 0,
                "resolve read stale cached record before draining queued discovery updates: stale_updates={stale_updates}/{UPDATE_PEERS}, stale_expiries={stale_expiries}/{EXPIRY_PEERS}"
            );
            Ok(())
        }

        /// With a queued discovery backlog, a subscribe arriving after a resolve must register
        /// before the actor finishes draining the backlog and serving the resolve.
        #[tokio::test]
        async fn mdns_subscribe_behind_resolve_registers_before_backlog_drains() -> Result {
            use futures_util::FutureExt as _;

            const BACKLOG: usize = 500;
            let (peer_v1, _, _) = test_peer_records();
            let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(21u64);
            let own_id = SecretKey::from_bytes(&rng.random()).public();
            let peers: Vec<(EndpointId, String)> = (0..BACKLOG)
                .map(|_| {
                    let id = SecretKey::from_bytes(&rng.random()).public();
                    let enc = encode_endpoint_id(&id);
                    (id, enc)
                })
                .collect();
            let target_id = peers[BACKLOG - 1].0;

            let (lookup, mut callback) = make_manual_lookup(own_id)?;
            tokio::task::yield_now().await;

            for (_, enc) in &peers {
                callback(enc, peer_v1.clone());
            }
            let mut stream = lookup.resolve(target_id).unwrap();
            assert!(stream.next().now_or_never().is_none());

            // Enqueue Subscribe behind Resolve; it must register before the 500-record backlog
            // finishes draining and serves the resolve.
            let mut sub = tokio::time::timeout(Duration::from_secs(2), lookup.subscribe())
                .await
                .std_context("timed out waiting for subscribe behind resolve")?;
            assert!(
                stream.next().now_or_never().is_none(),
                "subscribe behind resolve must register before the backlog finishes draining"
            );

            // The subscriber must observe queued records from the backlog while it drains.
            let first_event = tokio::time::timeout(Duration::from_secs(2), sub.next())
                .await
                .std_context("timed out waiting for backlog discovery on subscriber")?
                .std_context("subscriber closed before observing backlog")?;
            assert!(matches!(first_event, DiscoveryEvent::Discovered { .. }));

            // The resolve still delivers its target record once its owed records are applied.
            let item = tokio::time::timeout(Duration::from_secs(2), stream.next())
                .await
                .std_context("timed out waiting for resolve after backlog")?
                .std_context("resolve stream closed before delivering target")??;
            assert_eq!(item.endpoint_info().endpoint_id, target_id);
            Ok(())
        }

        /// Discovery records enqueued after a resolve arrives must not delay serving that resolve
        /// beyond the records that were already queued when it arrived.
        #[tokio::test]
        async fn mdns_resolve_is_not_delayed_by_later_discoveries() -> Result {
            use futures_util::FutureExt as _;

            const INITIAL_FILLER: usize = 200;
            const LATER_FILLER: usize = 500;
            let (peer_v1, peer_v2, _) = test_peer_records();
            let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(22u64);
            let own_id = SecretKey::from_bytes(&rng.random()).public();
            let target_id = SecretKey::from_bytes(&rng.random()).public();
            let target_enc = encode_endpoint_id(&target_id);
            let data_v1 = peer_to_discovery_item(&peer_v1, &target_id)
                .endpoint_info()
                .data
                .clone();
            let data_v2 = peer_to_discovery_item(&peer_v2, &target_id)
                .endpoint_info()
                .data
                .clone();

            let initial_fillers: Vec<String> = (0..INITIAL_FILLER)
                .map(|_| encode_endpoint_id(&SecretKey::from_bytes(&rng.random()).public()))
                .collect();
            let later_fillers: Vec<String> = (0..LATER_FILLER)
                .map(|_| encode_endpoint_id(&SecretKey::from_bytes(&rng.random()).public()))
                .collect();

            let (lookup, mut callback) = make_manual_lookup(own_id)?;
            tokio::task::yield_now().await;

            for enc in &initial_fillers {
                callback(enc, peer_v1.clone());
            }
            callback(&target_enc, peer_v1.clone());

            let mut stream = lookup.resolve(target_id).unwrap();
            assert!(stream.next().now_or_never().is_none());
            // Waiting for Subscribe proves Message::Resolve has been accepted and recorded its
            // owed count before any later records are pushed.
            let _sub = tokio::time::timeout(Duration::from_secs(2), lookup.subscribe())
                .await
                .std_context("timed out waiting for subscribe barrier")?;

            // Push many later records ending with v2 for target. If the resolve's target count
            // grew or re-read len(), it would wait until v2 overwrote v1 in the cache.
            for enc in &later_fillers {
                callback(enc, peer_v1.clone());
            }
            callback(&target_enc, peer_v2);

            let first = tokio::time::timeout(Duration::from_secs(2), stream.next())
                .await
                .std_context("timed out waiting for first resolve item")?
                .std_context("resolve stream closed before first item")??;
            assert_eq!(
                first.endpoint_info().data,
                data_v1,
                "resolve must be served after its owed records and not delayed by later discoveries"
            );

            let second = tokio::time::timeout(Duration::from_secs(2), stream.next())
                .await
                .std_context("timed out waiting for post-resolve update")?
                .std_context("resolve stream closed before post-resolve update")??;
            assert_eq!(second.endpoint_info().data, data_v2);
            Ok(())
        }

        /// Dropping the discovery producer while records are queued and resolves are pending must
        /// still serve every pending resolve once its owed records are received, and subsequent
        /// resolves must serve from the cache without hanging.
        #[tokio::test(start_paused = true)]
        async fn mdns_pending_resolves_served_when_discovery_channel_closes() -> Result {
            use futures_util::FutureExt as _;

            const BACKLOG: usize = 200;
            let (peer_v1, _, _) = test_peer_records();
            let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(23u64);
            let own_id = SecretKey::from_bytes(&rng.random()).public();
            let peers: Vec<(EndpointId, String)> = (0..BACKLOG)
                .map(|_| {
                    let id = SecretKey::from_bytes(&rng.random()).public();
                    let enc = encode_endpoint_id(&id);
                    (id, enc)
                })
                .collect();
            let target_a = peers[50].0;
            let target_b = peers[BACKLOG - 1].0;

            let (lookup, mut callback) = make_manual_lookup(own_id)?;
            tokio::task::yield_now().await;

            for (_, enc) in &peers {
                callback(enc, peer_v1.clone());
            }
            let mut stream_a = lookup.resolve(target_a).unwrap();
            let mut stream_b = lookup.resolve(target_b).unwrap();
            assert!(stream_a.next().now_or_never().is_none());
            assert!(stream_b.next().now_or_never().is_none());

            // Close discovery_tx while all 200 records are still queued and both resolves wait.
            drop(callback);

            let item_a = tokio::time::timeout(Duration::from_secs(2), stream_a.next())
                .await
                .std_context("timed out waiting for pending resolve A after channel close")?
                .std_context("resolve A closed early")??;
            assert_eq!(item_a.endpoint_info().endpoint_id, target_a);

            let item_b = tokio::time::timeout(Duration::from_secs(2), stream_b.next())
                .await
                .std_context("timed out waiting for pending resolve B after channel close")?
                .std_context("resolve B closed early")??;
            assert_eq!(item_b.endpoint_info().endpoint_id, target_b);

            // A new resolve after discovery closed must serve immediately from the cache.
            let mut stream_c = lookup.resolve(target_b).unwrap();
            let item_c = tokio::time::timeout(Duration::from_secs(2), stream_c.next())
                .await
                .std_context("timed out waiting for post-close resolve")?
                .std_context("post-close resolve closed early")??;
            assert_eq!(item_c.endpoint_info().endpoint_id, target_b);

            tokio::time::sleep(LOOKUP_DURATION + Duration::from_secs(1)).await;
            let _ = lookup.subscribe().await;
            assert!(stream_a.next().await.is_none());
            assert!(stream_b.next().await.is_none());
            assert!(stream_c.next().await.is_none());
            Ok(())
        }

        /// A pending resolve must respect an expiry inside its owed backlog (delivering no stale
        /// cached record while staying open for a later discovery and closing on timeout), and a
        /// pending resolve whose reader drops during the wait must be skipped cleanly.
        #[tokio::test(start_paused = true)]
        async fn mdns_pending_resolve_respects_owed_expiry_and_dropped_reader() -> Result {
            use futures_util::FutureExt as _;

            const FILLER: usize = 300;
            let (peer_v1, peer_v2, peer_expired) = test_peer_records();
            let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(24u64);
            let own_id = SecretKey::from_bytes(&rng.random()).public();
            let peer_a = SecretKey::from_bytes(&rng.random()).public();
            let peer_a_enc = encode_endpoint_id(&peer_a);
            let peer_b = SecretKey::from_bytes(&rng.random()).public();
            let peer_b_enc = encode_endpoint_id(&peer_b);
            let data_v2 = peer_to_discovery_item(&peer_v2, &peer_a)
                .endpoint_info()
                .data
                .clone();

            let (lookup, mut callback) = make_manual_lookup(own_id)?;
            let mut sub = lookup.subscribe().await;

            // Seed peer_a with v1 in cache, then drop sub before pushing the backlog so the
            // 20-item subscriber channel cannot drop the expiry notification.
            callback(&peer_a_enc, peer_v1.clone());
            loop {
                let ev = sub.next().await.std_context("sub closed seeding peer_a")?;
                if let DiscoveryEvent::Discovered { endpoint_info, .. } = ev
                    && endpoint_info.endpoint_id == peer_a
                {
                    break;
                }
            }
            drop(sub);

            // Queue filler + expiry of peer_a, then resolve peer_a while the expiry is owed.
            for _ in 0..FILLER {
                let enc = encode_endpoint_id(&SecretKey::from_bytes(&rng.random()).public());
                callback(&enc, peer_v1.clone());
            }
            callback(&peer_a_enc, peer_expired);
            let mut stream_a = lookup.resolve(peer_a).unwrap();
            assert!(stream_a.next().now_or_never().is_none());

            // Use a barrier peer resolved after the expiry while actively polling stream_a,
            // so serving stream_a from the cache before the owed expiry is processed delivers
            // v1 immediately instead of being cleared before stream_a is polled.
            let barrier_1 = SecretKey::from_bytes(&rng.random()).public();
            callback(&encode_endpoint_id(&barrier_1), peer_v1.clone());
            let mut barrier_1_stream = lookup.resolve(barrier_1).unwrap();
            tokio::select! {
                biased;
                item = stream_a.next() => {
                    panic!(
                        "pending resolve must not yield a record expired in its owed backlog: {item:?}"
                    );
                }
                barrier = tokio::time::timeout(Duration::from_secs(2), barrier_1_stream.next()) => {
                    let _ = barrier
                        .std_context("timed out waiting for expiry barrier")?
                        .std_context("barrier 1 closed early")??;
                }
            }

            // Must not yield stale cached v1 and must stay open for v2.
            assert!(
                tokio::time::timeout(Duration::from_millis(50), stream_a.next())
                    .await
                    .is_err(),
                "pending resolve must not yield a record expired in its owed backlog"
            );
            callback(&peer_a_enc, peer_v2.clone());
            let item_a = tokio::time::timeout(Duration::from_secs(2), stream_a.next())
                .await
                .std_context("timed out waiting for post-expiry discovery on pending resolve")?
                .std_context("pending resolve closed before post-expiry discovery")??;
            assert_eq!(item_a.endpoint_info().data, data_v2);

            // Queue another backlog without peer_b, enqueue a pending resolve for peer_b, drop
            // its reader while pending, wait for the backlog to finish, and verify a later peer_b
            // discovery reaches a subscriber (proving peer_b was not registered in senders).
            for _ in 0..FILLER {
                let enc = encode_endpoint_id(&SecretKey::from_bytes(&rng.random()).public());
                callback(&enc, peer_v1.clone());
            }
            let mut stream_b = lookup.resolve(peer_b).unwrap();
            assert!(stream_b.next().now_or_never().is_none());
            let _ = lookup.subscribe().await;
            drop(stream_b);

            let barrier_2 = SecretKey::from_bytes(&rng.random()).public();
            callback(&encode_endpoint_id(&barrier_2), peer_v1);
            let mut barrier_2_stream = lookup.resolve(barrier_2).unwrap();
            let _ = tokio::time::timeout(Duration::from_secs(2), barrier_2_stream.next())
                .await
                .std_context("timed out waiting for drop barrier")?
                .std_context("barrier 2 closed early")??;

            let mut sub_b = lookup.subscribe().await;
            callback(&peer_b_enc, peer_v2);
            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    let ev = sub_b
                        .next()
                        .await
                        .std_context("sub closed waiting for peer_b")?;
                    if let DiscoveryEvent::Discovered { endpoint_info, .. } = ev
                        && endpoint_info.endpoint_id == peer_b
                    {
                        return Ok::<_, Error>(());
                    }
                }
            })
            .await
            .std_context(
                "timed out waiting for peer_b on subscriber after dropped pending resolve",
            )??;

            // Timeout still closes stream_a cleanly after LOOKUP_DURATION.
            tokio::time::sleep(LOOKUP_DURATION + Duration::from_secs(1)).await;
            let _ = lookup.subscribe().await;
            assert!(
                stream_a.next().await.is_none(),
                "pending resolve stream must close after LOOKUP_DURATION"
            );
            Ok(())
        }

        /// Two pending resolves arriving behind different backlogs must each be served at their
        /// own owed count in order, neither prematurely nor stalled past its count.
        #[tokio::test]
        async fn mdns_two_pending_resolves_served_at_own_backlog_counts() -> Result {
            use futures_util::FutureExt as _;

            const FIRST_BACKLOG: usize = 250;
            const SECOND_BACKLOG: usize = 300;
            let (peer_v1, peer_v2, _) = test_peer_records();
            let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(25u64);
            let own_id = SecretKey::from_bytes(&rng.random()).public();
            let target_1 = SecretKey::from_bytes(&rng.random()).public();
            let target_1_enc = encode_endpoint_id(&target_1);
            let target_2 = SecretKey::from_bytes(&rng.random()).public();
            let target_2_enc = encode_endpoint_id(&target_2);
            let data_v1 = peer_to_discovery_item(&peer_v1, &target_1)
                .endpoint_info()
                .data
                .clone();
            let data_v2 = peer_to_discovery_item(&peer_v2, &target_2)
                .endpoint_info()
                .data
                .clone();

            let first_fillers: Vec<String> = (0..FIRST_BACKLOG)
                .map(|_| encode_endpoint_id(&SecretKey::from_bytes(&rng.random()).public()))
                .collect();
            let second_fillers: Vec<String> = (0..SECOND_BACKLOG)
                .map(|_| encode_endpoint_id(&SecretKey::from_bytes(&rng.random()).public()))
                .collect();

            let (lookup, mut callback) = make_manual_lookup(own_id)?;
            let mut sub = lookup.subscribe().await;

            // Seed target_2 with stale v1 in cache so serving resolve 2 early with resolve 1
            // would yield stale v1 instead of queued v2.
            callback(&target_2_enc, peer_v1.clone());
            loop {
                let ev = sub
                    .next()
                    .await
                    .std_context("sub closed seeding target_2")?;
                if let DiscoveryEvent::Discovered { endpoint_info, .. } = ev
                    && endpoint_info.endpoint_id == target_2
                {
                    break;
                }
            }
            drop(sub);

            // Queue first backlog ending in target_1: v1, enqueue resolve 1, confirm accepted.
            for enc in &first_fillers {
                callback(enc, peer_v1.clone());
            }
            callback(&target_1_enc, peer_v1.clone());
            let mut stream_1 = lookup.resolve(target_1).unwrap();
            assert!(stream_1.next().now_or_never().is_none());
            let _ = lookup.subscribe().await;

            // Queue second backlog ending in target_2: v2, enqueue resolve 2.
            for enc in &second_fillers {
                callback(enc, peer_v1.clone());
            }
            callback(&target_2_enc, peer_v2);
            let mut stream_2 = lookup.resolve(target_2).unwrap();
            assert!(stream_2.next().now_or_never().is_none());

            let item_1 = tokio::time::timeout(Duration::from_secs(2), stream_1.next())
                .await
                .std_context("timed out waiting for resolve 1")?
                .std_context("resolve 1 closed early")??;
            assert_eq!(item_1.endpoint_info().data, data_v1);

            let item_2 = tokio::time::timeout(Duration::from_secs(2), stream_2.next())
                .await
                .std_context("timed out waiting for resolve 2")?
                .std_context("resolve 2 closed early")??;
            assert_eq!(
                item_2.endpoint_info().data,
                data_v2,
                "resolve 2 must wait for its own backlog count rather than serving with resolve 1"
            );
            Ok(())
        }
    }
}
