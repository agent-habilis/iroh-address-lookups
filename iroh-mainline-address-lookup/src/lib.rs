//! Pkarr based address lookup for iroh, supporting both relay servers and the DHT.
//!
//! This module contains pkarr-based address lookup for iroh which can use both pkarr
//! relay servers as well as the Mainline DHT directly.  See the [pkarr module] in the
//! `iroh-dns` crate for an overview of pkarr.
//!
//! [pkarr module]: iroh_dns::pkarr
use std::sync::{Arc, Mutex};

use iroh::{
    Endpoint,
    address_lookup::{
        AddrFilter, AddressLookup, AddressLookupBuilder, AddressLookupBuilderError, EndpointData,
        Error as AddressLookupError, Item as AddressLookupItem,
    },
    endpoint_info::EndpointInfo,
};
use iroh_base::{EndpointId, SecretKey};
use iroh_dns::pkarr::{SignedPacket, SignedPacketVerifyError, Timestamp};
use n0_future::{
    boxed::BoxStream,
    stream::StreamExt,
    task::{self, AbortOnDropHandle},
    time::{self, Duration},
};
use n0_mainline::{
    Dht, DhtBuilder, MutableItem,
    errors::{PutMutableError, PutQueryError},
};
// DEFAULT_PKARR_TTL is private to iroh's pkarr module; redefine it here.
const DEFAULT_PKARR_TTL: u32 = 30;

/// Republish delay for the DHT.
///
/// This is only for when the info does not change.  If the info changes, it will be
/// published immediately.
const REPUBLISH_DELAY: Duration = Duration::from_secs(60 * 60);

/// The first delay before a failed put, or a failed bootstrap probe, is tried again. It doubles
/// with each further failure, so a long outage costs few attempts.
const PUBLISH_RETRY_DELAY: Duration = Duration::from_secs(5);

/// The longest delay between 2 attempts in an outage.
const MAX_PUBLISH_RETRY_DELAY: Duration = Duration::from_secs(60);

/// The delay after one more failure. `previous` is `None` for the first failure of a run.
fn retry_delay_after(previous: Option<Duration>) -> Duration {
    previous.map_or(PUBLISH_RETRY_DELAY, |delay| {
        (delay * 2).min(MAX_PUBLISH_RETRY_DELAY)
    })
}

/// Debounce delay before starting a publish loop.
///
/// Rapid endpoint updates can trigger repeated `publish` calls in quick succession.
/// We delay loop start a little so earlier tasks get replaced and only the latest
/// endpoint data is published.
const PUBLISH_DEBOUNCE_DELAY: Duration = Duration::from_millis(50);

/// What follows a put that failed.
#[derive(Debug, PartialEq, Eq)]
enum AfterFailedPut {
    /// The network can be away: try again soon, with the backoff.
    Retry,
    /// The nodes answered and said no: wait the republish delay.
    Wait,
    /// The DHT is gone: no further put can succeed.
    Stop,
}

fn after_failed_put(error: &PutMutableError) -> AfterFailedPut {
    match error {
        PutMutableError::Query(PutQueryError::Shutdown) => AfterFailedPut::Stop,
        // The DHT holds a newer record of this key: the clock stepped back, or a second
        // process writes this key. The record can win after the clock passes it, so the
        // hourly put goes on.
        PutMutableError::Concurrency(_)
        | PutMutableError::Query(PutQueryError::ErrorResponse(_)) => AfterFailedPut::Wait,
        PutMutableError::Query(_) => AfterFailedPut::Retry,
    }
}

/// Convert a [`SignedPacket`] to a mainline [`MutableItem`].
fn signed_packet_to_mutable_item(packet: &SignedPacket) -> MutableItem {
    MutableItem::new_signed_unchecked(
        *packet.public_key().as_bytes(),
        packet.signature().to_bytes(),
        packet.encoded_packet(),
        packet.timestamp().as_micros() as i64,
        None,
    )
}

/// Convert a mainline [`MutableItem`] to a [`SignedPacket`].
fn mutable_item_to_signed_packet(
    item: &MutableItem,
) -> Result<SignedPacket, SignedPacketVerifyError> {
    SignedPacket::from_parts_unchecked(
        item.key(),
        item.signature(),
        Timestamp::from_micros(item.seq() as u64),
        item.value(),
    )
}

/// Pkarr Mainline DHT and relay server address lookup.
///
/// It stores endpoint addresses in DNS records, signed by the endpoint's private key, and publishes
/// them to the BitTorrent Mainline DHT.  See the [pkarr module] in the `iroh-dns` crate
/// for more details.
///
/// This implements the [`AddressLookup`] trait to be used as an address lookup service which can
/// be used as both a publisher and resolver.  Calling [`DhtAddressLookup::publish`] will start
/// a background task that periodically publishes the endpoint address.
///
/// [`DhtAddressLookup`] filters published addresses: only relay addresses are published by default.
/// To change this behavior, use [`Builder::addr_filter`] and set it to e.g. [`AddrFilter::unfiltered`].
/// This can be useful to enable publishing IP addresses if the iroh endpoint is reachable via public
/// IP addresses.
///
/// [pkarr module]: iroh_dns::pkarr
/// [`AddrFilter::relay_only`]: iroh::address_lookup::AddrFilter::relay_only
/// [`AddrFilter::unfiltered`]: iroh::address_lookup::AddrFilter::unfiltered
#[derive(Debug, Clone)]
pub struct DhtAddressLookup(Arc<Inner>);

#[derive(derive_more::Debug)]
struct Inner {
    /// Mainline DHT node.
    dht: Dht,
    /// The background task that periodically publishes the endpoint address.
    ///
    /// Due to [`AbortOnDropHandle`], this will be aborted when the Address Lookup is dropped.
    task: Mutex<Option<AbortOnDropHandle<()>>>,
    /// Optional keypair for signing the DNS packets.
    ///
    /// If this is None, the endpoint will not publish its address to the DHT.
    secret_key: Option<SecretKey>,
    /// Time-to-live value for the DNS packets.
    ttl: u32,
    /// Republish delay for the DHT.
    republish_delay: Duration,
    /// User supplied filter to filter and reorder addresses for publishing
    filter: AddrFilter,
}

impl Inner {
    async fn resolve_dht(
        &self,
        public_key: EndpointId,
    ) -> Option<Result<AddressLookupItem, AddressLookupError>> {
        tracing::info!("resolving {} from DHT", public_key.to_z32());

        let maybe_item = self
            .dht
            .get_mutable_most_recent(public_key.as_bytes(), None)
            .await
            .ok()
            .flatten();
        match maybe_item {
            Some(item) => {
                let signed_packet = match mutable_item_to_signed_packet(&item) {
                    Ok(packet) => packet,
                    Err(err) => {
                        tracing::debug!("failed to parse mutable item as signed packet: {err}");
                        return None;
                    }
                };
                match EndpointInfo::from_pkarr_signed_packet(&signed_packet) {
                    Ok(endpoint_info) => {
                        tracing::info!("discovered endpoint info {:?}", endpoint_info);
                        Some(Ok(AddressLookupItem::new(endpoint_info, "pkarr", None)))
                    }
                    Err(_err) => {
                        tracing::debug!("failed to parse signed packet as endpoint info");
                        None
                    }
                }
            }
            None => {
                tracing::debug!("no signed packet found");
                None
            }
        }
    }
}

/// Builder for [`DhtAddressLookup`].
///
/// By default, publishing to the DHT is enabled, and relay publishing is disabled.
#[derive(Debug)]
pub struct Builder {
    dht_builder: Option<DhtBuilder>,
    secret_key: Option<SecretKey>,
    ttl: Option<u32>,
    republish_delay: Duration,
    enable_publish: bool,
    addr_filter: AddrFilter,
}

impl Default for Builder {
    fn default() -> Self {
        Self {
            dht_builder: None,
            secret_key: None,
            ttl: None,
            republish_delay: REPUBLISH_DELAY,
            enable_publish: true,
            addr_filter: AddrFilter::relay_only(),
        }
    }
}

impl Builder {
    /// Explicitly sets the DHT builder to use.
    pub fn dht_builder(mut self, builder: DhtBuilder) -> Self {
        self.dht_builder = Some(builder);
        self
    }

    /// Sets the secret key to use for signing the DNS packets.
    ///
    /// Without a secret key, the endpoint will not publish its address to the DHT.
    pub fn secret_key(mut self, secret_key: SecretKey) -> Self {
        self.secret_key = Some(secret_key);
        self
    }

    /// Sets the time-to-live value for the DNS packets.
    pub fn ttl(mut self, ttl: u32) -> Self {
        self.ttl = Some(ttl);
        self
    }

    /// Sets the republish delay for the DHT.
    pub fn republish_delay(mut self, republish_delay: Duration) -> Self {
        self.republish_delay = republish_delay;
        self
    }

    /// Disables publishing even if a secret key is set.
    pub fn no_publish(mut self) -> Self {
        self.enable_publish = false;
        self
    }

    /// Sets the address filter to control which addresses are published to the DHT.
    ///
    /// By default [`AddrFilter::relay_only`] is used. This avoids leaking IP addresses
    /// to the public DHT.
    ///
    /// It can be useful to override this with [`AddrFilter::unfiltered`], if this is
    /// not a concern, e.g. when this endpoint runs on a machine with public IP
    /// addresses and without a firewall. In such cases connecting to this endpoint
    /// with just an [`EndpointId`] and DHT lookup can become faster and potentially
    /// even bypass a relay connection entirely.
    pub fn addr_filter(mut self, filter: AddrFilter) -> Self {
        self.addr_filter = filter;
        self
    }

    /// Builds the address lookup mechanism.
    ///
    /// Must be called from within a Tokio runtime context: the DHT's UDP socket
    /// is registered with the Tokio reactor during construction.
    pub fn build(self) -> Result<DhtAddressLookup, AddressLookupBuilderError> {
        let dht_builder = self.dht_builder.unwrap_or_default();
        let dht = dht_builder
            .build()
            .map_err(|e| AddressLookupBuilderError::from_err("pkarr-dht", e))?;
        let ttl = self.ttl.unwrap_or(DEFAULT_PKARR_TTL);
        let secret_key = self.secret_key.filter(|_| self.enable_publish);

        Ok(DhtAddressLookup(Arc::new(Inner {
            dht,
            ttl,
            secret_key,
            republish_delay: self.republish_delay,
            task: Default::default(),
            filter: self.addr_filter,
        })))
    }
}

impl AddressLookupBuilder for Builder {
    fn into_address_lookup(
        self,
        endpoint: &Endpoint,
    ) -> Result<impl AddressLookup, AddressLookupBuilderError> {
        self.secret_key(endpoint.secret_key().clone()).build()
    }
}

impl DhtAddressLookup {
    /// Creates a new builder for [`DhtAddressLookup`].
    pub fn builder() -> Builder {
        Builder::default()
    }

    /// Periodically publishes the endpoint address to the DHT.
    ///
    /// Publishes the current endpoint information to the DHT and refreshes it periodically.
    ///
    /// We publish without CAS. We assume a single logical writer per endpoint key.
    ///
    /// The task owns the DHT handle and not the lookup. The lookup ends its task when it
    /// drops, and a task that holds the lookup keeps it alive.
    async fn publish_loop(dht: Dht, republish_delay: Duration, signed_packet: SignedPacket) {
        let public_key = signed_packet.public_key();
        let z32 = public_key.to_z32();
        let item = signed_packet_to_mutable_item(&signed_packet);
        let Ok(info) = dht.info().await else {
            tracing::warn!("failed to read dht info; stopping publish task");
            return;
        };
        // One outage gives one warning in each publish task: it ends with a put that succeeds.
        let mut warned = false;
        let mut retry = None;
        if info.routing_table_size() == 0 {
            // No put before the DHT is ready: a put with an empty routing table finds no node.
            loop {
                let Ok(bootstrapped) = dht.bootstrapped().await else {
                    tracing::warn!("dht bootstrap probe failed; stopping publish task");
                    return;
                };
                if bootstrapped {
                    break;
                }
                let delay = retry_delay_after(retry);
                retry = Some(delay);
                let secs = delay.as_secs();
                if warned {
                    tracing::debug!("dht bootstrap probe returned not ready; next in {secs}s");
                } else {
                    tracing::warn!("dht bootstrap probe returned not ready; next in {secs}s");
                }
                warned = true;
                time::sleep(delay).await;
            }
            // The network is back: the next failure starts at the short delay again.
            retry = None;
        } else {
            // Coalesce bursts of updates: publish() replaces the previous task, so a short
            // initial delay lets only the latest endpoint state proceed.
            //
            // We frequently see address changes within milliseconds, and we don't want to
            // publish every intermediate state to the DHT.
            //
            // We only do this if we are bootstrapped, otherwise the bootstrapped call
            // provides enough debouncing.
            time::sleep(PUBLISH_DEBOUNCE_DELAY).await;
        }

        loop {
            let res = dht.put_mutable(item.clone(), None).await;
            let delay = match res {
                Ok(_) => {
                    tracing::debug!("pkarr publish success. published under {z32}");
                    warned = false;
                    retry = None;
                    republish_delay
                }
                Err(e) => {
                    // Being unable to publish to the DHT is something that is expected
                    // to happen from time to time, so this does not warrant a error log.
                    let delay = match after_failed_put(&e) {
                        AfterFailedPut::Retry => {
                            let delay = retry_delay_after(retry);
                            retry = Some(delay);
                            delay
                        }
                        AfterFailedPut::Wait => {
                            retry = None;
                            republish_delay
                        }
                        AfterFailedPut::Stop => {
                            tracing::warn!(
                                "pkarr publish error: {e}; no further put until the next change"
                            );
                            return;
                        }
                    };
                    let secs = delay.as_secs();
                    if warned {
                        tracing::debug!("pkarr publish error: {e}; next put in {secs}s");
                    } else {
                        tracing::warn!("pkarr publish error: {e}; next put in {secs}s");
                    }
                    warned = true;
                    delay
                }
            };
            time::sleep(delay).await;
        }
    }
}

impl AddressLookup for DhtAddressLookup {
    fn publish(&self, data: &EndpointData) {
        let Some(keypair) = &self.0.secret_key else {
            tracing::debug!("no keypair set, not publishing");
            return;
        };

        // apply user-supplied filter
        let data = data.apply_filter(&self.0.filter).into_owned();

        if !data.has_addrs() {
            tracing::debug!("no relay url or direct addresses in endpoint data, not publishing");
            return;
        }

        tracing::debug!("publishing {data:?}");
        let info = EndpointInfo::from_parts(keypair.public(), data);
        let Ok(signed_packet) = info.to_pkarr_signed_packet(keypair, self.0.ttl) else {
            tracing::warn!("failed to create signed packet");
            return;
        };
        let dht = self.0.dht.clone();
        let republish_delay = self.0.republish_delay;
        let curr = task::spawn(Self::publish_loop(dht, republish_delay, signed_packet));
        let mut task = self.0.task.lock().expect("poisoned");
        *task = Some(AbortOnDropHandle::new(curr));
    }

    fn resolve(
        &self,
        endpoint_id: EndpointId,
    ) -> Option<BoxStream<Result<AddressLookupItem, AddressLookupError>>> {
        let z32 = endpoint_id.to_z32();
        tracing::info!("resolving {} as {}", endpoint_id, z32);
        let address_lookup = self.0.clone();
        let stream =
            n0_future::stream::once_future(
                async move { address_lookup.resolve_dht(endpoint_id).await },
            )
            .filter_map(|x| x)
            .boxed();
        Some(stream)
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::BTreeSet,
        net::{SocketAddr, UdpSocket},
        sync::{
            Arc,
            atomic::{AtomicU8, AtomicUsize, Ordering},
        },
    };

    use iroh_base::{RelayUrl, TransportAddr};
    use n0_error::{Result, StdResultExt};
    use n0_mainline::{Dht, Mode, Testnet, errors::ConcurrencyError};
    use n0_tracing_test::traced_test;
    use url::Url;

    use super::*;

    const OPEN: u8 = 0;
    const CLOSED: u8 = 1;
    const REFUSE: u8 = 2;
    /// The nodes answer a put with the error 302: they hold a newer record of the key.
    const NEWER: u8 = 3;

    /// A UDP relay between the DHTs of a test and 1 node. Closed, it drops each datagram, as
    /// a network that is away does. Its port stays bound all the time.
    struct Gate {
        bootstrap: [String; 1],
        state: Arc<AtomicU8>,
        /// The puts that the gate answered with an error.
        refused: Arc<AtomicUsize>,
    }

    impl Gate {
        fn set(&self, state: u8) {
            self.state.store(state, Ordering::SeqCst);
        }

        fn refused(&self) -> usize {
            self.refused.load(Ordering::SeqCst)
        }

        fn new(port: u16, state: u8) -> Self {
            let node_addr = SocketAddr::from(([127, 0, 0, 1], port));
            let front = Arc::new(UdpSocket::bind("127.0.0.1:0").unwrap());
            let bootstrap = [front.local_addr().unwrap().to_string()];
            let state = Arc::new(AtomicU8::new(state));
            let gate = state.clone();
            let refused = Arc::new(AtomicUsize::new(0));
            let count = refused.clone();
            std::thread::spawn(move || {
                // 1 socket to the node for each client, so that an answer finds its way back.
                let mut upstream = std::collections::HashMap::new();
                let mut buf = [0; 2048];
                while let Ok((len, client)) = front.recv_from(&mut buf) {
                    if gate.load(Ordering::SeqCst) == CLOSED {
                        continue;
                    }
                    let code = match gate.load(Ordering::SeqCst) {
                        REFUSE => 203,
                        NEWER => 302,
                        _ => 0,
                    };
                    if code != 0
                        && let Some(answer) = refusal(&buf[..len], code)
                    {
                        count.fetch_add(1, Ordering::SeqCst);
                        front.send_to(&answer, client).ok();
                        continue;
                    }
                    let up: &Arc<UdpSocket> = upstream.entry(client).or_insert_with(|| {
                        let up = Arc::new(UdpSocket::bind("127.0.0.1:0").unwrap());
                        let (back, front, gate) = (up.clone(), front.clone(), gate.clone());
                        std::thread::spawn(move || {
                            let mut buf = [0; 2048];
                            while let Ok((len, _)) = back.recv_from(&mut buf) {
                                if gate.load(Ordering::SeqCst) != CLOSED {
                                    front.send_to(&buf[..len], client).ok();
                                }
                            }
                        });
                        up
                    });
                    up.send_to(&buf[..len], node_addr).ok();
                }
            });
            Self {
                bootstrap,
                state,
                refused,
            }
        }
    }

    /// The error answer to a put query, with the transaction id of the query.
    fn refusal(query: &[u8], code: u16) -> Option<Vec<u8>> {
        let find = |from: usize, text: &[u8]| {
            let at = query[from..].windows(text.len()).position(|w| w == text)?;
            Some(from + at + text.len())
        };
        let id_at = find(find(0, b"1:q3:put")?, b"1:t")?;
        let colon = find(id_at, b":")?;
        let len: usize = std::str::from_utf8(&query[id_at..colon - 1])
            .ok()?
            .parse()
            .ok()?;
        let id = query.get(id_at..colon + len)?;
        let error = format!("d1:eli{code}e6:refusee1:t");
        Some([error.as_bytes(), id, b"1:y1:ee"].concat())
    }

    /// A node and the gate in front of it.
    async fn node_behind_gate(state: u8) -> Result<(Dht, Gate)> {
        let node = Dht::builder()
            .mode(Mode::Server)
            .no_bootstrap()
            .build()
            .anyerr()?;
        let port = node.info().await.anyerr()?.local_addr().port();
        let gate = Gate::new(port, state);
        Ok((node, gate))
    }

    fn lookup_behind(gate: &Gate, republish: Duration) -> Result<(SecretKey, DhtAddressLookup)> {
        let secret = SecretKey::generate();
        let mut dht_builder = DhtBuilder::default();
        dht_builder.bootstrap(&gate.bootstrap);
        let lookup = DhtAddressLookup::builder()
            .secret_key(secret.clone())
            .dht_builder(dht_builder)
            .republish_delay(republish)
            .addr_filter(AddrFilter::unfiltered())
            .build()?;
        Ok((secret, lookup))
    }

    fn publish_relay(lookup: &DhtAddressLookup) -> Result<RelayUrl> {
        let relay_url: RelayUrl = Url::parse("https://example.com").anyerr()?.into();
        lookup.publish(&EndpointData::from_iter([TransportAddr::Relay(
            relay_url.clone(),
        )]));
        Ok(relay_url)
    }

    /// The number of log lines of this test that hold both texts.
    macro_rules! count {
        ($level:expr, $text:expr) => {{
            let found = AtomicUsize::new(0);
            let out = &found;
            let (level, text) = ($level, $text);
            logs_assert(|lines: &[&str]| {
                let matches = lines
                    .iter()
                    .filter(|line| line.contains(level) && line.contains(text));
                out.store(matches.count(), Ordering::SeqCst);
                Ok(())
            });
            found.load(Ordering::SeqCst)
        }};
    }

    /// Waits for a condition. The limit only stops a test that cannot pass.
    macro_rules! wait_for {
        ($condition:expr) => {
            tokio::time::timeout(Duration::from_secs(90), async {
                while !$condition {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            })
            .await
            .expect(stringify!($condition))
        };
    }

    #[test]
    fn a_dht_that_has_shut_down_ends_the_publish() {
        let error = PutMutableError::Query(PutQueryError::Shutdown);
        assert_eq!(after_failed_put(&error), AfterFailedPut::Stop);
    }

    /// The DHT holds a newer record. The put of the older one can win later, so it waits.
    #[test]
    fn a_put_that_lost_to_another_write_waits_the_republish_delay() {
        for error in [ConcurrencyError::NotMostRecent, ConcurrencyError::CasFailed] {
            let error = PutMutableError::Concurrency(error);
            assert_eq!(after_failed_put(&error), AfterFailedPut::Wait);
        }
    }

    #[tokio::test]
    #[traced_test]
    async fn a_put_that_lost_to_a_newer_record_warns_once_and_puts_again_in_an_hour() -> Result {
        let (_node, gate) = node_behind_gate(OPEN).await?;
        let (_, lookup) = lookup_behind(&gate, REPUBLISH_DELAY)?;
        lookup.0.dht.bootstrapped().await.anyerr()?;
        gate.set(NEWER);
        publish_relay(&lookup)?;
        wait_for!(count!("", "pkarr publish error") >= 1);
        // A loop that does not wait would put again within this time.
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(count!("", "pkarr publish error"), 1);
        assert_eq!(count!("WARN", "pkarr publish error"), 1);
        assert_eq!(count!("", "next put in 3600s"), 1);
        Ok(())
    }

    #[test]
    fn a_put_that_found_no_answer_is_tried_again_soon() {
        for error in [PutQueryError::NoClosestNodes, PutQueryError::Timeout] {
            let error = PutMutableError::Query(error);
            assert_eq!(after_failed_put(&error), AfterFailedPut::Retry);
        }
    }

    #[tokio::test]
    #[traced_test]
    async fn a_put_that_the_nodes_refuse_waits_the_republish_delay() -> Result {
        let (_node, gate) = node_behind_gate(OPEN).await?;
        let (_, lookup) = lookup_behind(&gate, REPUBLISH_DELAY)?;
        lookup.0.dht.bootstrapped().await.anyerr()?;
        gate.set(REFUSE);
        publish_relay(&lookup)?;
        wait_for!(count!("", "pkarr publish error") >= 1);
        assert_eq!(count!("", "next put in 3600s"), 1);
        Ok(())
    }

    /// A lookup that nobody holds publishes no more.
    #[tokio::test]
    async fn a_dropped_lookup_puts_no_more() -> Result {
        const SHORT: Duration = Duration::from_millis(100);
        let (_node, gate) = node_behind_gate(OPEN).await?;
        let (_, lookup) = lookup_behind(&gate, SHORT)?;
        lookup.0.dht.bootstrapped().await.anyerr()?;
        gate.set(REFUSE);
        publish_relay(&lookup)?;
        wait_for!(gate.refused() >= 2);
        drop(lookup);
        // A put that was on its way can still arrive.
        time::sleep(SHORT * 5).await;
        let puts = gate.refused();
        time::sleep(SHORT * 10).await;
        assert_eq!(gate.refused(), puts, "a dropped lookup still puts");
        Ok(())
    }

    #[test]
    fn the_retry_delay_doubles_to_60_seconds() {
        let mut delay = None;
        let delays: Vec<_> = (0..6)
            .map(|_| {
                delay = Some(retry_delay_after(delay));
                delay.unwrap().as_secs()
            })
            .collect();
        assert_eq!(delays, [5, 10, 20, 40, 60, 60]);
    }

    /// **A record that no node took is put when the nodes appear.** A publish that found no node
    /// waited the whole republish delay (one hour) before its next put.
    #[tokio::test]
    #[traced_test]
    async fn a_publish_that_finds_no_node_is_put_again_when_the_nodes_appear() -> Result {
        let (_node, gate) = node_behind_gate(CLOSED).await?;
        let (secret, lookup) = lookup_behind(&gate, REPUBLISH_DELAY)?;
        let relay_url = publish_relay(&lookup)?;
        wait_for!(count!("", "pkarr publish error") >= 1 || count!("", "not ready") >= 2);
        gate.set(OPEN);

        // The record is read through a second DHT that publishes nothing: the publisher can
        // answer from its own put that is still in flight.
        let mut reader_builder = DhtBuilder::default();
        reader_builder.bootstrap(&gate.bootstrap);
        let reader = DhtAddressLookup::builder()
            .dht_builder(reader_builder)
            .build()?;
        assert_record_appears(&reader, secret.public(), &relay_url).await;
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn the_bootstrap_probe_warns_once_in_an_outage() -> Result {
        let (_node, gate) = node_behind_gate(CLOSED).await?;
        let (_, lookup) = lookup_behind(&gate, REPUBLISH_DELAY)?;
        publish_relay(&lookup)?;
        wait_for!(count!("", "not ready") >= 2);
        assert_eq!(count!("WARN", "not ready"), 1);
        Ok(())
    }

    /// **A put that fails on a ready DHT is tried again soon.** The DHT is ready, then the
    /// network goes away for the first put and comes back.
    #[tokio::test]
    #[traced_test]
    async fn a_failed_put_is_tried_again_when_the_node_is_back() -> Result {
        let (_node, gate) = node_behind_gate(OPEN).await?;
        let (secret, lookup) = lookup_behind(&gate, REPUBLISH_DELAY)?;
        lookup.0.dht.bootstrapped().await.anyerr()?;
        assert_ne!(lookup.0.dht.info().await.anyerr()?.routing_table_size(), 0);
        gate.set(CLOSED);
        let relay_url = publish_relay(&lookup)?;
        wait_for!(count!("", "pkarr publish error") >= 1);
        gate.set(OPEN);

        let mut reader_builder = DhtBuilder::default();
        reader_builder.bootstrap(&gate.bootstrap);
        let reader = DhtAddressLookup::builder()
            .dht_builder(reader_builder)
            .build()?;
        assert_record_appears(&reader, secret.public(), &relay_url).await;
        Ok(())
    }

    /// **One outage gives one warning.** A success ends the outage, and the next one warns again.
    #[tokio::test]
    #[traced_test]
    async fn a_put_that_keeps_failing_warns_once_until_it_succeeds() -> Result {
        let (_node, gate) = node_behind_gate(OPEN).await?;
        let (_, lookup) = lookup_behind(&gate, Duration::from_secs(1))?;
        lookup.0.dht.bootstrapped().await.anyerr()?;

        gate.set(CLOSED);
        publish_relay(&lookup)?;
        wait_for!(count!("", "pkarr publish error") >= 2);
        assert_eq!(count!("WARN", "pkarr publish error"), 1);

        gate.set(OPEN);
        wait_for!(count!("", "pkarr publish success") >= 1);
        gate.set(CLOSED);
        let before = count!("", "pkarr publish error");
        wait_for!(count!("", "pkarr publish error") >= before + 2);
        assert_eq!(count!("WARN", "pkarr publish error"), 2);
        Ok(())
    }

    async fn assert_record_appears(reader: &DhtAddressLookup, id: EndpointId, url: &RelayUrl) {
        tokio::time::timeout(Duration::from_secs(40), async {
            loop {
                tokio::time::sleep(Duration::from_millis(200)).await;
                let items = reader.resolve(id).unwrap().collect::<Vec<_>>().await;
                if items
                    .into_iter()
                    .flatten()
                    .any(|item| item.relay_urls().any(|found| found == url))
                {
                    break;
                }
            }
        })
        .await
        .expect("the record was not put again after the nodes appeared");
    }

    #[tokio::test]
    #[ignore = "flaky"]
    #[traced_test]
    async fn dht_address_lookup_smoke() -> Result {
        let secret = SecretKey::generate();
        let testnet = Testnet::new(3).await.anyerr()?;
        let mut dht_builder = DhtBuilder::default();
        dht_builder.bootstrap(&testnet.bootstrap);
        let address_lookup = DhtAddressLookup::builder()
            .secret_key(secret.clone())
            .dht_builder(dht_builder)
            .addr_filter(AddrFilter::unfiltered())
            .build()?;

        let relay_url: RelayUrl = Url::parse("https://example.com").anyerr()?.into();

        let data = EndpointData::from_iter([TransportAddr::Relay(relay_url.clone())]);
        address_lookup.publish(&data);

        // publish is fire and forget, so we have no way to wait until it is done.
        tokio::time::timeout(Duration::from_secs(30), async move {
            loop {
                tokio::time::sleep(Duration::from_millis(200)).await;
                let mut found_relay_urls = BTreeSet::new();
                let items = address_lookup
                    .resolve(secret.public())
                    .unwrap()
                    .collect::<Vec<_>>()
                    .await;
                for item in items.into_iter().flatten() {
                    for url in item.relay_urls() {
                        found_relay_urls.insert(url.clone());
                    }
                }
                if found_relay_urls.contains(&relay_url) {
                    break;
                }
            }
        })
        .await
        .expect("timeout, relay_url not found on DHT");
        Ok(())
    }
}
