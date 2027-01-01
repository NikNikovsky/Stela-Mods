//! The mount's own network client over the host's first network adapter:
//! the restore client's signing-server requests (TSS), the
//! connectivity check (`--network-check`) and a remote install image's
//! ranged downloads (`engine::remote`), which share it.
//!
//! UEFI's Simple Network Protocol ends with boot services, and the request
//! is made during the restore, long after ExitBootServices, so the client
//! runs the runtime's dual-stack client (`stela_runtime::net`) over the adapter's
//! after-EBS driver (`stela_drivers::net::virtio`, `stela_drivers::net::igc`
//! for an Intel I225/I226, `stela_drivers::net::e1000e` for an Intel 82574L,
//! `stela_drivers::net::igb` for supported Intel 82575–I211 copper adapters,
//! or `stela_drivers::usb::cdc` for a USB Ethernet
//! adapter). Its registers and DMA pages are identity-mapped in the
//! loader's root, so every frame moves inside that root
//! (`storage::RestoreRoot`), as block and input I/O do.
mod security;
use super::storage::RestoreRoot;
use crate::Refusal;
use crate::Result;
use crate::output;
use alloc::{format, rc::Rc, string::String, sync::Arc, vec::Vec};
use core::{
    cell::{Cell, RefCell},
    mem::ManuallyDrop,
};
use stela_contracts::refuse;
use stela_drivers::{
    Clock,
    net::{Link, LinkError, Mac},
    probe::Adapter,
};
use stela_runtime::net::{
    Backoff, HttpPost, HttpRequest, HttpTransfer, NetError, Stack, TlsUnavailable, Transfer,
    stack::DOWNLOAD_BUFFER,
};
use stela_soc::machine::AppleDevices;

/// One restore-time opaque TCP relay window. TLS stays end to end between the
/// original Apple guest process and its requested server.
pub const RELAY_BUFFER: usize = 1 << 20;

/// No adapter a native driver runs: what to connect, as the screen says it.
const NO_ADAPTER: &str = "No supported network adapter. Connect wired Ethernet: most Intel and Realtek adapters, Aquantia adapters, Broadcom's BCM5720, BCM5761 and BCM5762, or a Realtek or ASIX USB adapter.";
/// What the screen says when DHCP gives the first adapter no lease.
const NO_LEASE: &str = "No automatic network address. Connect Ethernet to a network with DHCPv4 or IPv6 router advertisements, or set an address with `stela settings --ipv4 ADDRESS/PREFIX` on another computer. Stateful DHCPv6 is unsupported.";

/// The host's network adapters and the loader root they are reached in.
/// Adapters left in it are dropped in that root.
pub struct Links {
    pub devices: Vec<Adapter>,
    pub root: u64,
}

impl Drop for Links {
    fn drop(&mut self) {
        let devices = core::mem::take(&mut self.devices);
        if !devices.is_empty() {
            in_loader_root(self.root, || drop(devices));
        }
    }
}

impl Links {
    /// Each adapter's carrier now, in order, read in the loader's root.
    fn carriers(&mut self) -> Vec<bool> {
        let mut carriers = Vec::new();
        let devices = &mut self.devices;
        in_loader_root(self.root, || {
            carriers = devices.iter_mut().map(|device| device.carrier()).collect();
        });
        carriers
    }

    /// The adapters with carrier now first, each group in probe order: a
    /// cable in the second of two adapters is tried first, not after the
    /// first adapter's whole wait for a link.
    fn carrier_first(&mut self) {
        let carriers = self.carriers();
        let mut paired: Vec<(bool, Adapter)> = carriers
            .into_iter()
            .zip(core::mem::take(&mut self.devices))
            .collect();
        paired.sort_by_key(|(carrier, _)| !carrier);
        self.devices = paired.into_iter().map(|(_, device)| device).collect();
    }
}

/// Run `release` in the loader's root, the only root that maps the host
/// devices' registers and DMA pages: dropping a device can drive it (`Igc`
/// stops its controller, a USB Bluetooth controller closes its endpoints),
/// and outside that root its first register access faults. A processor already inside the host drivers
/// (`storage::open`'s probe) is in that root and holds their lock.
pub(super) fn in_loader_root(root: u64, release: impl FnOnce()) {
    let _root = (!super::storage::host_drivers_held_here()).then(|| {
        // SAFETY: the loader root `storage::open` captured, which maps the
        // adapters; the processor's pinned record is active, as for every
        // `RootLink` call.
        unsafe { RestoreRoot::enter(root) }
    });
    release();
}

struct RootLink {
    /// Dropped only in the loader's root ([`in_loader_root`]).
    device: ManuallyDrop<Adapter>,
    root: u64,
    frames: Rc<Frames>,
}

/// The frames an adapter took and gave, for the log line of an attempt that
/// got no address: an adapter with a link that received nothing is told
/// apart from a network that never answered.
#[derive(Default)]
struct Frames {
    sent: Cell<u64>,
    received: Cell<u64>,
}

impl Frames {
    fn count(cell: &Cell<u64>) {
        cell.set(cell.get().saturating_add(1));
    }
}

impl RootLink {
    fn new(device: Adapter, root: u64) -> Self {
        Self {
            device: ManuallyDrop::new(device),
            root,
            frames: Rc::default(),
        }
    }

    /// The adapter, for another owner that drops it in the loader's root
    /// ([`Links`]).
    fn into_device(self) -> Adapter {
        let mut link = ManuallyDrop::new(self);
        // SAFETY: `link` is never dropped or used again: its frame counts
        // are dropped here and its device is moved out once.
        unsafe {
            drop(core::ptr::read(&link.frames));
            ManuallyDrop::take(&mut link.device)
        }
    }

    /// Send `frame` inside the host drivers.
    fn send(&mut self, frame: &[u8]) -> Result<(), LinkError> {
        self.device
            .transmit(frame)
            .inspect(|()| Frames::count(&self.frames.sent))
    }

    /// The adapter's next frame, inside the host drivers.
    fn arrived(&mut self) -> Result<Option<Vec<u8>>, LinkError> {
        self.device.receive().inspect(|frame| {
            if frame.is_some() {
                Frames::count(&self.frames.received);
            }
        })
    }

    /// [`Link::transmit`] for a service turn, which does not wait for the
    /// host drivers' lock: `None` while another processor is inside them.
    fn transmit_now(&mut self, frame: &[u8]) -> Option<Result<(), LinkError>> {
        // SAFETY: as in `carrier`.
        let _root = unsafe { RestoreRoot::try_enter(self.root) }?;
        Some(self.send(frame))
    }

    /// [`Link::carrier`] for a service turn, as [`Self::transmit_now`].
    fn carrier_now(&mut self) -> Option<bool> {
        // SAFETY: as in `carrier`.
        let _root = unsafe { RestoreRoot::try_enter(self.root) }?;
        Some(self.device.carrier())
    }

    /// The adapter's own state line (`Link::diagnostic`) for a service
    /// turn, as [`Self::transmit_now`]: `None` while another processor is
    /// inside the host drivers.
    fn diagnostic_now(&mut self) -> Option<Option<String>> {
        // SAFETY: as in `carrier`.
        let _root = unsafe { RestoreRoot::try_enter(self.root) }?;
        Some(self.device.diagnostic())
    }

    /// [`Link::receive`] for a service turn, as [`Self::transmit_now`].
    fn receive_now(&mut self) -> Option<Result<Option<Vec<u8>>, LinkError>> {
        // SAFETY: as in `carrier`.
        let _root = unsafe { RestoreRoot::try_enter(self.root) }?;
        Some(self.arrived())
    }
}

impl Drop for RootLink {
    fn drop(&mut self) {
        // SAFETY: taken once, here; the field is never used again.
        let device = unsafe { ManuallyDrop::take(&mut self.device) };
        in_loader_root(self.root, || drop(device));
    }
}

impl Link for RootLink {
    fn mac(&self) -> Mac {
        self.device.mac()
    }
    fn carrier(&mut self) -> bool {
        // SAFETY: the loader root `storage::open` captured maps this
        // device.
        let _root = unsafe { RestoreRoot::enter(self.root) };
        self.device.carrier()
    }
    fn transmit(&mut self, frame: &[u8]) -> Result<(), LinkError> {
        // SAFETY: as in `carrier`.
        let _root = unsafe { RestoreRoot::enter(self.root) };
        self.send(frame)
    }
    fn receive(&mut self) -> Result<Option<Vec<u8>>, LinkError> {
        // SAFETY: as in `carrier`.
        let _root = unsafe { RestoreRoot::enter(self.root) };
        self.arrived()
    }
    fn receive_reusing(&mut self, frame: &mut Vec<u8>) -> Result<bool, LinkError> {
        // SAFETY: as in `carrier`.
        let _root = unsafe { RestoreRoot::enter(self.root) };
        self.device.receive_reusing(frame).inspect(|&received| {
            if received {
                Frames::count(&self.frames.received);
            }
        })
    }
    fn signals(&self) -> bool {
        self.device.signals()
    }
    fn diagnostic(&mut self) -> Option<String> {
        // SAFETY: as in `carrier`.
        let _root = unsafe { RestoreRoot::enter(self.root) };
        self.device.diagnostic()
    }
    fn retarget(&mut self, message: stela_drivers::bus::irq::MsiMessage) -> bool {
        // SAFETY: as in `carrier`.
        let _root = unsafe { RestoreRoot::enter(self.root) };
        self.device.retarget(message)
    }
    fn carrier_wait_us(&self) -> u64 {
        self.device.carrier_wait_us()
    }
    fn due_us(&self) -> Option<u64> {
        self.device.due_us()
    }
}

/// The PC's clock, moving the screen's running step as the stack waits. It
/// reads the device clock (`host::device_counter`) on whichever processor
/// serves the host, so the stack's time never goes back when its calls move
/// between processors.
struct Ticking(Clock);

impl stela_runtime::net::Clock for Ticking {
    fn now_us(&self) -> Result<u64, stela_runtime::net::ClockError> {
        crate::status::tick();
        self.0
            .try_now_us()
            .map_err(stela_runtime::net::ClockError::Calibration)
    }
    /// The adapter's completion signal wakes the boot processor, which runs
    /// the stack.
    fn sleep(&self, until_us: u64) -> Result<(), stela_runtime::net::ClockError> {
        let now = self
            .0
            .try_now_us()
            .map_err(stela_runtime::net::ClockError::Calibration)?;
        if until_us > now {
            super::host::sleep_for(until_us - now);
        }
        Ok(())
    }
}

pub struct HostNetwork {
    stack: Stack<RootLink, Ticking>,
    security: Result<Arc<stela_tls::ClientConfig>, TlsUnavailable>,
    /// The address and adapter, for the screen.
    description: String,
}

impl HostNetwork {
    /// Try each native adapter, those with carrier first, until DHCPv4 or
    /// IPv6 SLAAC provides a usable address. A failed adapter keeps its
    /// diagnostic while the next is tried, and stays in `links` with every
    /// adapter not tried, for the guest network ([`GuestNetwork::open`]).
    pub fn open(
        links: &mut Links,
        clock: Clock,
        handoff: &crate::handoff::Handoff,
        options: &stela_boot_core::options::System,
    ) -> Result<Self> {
        let security = security::native(handoff);
        match &security {
            Ok(_) => output::arguments(format_args!(
                "NETWORK TLS certificate time: the firmware RTC carried forward on the invariant TSC\n"
            )),
            Err(unavailable) => {
                output::arguments(format_args!("NETWORK TLS unavailable: {unavailable}\n"))
            }
        }
        let mut failures = Vec::new();
        links.carrier_first();
        // Each adapter is owned by a `RootLink` or still by `links` on every
        // path out, so it is dropped in the loader's root.
        let mut next = 0;
        while next < links.devices.len() {
            let link = RootLink::new(links.devices.remove(next), links.root);
            let driver = link.device.driver();
            let wireless = link.device.wireless();
            let location = String::from(link.device.location());
            let frames = Rc::clone(&link.frames);
            output::arguments(format_args!(
                "NETWORK candidate driver={driver} adapter={location} mac={}\n",
                stela_contracts::masked::Mac(&link.mac().0)
            ));
            crate::status::progress(&format!("adapter {location}"));
            let mut seed = [0u8; 8];
            crate::random::fill(&mut seed)
                .map_err(|_| refuse!("secure host entropy is unavailable for the network stack"))?;
            let mut stack = Stack::new(link, Ticking(clock), u64::from_le_bytes(seed))
                .map_err(|error| refuse!("host network stack: {error}", %error))?;
            if let Some(ipv4) = options.ipv4 {
                stack
                    .set_ipv4(ipv4.address, ipv4.prefix, options.ipv4_gateway)
                    .map_err(|error| refuse!("host network --ipv4 {ipv4}: {error}", %error))?;
            }
            if !options.dns.is_empty() {
                stack
                    .set_dns(&options.dns)
                    .map_err(|error| refuse!("host network --dns: {error}", %error))?;
            }
            let waiting = |seconds: u64| {
                crate::status::progress(&format!(
                    "adapter {location}: waiting for the link, {seconds} s"
                ));
            };
            let result = stack.automatic_waiting(waiting);
            // The DHCP lease, or what the exchange did without one.
            for note in stack.take_notes() {
                output::arguments(format_args!("NETWORK adapter {location} {note}\n"));
            }
            match result {
                Ok(config) => {
                    output::arguments(format_args!("NETWORK driver={driver}\n"));
                    output::arguments(format_args!(
                        "NETWORK adapter={location} addresses={:?} dns={:?}\n",
                        config.addresses, config.dns
                    ));
                    let addresses: Vec<String> = config
                        .addresses
                        .iter()
                        .map(alloc::string::ToString::to_string)
                        .collect();
                    let description = format!("{} on adapter {location}", addresses.join(", "));
                    return Ok(Self {
                        stack,
                        description,
                        security,
                    });
                }
                Err(error) => {
                    output::arguments(format_args!(
                        "NETWORK adapter {location} failed: {error}; frames sent={} received={}\n",
                        frames.sent.get(),
                        frames.received.get()
                    ));
                    if let Some(dhcp) = stack.dhcp_summary() {
                        output::arguments(format_args!(
                            "NETWORK adapter {location} dhcp: {dhcp}\n"
                        ));
                    }
                    // What the adapter's own registers and rings say then,
                    // where its driver keeps them: a dead receive or
                    // transmit path is told apart from a silent network.
                    if let Some(state) = stack.link_mut().diagnostic() {
                        output::arguments(format_args!(
                            "NETWORK adapter {location} state: {state}\n"
                        ));
                    }
                    failures.push(match error {
                        stela_runtime::net::NetError::NoCarrier => {
                            stela_drivers::probe::no_link(&location, wireless)
                        }
                        error => format!("{location}: no address ({error})."),
                    });
                    // It stays started, in its place, for the guest network:
                    // its link may come up later. Unused, it is stopped with
                    // the rest (`Links`).
                    links.devices.insert(next, stack.into_link().into_device());
                    next += 1;
                    output::arguments(format_args!(
                        "NETWORK adapter {location} kept started, free for the guest network\n"
                    ));
                }
            }
        }
        if failures.is_empty() {
            Err(refuse!("{NO_ADAPTER}", NO_ADAPTER))
        } else {
            // One line each: the screen shows every line of the refusal on
            // its own.
            Err(refuse!(
                "{NO_LEASE}\n{failures}",
                NO_LEASE,
                failures = failures.join("\n")
            ))
        }
    }

    /// The address and adapter, as the screen names them.
    pub fn describe(&self) -> &str {
        &self.description
    }

    /// The connectivity check's POST (`--network-check`), waiting for its
    /// response. Redirects keep the full resulting URL and can never
    /// downgrade an HTTPS hop.
    #[cfg(feature = "diagnostics")]
    pub fn post_url(
        &mut self,
        url: &str,
        headers: &[(&str, &str)],
        content_type: &str,
        body: &[u8],
    ) -> Result<Vec<u8>, NetError> {
        let result = self
            .stack
            .post_url(url, headers, content_type, body, self.security.clone());
        match &result {
            Ok(reply) => output::arguments(format_args!(
                "NETWORK POST {url} sent={} received={}\n",
                body.len(),
                reply.len()
            )),
            Err(error) => output::arguments(format_args!("NETWORK POST {url} refused: {error}\n")),
        }
        result
    }

    /// Starts a POST without waiting ([`Self::read_post`]).
    pub fn open_post(
        &mut self,
        url: &str,
        headers: &[(&str, &str)],
        content_type: &str,
        body: &[u8],
    ) -> Result<HttpPost, NetError> {
        self.stack
            .open_post(url, headers, content_type, body, self.security.clone())
            .inspect_err(|error| {
                output::arguments(format_args!(
                    "NETWORK POST {url} refused: {error}
"
                ))
            })
    }

    /// The POST's response body once it has arrived, `None` while it is on
    /// its way.
    pub fn read_post(&mut self, post: &mut HttpPost) -> Result<Option<Vec<u8>>, NetError> {
        let result = self.stack.read_post(post);
        let url = post.url();
        match &result {
            Ok(Some(reply)) => output::arguments(format_args!(
                "NETWORK POST {url} sent={} received={}
",
                post.sent(),
                reply.len()
            )),
            Ok(None) => {}
            Err(error) => output::arguments(format_args!(
                "NETWORK POST {url} refused: {error}
"
            )),
        }
        result
    }

    pub fn close_post(&mut self, post: HttpPost) {
        self.stack.close_post(post);
    }

    pub fn check_url(&self, url: &str) -> Result<(), NetError> {
        let destination = stela_runtime::net::http::Url::parse(url).map_err(NetError::Url)?;
        if destination.scheme == stela_runtime::net::http::Scheme::Https {
            self.security
                .as_ref()
                .map_err(|error| NetError::TlsUnavailable(*error))?;
        }
        Ok(())
    }
    pub fn download(
        &mut self,
        url: &str,
        first: u64,
        last: u64,
        etag: &str,
    ) -> Result<HttpTransfer, NetError> {
        self.stack.open_http(
            url,
            HttpRequest::range(first, last, Some(etag)),
            DOWNLOAD_BUFFER,
            self.security.clone(),
        )
    }
    pub fn read_download(
        &mut self,
        transfer: &mut HttpTransfer,
        take: impl FnMut(&[u8], bool) -> Result<bool, NetError>,
    ) -> Result<bool, NetError> {
        self.stack.read_http(transfer, take)
    }
    pub fn close_download(&mut self, transfer: HttpTransfer) {
        self.stack.close_http(transfer);
    }

    /// What a download's connection and the adapter's frame counts say as
    /// it fails (`Stack::describe_http`): a connection that never opened,
    /// one that carried bytes and stopped, and an adapter that received no
    /// frame at all are told apart.
    pub fn download_state(&mut self, transfer: &HttpTransfer) -> String {
        let state = self.stack.describe_http(transfer);
        let frames = &self.stack.link_mut().frames;
        format!(
            "{state} frames sent={} received={}",
            frames.sent.get(),
            frames.received.get()
        )
    }

    pub fn close(&mut self, transfer: Transfer) {
        self.stack.close(transfer);
    }

    /// The adapter's own state line (`Link::diagnostic`), where its driver
    /// keeps one.
    pub fn diagnostic(&mut self) -> Option<String> {
        self.stack.link_mut().diagnostic()
    }

    /// Waits up to `micros` for the adapter's next frame (`Stack::wait`).
    pub fn wait(&mut self, micros: u64) -> Result<(), NetError> {
        self.stack.wait(micros)
    }

    /// The stack's DHCP and DNS lines since the last call
    /// (`Stack::take_notes`): a lease lost and got back, a lookup that
    /// failed and what its cached address was.
    pub fn take_notes(&mut self) -> Vec<String> {
        self.stack.take_notes()
    }

    /// Opens one opaque TCP stream for the restore reverse proxy.
    pub fn connect(&mut self, host: &str, port: u16) -> Result<Transfer, NetError> {
        self.stack.open_raw(host, port, RELAY_BUFFER)
    }

    /// Sends caller-kept opaque bytes, returning zero under backpressure.
    pub fn relay_write(
        &mut self,
        transfer: &mut Transfer,
        bytes: &[u8],
    ) -> Result<usize, NetError> {
        self.stack.write(transfer, bytes)
    }

    /// Receives opaque bytes. `take` owns framing and reports when the remote
    /// close has completed the relay.
    pub fn relay_read(
        &mut self,
        transfer: &mut Transfer,
        take: impl FnMut(&[u8], bool) -> Result<bool, NetError>,
    ) -> Result<bool, NetError> {
        self.stack.read(transfer, take)
    }
}

/// The host network, shared by the signing transport and a remote install
/// image; only the service reaches it, which one core at a time holds, so a
/// borrow never overlaps another.
#[derive(Clone)]
pub struct Shared(pub Rc<RefCell<HostNetwork>>);

/// The restore client's way to Apple's signing service (TSS): one POST
/// at a time, moved along by each host service without waiting, so no
/// guest processor stalls while Apple answers. A transient failure is asked
/// again after a pause ([`Backoff`]), waited out across service steps.
pub struct Signing {
    network: Shared,
    /// The POST in flight and the body it sends.
    exchange: Option<(Vec<u8>, HttpPost)>,
    /// The body whose last attempt failed, and when it is tried again.
    retry: Option<(Vec<u8>, Backoff)>,
    /// The counter origin of the retry clock.
    origin: u64,
    /// Whether a request has gone to the network yet (said once on serial).
    announced: bool,
}

impl Signing {
    pub fn new(network: Shared) -> Self {
        Self {
            network,
            exchange: None,
            retry: None,
            origin: output::now(),
            announced: false,
        }
    }
}

/// After a failed attempt at `body`: keep it for a later attempt when the
/// failure is transient and attempts remain, else the failure.
fn retry_after(
    retry: &mut Option<(Vec<u8>, Backoff)>,
    body: &[u8],
    error: NetError,
    now_ms: u64,
) -> stela_runtime::restore::Result<Option<Vec<u8>>> {
    let mut backoff = match retry.take() {
        Some((sent, backoff)) if sent == body => backoff,
        _ => Backoff::new(),
    };
    let attempt = backoff.attempt();
    match backoff.failed(&error, now_ms) {
        Some(wait) => {
            output::arguments(format_args!(
                "TSS RETRY attempt={attempt} next_in_ms={wait}: {error}\n"
            ));
            *retry = Some((body.to_vec(), backoff));
            Ok(None)
        }
        None => Err(stela_runtime::restore::Error::Transport(refuse!(
            "signing request after {attempts} attempts: {error}",
            attempts = attempt as usize,
            %error
        ))),
    }
}

impl stela_runtime::restore::tss::Transport for Signing {
    fn exchange(
        &mut self,
        host: &str,
        path: &str,
        headers: &[(&str, &str)],
        content_type: &str,
        body: &[u8],
    ) -> stela_runtime::restore::Result<Option<Vec<u8>>> {
        let now_ms = output::millis_since(self.origin);
        let mut network = self.network.0.borrow_mut();
        if let Some((sent, _)) = &self.exchange
            && sent != body
        {
            let (_, post) = self.exchange.take().unwrap();
            network.close_post(post);
        }
        if let Some((sent, backoff)) = &self.retry {
            if sent != body {
                self.retry = None;
            } else if !backoff.ready(now_ms) {
                return Ok(None);
            }
        }
        let (_, post) = match &mut self.exchange {
            Some(exchange) => exchange,
            None => {
                if !self.announced {
                    self.announced = true;
                    output::arguments(format_args!(
                        "TSS NETWORK a signing request the USB does not answer goes to {host} with this machine's ECID, the restore's nonces and its component hashes\n"
                    ));
                }
                let url = format!("http://{host}{path}");
                match network.open_post(&url, headers, content_type, body) {
                    Ok(post) => self.exchange.insert((body.to_vec(), post)),
                    Err(error) => return retry_after(&mut self.retry, body, error, now_ms),
                }
            }
        };
        let result = network.read_post(post);
        if let Ok(None) = result {
            return Ok(None);
        }
        let (_, post) = self.exchange.take().unwrap();
        network.close_post(post);
        match result {
            Err(error) => retry_after(&mut self.retry, body, error, now_ms),
            answer => {
                self.retry = None;
                answer.map_err(|error| {
                    stela_runtime::restore::Error::Transport(refuse!(
                        "signing request: {error}",
                        %error
                    ))
                })
            }
        }
    }
}

/// The signing transport when the host network did not open: every request
/// is refused with the reason, so a restore stops at its first signing
/// request.
pub struct Offline(pub Refusal);

impl stela_runtime::restore::tss::Transport for Offline {
    fn exchange(
        &mut self,
        host: &str,
        path: &str,
        _headers: &[(&str, &str)],
        _content_type: &str,
        _body: &[u8],
    ) -> stela_runtime::restore::Result<Option<Vec<u8>>> {
        Err(stela_runtime::restore::Error::Transport(
            refuse!("no host network for http://{host}{path}", host, path).because(self.0.clone()),
        ))
    }
}

/// The guest's USB Ethernet adapter bridged to a host adapter of its own
/// (`--guest-network`). The adapter keeps the host adapter's station
/// address, so the guest is that adapter on the host's network and the
/// adapter needs no promiscuous mode. Frames move between engine slices.
pub struct GuestNetwork {
    link: RootLink,
    up: Option<bool>,
    /// The guest adapter's counters at the last status, for [`Self::report`].
    counters: stela_soc::machine::UsbNetworkCounters,
    /// The first link refusal, reported once.
    refused: bool,
    /// Frames read from the host adapter that the guest's receive queue
    /// had no room for yet, delivered first at the next turn.
    received: alloc::collections::VecDeque<Vec<u8>>,
    /// Frames the guest sent that found the host adapter's transmit ring
    /// full, sent first at the next turn; the guest's own queue holds the
    /// rest meanwhile.
    unsent: alloc::collections::VecDeque<Vec<u8>>,
    /// Whether the adapter's receive signal was pointed at
    /// [`set_receive_core`]'s core, which the first link up does.
    retargeted: bool,
    /// Reports since the host adapter's state was last logged for a guest
    /// that sends and receives nothing ([`Self::report`]).
    silent_reports: u32,
    /// The counters' totals at the last report, so the report tells a guest
    /// that sent and got nothing back since then
    /// (`stela_boot_core::guest_network::starved`).
    reported: stela_boot_core::guest_network::Totals,
    /// The host adapter's carrier when last looked at, `None` before the
    /// first look ([`Self::carrier`]).
    carrier: Option<bool>,
    /// When the carrier was last looked at (`output::now`).
    carrier_checked: u64,
    /// A down reading was seen once; commit down only after confirmation.
    carrier_down_seen: bool,
    /// Counts of the guest's lookups, HTTPS and TLS traffic and clock,
    /// for Apple's services apart ([`Self::report`]).
    facts: stela_runtime::net::facts::Facts,
    /// Reports since the facts line was last looked at.
    facts_reports: u32,
    /// The guest's own DHCP exchange while unanswered, with what the host
    /// adapter received meanwhile ([`Self::report`]).
    dhcp: stela_runtime::net::stack::dhcp::GuestDhcp,
    /// When the guest network opened (`output::now`), the DHCP window's
    /// clock.
    opened: u64,
    last_receive: u64,
    /// Minimum milliseconds between host RX polls (adaptive backoff).
    receive_poll_ms: u64,
}

/// Reports between two host adapter state lines while the guest receives
/// nothing: one a minute at the ten-second report.
const SILENT_REPORTS: u32 = 6;

/// Why the guest has no network adapter, with what each host adapter is
/// and why it is not the guest's ([`guest_absent`]), and the reports since
/// the line was last logged ([`report_absent`]).
static ABSENT: output::Global<Option<(String, u32)>> = output::Global(RefCell::new(None));

/// One host adapter's part of the guest-less line: `what` it is (its
/// location and chip, or the probe's own line for one that did not start)
/// and its `state`.
pub(super) fn adapter_account(what: &str, state: &str) -> String {
    format!("{what} ({state})")
}

/// Keep, for [`report_absent`], that the guest has no network adapter:
/// `why` (the refusal, or that the guest network is off) and the host's
/// adapters as [`adapter_account`] gives them.
pub(super) fn guest_absent(why: &str, adapters: &[String]) {
    let adapters = match adapters.is_empty() {
        true => String::from("none found"),
        false => adapters.join("; "),
    };
    let line = guest_absent_line(why, &adapters);
    if let Ok(mut absent) = ABSENT.0.try_borrow_mut() {
        *absent = Some((line, 0));
    }
}

fn guest_absent_line(why: &str, adapters: &str) -> String {
    format!("GUEST NETWORK none: {why}; host adapters: {adapters}\n")
}

/// The beat report's line for a guest without a network adapter, once a
/// minute: a log that kept no early lines still says why macOS has no
/// network and what the host's adapters were, where it said nothing after
/// the start.
pub(super) fn report_absent() {
    let Ok(mut absent) = ABSENT.0.try_borrow_mut() else {
        return;
    };
    if let Some((line, reports)) = absent.as_mut() {
        if reports.is_multiple_of(SILENT_REPORTS) {
            output::arguments(format_args!("{line}"));
        }
        *reports = reports.wrapping_add(1);
    }
}

/// How often the host adapter's carrier is looked at for the guest's link.
const CARRIER_MILLIS: u64 = 1000;

/// The APIC ID of the core the guest network's receive signal goes to once
/// the guest's link is up ([`set_receive_core`]); none past 254.
static RECEIVE_CORE: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(u64::MAX);

/// Send the guest network's receive signal (`host::network_signal`) to the
/// core with APIC ID `apic` from the guest's first link up: by then every PE
/// runs, and a core whose PE mostly waits serves the frames at once, where
/// the boot PE takes the signal only between its slices.
pub(super) fn set_receive_core(apic: u64) {
    RECEIVE_CORE.store(apic, core::sync::atomic::Ordering::Relaxed);
}

/// Frames read from the host adapter in one service turn at most, outside
/// the devices' lock: the rest wait in the adapter's ring.
fn receive_burst_max() -> usize {
    stela_boot_core::tuning::net_rx_burst_max()
}

impl GuestNetwork {
    /// The first adapter left in `links` with carrier now, else the first
    /// one left. The mount's own client, when it runs, has taken its adapter
    /// first ([`HostNetwork::open`]), so the guest never takes the only
    /// adapter with a cable from an install.
    pub fn open(links: &mut Links) -> Result<Self> {
        if links.devices.is_empty() {
            return Err(refuse!(
                "the guest network needs a host network adapter of its own; none is left"
            ));
        }
        let index = links
            .carriers()
            .iter()
            .position(|&carrier| carrier)
            .unwrap_or(0);
        let device = links.devices.remove(index);
        output::arguments(format_args!(
            "GUEST NETWORK adapter {} mac={}\n",
            device.location(),
            stela_contracts::masked::Mac(&device.mac().0)
        ));
        super::ident::set(
            super::ident::Kind::Network,
            format_args!("{}", device.location()),
        );
        Ok(Self {
            link: RootLink::new(device, links.root),
            up: None,
            counters: Default::default(),
            refused: false,
            received: alloc::collections::VecDeque::new(),
            unsent: alloc::collections::VecDeque::new(),
            retargeted: false,
            silent_reports: 0,
            reported: Default::default(),
            carrier: None,
            carrier_checked: 0,
            carrier_down_seen: false,
            facts: Default::default(),
            facts_reports: 0,
            dhcp: Default::default(),
            opened: output::now(),
            last_receive: 0,
            receive_poll_ms: 4,
        })
    }

    pub fn mac(&self) -> Mac {
        self.link.mac()
    }

    /// The host adapter's carrier, looked at once per [`CARRIER_MILLIS`],
    /// for the guest adapter's link (`AppleDevices::network_carrier`):
    /// macOS sees a host link without carrier as an unplugged cable, and
    /// asks for an address again when it comes up. Each change is logged,
    /// so a log tells a host link that never came up from one whose frames
    /// went missing. `None` between looks, or while another processor is
    /// inside the host drivers.
    pub fn carrier(&mut self) -> Option<bool> {
        if self.carrier.is_some() && output::millis_since(self.carrier_checked) < CARRIER_MILLIS {
            return None;
        }
        let carrier = self.link.carrier_now()?;
        self.carrier_checked = output::now();
        // Debounce transient false carrier reads to avoid guest link flapping.
        let effective = if carrier {
            self.carrier_down_seen = false;
            true
        } else if self.carrier == Some(true) && !self.carrier_down_seen {
            self.carrier_down_seen = true;
            true
        } else {
            false
        };
        if self.carrier.replace(effective) != Some(effective) {
            if effective {
                // Re-probe quickly after link-up for DHCP/NAS responsiveness.
                self.receive_poll_ms = 2;
                self.last_receive = 0;
            } else {
                self.receive_poll_ms = stela_boot_core::tuning::net_rx_poll_idle_ms();
            }
            output::arguments(format_args!(
                "GUEST NETWORK host adapter {} link {}\n",
                self.link.device.location(),
                if effective { "up" } else { "down" }
            ));
        }
        Some(effective)
    }

    /// Report the guest's link state as `status` gives it.
    pub fn status(&mut self, status: Option<(bool, stela_soc::machine::UsbNetworkCounters)>) {
        let up = status.is_some_and(|(up, _)| up);
        if let Some((_, counters)) = status {
            self.counters = counters;
        }
        if up && !self.retargeted {
            self.retargeted = true;
            let apic = RECEIVE_CORE.load(core::sync::atomic::Ordering::Relaxed);
            if let Some(message) = super::host::network_signal(apic) {
                let moved = self.link.retarget(message);
                output::arguments(format_args!(
                    "GUEST NETWORK receive signal {} processor apic={apic:#x} vector={:#x}\n",
                    // Only a driver with a writable MSI-X entry (virtio)
                    // moves it; any other keeps its signal unchanged.
                    if moved {
                        "moved to"
                    } else {
                        "stays where it was: the adapter's driver did not move it to"
                    },
                    super::interrupts::NETWORK_VECTOR
                ));
            }
        }
        if self.up != Some(up) {
            self.up = Some(up);
            if up {
                self.receive_poll_ms = 2;
                self.last_receive = 0;
            }
            let counters = status.map(|(_, counters)| counters).unwrap_or_default();
            output::arguments(format_args!(
                "GUEST NETWORK link {} {counters:?}\n",
                if up { "up" } else { "down" }
            ));
        }
    }

    /// The beat report's line: the frames the guest adapter moved each way
    /// and dropped (oversized, filtered and overflowed), and the NCM blocks
    /// from the guest that did not decode, so a run shows whether traffic
    /// moves. While the host adapter has no link, or the guest has sent
    /// frames and the host adapter has given it none, not even a dropped
    /// one, the adapter's own state line follows once a minute: a log that
    /// kept no early lines still shows whether its link, PHY, receive ring
    /// and interrupts work.
    pub fn report(&mut self) {
        // Once a minute, when they changed: whether the guest's lookups of
        // Apple's services were answered, its HTTPS connections to them
        // accepted or reset, TLS stopped with an alert, and its clock
        // against a time server's. Counts and codes only, no name or
        // address.
        if self.facts_reports.is_multiple_of(SILENT_REPORTS)
            && let Some(line) = self.facts.line()
        {
            output::arguments(format_args!("GUEST NETWORK facts {line}\n"));
        }
        self.facts_reports = self.facts_reports.wrapping_add(1);
        // A guest DHCP client that went unanswered: what it sent and what
        // the host adapter received meanwhile, so a guest-side failure is
        // told from a host-side one.
        if let Some(line) = self
            .dhcp
            .overdue(output::millis_since(self.opened), self.carrier)
        {
            output::arguments(format_args!("GUEST NETWORK dhcp {line}\n"));
        }
        let counters = self.counters;
        let link = match self.up {
            Some(true) => "up",
            Some(false) => "down",
            None => "unknown",
        };
        let host_link = match self.carrier {
            Some(true) => "up",
            Some(false) => "down",
            None => "unknown",
        };
        // Frames the host adapter gave, delivered or dropped at the guest's
        // filter or full queue (`oversized` counts both ways), compared with
        // the last report's: on the totals alone, the frames the filter
        // dropped before the guest's link came up hid every later stall.
        let now = stela_boot_core::guest_network::Totals {
            to_host: counters.to_host,
            given: counters.to_guest + counters.filtered + counters.overflowed,
        };
        let before = self.reported;
        let changed = now != before
            || self.up.is_none()
            || self.carrier.is_none();
        if changed {
            output::arguments(format_args!(
                "GUEST NETWORK frames link={link} host_link={host_link} to_host={} to_guest={} drops={} \
                 oversized={} filtered={} overflowed={} malformed={}\n",
                counters.to_host,
                counters.to_guest,
                counters.oversized + counters.filtered + counters.overflowed,
                counters.oversized,
                counters.filtered,
                counters.overflowed,
                counters.malformed
            ));
        }
        self.reported = now;
        let what = if self.carrier == Some(false) {
            "has no link"
        } else if stela_boot_core::guest_network::starved(before, now) {
            "gave the guest no frame since the last report"
        } else {
            self.silent_reports = 0;
            return;
        };
        if self.silent_reports.is_multiple_of(SILENT_REPORTS)
            && let Some(Some(state)) = self.link.diagnostic_now()
        {
            output::arguments(format_args!("GUEST NETWORK host adapter {what}: {state}\n"));
        }
        self.silent_reports = self.silent_reports.wrapping_add(1);
    }

    /// Read frames from the host adapter while the guest's receive queue
    /// had `room` and nothing read earlier still waits, without the devices'
    /// lock: the adapter's MMIO and DMA can wait milliseconds on the host.
    /// While another processor is inside the host drivers the frames wait
    /// in the adapter's ring for the next turn: a turn does not wait for
    /// the drivers' lock, which can be held for longer than a PE's exit
    /// may take.
    pub fn receive(&mut self, room: bool) {
        if !room || !self.received.is_empty() {
            return;
        }
        // No point polling RX when the host link is down.
        if self.carrier == Some(false) {
            self.receive_poll_ms = stela_boot_core::tuning::net_rx_poll_idle_ms();
            return;
        }
        // Guest link explicitly down: avoid RX MMIO churn.
        if self.up == Some(false) {
            self.receive_poll_ms = stela_boot_core::tuning::net_rx_poll_idle_ms();
            return;
        }
        // Rate-limit polling: network service can run very often; each poll
        // touches NIC MMIO. Adaptive delay avoids broken future-timestamp backoff.
        let now = output::now();
        if self.last_receive != 0 && output::millis_since(self.last_receive) < self.receive_poll_ms {
            return;
        }
        self.last_receive = now;
        // Take the host-drivers lock once per service turn and drain a burst.
        // The previous per-frame lock cycle made network service dominate
        // host time on slow MMIO NICs.
        // SAFETY: as in `carrier`.
        let Some(_root) = (unsafe { RestoreRoot::try_enter(self.link.root) }) else {
            return;
        };
        let mut got = false;
        let burst_max = receive_burst_max();
        while self.received.len() < burst_max {
            match self.link.arrived() {
                Ok(Some(frame)) => {
                    got = true;
                    self.facts.inbound(&frame);
                    self.dhcp.inbound(&frame);
                    self.received.push_back(frame);
                }
                Ok(None) => break,
                Err(error) => {
                    self.refuse(error.into());
                    break;
                }
            }
        }
        if !got {
            // Idle backoff to avoid starving guest/host when NIC is quiet.
            self.receive_poll_ms = stela_boot_core::tuning::net_rx_poll_idle_ms();
        } else if self.received.len() >= burst_max {
            // Burst filled: poll quickly for throughput (NAS/video), but yield 1ms.
            self.receive_poll_ms = stela_boot_core::tuning::net_rx_poll_active_ms();
        } else {
            // Got some frames: keep a short yield for streaming responsiveness.
            self.receive_poll_ms = stela_boot_core::tuning::net_rx_poll_partial_ms();
        }
    }

    /// Give the guest the frames read so far while its receive queue has
    /// room. The guest's queues are the only bound: the rest wait here and
    /// then in the host adapter's ring, which drops on overflow as the
    /// hardware does.
    pub fn deliver(&mut self, devices: &mut AppleDevices) {
        while !self.received.is_empty() && devices.network_room() {
            if let Some(frame) = self.received.pop_front() {
                // Without an attached adapter the frame has nowhere to go.
                let _ = devices.network_deliver_owned(frame);
            }
        }
    }

    /// The frames the guest queued, taken from its devices, for
    /// [`Self::transmit`] to send without them. None while frames a full
    /// host ring refused still wait: the guest's queue holds the rest.
    pub fn queued(&self, devices: &mut AppleDevices) -> Vec<Vec<u8>> {
        if !self.unsent.is_empty() {
            return Vec::new();
        }
        core::iter::from_fn(|| devices.network_take()).collect()
    }

    /// Send in queue order and return the last sent frame's reusable
    /// storage. A full host ring keeps that frame and the ones after it for
    /// the next turn, as Linux requeues a `NETDEV_TX_BUSY` frame, and so
    /// does another processor inside the host drivers, whose lock a turn
    /// does not wait for. A frame sent while the host link has no carrier
    /// is dropped, as a NIC without a cable drops it: the guest sees the
    /// link down ([`Self::carrier`]), and that is no refusal.
    pub fn transmit(&mut self, frames: Vec<Vec<u8>>) -> Option<Vec<u8>> {
        let now = output::millis_since(self.opened);
        for frame in &frames {
            self.facts.outbound(frame);
            self.dhcp.outbound(frame, now);
        }
        self.unsent.extend(frames);
        let mut reusable = None;
        let mut sent = false;
        while let Some(frame) = self.unsent.front() {
            match self.link.transmit_now(frame) {
                Some(Ok(())) => {
                    sent = true;
                }
                None | Some(Err(LinkError::Busy)) => break,
                Some(Err(LinkError::NoCarrier)) => {
                    // Dropped as a cable-less NIC would; count as handled.
                    sent = true;
                }
                Some(Err(error)) => self.refuse(error.into()),
            }
            reusable = self.unsent.pop_front();
        }
        if sent
            && self.unsent.is_empty()
            && self.carrier != Some(false)
            && self.up != Some(false)
        {
            // A response is likely (SMB/NAS/video request); poll RX promptly.
            self.receive_poll_ms = stela_boot_core::tuning::net_tx_nudge_ms();
            self.last_receive = 0;
        }
        reusable
    }

    fn refuse(&mut self, error: NetError) {
        if !core::mem::replace(&mut self.refused, true) {
            output::arguments(format_args!("GUEST NETWORK refused: {error}\n"));
        }
    }
}
