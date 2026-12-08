//! Entry point of a Tor relay that is the [`TorRelay`] objects

use std::net::SocketAddr;
use std::num::NonZero;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Weak};
use std::time::Duration;

use anyhow::Context;
use hickory_net::runtime::TokioRuntimeProvider;
use hickory_resolver::{Resolver, ResolverBuilder};
use serde::Serialize;
use tokio::task::JoinSet;
#[cfg(unix)]
use tracing::warn;
use tracing::{debug, info};

use fs_mistrust::Mistrust;
use tor_async_utils::bw_pool::{BandwidthPool, BandwidthRefiller};
use tor_basic_utils::iter_join;
use tor_cell::relaycell::RelayCmd;
use tor_chanmgr::{ChanMgr, ChanMgrConfig, Dormancy};
use tor_config_path::CfgPathResolver;
use tor_dircommon::authority::AuthorityContacts;
use tor_dircommon::config::{DirTolerance, DownloadScheduleConfig};
use tor_dirmgr::{DirMgrConfig, DirPlugin};
use tor_dirserver::mirror::{DirMirror, DirMirrorWithBackend};
use tor_keymgr::{ArtiNativeKeystore, KeyMgr, KeyMgrBuilder, KeystoreSelector};
use tor_memquota::MemoryQuotaTracker;
use tor_netdir::params::NetParameters;
use tor_persist::state_dir::StateDirectory;
use tor_persist::{FsStateMgr, StateMgr};
use tor_proto::relay::{CircuitIncomingStreamReceiver, CreateRequestHandler};
use tor_relay_crypto::pk::{RelayIdentityKeypair, RelayIdentityRsaKeypair};
use tor_relay_stats::bwhist::BwHistory;
use tor_rtcompat::tokio::TokioRustlsRuntime;
use tor_rtcompat::{DynTimeProvider, NetStreamProvider, Runtime};

use crate::client::RelayClient;
use crate::config::{BandwidthConfig, DnsConfig, TorRelayConfig};
use crate::keys::{RelayIdentityKeypairSpecifier, RelayIdentityRsaKeypairSpecifier};
use crate::runtime;
use crate::stream::RequestFilter;
use crate::stream::dns::resolver::DnsResolverReactor;
use crate::tasks::channel::build_circ_net_params;
use crate::tasks::crypto::InitKeyMaterial;

use futures::channel::mpsc;

// TODO(relay): this is in the client module, but not client-specific
use tor_proto::client::stream::DataStream;

/// Smallest grant of a bandwidth pool which is one cell max payload.
// TODO(relay): Should this be here? I wonder if we should have a file solely holding
// these magic constant for the relay or getting it from tor-proto?
const BW_MIN_GRANT: u64 = 514;

/// The relay identity fingerprints.
#[derive(Serialize)]
pub(crate) struct IdentityFingerprints {
    /// Ed25519 identity, in unpadded base64. None if not found.
    pub(crate) ed25519: Option<String>,
    /// RSA identity, in uppercase hex. None if not found.
    pub(crate) rsa: Option<String>,
}

/// An initialized but unbootstrapped relay.
///
/// This intentionally does not have access to the runtime to prevent it from doing network io.
///
/// The idea is that we can build up the relay's components in an `InertTorRelay` without a runtime,
/// and then call `init()` on it and provide a runtime to turn it into a network-capable relay.
/// This gives us two advantages:
///
/// - We can initialize the internal data structures in the `InertTorRelay` (load the keystores,
///   configure memquota, etc), which leaves `TorRelay` to just "running" the relay (bootstrapping,
///   setting up listening sockets, etc). We don't need to combine the initialization and "running
///   the relay" all within the same object.
/// - We will likely want to share some of arti's key management subcommands in the future.
///   arti-client has an `InertTorClient` which is used so that arti subcommands can access the
///   keystore. If we do a similar thing here in arti-relay in the future, it might be nice to have
///   an `InertTorRelay` which has these internal data structures, but doesn't need a runtime or
///   have any networking capabilities.
///
/// Time will tell if this ends up being a bad design decision in practice, and we can always change
/// it later.
pub(crate) struct InertTorRelay {
    /// The configuration options for the relay.
    config: TorRelayConfig,

    /// The configuration options for the client's directory manager.
    dirmgr_config: DirMgrConfig,

    /// Path resolver for expanding variables in [`CfgPath`](tor_config_path::CfgPath)s.
    #[expect(unused)] // TODO RELAY remove
    path_resolver: CfgPathResolver,

    /// State directory path.
    ///
    /// The [`StateDirectory`] stored in `state_dir` doesn't seem to have a way of getting the state
    /// directory path, so we need to store a copy of the path here.
    #[expect(unused)] // TODO RELAY remove
    state_path: PathBuf,

    /// Relay's state directory.
    #[expect(unused)] // TODO RELAY remove
    state_dir: StateDirectory,

    /// Location on disk where we store persistent data.
    state_mgr: FsStateMgr,

    /// Key manager.
    keymgr: KeyMgr,
}

impl InertTorRelay {
    /// Create a new Tor relay with the given configuration.
    pub(crate) fn new(
        config: TorRelayConfig,
        path_resolver: CfgPathResolver,
    ) -> anyhow::Result<Self> {
        let state_path = config.storage.state_dir(&path_resolver)?;
        let cache_path = config.storage.cache_dir(&path_resolver)?;

        let state_dir = StateDirectory::new(&state_path, config.storage.permissions())
            .context("Failed to create `StateDirectory`")?;
        let state_mgr =
            FsStateMgr::from_path_and_mistrust(&state_path, config.storage.permissions())
                .context("Failed to create `FsStateMgr`")?;

        // Try to take state ownership early, so we'll know if we have it.
        // Note that this `try_lock()` may return `Ok` even if we can't acquire the lock.
        // (At this point we don't yet care if we have it.)
        let _ignore_status = state_mgr
            .try_lock()
            .context("Failed to try locking the state manager")?;

        let keymgr = Self::create_keymgr(&state_path, config.storage.permissions())
            .context("Failed to create key manager")?;

        // Disable CBT learning as the relay has no use for this. It prevents the client
        // to continously open testing circuits.
        //
        // TODO(relay): We disable this via an override of the consensus parameter. Could
        // be that the future we can do that explicitly?
        let mut override_net_params = tor_netdoc::doc::netstatus::NetParamValues::default();
        override_net_params.set("cbtdisabled".to_string(), 1);

        let dirmgr_config = DirMgrConfig {
            cache_dir: cache_path,
            cache_trust: config.storage.permissions().clone(),
            network: config.tor_network.clone(),
            schedule: Default::default(),
            tolerance: Default::default(),
            override_net_params,
            extensions: Default::default(),
        };

        Ok(Self {
            config,
            dirmgr_config,
            path_resolver,
            state_path,
            state_dir,
            state_mgr,
            keymgr,
        })
    }

    /// Connect the [`InertTorRelay`] to the Tor network.
    pub(crate) async fn init(
        self,
        runtime: TokioRustlsRuntime,
    ) -> anyhow::Result<TorRelay<runtime::RelayRuntime<TokioRustlsRuntime>>> {
        // Attempt to generate any missing keys/cert from the KeyMgr.
        let init_key_material = crate::tasks::crypto::init_keys(&runtime, &self.keymgr)
            .context("Failed to generate keys")?;

        // The global bandwidth pools and their refillers, if rate limited.
        let (bw_pools, bw_refillers) = build_bw_pools(&self.config.relay.bandwidth).unzip();
        // The bandwidth history is told about the bytes of all rate limited streams.
        let bw_history = Arc::new(BwHistory::new(DynTimeProvider::new(runtime.clone())));

        // Wrap our runtime into our rate limited one so every TCP streams become
        // globally rate limited with our bandwidth pool.
        //
        // Note that any other libraries using the `TokioRustlsRuntime` without using
        // this `RelayRuntime` will NOT have rate limited TCP connections nor
        // contribution to the observed bandwidth.
        let runtime = runtime::new_relay_runtime(&runtime, bw_pools, Arc::clone(&bw_history) as _);

        TorRelay::init(runtime, self, init_key_material, bw_refillers, bw_history).await
    }

    /// Generate the Ed25519 and RSA identity keys.
    ///
    /// Existing keys are only replaced if `overwrite` is set.
    pub(crate) fn generate_identity(&self, overwrite: bool) -> anyhow::Result<()> {
        let ed_spec = RelayIdentityKeypairSpecifier::new();
        let rsa_spec = RelayIdentityRsaKeypairSpecifier::new();

        let mut rng = tor_llcrypto::rng::CautiousRng;
        let selector = KeystoreSelector::default();
        self.keymgr
            .generate::<RelayIdentityKeypair>(&ed_spec, selector, &mut rng, overwrite)
            .context("Failed to generate the Ed25519 identity key")?;
        self.keymgr
            .generate::<RelayIdentityRsaKeypair>(&rsa_spec, selector, &mut rng, overwrite)
            .context("Failed to generate the RSA identity key")?;

        Ok(())
    }

    /// Get the fingerprint of each identity key that exists.
    pub(crate) fn identity_fingerprints(&self) -> anyhow::Result<IdentityFingerprints> {
        let ed_kp = self
            .keymgr
            .get::<RelayIdentityKeypair>(&RelayIdentityKeypairSpecifier::new())?;
        let rsa_kp = self
            .keymgr
            .get::<RelayIdentityRsaKeypair>(&RelayIdentityRsaKeypairSpecifier::new())?;

        Ok(IdentityFingerprints {
            ed25519: ed_kp.map(|kp| kp.to_ed25519_id().to_string()),
            rsa: rsa_kp.map(|kp| {
                kp.to_rsa_identity()
                    .as_bytes()
                    .iter()
                    .map(|b| format!("{b:02X}"))
                    .collect()
            }),
        })
    }

    /// Create the [key manager](KeyMgr).
    fn create_keymgr(state_path: &Path, mistrust: &Mistrust) -> anyhow::Result<KeyMgr> {
        let key_store_dir = state_path.join("keystore");

        let persistent_store = ArtiNativeKeystore::from_path_and_mistrust(&key_store_dir, mistrust)
            .context("Failed to construct the native keystore")?;

        // Should only log fs paths at debug level or lower,
        // unless they're part of a diagnostic message.
        debug!("Using relay keystore from {key_store_dir:?}");

        let keymgr = KeyMgrBuilder::default()
            .primary_store(Box::new(persistent_store))
            .build()
            .context("Failed to build the 'KeyMgr'")?;

        // TODO: support C-tor keystore

        Ok(keymgr)
    }
}

/// Represent an active Relay on the Tor network.
pub(crate) struct TorRelay<R: Runtime> {
    /// Asynchronous runtime object.
    runtime: R,

    /// Memory quota tracker.
    #[expect(unused)] // TODO RELAY remove
    memquota: Arc<MemoryQuotaTracker>,

    /// A "client" used by relays to construct circuits.
    client: RelayClient<R>,

    /// The directory authorities that were either configured or the compiled-in defaults.
    ///
    /// We keep a copy here so we can pass it to the descriptor publisher task. These are not
    /// exposed by a [`tor_dirmgr::DirProvider`] hence why we keep that copy from the config.
    authorities: AuthorityContacts,

    /// Relay information used to build our descriptor.
    ///
    /// We keep a copy here from the config so we can pass it to the descriptor publisher task.
    desc_info: crate::tasks::descriptor::RouterDescInfo,

    /// The directory mirror object, used for handling BEGIN_DIR.
    dir_mirror: DirMirrorWithBackend<DirPlugin>,

    /// Channel manager, used by circuits etc.
    chanmgr: Arc<ChanMgr<R>>,

    /// Refillers of the global bandwidth pools. None if unlimited bandwidth.
    bw_refillers: Option<BandwidthRefillers>,

    /// Interval between heartbeat log line. Value of 0 disables it.
    //
    // TODO(relay): I wonder if we should have an object containing these "config" values
    // like the `or_listeners` or `desc_info` or `authorities` as I suspect more will
    // come. Copying all config options that we need to start tasks in this struct seems
    // like a bit "bloat-ery"?
    heartbeat_interval: Duration,

    /// Handles CREATE* requests on channels.
    ///
    /// Given to the [`ChanMgr`],
    /// which gives it to each channel.
    /// We can access this handler directly to update consensus parameters or keys.
    create_request_handler: Arc<CreateRequestHandler>,

    /// The receiver for the [`Stream`](futures::Stream)s of `IncomingStream` of all circuits.
    ///
    /// Receives one [`Stream`](futures::Stream) (of tor streams) per circuit.
    /// Each of these is handled in a new task.
    circuit_stream_rx: CircuitIncomingStreamReceiver,

    /// See [`InertTorRelay::keymgr`].
    keymgr: KeyMgr,

    /// Listening OR ports.
    or_listeners: Vec<<R as NetStreamProvider<SocketAddr>>::Listener>,

    /// The hickory stub resolver, used for building the DNS resolver reactor.
    //
    // TODO(relay): this should be optional, and only set to Some
    // if we're configured to run as an exit.
    //
    // Right now, because there is no exit config,
    // arti-relay unconditionally spawns the DNS resolver task,
    // and unconditionally accepts all RESOLVE.
    resolver: Arc<Resolver<TokioRuntimeProvider>>,
}

impl<R: Runtime> TorRelay<R> {
    /// Create a new Tor relay with the given [`runtime`][tor_rtcompat].
    ///
    /// We use this to initialize components, open sockets, etc.
    /// Doing work with these components should happen in [`TorRelay::run()`].
    ///
    /// Expected to be called from [`InertTorRelay::init()`].
    async fn init(
        runtime: R,
        inert: InertTorRelay,
        init_key_material: InitKeyMaterial,
        bw_refillers: Option<BandwidthRefillers>,
        bw_history: Arc<BwHistory>,
    ) -> anyhow::Result<Self> {
        let memquota = MemoryQuotaTracker::new(&runtime, inert.config.system.memory.clone())
            .context("Failed to initialize memquota tracker")?;

        // Init the channel manager.
        let config = ChanMgrConfig::new(inert.config.channel.clone())
            .with_my_addrs(inert.config.relay.advertise.all_addr())
            .allow_any_addrs(inert.config.relay.testing.allow_channels_to_all_addrs)
            .with_auth_material(Arc::new(init_key_material.chan_auth_keys));

        let chanmgr = Arc::new(
            ChanMgr::new(
                runtime.clone(),
                config,
                Dormancy::Active,
                // TODO: It seems wrong to start with the compiled-in defaults when we might have
                // a newer network status on disk that would provide a better initial value,
                // but `TorClient` does this too so let's not worry about it.
                &NetParameters::default(),
                memquota.clone(),
            )
            .context("Failed to build chan manager")?,
        );

        let authorities = inert.dirmgr_config.authorities().clone();
        let desc_info = crate::tasks::descriptor::RouterDescInfo {
            nickname: inert.config.relay.nickname.clone(),
            contact: inert.config.relay.contact.clone(),
            advertise: inert.config.relay.advertise.clone(),
            bandwidth: inert.config.relay.bandwidth.clone(),
            bw_history,
        };

        // Init the relay's client.
        let client = RelayClient::new(
            runtime.clone(),
            Arc::clone(&chanmgr),
            &inert.config,
            &inert.config,
            inert.dirmgr_config,
            inert.state_mgr,
        )
        .context("Failed to construct the relay's client")?;

        // Circuit-related network status parameters.
        let circ_net_params = build_circ_net_params(client.dirmgr().params().as_ref().as_ref())
            .context("Failed to build circuit parameters for CREATE* request handler")?;

        // TODO(relay): add exit configuration, and update this to reject BEGIN and RESOLVE
        // if we are not configured to run as an exit
        let allow_incoming = &[RelayCmd::BEGIN, RelayCmd::BEGIN_DIR, RelayCmd::RESOLVE];

        // A handler that will process CREATE* requests on channels.
        let (create_request_handler, circuit_stream_rx) = CreateRequestHandler::new(
            Arc::downgrade(&chanmgr) as Weak<_>,
            circ_net_params,
            init_key_material.ntor_keys,
            Box::new(|| Box::new(RequestFilter::default()) as Box<_>),
            allow_incoming,
        );
        let create_request_handler = Arc::new(create_request_handler);

        // Configure the channel manager to handle CREATE* requests.
        //
        // We do this once, and can later update its network parameters and keys using the
        // `Arc` handle that we store.
        // The `ChanMgr` will hold an `Arc<CreateRequestHandler>` and
        // the `CreateRequestHandler` will hold a `Weak<ChanMgr>`.
        //
        // We could technically do something fancier by creating the `ChanMgr` and handler
        // inside an `Arc::new_cyclic()` and pass the handler as part of the `ChanMgrConfig`,
        // but the code becomes a mess.
        chanmgr
            .set_create_request_handler(Arc::clone(&create_request_handler))
            .context("Failed to set the CREATE* request handler")?;

        // We don't use any custom options on the listening socket.
        let listen_options = Default::default();

        // An iterator of `listen()` futures with some extra error handling.
        let or_listeners = inert.config.relay.listen.addrs().map(async |addr| {
            match runtime.listen(addr, &listen_options).await {
                Ok(x) => Some(Ok(x)),
                // If we don't support the address family (typically IPv6), only warn.
                #[cfg(unix)]
                Err(ref e) if e.raw_os_error() == Some(libc::EAFNOSUPPORT) => {
                    let message =
                        format!("Could not listen at {addr}: address family not supported");
                    if addr.is_ipv6() {
                        warn!("{message}");
                    } else {
                        // If we got `EAFNOSUPPORT` for a non-IPv6 address, then warn louder.
                        tor_error::warn_report!(e, "{message}");
                    }
                    None
                }
                Err(e) => {
                    Some(Err(e).with_context(|| format!("Failed to listen at address {addr}")))
                }
            }
        });

        // We await the futures sequentially rather than with something like `join_all` to make
        // errors more reproducible.
        let or_listeners = {
            let mut awaited_listeners = vec![];
            for listener in or_listeners {
                match listener.await {
                    Some(Ok(x)) => awaited_listeners.push(x),
                    Some(Err(e)) => return Err(e),
                    None => {}
                };
            }
            awaited_listeners
        };

        // Typically we would have returned with an error if we failed to listen on an address,
        // but we ignore `EAFNOSUPPORT` errors above, so it's possible that all failed with
        // `EAFNOSUPPORT` and we ended up here.
        if or_listeners.is_empty() {
            return Err(anyhow::anyhow!(
                "Could not listen at any OR port addresses: {}",
                iter_join(", ", inert.config.relay.listen.addrs()),
            ));
        }

        // TODO DIRMIRROR: Need a config for the DirMirror and should be same as our
        // TorRelay one.
        let path: PathBuf = PathBuf::from("/dev/null");
        let dir_mirror_authorities: AuthorityContacts = Default::default();
        let schedule: DownloadScheduleConfig = Default::default();
        let tolerance: DirTolerance = Default::default();

        let dir_mirror = DirMirror::new(path, dir_mirror_authorities, schedule, tolerance);

        // TODO: This is temporary until the directory mirror has support for downloading documents.
        let dir_mirror = DirMirrorWithBackend::new(dir_mirror, client.dirmgr_plugin().clone());

        let resolver = Arc::new(build_hickory_resolver(&inert.config)?);

        Ok(Self {
            runtime,
            memquota,
            client,
            authorities,
            desc_info,
            dir_mirror,
            chanmgr,
            bw_refillers,
            heartbeat_interval: inert.config.logging.heartbeat_interval,
            create_request_handler,
            keymgr: inert.keymgr,
            or_listeners,
            circuit_stream_rx,
            resolver,
        })
    }

    /// Run the actual relay.
    ///
    /// This only returns if something has gone wrong.
    /// Otherwise it runs forever.
    pub(crate) async fn run(self) -> anyhow::Result<void::Void> {
        let mut task_handles = JoinSet::new();

        // Channel housekeeping task.
        task_handles.spawn({
            let mut t = crate::tasks::ChannelHouseKeepingTask::new(&self.chanmgr);
            async move {
                t.start()
                    .await
                    .context("Failed to run channel house keeping task")
            }
        });

        // Launch the refillers of the global bandwidth pool if any.
        if let Some(bw_refillers) = self.bw_refillers {
            bw_refillers.spawn(&self.runtime, &mut task_handles);
        }

        // Heartbeat task, unless disabled.
        if !self.heartbeat_interval.is_zero() {
            task_handles.spawn({
                let t = crate::tasks::heartbeat::HeartbeatTask::new(
                    self.heartbeat_interval,
                    Arc::clone(&self.desc_info.bw_history),
                );
                async move { Ok(t.start().await) }
            });
        }

        // Update the CREATE* request handler when there are new network parameters.
        task_handles.spawn({
            let create_request_handler = Arc::clone(&self.create_request_handler);
            let dir_provider = Arc::clone(self.client.dirmgr());
            async {
                crate::tasks::channel::update_create_request_handler_netparams(
                    create_request_handler,
                    dir_provider as Arc<_>,
                )
                .await
                .context("Failed to run create request handler update task")
            }
        });

        // Listen for new Tor (OR) connections.
        task_handles.spawn({
            let runtime = self.runtime.clone();
            let chanmgr = Arc::clone(&self.chanmgr);
            async {
                // TODO: Should we give all tasks a `start` method?
                crate::tasks::listeners::or_listener(runtime, chanmgr, self.or_listeners)
                    .await
                    .context("Failed to run OR listener task")
            }
        });

        // TODO DIRMIRROR: The buffer size here was picked mostly arbitrarily
        // (on my new and not-very-busy relay, I noticed bursts of ~5000 BEGIN_DIR requests per second,
        // but I'm not sure how representative this is).
        //
        // We may be able to make this buffer even smaller, assuming the consumer (i.e. DirMirror)
        // reads from it quickly enough (presumably it will read from this in a loop,
        // dispatching each request to a new task?)
        #[allow(clippy::disallowed_methods)]
        let (begin_dir_tx, begin_dir_rx) = mpsc::channel::<tor_proto::Result<DataStream>>(4096);

        // Spawn a directory mirror server task, if we are a dir cache.
        task_handles.spawn(async {
            // TODO DIRMIRROR: it would be nicer if serve() returned
            // Result<Void, _> to statically prove that it indeed never
            // returns with a non-error.
            // Plus, if we do that, we can simplify this invocation,
            // because we won't need the anyhow! error below.
            self.dir_mirror.serve(begin_dir_rx).await?;
            Err(anyhow::anyhow!("dir mirror exited"))
        });

        // TODO(relay): enable DoT
        //
        // TODO(relay): disable hickory's internal cache
        // (this will involve patching hickory to make its moka dependency optional)
        //
        // Note: the hickory resolver spawns various background tasks

        let (reactor, resolver) = DnsResolverReactor::new(self.runtime.clone(), self.resolver)?;
        // Spawn the DNS reactor
        //
        // TODO(relay): only spawn this if we're configured to run as an exit
        task_handles.spawn(async move {
            reactor.run().await?;
            Err(anyhow::anyhow!("DNS reactor exited"))
        });

        // Listen for new Tor streams
        task_handles.spawn({
            let runtime = self.runtime.clone();
            let dir_provider = Arc::clone(self.client.dirmgr());

            // TODO: Should we give all tasks a `start` method?
            crate::stream::handle_incoming_streams(
                runtime,
                begin_dir_tx,
                self.circuit_stream_rx,
                resolver,
                dir_provider as Arc<_>,
            )
        });

        // Channel used to ask the descriptor publisher to rebuild and re-publish the descriptor.
        let (desc_command_tx, desc_command_rx) = crate::tasks::descriptor::new_command_channel();
        let (crypto_command_tx, crypto_command_rx) = crate::tasks::crypto::new_command_channel();

        // Start the crypto task.
        task_handles.spawn({
            let reactor = crate::tasks::crypto::Reactor::new(
                self.runtime.clone(),
                self.chanmgr.clone(),
                self.create_request_handler.clone(),
                self.keymgr,
                self.client.dirmgr().clone(),
                desc_command_tx,
                crypto_command_rx,
            )?;
            async {
                reactor
                    .run()
                    .await
                    .context("Failed to run key rotation task")
            }
        });

        // Build and publish the relay's own descriptor.
        task_handles.spawn({
            let netdir = Arc::clone(self.client.dirmgr()) as Arc<_>;
            let authorities = self.authorities;
            let desc_info = self.desc_info;
            async move {
                crate::tasks::RelayDescriptorPublisherTask::new(
                    &self.runtime,
                    netdir,
                    authorities,
                    desc_info,
                    crypto_command_tx,
                    desc_command_rx,
                )
                .context("Failed to create descriptor publisher task")?
                .start()
                .await
                .context("Failed to run descriptor publisher task")
            }
        });

        // Launch client tasks.
        //
        // We need to hold on to these handles until the relay stops, otherwise dropping these
        // handles would stop the background tasks.
        //
        // These are `tor_rtcompat::scheduler::TaskHandle`s, which don't notify us if they
        // stop/crash.
        //
        // TODO: Whose responsibility is it to ensure that these background tasks don't crash?
        // Should we have a way of monitoring these tasks? Or should the circuit manager re-launch
        // crashed tasks?
        let _client_task_handles = self.client.launch_background_tasks();

        // TODO: More tasks will be spawned here.

        // Now that background tasks are started, bootstrap the client.
        self.client
            .bootstrap()
            .await
            .context("Failed to bootstrap the relay's client")?;

        // We block until facism is erradicated or a task ends which means the relay will shutdown
        // and facism will have one more chance.
        let void = task_handles
            .join_next()
            .await
            .context("Relay task set is empty")?
            .context("Relay task join failed")?
            .context("Relay task stopped unexpectedly")?;

        // We can never get here since a `Void` cannot be constructed.
        void::unreachable(void);
    }
}

/// Build the global bandwidth pools and their refillers from the `bw` config.
///
/// Return `None` if no bandwidth rate limit is configured.
fn build_bw_pools(bw: &BandwidthConfig) -> Option<(runtime::BandwidthPools, BandwidthRefillers)> {
    let (Some(rate), Some(burst)) = (bw.rate, bw.burst) else {
        info!("No bandwidth rate limit configured, bandwidth is unlimited");
        return None;
    };
    info!("Bandwidth rate limit per direction: rate {rate}/s, burst {burst}");
    let rate = u64::try_from(*rate).expect("bw rate to u64");
    let burst = u64::try_from(*burst).expect("bw burst to u64");
    let burst = NonZero::new(burst).expect("bw burst is zero");

    // Global bandwidth rate limiting with one pool per direction. This is what C-tor
    // does as sharing a bw pool with both directions is usually not a great idea
    // because clogging one side then clogs the other side creating all sorts of side
    // channel possibilities or DoS vector.
    let (read_pool, read_refiller) = BandwidthPool::new(burst, BW_MIN_GRANT);
    let (write_pool, write_refiller) = BandwidthPool::new(burst, BW_MIN_GRANT);
    Some((
        runtime::BandwidthPools {
            read: read_pool,
            write: write_pool,
        },
        BandwidthRefillers {
            read: read_refiller,
            write: write_refiller,
            rate,
        },
    ))
}

/// Refillers of the global read and write bandwidth pools.
struct BandwidthRefillers {
    /// Refiller of the read pool.
    read: BandwidthRefiller,
    /// Refiller of the write pool.
    write: BandwidthRefiller,
    /// Refill rate in bytes per second for both pools.
    rate: u64,
}

impl BandwidthRefillers {
    /// Spawn the read and write refiller tasks into `task_handles`, a tokio [`JoinSet`].
    fn spawn<R: Runtime>(
        self,
        runtime: &R,
        task_handles: &mut JoinSet<anyhow::Result<void::Void>>,
    ) {
        let rate = self.rate;
        for (refiller, name) in [(self.read, "read"), (self.write, "write")] {
            let runtime = runtime.clone();
            task_handles.spawn(async move {
                refiller.run(runtime, rate).await;
                Err(anyhow::anyhow!("{name} bandwidth refiller exited"))
            });
        }
    }
}

/// Build the hickory resolver, configuring it using
/// the settings from our [`DnsConfig`].
//
// TODO(relay): The hickory resolver is not under our rate limited runtime.
fn build_hickory_resolver(
    config: &TorRelayConfig,
) -> anyhow::Result<Resolver<TokioRuntimeProvider>> {
    let mut builder = prepare_hickory_builder(config)?;

    // Set the hickory's internal cache size to 0
    // (we will be implementing our own cache separately)
    builder.options_mut().cache_size = 0;

    // Unconditionally enable case randomization,
    // equivalent to C Tor's ServerDNSRandomizeCase.
    builder.options_mut().case_randomization = true;

    Ok(builder.build()?)
}

/// Prepare the hickory resolver builder, using the settings from
/// our [`DnsConfig`].
#[cfg(all(unix, not(any(target_os = "android", target_vendor = "apple"))))]
fn prepare_hickory_builder(
    config: &TorRelayConfig,
) -> anyhow::Result<ResolverBuilder<TokioRuntimeProvider>> {
    use hickory_resolver::system_conf::parse_resolv_conf;
    let DnsConfig { resolv_conf } = &config.relay.dns;
    let builder = if let Some(resolv_conf) = resolv_conf {
        let mistrust = config.storage.permissions();
        let resolv_conf = mistrust.verifier().file_access().read(resolv_conf)?;
        let (config, opts) = parse_resolv_conf(resolv_conf)?;

        let rt_provider = TokioRuntimeProvider::default();
        let mut builder = Resolver::builder_with_config(config, rt_provider);
        // Setting the options like this is a bit funky,
        // but hickory doesn't have any other API for setting them
        *builder.options_mut() = opts;

        builder
    } else {
        Resolver::builder_tokio()?
    };

    Ok(builder)
}

/// Prepare the hickory resolver builder, using the settings from
/// our [`DnsConfig`](crate::config::DnsConfig).
///
// Note: currently this returns a default-initialized hickory resolver,
// because all of the DnsConfig options we have today are unavailable
// on these platforms.
#[cfg(not(all(unix, not(any(target_os = "android", target_vendor = "apple")))))]
fn prepare_hickory_builder(
    config: &TorRelayConfig,
) -> anyhow::Result<ResolverBuilder<TokioRuntimeProvider>> {
    // We can't use resolv_conf on this platform,
    // but we deconstruct DnsConfig here to make sure that
    // if we add new fields, this will fail to compile,
    // reminding us to handle them here
    let DnsConfig { resolv_conf: _ } = &config.relay.dns;
    Ok(Resolver::builder_tokio()?)
}
