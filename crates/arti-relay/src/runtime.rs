//! The relay runtime wrapper. It has a rate limit feature for TCP streams.
//!
//! Every TCP stream that is connected or accepted through a [`RelayRuntime`] is a
//! [`GlobalRateLimitedConn`] except for [private](is_private) peer address.

use async_trait::async_trait;
use futures::Stream;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZero;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use tor_async_utils::bw_pool::BandwidthPool;
use tor_async_utils::global_rate_limit::{GlobalRateLimitedConn, IoObserver};
use tor_rtcompat::{
    CompoundRuntime, NetStreamListener, NetStreamProvider, Runtime, RuntimeSubstExt,
};

/// Maximum number of bytes a single IO of a stream requests from a bandwidth pool.
///
/// This chunk is used for the entire [`BandwidthPool`] which means that all connections
/// use this value. The 16KB was designed to align to a maximum TLS record size. We think
/// it is fine to also use for other type of connections such as exit.
///
/// For the TLS record size, see:
/// [RFC 8446 section 5.1](https://www.rfc-editor.org/rfc/rfc8446#section-5.1) (TLS 1.3) and
/// [RFC 5246 section 6.2.1](https://www.rfc-editor.org/rfc/rfc5246#section-6.2.1) (TLS 1.2).
const BW_MAX_CHUNK: NonZero<usize> = NonZero::new(16 * 1024).expect("bw max chunk is zero");

/// The relay runtime which uses a rate limited TCP provider.
//
// TODO: In the future, we could think of an optimization to avoid using a
// `CompoundRuntime` since `R` is also a `CompoundRuntime` which creates this double
// indirection and potentially this performance hit on the clone()?
pub(crate) type RelayRuntime<R> = CompoundRuntime<R, R, R, RateLimitedTcpProvider<R>, R, R, R>;

/// Global read and write bandwidth pools shared by all streams.
pub(crate) struct BandwidthPools {
    /// Pool for bytes read from streams.
    pub(crate) read: BandwidthPool,
    /// Pool for bytes written to streams.
    pub(crate) write: BandwidthPool,
}

/// Return a [`RelayRuntime`] using the `bw_pools` and `io_observer` used by the TCP
/// provider.
///
/// Streams are not rate limited if `bw_pools` is `None` a.k.a unlimited.
///
/// Streams to a private peer address are neither rate limited nor observed.
pub(crate) fn new_relay_runtime<R>(
    runtime: &R,
    bw_pools: Option<BandwidthPools>,
    io_observer: Arc<dyn IoObserver>,
) -> RelayRuntime<R>
where
    R: Runtime,
{
    let tcp = RateLimitedTcpProvider {
        inner: runtime.clone(),
        limiter: Arc::new(StreamLimiter {
            bw_pools,
            io_observer,
        }),
    };
    runtime.with_tcp_provider(tcp)
}

/// Wraps a stream into a [`GlobalRateLimitedConn`] and with an [`IoObserver`] attached
/// to it if peer address it not private.
struct StreamLimiter {
    /// Bandwidth pools of the rate limited streams. `None` means unlimited.
    bw_pools: Option<BandwidthPools>,
    /// Observer told about the bytes read and written by the streams.
    io_observer: Arc<dyn IoObserver>,
}

impl StreamLimiter {
    /// Return `stream` wrapped according to its `peer` address.
    fn wrap<S>(&self, stream: S, peer: &SocketAddr) -> GlobalRateLimitedConn<S> {
        // Always unlimited bandwidth for private peer addresses.
        //
        // This makes it that local connections or metrics port or RPC port will never be
        // rate limited for local private connections. Furthermore, no IoObserver is
        // attached so they don't count in the bandwidth history.
        if is_private(peer.ip()) {
            return GlobalRateLimitedConn::unlimited(stream);
        }
        let conn = match &self.bw_pools {
            Some(bw_pools) => GlobalRateLimitedConn::new(
                stream,
                bw_pools.read.new_acquirer(),
                bw_pools.write.new_acquirer(),
                BW_MAX_CHUNK,
            ),
            None => GlobalRateLimitedConn::unlimited(stream),
        };
        conn.with_observer(Arc::clone(&self.io_observer))
    }
}

/// A [`NetStreamProvider`] for TCP yielding rate limited streams.
#[derive(Clone)]
pub(crate) struct RateLimitedTcpProvider<R> {
    /// The underlying provider.
    inner: R,
    /// The stream limiter helper.
    limiter: Arc<StreamLimiter>,
}

#[async_trait]
impl<R> NetStreamProvider<SocketAddr> for RateLimitedTcpProvider<R>
where
    R: NetStreamProvider<SocketAddr>,
{
    type Stream = GlobalRateLimitedConn<R::Stream>;
    type Listener = RateLimitedTcpListener<R::Listener>;
    type ConnectOptions = R::ConnectOptions;
    type ListenOptions = R::ListenOptions;

    async fn connect(
        &self,
        addr: &SocketAddr,
        options: &Self::ConnectOptions,
    ) -> std::io::Result<Self::Stream> {
        let stream = self.inner.connect(addr, options).await?;
        Ok(self.limiter.wrap(stream, addr))
    }

    async fn listen(
        &self,
        addr: &SocketAddr,
        options: &Self::ListenOptions,
    ) -> std::io::Result<Self::Listener> {
        // A `RateLimitedTcpListener` is returned which will then yield a
        // `RateLimitedTcpIncoming` which in turn will return a wrapped connection
        // (`GlobalRateLimitedConn`) on the `accept()`. See the `Stream` implementation
        // on `RateLimitedTcpIncoming` for this part.
        let inner = self.inner.listen(addr, options).await?;
        Ok(RateLimitedTcpListener {
            inner,
            limiter: Arc::clone(&self.limiter),
        })
    }
}

/// A [`NetStreamListener`] for TCP yielding rate limited streams.
pub(crate) struct RateLimitedTcpListener<L> {
    /// The underlying TCP listener.
    inner: L,
    /// The stream limiter helper.
    limiter: Arc<StreamLimiter>,
}

impl<L> NetStreamListener<SocketAddr> for RateLimitedTcpListener<L>
where
    L: NetStreamListener<SocketAddr>,
{
    type Stream = GlobalRateLimitedConn<L::Stream>;
    type Incoming = RateLimitedTcpIncoming<L::Incoming>;

    fn incoming(self) -> Self::Incoming {
        Self::Incoming {
            inner: self.inner.incoming(),
            limiter: self.limiter,
        }
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.inner.local_addr()
    }
}

/// The incoming TCP streams of a [`RateLimitedTcpListener`].
pub(crate) struct RateLimitedTcpIncoming<I> {
    /// The underlying stream of an incoming TCP connection.
    inner: I,
    /// The stream limiter helper.
    limiter: Arc<StreamLimiter>,
}

impl<I, S> Stream for RateLimitedTcpIncoming<I>
where
    I: Stream<Item = std::io::Result<(S, SocketAddr)>> + Unpin,
{
    type Item = std::io::Result<(GlobalRateLimitedConn<S>, SocketAddr)>;

    // This is the accept() which we need to wrap so we can set the rate limiter on the
    // new socket using the peer address that we see.
    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        Pin::new(&mut this.inner).poll_next(cx).map(|next| {
            next.map(|res| res.map(|(stream, peer)| (this.limiter.wrap(stream, &peer), peer)))
        })
    }

    /// Returns the bounds on the remaining length of the stream.
    ///
    /// Pass through.
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}

/// Return true iff `ip` is a private, link-local or loopback address.
//
// TODO(relay): Use `IpAddr::is_global()` once it is stable.
//
// TODO(relay): Should this be in some low level crate for the entire workspace to have
// access to this? See https://gitlab.torproject.org/tpo/core/arti/-/work_items/1159
fn is_private(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => {
            ip.is_loopback() // RFC1122 (127.0.0.0/8)
                || ip.is_private() // RFC1918
                || ip.is_link_local() // RFC3927 (169.254.0.0/16)
        }
        IpAddr::V6(ip) => {
            ip.is_loopback() // RFC4291 (::1)
                || ip.is_unique_local() // RFC4193 (fc00::/7)
                || ip.is_unicast_link_local() // RFC4291 (fe80::/10)
        }
    }
}
