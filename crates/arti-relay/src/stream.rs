//! Stream handling logic

mod directory;
pub(crate) mod dns;
mod exit;

use std::sync::Arc;

use dns::resolver::DnsResolver;

use tor_error::warn_report;
use tor_netdir::NetDirProvider;
use tor_proto::circuit::{CircHopSyncView, UniqId};
use tor_proto::relay::CircuitIncomingStreamReceiver;
use tor_proto::stream::{
    IncomingStream, IncomingStreamRequest, IncomingStreamRequestContext,
    IncomingStreamRequestDisposition, IncomingStreamRequestFilter,
};
use tor_rtcompat::{Runtime, SpawnExt as _};

use futures::channel::mpsc;
use futures::{Stream, StreamExt as _};
use tracing::debug;

// TODO(#2570): once we dust settles on the implementation,
// we need to factor this out of the client module.
use tor_proto::client::stream::DataStream;

/// Filter callback used to enforce early requirements on streams,
/// acting as an [`IncomingStreamRequestFilter`].
#[derive(Clone, Debug, Default)]
pub(crate) struct RequestFilter {
    // TODO(relay): implement
}

impl IncomingStreamRequestFilter for RequestFilter {
    fn disposition(
        &mut self,
        _ctx: &IncomingStreamRequestContext<'_>,
        _circ: &CircHopSyncView<'_>,
    ) -> tor_proto::Result<IncomingStreamRequestDisposition> {
        // TODO(relay): enforce the checks mentioned in relay-streams.md,
        // especially DoSStreamCreationRate
        Ok(IncomingStreamRequestDisposition::Accept)
    }
}

/// Handle all the incoming streams arriving on all the circuits
pub(crate) async fn handle_incoming_streams<R: Runtime>(
    runtime: R,
    begin_dir_tx: mpsc::Sender<tor_proto::Result<DataStream>>,
    mut stream_rx: CircuitIncomingStreamReceiver,
    resolver: DnsResolver,
    netdir_provider: Arc<dyn NetDirProvider>,
) -> anyhow::Result<void::Void> {
    while let Some((circ_uniq_id, stream)) = stream_rx.next().await {
        // Each circuit gets its own stream-handling task
        let rt = runtime.clone();
        let begin_dir_tx = begin_dir_tx.clone();
        let netdir_provider = Arc::clone(&netdir_provider);
        runtime.spawn(handle_circuit_incoming_streams(
            rt,
            circ_uniq_id,
            stream,
            begin_dir_tx,
            resolver.clone(),
            netdir_provider,
        ))?;
    }

    Err(anyhow::anyhow!("stream handling task exited"))
}

/// Handle all the incoming stream requests (BEGIN, BEGIN_DIR, or RESOLVE)
/// arriving on a particular circuit.
async fn handle_circuit_incoming_streams<R: Runtime>(
    runtime: R,
    circ_uniq_id: UniqId,
    mut stream: impl Stream<Item = IncomingStream> + Unpin,
    begin_dir_tx: mpsc::Sender<tor_proto::Result<DataStream>>,
    resolver: DnsResolver,
    netdir_provider: Arc<dyn NetDirProvider>,
) {
    while let Some(tor_stream) = stream.next().await {
        let begin_dir_tx = begin_dir_tx.clone();

        let resolver = resolver.clone();
        // Spawn a new task for each individual stream
        let runtime_clone = runtime.clone();
        let netdir_provider = Arc::clone(&netdir_provider);
        if let Err(e) = runtime.spawn(async move {
            let res = match tor_stream.request() {
                IncomingStreamRequest::Begin(_) => {
                    debug!(%circ_uniq_id, stream_id = %tor_stream.stream_id(), "Incoming BEGIN stream request");
                    exit::handle_begin(runtime_clone, tor_stream, resolver.clone(), netdir_provider).await
                }
                IncomingStreamRequest::BeginDir(_) => {
                    debug!(%circ_uniq_id, stream_id = %tor_stream.stream_id(), "Incoming BEGIN_DIR stream request");
                    directory::handle_begin_dir(tor_stream, begin_dir_tx).await
                }
                IncomingStreamRequest::Resolve(_) => {
                    debug!(%circ_uniq_id, stream_id = %tor_stream.stream_id(), "Incoming RESOLVE stream request");
                    dns::handle_resolve(tor_stream, resolver.clone()).await
                }
                s => Err(anyhow::anyhow!("unknown stream request kind {s:?}")),
            };

            if let Err(e) = res {
                warn_report!(e, "Could not handle incoming stream");
            }
        }) {
            warn_report!(e, "Failed to launch incoming stream handler task");
        }
    }
}
