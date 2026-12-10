//! Handler for EXTEND2 cells.

use super::{ExtendResult, Outbound};

use crate::Error;
use crate::circuit::UniqId;
use crate::circuit::create::{Create2Wrap, CreateHandshakeWrap};
use crate::peer::PeerInfo;
use crate::relay::RelayCirc;
use crate::relay::channel_provider::ChannelProvider;
use crate::relay::reactor::CircuitAccount;
use crate::util::err::ReactorError;
use tor_cell::chancell::{AnyChanCell, CircId};
use tor_cell::relaycell::UnparsedRelayMsg;
use tor_cell::relaycell::msg::{Extend2, Extended2};
use tor_error::{debug_report, into_internal, warn_report};
use tor_linkspec::decode::Strictness;
use tor_linkspec::{HasRelayIds, OwnedChanTarget, OwnedChanTargetBuilder};
use tor_rtcompat::{Runtime, SleepProviderExt as _, SpawnExt as _, TimeoutError};

use futures::SinkExt as _;
use tracing::{debug, trace};

use std::result::Result as StdResult;
use std::sync::Arc;
use std::time::Duration;

/// Helper for handling EXTEND2 cells.
pub(super) struct ExtendRequestHandler {
    /// An identifier for logging about this handler.
    unique_id: UniqId,
    /// The circuit identifier on the inbound Tor channel.
    circ_id: CircId,
    /// The relay circuit we're extending.
    relay_circ: Arc<RelayCirc>,
    /// A handle to a [`ChannelProvider`], used for initiating outgoing Tor channels.
    ///
    /// Note: all circuit reactors of a relay need to be initialized
    /// with the *same* underlying Tor channel provider (`ChanMgr`),
    /// to enable the reuse of existing Tor channels where possible.
    chan_provider: Arc<dyn ChannelProvider<BuildSpec = OwnedChanTarget> + Send + Sync>,
    /// The identity of the inbound relay (the previous hop).
    inbound_peer: Arc<PeerInfo>,
    /// Memory quota account
    memquota: CircuitAccount,
}

impl ExtendRequestHandler {
    /// Create a new [`ExtendRequestHandler`].
    pub(super) fn new(
        unique_id: UniqId,
        circ_id: CircId,
        relay_circ: Arc<RelayCirc>,
        chan_provider: Arc<dyn ChannelProvider<BuildSpec = OwnedChanTarget> + Send + Sync>,
        inbound_peer: Arc<PeerInfo>,
        memquota: CircuitAccount,
    ) -> Self {
        Self {
            unique_id,
            circ_id,
            relay_circ,
            chan_provider,
            inbound_peer,
            memquota,
        }
    }

    /// Handle an EXTEND2 cell.
    ///
    /// This spawns a background task for dealing with the circuit extension.
    ///
    /// The background task obtains a `Channel` to the next hop
    /// from the [`ChannelProvider`], and then and sends a CREATE2 cell forward,
    /// using the body of the EXTEND2.
    /// The task then waits for the CREATED2 response to arrive.
    /// If successful, the newly created circuit and corresponding `Channel`
    /// is delivered to the relay-specific parts of the circuit reactor via
    /// [`RelayCirc::finalize_extend`].
    pub(super) fn handle_extend2<R: Runtime>(
        self,
        runtime: &R,
        early: bool,
        msg: UnparsedRelayMsg,
    ) -> StdResult<(), ReactorError> {
        // TODO(relay): this should be allowed if the AllowNonearlyExtend consensus
        // param is set (arti#2349)
        if !early {
            return Err(Error::CircProto("got EXTEND2 in a RELAY cell?!".into()).into());
        }

        let to_bytes_err = |e| Error::from_bytes_err(e, "EXTEND2 message");

        let extend2 = msg.decode::<Extend2>().map_err(to_bytes_err)?.into_msg();

        let chan_target = OwnedChanTargetBuilder::from_encoded_linkspecs(
            Strictness::Standard,
            extend2.linkspecs(),
        )
        .map_err(|err| Error::LinkspecDecodeErr {
            object: "EXTEND2",
            err,
        })?
        .build()
        .map_err(|_| {
            // TODO: should we include the error in the circ proto error context?
            Error::CircProto("Invalid channel target".into())
        })?;

        if chan_target.has_any_relay_id_from(&*self.inbound_peer) {
            return Err(Error::CircProto("Cannot extend circuit to previous hop".into()).into());
        }

        // Note: we don't do any further validation on the EXTEND2 here,
        // under the assumption it will be handled by the ChannelProvider.

        let chan_provider = Arc::clone(&self.chan_provider);
        let memquota = self.memquota.clone();
        let rt = runtime.clone();

        runtime
            .spawn(async move {
                let res = Self::extend_circuit(
                    rt,
                    self.unique_id,
                    self.circ_id,
                    extend2,
                    chan_provider,
                    chan_target,
                    memquota,
                )
                .await;

                let res = match res {
                    Ok(res) => res,
                    // TODO: the error handling is a bit funky here
                    // because extend_circuit() returns ReactorError
                    // which doesn't implement the std error trait
                    // (it would be better to change extend_circuit()
                    // to return an Error instead of ReactorError)
                    Err(ReactorError::Shutdown) => {
                        self.relay_circ.terminate();
                        return;
                    }
                    Err(ReactorError::Err(e)) => {
                        // We failed to extend the circuit, so we need to terminate it.
                        debug_report!(
                            &e,
                            circ_uniq_id = %self.unique_id,
                            backward_circ_id = %self.circ_id,
                            "failed to extend circuit",
                        );

                        self.relay_circ.terminate_with_err(e);
                        return;
                    }
                };

                let ExtendResult {
                    extended2,
                    outbound,
                    outbound_chan_rx,
                } = res;

                // Discard the error if the reactor shut down before we had
                // a chance to complete the extend handshake
                let _ = self
                    .relay_circ
                    .finalize_extend(outbound, extended2, outbound_chan_rx)
                    .await;
            })
            .map_err(into_internal!("failed to spawn extend task?!"))?;

        Ok(())
    }

    /// Extend this circuit on the channel received on `chan_rx`.
    ///
    /// Note: this gets spawned in a background task from
    /// [`Self::handle_extend2`] so as not to block the reactor main loop.
    async fn extend_circuit<R: Runtime>(
        runtime: R,
        unique_id: UniqId,
        inbound_circ_id: CircId,
        extend2: Extend2,
        chan_provider: Arc<dyn ChannelProvider<BuildSpec = OwnedChanTarget> + Send + Sync>,
        chan_target: OwnedChanTarget,
        memquota: CircuitAccount,
    ) -> StdResult<ExtendResult, ReactorError> {
        let chan_res = chan_provider.get_or_launch(unique_id, chan_target).await;
        let channel = match chan_res {
            Ok(c) => c,
            Err(e) => {
                warn_report!(e, "Failed to launch outgoing channel");
                // Note: retries are handled within
                // get_or_launch(), so if we receive an
                // error at this point, we need to bail
                return Err(ReactorError::Shutdown);
            }
        };

        debug!(
            circ_uniq_id = %unique_id,
            backward_circ_id = %inbound_circ_id,
            "Launched channel to the next hop"
        );

        // Now that we finally have a forward Tor channel,
        // it's time to forward the onion skin and extend the circuit...
        //
        // Note: the only reason we need to await here is because internally
        // new_outbound_circ() sends a control message to the channel reactor handles,
        // which is handled asynchronously. In practice, we're not actually waiting on
        // the network here, so in theory we shouldn't need a timeout for this operation.
        let (circ_id, outbound_chan_rx, createdreceiver) =
            channel.new_outbound_circ(memquota).await?;

        // We have allocated a circuit in the channel's circmap,
        // now it's time to send the CREATE2 and wait for the response.
        let create2_wrap = Create2Wrap {
            handshake_type: extend2.handshake_type(),
        };
        let create2 = create2_wrap.to_chanmsg(extend2.handshake().into());

        // Time to write the CREATE2 to the outbound channel...
        let mut outbound_chan_tx = channel.sender();
        let cell = AnyChanCell::new(Some(circ_id), create2);

        trace!(
            circ_uniq_id = %unique_id,
            forward_circ_id = %circ_id,
            "Sending CREATE2 to the next hop"
        );

        outbound_chan_tx.send((cell, None)).await?;

        /// The amount of time to wait for the CREATED2 to arrive.
        const CREATED2_TIMEOUT: Duration = Duration::from_secs(30);

        let response = runtime.timeout(CREATED2_TIMEOUT, createdreceiver).await;

        let response = match response {
            Ok(res) => {
                res.map_err(|_| {
                    // The sending end of this MPSC channel was closed
                    // (i.e. the channel reactor has shut down).
                    //
                    // This can happen under "normal" circumstances,
                    // if the outbound channel reactor shuts down abruptly
                    // (for example, if the peer closes the connection).
                    ReactorError::Shutdown
                })?
            }
            Err(TimeoutError) => {
                debug!(
                    circ_uniq_id = %unique_id,
                    forward_circ_id = %circ_id,
                    "Timed out while waiting for CREATED2"
                );

                // Remove the pending circuit from the Channel's CircMap:
                let _ = channel.close_circuit(circ_id);
                return Err(ReactorError::Shutdown);
            }
        };

        trace!(
            circ_uniq_id = %unique_id,
            forward_circ_id = %circ_id,
            "Got CREATED2 response from next hop"
        );

        let outbound = Outbound {
            circ_id,
            channel: Arc::clone(&channel),
            outbound_chan_tx,
        };

        // If we reach this point, it means we have extended
        // the circuit by one hop, so we need to take the contents
        // of the CREATE/CREATED2 cell, and package an EXTEND/EXTENDED2
        // to send back to the client.
        let created2_body = create2_wrap.decode_chanmsg(response)?;
        let extended2 = Extended2::new(created2_body);

        Ok(ExtendResult {
            extended2,
            outbound,
            outbound_chan_rx,
        })
    }
}
