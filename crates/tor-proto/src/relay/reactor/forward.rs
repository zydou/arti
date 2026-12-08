//! A relay's view of the forward (away from the client, towards the exit) state of a circuit.

mod extend_handler;

use extend_handler::ExtendRequestHandler;

use crate::channel::{Channel, ChannelSender};
use crate::circuit::CircuitRxReceiver;
use crate::circuit::UniqId;
use crate::circuit::celltypes::RelayMaybeEarlyChanMsg;
use crate::circuit::metrics::CircuitMetrics;
use crate::circuit::reactor::ControlHandler;
use crate::circuit::reactor::circ_state::CircuitState;
use crate::circuit::reactor::decrypt::{DecodedRelayCell, DecryptingReactorInner};
use crate::circuit::reactor::encrypt::EncryptingReactorCmd;
use crate::crypto::cell::OutboundRelayLayer;
use crate::crypto::cell::RelayCellBody;
use crate::relay::{RelayCirc, RelayCircChanMsg};
use crate::util::err::ReactorError;
use crate::{Error, HopNum, Result};

// TODO(circpad): once padding is stabilized, the padding module will be moved out of client.
use crate::client::circuit::padding::QueuedCellPaddingInfo;

use crate::relay::channel_provider::ChannelProvider;
use crate::relay::reactor::CircuitAccount;
use tor_cell::chancell::msg::{AnyChanMsg, Destroy, PaddingNegotiate, Relay};
use tor_cell::chancell::{AnyChanCell, BoxedCellBody, ChanMsg, CircId};
use tor_cell::relaycell::msg::{Extended2, SendmeTag};
use tor_cell::relaycell::{RelayCellDecoderResult, RelayCmd, UnparsedRelayMsg};
use tor_error::internal;
use tor_linkspec::OwnedChanTarget;
use tor_rtcompat::Runtime;

use futures::channel::mpsc;
use futures::{SinkExt as _, future};
use tracing::{debug, trace};

use std::result::Result as StdResult;
use std::sync::Arc;
use std::task::Poll;

use oneshot_fused_workaround as oneshot;

/// A custom control message type for the `Forward` impl.
pub(crate) enum CtrlMsg {
    /// This relay circuit was extended by another hop.
    ExtendCircuit {
        /// The outbound channel.
        outbound: Outbound,
        /// Channel for signaling when the reactor is done handling
        /// this control message.
        done_tx: oneshot::Sender<()>,
    },
}

/// Placeholder for our custom control command type.
type CtrlCmd = ();

/// The maximum number of RELAY_EARLY cells allowed on a circuit.
///
// TODO(relay): should we come up with a consensus parameter for this? (arti#2349)
const MAX_RELAY_EARLY_CELLS_PER_CIRCUIT: usize = 8;

/// Relay-specific state for the decrypting reactor.
///
/// Handles cells moving in the "forward" direction.
pub(crate) struct Forward {
    /// An identifier for logging about this reactor's circuit.
    unique_id: UniqId,
    /// The circuit identifier on the inbound Tor channel.
    circ_id: CircId,
    /// The cryptographic state for this circuit for inbound cells.
    crypto_out: Box<dyn OutboundRelayLayer + Send>,
    /// The number of RELAY_EARLY cells we have seen so far on this circuit.
    ///
    /// If we see more than [`MAX_RELAY_EARLY_CELLS_PER_CIRCUIT`] RELAY_EARLY cells, we tear down the circuit.
    relay_early_count: usize,
    /// Typestate representing whether we have already extended this circuit,
    /// or if we have an ExtendRequestHandler that can be used to extend it
    /// to another hop.
    extend_status: ExtendStatus,
    /// The circuit metrics.
    metrics: Arc<CircuitMetrics>,
}

/// Whether we have extended this relay circuit
enum ExtendStatus {
    /// Helper for handling circuit extension requests.
    ///
    /// Used for performing the CREATE2 handshake with the next hop,
    /// and preparing the EXTENDED2 response to send back to the client.
    CanExtend(ExtendRequestHandler),
    /// We have sent forward a CREATE2 cell, but we are still waiting for a response.
    Pending,
    /// The outbound view of this circuit, if we are not the last hop.
    ///
    /// Delivers cells towards the exit.
    Extended(Outbound),
}

/// A type of event issued by the relay decrypting reactor.
pub(crate) enum CircEvent {
    /// The outcome of an EXTEND2 request.
    ExtendResult(StdResult<ExtendResult, ReactorError>),
}

/// A successful circuit extension result.
pub(crate) struct ExtendResult {
    /// The EXTENDED2 cell to send back to the client.
    extended2: Extended2,
    /// The outbound channel.
    outbound: Outbound,
    /// The reading end of the outbound Tor channel, if we are not the last hop.
    ///
    /// Yields cells moving from the exit towards the client, if we are a middle relay.
    outbound_chan_rx: CircuitRxReceiver,
}

/// The outbound view of a relay circuit.
pub(crate) struct Outbound {
    /// The circuit identifier on the outbound Tor channel.
    circ_id: CircId,
    /// The outbound Tor channel.
    channel: Arc<Channel>,
    /// The sending end of the outbound Tor channel.
    outbound_chan_tx: ChannelSender,
}

/// The outcome of `decode_relay_cell`.
enum CellDecodeResult {
    /// A decrypted cell.
    Recognized(SendmeTag, RelayCellDecoderResult),
    /// A cell we could not decrypt.
    Unrecognizd(RelayCellBody),
}

impl Forward {
    /// Create a new [`Forward`].
    #[allow(clippy::too_many_arguments)] // TODO(relay)
    pub(crate) fn new(
        inbound_chan: &Arc<Channel>,
        circ_id: CircId,
        unique_id: UniqId,
        relay_circ: Arc<RelayCirc>,
        crypto_out: Box<dyn OutboundRelayLayer + Send>,
        chan_provider: Arc<dyn ChannelProvider<BuildSpec = OwnedChanTarget> + Send + Sync>,
        event_tx: mpsc::Sender<CircEvent>,
        memquota: CircuitAccount,
        metrics: Arc<CircuitMetrics>,
    ) -> Self {
        let inbound_peer = Arc::clone(inbound_chan.peer_info());
        let extend_handler = ExtendRequestHandler::new(
            unique_id,
            circ_id,
            relay_circ,
            chan_provider,
            inbound_peer,
            event_tx,
            memquota,
        );

        Self {
            unique_id,
            circ_id,
            // Initially, we are the last hop in the circuit.
            extend_status: ExtendStatus::CanExtend(extend_handler),
            crypto_out,
            relay_early_count: 0,
            metrics,
        }
    }

    /// Decode `cell`, returning its corresponding hop number, tag and decoded body.
    fn decode_relay_cell<R: Runtime>(
        &mut self,
        circ_state: &CircuitState<R>,
        cell: RelayMaybeEarlyChanMsg,
    ) -> Result<(Option<HopNum>, CellDecodeResult)> {
        // Note: the client reactor will return the actual source hopnum
        let hopnum = None;
        let cmd = cell.cmd();
        let mut body = cell.into_relay_body().into();
        let Some(tag) = self.crypto_out.decrypt_outbound(cmd, &mut body) else {
            return Ok((hopnum, CellDecodeResult::Unrecognizd(body)));
        };

        // The message is addressed to us! Now it's time to handle it...
        let decode_res = circ_state.shared().decode(hopnum, body)?;

        Ok((hopnum, CellDecodeResult::Recognized(tag, decode_res)))
    }

    /// Handle a DROP message.
    #[allow(clippy::unnecessary_wraps)] // Returns Err if circ-padding is enabled
    fn handle_drop(&mut self) -> StdResult<(), ReactorError> {
        cfg_if::cfg_if! {
            if #[cfg(feature = "circ-padding")] {
                Err(internal!("relay circuit padding not yet supported").into())
            } else {
                Ok(())
            }
        }
    }

    /// Handle an EXTEND2 arriving on this circuit.
    fn handle_extend2<R: Runtime>(
        &mut self,
        runtime: &R,
        early: bool,
        msg: UnparsedRelayMsg,
    ) -> StdResult<(), ReactorError> {
        let previous = std::mem::replace(&mut self.extend_status, ExtendStatus::Pending);

        match previous {
            ExtendStatus::CanExtend(handler) => handler.handle_extend2(runtime, early, msg),
            ExtendStatus::Extended(_) => {
                Err(Error::CircProto("got EXTEND2 on an already extended circuit?!".into()).into())
            }
            ExtendStatus::Pending => {
                Err(Error::CircProto("got two EXTEND2 in a row?!".into()).into())
            }
        }
    }

    /// Handle the outcome of handling an EXTEND2.
    fn handle_extend_result(
        &mut self,
        res: StdResult<ExtendResult, ReactorError>,
    ) -> StdResult<Option<EncryptingReactorCmd>, ReactorError> {
        let ExtendResult {
            extended2,
            outbound,
            outbound_chan_rx,
        } = res?;

        debug_assert!(matches!(self.extend_status, ExtendStatus::Pending));
        self.extend_status = ExtendStatus::Extended(outbound);

        Ok(Some(EncryptingReactorCmd::HandleCircuitExtended {
            hop: None,
            extended2,
            outbound_chan_rx,
        }))
    }

    /// Extend this relay circuit by another hop,
    /// using the specified [`Outbound`] channel.
    fn extend_circuit(&mut self, outbound: Outbound, done_tx: oneshot::Sender<()>) {
        debug_assert!(matches!(self.extend_status, ExtendStatus::Pending));
        self.extend_status = ExtendStatus::Extended(outbound);

        debug!(
            circ_uniq_id = %self.unique_id,
            backward_circ_id = %self.circ_id,
            "Extended circuit to the next hop"
        );

        let _ = done_tx.send(());
    }

    /// Handle a RELAY or RELAY_EARLY cell.
    fn handle_relay_cell<R: Runtime>(
        &mut self,
        circ_state: &CircuitState<R>,
        cell: RelayMaybeEarlyChanMsg,
    ) -> StdResult<Option<DecodedRelayCell>, ReactorError> {
        let early = matches!(cell, RelayMaybeEarlyChanMsg::RelayEarly(_));

        if early {
            self.relay_early_count += 1;

            if self.relay_early_count > MAX_RELAY_EARLY_CELLS_PER_CIRCUIT {
                return Err(
                    Error::CircProto("Circuit received too many RELAY_EARLY cells".into()).into(),
                );
            }
        }

        let (hopnum, res) = self.decode_relay_cell(circ_state, cell)?;
        let (tag, decode_res) = match res {
            CellDecodeResult::Unrecognizd(body) => {
                self.handle_unrecognized_cell(body, None, early)?;
                return Ok(None);
            }
            CellDecodeResult::Recognized(tag, res) => (tag, res),
        };

        Ok(Some(DecodedRelayCell {
            cell: decode_res,
            early,
            hopnum,
            tag,
        }))
    }

    /// Handle a forward cell that we could not decrypt.
    fn handle_unrecognized_cell(
        &mut self,
        body: RelayCellBody,
        info: Option<QueuedCellPaddingInfo>,
        early: bool,
    ) -> StdResult<(), ReactorError> {
        let ExtendStatus::Extended(chan) = &mut self.extend_status else {
            // The client shouldn't try to send us any cells before it gets
            // an EXTENDED2 cell from us
            return Err(Error::CircProto(
                "Asked to forward cell before the circuit was extended?!".into(),
            )
            .into());
        };

        // TODO(relay): remove this log once we add some tests
        // and confirm relaying cells works as expected
        // (in practice it will be too noisy to be useful, even at trace level).
        trace!(
            circ_uniq_id = %self.unique_id,
            forward_circ_id = %chan.circ_id,
            "Forwarding unrecognized cell"
        );

        let msg = Relay::from(BoxedCellBody::from(body));
        let relay = if early {
            AnyChanMsg::RelayEarly(msg.into())
        } else {
            AnyChanMsg::Relay(msg)
        };
        let cell = AnyChanCell::new(Some(chan.circ_id), relay);

        // Note: this future is always `Ready`, because we checked the sink for readiness
        // before polling the input channel, so await won't block.
        chan.outbound_chan_tx.start_send_unpin((cell, info))?;
        self.metrics.forward_cell_written();

        Ok(())
    }

    /// Handle a TRUNCATE cell.
    fn handle_truncate(&mut self) -> StdResult<(), ReactorError> {
        // This is not strictly spec compliant,
        // but since none of our implementations use TRUNCATE,
        // we deem it a proto violation and shut down the circuit.
        //
        // TODO(spec): codify this in the spec
        Err(Error::CircProto("TRUNCATE not allowed".into()).into())
    }

    /// Handle a DESTROY cell originating from the client.
    fn handle_destroy_cell(&mut self, cell: &Destroy) -> StdResult<(), ReactorError> {
        debug!(
            circ_uniq_id = %self.unique_id,
            backward_circ_id = %self.circ_id,
            reason = %cell.reason(),
            "Received outbound DESTROY, circuit shutting down",
        );

        // We don't need to send a DESTROY cell down the channel,
        // because that's handled implicitly by our Drop implementation
        Err(ReactorError::Shutdown)
    }

    /// Handle a PADDING_NEGOTIATE cell originating from the client.
    #[allow(clippy::needless_pass_by_value)] // TODO(relay)
    fn handle_padding_negotiate(&mut self, _cell: PaddingNegotiate) -> StdResult<(), ReactorError> {
        Err(internal!("PADDING_NEGOTIATE is not implemented").into())
    }
}

impl DecryptingReactorInner for Forward {
    type BuildSpec = OwnedChanTarget;
    type CircChanMsg = RelayCircChanMsg;
    type CircEvent = CircEvent;

    async fn handle_meta_msg<R: Runtime>(
        &mut self,
        runtime: &R,
        early: bool,
        _hopnum: Option<HopNum>,
        msg: UnparsedRelayMsg,
    ) -> StdResult<(), ReactorError> {
        match msg.cmd() {
            RelayCmd::DROP => self.handle_drop(),
            RelayCmd::EXTEND2 => self.handle_extend2(runtime, early, msg),
            RelayCmd::TRUNCATE => self.handle_truncate(),
            cmd => Err(internal!("relay cmd {cmd} not supported").into()),
        }
    }

    async fn maybe_handle_cell<R: Runtime>(
        &mut self,
        circ_state: &CircuitState<R>,
        cell: RelayCircChanMsg,
    ) -> StdResult<Option<DecodedRelayCell>, ReactorError> {
        use RelayCircChanMsg::*;

        match cell {
            Relay(r) => self.handle_relay_cell(circ_state, r.into()),
            RelayEarly(r) => self.handle_relay_cell(circ_state, r.into()),
            Destroy(d) => {
                self.handle_destroy_cell(&d)?;
                Ok(None)
            }
            PaddingNegotiate(p) => {
                self.handle_padding_negotiate(p)?;
                Ok(None)
            }
        }
    }

    fn handle_event(
        &mut self,
        event: Self::CircEvent,
    ) -> StdResult<Option<EncryptingReactorCmd>, ReactorError> {
        match event {
            CircEvent::ExtendResult(res) => self.handle_extend_result(res),
        }
    }

    async fn outbound_chan_ready(&mut self) -> Result<()> {
        future::poll_fn(|cx| match &mut self.extend_status {
            ExtendStatus::Extended(chan) => {
                let _ = chan.outbound_chan_tx.poll_flush_unpin(cx);

                chan.outbound_chan_tx.poll_ready_unpin(cx)
            }
            ExtendStatus::CanExtend(_) | ExtendStatus::Pending => {
                // Pedantically, if the channel doesn't exist, it can't be ready,
                // but we have no choice here than to return Ready
                // (returning Pending would cause the reactor to lock up).
                //
                // Returning ready here means the base reactor is allowed to read
                // from its inbound channel. This is OK, because if we *do*
                // read a cell from that channel and find ourselves needing to
                // forward it to the next hop, we simply return a proto violation error,
                // shutting down the reactor.
                Poll::Ready(Ok(()))
            }
        })
        .await
    }
}

impl ControlHandler for Forward {
    type CtrlMsg = CtrlMsg;
    type CtrlCmd = CtrlCmd;

    fn handle_cmd(&mut self, cmd: Self::CtrlCmd) -> StdResult<(), ReactorError> {
        let () = cmd;
        Ok(())
    }

    fn handle_msg(&mut self, msg: Self::CtrlMsg) -> StdResult<(), ReactorError> {
        match msg {
            CtrlMsg::ExtendCircuit { outbound, done_tx } => {
                self.extend_circuit(outbound, done_tx);
                Ok(())
            }
        }
    }
}

impl Drop for Forward {
    fn drop(&mut self) {
        match &mut self.extend_status {
            ExtendStatus::Extended(outbound) => {
                // This will send a DESTROY down the outbound channel
                let _ = outbound.channel.close_circuit(outbound.circ_id);
            }
            ExtendStatus::CanExtend(_) | ExtendStatus::Pending => {
                // If we're the last hop, there's nothing to be done here
            }
        }
    }
}
