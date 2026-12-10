//! A relay's view of the backward (towards the client) state of a circuit.

use crate::circuit::circhop::SendRelayCell;
use crate::circuit::metrics::CircuitMetrics;
use crate::circuit::reactor::ControlHandler;
use crate::circuit::reactor::encrypt::EncryptingReactorInner;
use crate::circuit::{CircuitRxReceiver, UniqId};
use crate::crypto::cell::{InboundRelayLayer, RelayCellBody};
use crate::relay::RelayCircChanMsg;
use crate::util::err::ReactorError;
use crate::{Error, HopNum};

use tor_cell::chancell::msg::{AnyChanMsg, Relay};
use tor_cell::chancell::{BoxedCellBody, ChanCmd, CircId};
use tor_cell::relaycell::AnyRelayMsgOuter;
use tor_cell::relaycell::msg::Extended2;
use tor_cell::relaycell::msg::SendmeTag;

use std::result::Result as StdResult;
use std::sync::Arc;

use futures::{StreamExt as _, future};
use tracing::debug;

use oneshot_fused_workaround as oneshot;

/// A custom control message type for the `Backward` impl.
pub(crate) enum CtrlMsg {
    /// This relay circuit was extended by another hop;
    /// finalize the EXTEND2 handshake, and install
    /// the reading end of the outbound Tor channel
    /// into [`Backward`].
    ///
    /// This instructs the reactor send the `extended2` message on its inbound channel,
    /// and start reading from `outbound_chan_rx` in the main loop.
    FinalizeExtend {
        /// The cell to send to the specified hop,
        extended2: Extended2,
        /// The reading end of the outbound Tor channel, if we are not the last hop.
        ///
        /// Yields cells moving from the exit towards the client, if we are a middle relay.
        outbound_chan_rx: CircuitRxReceiver,
        /// Channel for signaling when the reactor is done handling
        /// this control message.
        done_tx: oneshot::Sender<()>,
    },
}

/// Placeholder for our custom control command type.
type CtrlCmd = ();

/// Relay-specific state for the encrypting reactor.
pub(crate) struct Backward {
    /// An identifier for logging about this reactor's circuit.
    uniq_id: UniqId,
    /// The circuit identifier on the backward Tor channel.
    circ_id: CircId,
    /// The cryptographic state for this circuit for client-bound cells.
    crypto_in: Box<dyn InboundRelayLayer + Send>,
    /// The reading end of the outbound Tor channel, if we are not the last hop.
    ///
    /// Yields cells moving from the exit towards the client.
    outbound_chan_rx: Option<CircuitRxReceiver>,
    /// The circuit metrics.
    metrics: Arc<CircuitMetrics>,
}

impl Backward {
    /// Create a new [`Backward`].
    pub(crate) fn new(
        circ_id: CircId,
        uniq_id: UniqId,
        crypto_in: Box<dyn InboundRelayLayer + Send>,
        metrics: Arc<CircuitMetrics>,
    ) -> Self {
        Self {
            circ_id,
            uniq_id,
            crypto_in,
            outbound_chan_rx: None,
            metrics,
        }
    }

    /// Encrypt a client-bound cell that did not originate from us.
    ///
    /// Returns the cell to forward towards the client,
    /// or an error if the reactor should shut down.
    ///
    /// Relay-only.
    fn encrypt_clientbound_cell(
        &mut self,
        circ_uniq_id: UniqId,
        circ_id: CircId,
        cell: RelayCircChanMsg,
    ) -> StdResult<AnyChanMsg, ReactorError> {
        let disp = match cell {
            RelayCircChanMsg::Relay(c) => {
                let body = c.into_relay_body();

                let mut relay_body = body.into();
                self.crypto_in
                    .encrypt_inbound(ChanCmd::RELAY, &mut relay_body);

                AnyChanMsg::Relay(Relay::from(BoxedCellBody::from(relay_body)))
            }
            RelayCircChanMsg::RelayEarly(_) => {
                return Err(ReactorError::Err(Error::CircProto(
                    "Received inbound RELAY_EARLY cell".into(),
                )));
            }
            RelayCircChanMsg::Destroy(d) => {
                debug!(
                    circ_uniq_id = %circ_uniq_id,
                    backward_circ_id = %circ_id,
                    reason = %d.reason(),
                    "Received inbound DESTROY, circuit shutting down",
                );

                // We don't need to send a DESTROY cell down the channel,
                // because that's handled implicitly by our Drop implementation
                return Err(ReactorError::Shutdown);
            }
            RelayCircChanMsg::PaddingNegotiate(_) => {
                return Err(ReactorError::Err(Error::CircProto(
                    "R2R PADDING_NEGOTIATE not supported".into(),
                )));
            }
        };

        Ok(disp)
    }
}

impl EncryptingReactorInner for Backward {
    type CircChanMsg = RelayCircChanMsg;

    fn originate_relay_cell(
        &mut self,
        cmd: ChanCmd,
        body: &mut RelayCellBody,
        hop: Option<HopNum>,
    ) -> SendmeTag {
        // TODO(DEDUP): the hop is used on the client side
        let _ = hop;
        self.crypto_in.originate(cmd, body)
    }

    // IMPORTANT: this function must remain cancel-safe
    async fn await_inner_events(&mut self) -> StdResult<AnyChanMsg, ReactorError> {
        if let Some(outbound_chan_rx) = self.outbound_chan_rx.as_mut() {
            match outbound_chan_rx.next().await {
                Some(msg) => {
                    self.metrics.backward_cell_read();
                    let msg: RelayCircChanMsg = msg.try_into()?;
                    let cell = self.encrypt_clientbound_cell(self.uniq_id, self.circ_id, msg)?;
                    Ok(cell)
                }
                None => {
                    // The decrypting reactor has crashed, so we have to shut down.
                    Err(ReactorError::Shutdown)
                }
            }
        } else {
            future::pending().await
        }
    }
}

impl ControlHandler for Backward {
    type CtrlMsg = CtrlMsg;
    type CtrlCmd = CtrlCmd;

    fn handle_cmd(&mut self, cmd: Self::CtrlCmd) -> StdResult<(), ReactorError> {
        let () = cmd;
        Ok(())
    }

    fn handle_msg(&mut self, msg: Self::CtrlMsg) -> StdResult<Option<SendRelayCell>, ReactorError> {
        match msg {
            CtrlMsg::FinalizeExtend {
                extended2,
                outbound_chan_rx,
                done_tx,
            } => {
                self.outbound_chan_rx = Some(outbound_chan_rx);

                let _ = done_tx.send(());
                let msg = AnyRelayMsgOuter::new(None, extended2.into());
                Ok(Some(SendRelayCell {
                    hop: None,
                    early: false,
                    cell: msg,
                }))
            }
        }
    }
}
