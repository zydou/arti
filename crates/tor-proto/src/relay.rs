//! This module contains a WIP relay tunnel reactor.
//!
//! The initial version will duplicate some of the logic from
//! the client tunnel reactor.
//!
//! TODO(relay): refactor the relay tunnel
//! to share the same base tunnel implementation
//! as the client tunnel (to reduce code duplication).
//!
//! See the design notes at doc/dev/notes/relay-reactor.md

pub(crate) mod channel;
pub mod channel_provider;
pub(crate) mod reactor;

pub use channel::MaybeVerifiableRelayResponderChannel;
pub use channel::create_handler::{
    CircNetParameters, CircuitIncomingStreamReceiver, CongestionControlNetParams,
    CreateRequestHandler, IncomingStreamRequestFilterFactory,
};

use derive_deftly::Deftly;
use oneshot_fused_workaround as oneshot;

use tor_cell::chancell::msg::{self as chanmsg};
use tor_cell::relaycell::StreamId;
use tor_cell::relaycell::flow_ctrl::XonKBpsEwma;
use tor_cell::relaycell::msg::Extended2;
use tor_memquota::derive_deftly_template_HasMemoryCost;

use crate::Error;
use crate::circuit::CircuitRxReceiver;
use crate::circuit::celltypes::derive_deftly_template_RestrictedChanMsgSet;
use crate::circuit::reactor::{CircReactorHandle, CtrlCmd, CtrlMsg, decrypt, encrypt};
use crate::relay::reactor::backward::{Backward, CtrlMsg as BackwardCtrlMsg};
use crate::relay::reactor::forward::{CtrlMsg as ForwardCtrlMsg, Forward, Outbound};
use crate::stream::incoming::IncomingStreamRequestFilter;
use crate::util::err::ReactorError;

#[cfg(doc)]
use crate::stream::StreamTarget;

/// A subclass of ChanMsg that can correctly arrive on a live relay
/// circuit (one where a CREATE* has been received).
#[derive(Debug, Deftly)]
#[derive_deftly(HasMemoryCost)]
#[derive_deftly(RestrictedChanMsgSet)]
#[deftly(usage = "on an open relay circuit")]
#[cfg(feature = "relay")]
pub(crate) enum RelayCircChanMsg {
    /// A relay cell telling us some kind of remote command from some
    /// party on the circuit.
    Relay(chanmsg::Relay),
    /// A relay early cell that is allowed to contain a CREATE message.
    RelayEarly(chanmsg::RelayEarly),
    /// A cell telling us to destroy the circuit.
    Destroy(chanmsg::Destroy),
    /// A cell telling us to enable/disable channel padding.
    PaddingNegotiate(chanmsg::PaddingNegotiate),
}

/// A handle for interacting with a relay circuit.
#[derive(Debug, Deftly)]
#[derive_deftly(tor_basic_utils::EnsureAlwaysSendSync)]
pub struct RelayCirc(pub(crate) CircReactorHandle<Forward, Backward>);

impl RelayCirc {
    /// Shut down this circuit, along with all streams that are using it.
    /// Happens asynchronously (i.e. the tunnel won't necessarily be done shutting down
    /// immediately after this function returns!).
    ///
    /// Note that other references to this tunnel may exist.
    /// If they do, they will stop working after you call this function.
    ///
    /// It's not necessary to call this method if you're just done with a circuit:
    /// the circuit should close on its own once nothing is using it any more.
    pub fn terminate(&self) {
        let _ = self
            .0
            .command
            .unbounded_send(CtrlCmd::Shutdown(ReactorError::Shutdown));
    }

    /// Like [`terminate`](Self::terminate), except the circuit will shut down
    /// with the specified error, which counts towards the circuit closure error metrics.
    ///
    // Note: this is an internal helper (not pub) because this shouldn't
    // be used outside of tor-proto
    pub(crate) fn terminate_with_err(&self, e: crate::Error) {
        let _ = self
            .0
            .command
            .unbounded_send(CtrlCmd::Shutdown(ReactorError::Err(e)));
    }

    /// Return true if this circuit is closed and therefore unusable.
    pub fn is_closing(&self) -> bool {
        self.0.control.is_closed()
    }

    /// Inform the circuit reactor that there has been a change in the drain rate for this stream.
    ///
    /// See [`StreamTarget::drain_rate_update`].
    pub(crate) fn drain_rate_update(
        &self,
        stream_id: StreamId,
        rate: XonKBpsEwma,
    ) -> crate::Result<()> {
        // Inform the stream reactor which will then take the decision on sending the
        // XON/XOFF. That is why we need to send it to the decrypting reactor as it will
        // re-route it to the stream reactor.
        let cmd = decrypt::CtrlCmd::StreamDrainRateUpdate {
            hop: None,
            stream_id,
            rate,
        };
        self.0
            .command
            .unbounded_send(CtrlCmd::Decrypting(cmd))
            .map_err(|_| Error::CircuitClosed)?;

        Ok(())
    }

    /// Request to send a SENDME cell for this stream.
    ///
    /// See [`StreamTarget::send_sendme`].
    pub(crate) fn send_sendme(&self, stream_id: StreamId) -> crate::Result<()> {
        let msg = encrypt::CtrlMsg::FlowCtrlUpdate {
            hop: None,
            msg: encrypt::FlowCtrlMsg::Sendme,
            stream_id,
        };
        self.0
            .control
            .unbounded_send(msg.into())
            .map_err(|_| Error::CircuitClosed)?;

        Ok(())
    }

    /// Close the pending stream that owns this StreamTarget, delivering the specified
    /// END message (if any)
    ///
    /// The stream is closed by sending a control message (`ClosePendingStream`)
    /// to the reactor.
    ///
    /// Returns a [`oneshot::Receiver`] that can be used to await the reactor's response.
    ///
    /// The StreamTarget will set the correct stream ID and pick the
    /// right hop, but will not validate that the message is well-formed
    /// or meaningful in context.
    ///
    /// Note that in many cases, the actual contents of an END message can leak unwanted
    /// information. Please consider carefully before sending anything but an
    /// [`End::new_misc()`](tor_cell::relaycell::msg::End::new_misc) message over a `ClientTunnel`.
    /// (For onion services, we send [`DONE`](tor_cell::relaycell::msg::EndReason::DONE) )
    ///
    /// In addition to sending the END message, this function also ensures
    /// the state of the stream map entry of this stream is updated
    /// accordingly.
    ///
    /// Normally, you shouldn't need to call this function, as streams are implicitly closed by the
    /// reactor when their corresponding `StreamTarget` is dropped. The only valid use of this
    /// function is for closing pending incoming streams (a stream is said to be pending if we have
    /// received the message initiating the stream but have not responded to it yet).
    ///
    /// **NOTE**: This function should be called at most once per request.
    /// Calling it twice is an error.
    //
    // TODO(relay): this duplicates the ClientTunnel API and docs. Do we care?
    pub(crate) fn close_pending(
        &self,
        stream_id: StreamId,
        message: crate::stream::CloseStreamBehavior,
    ) -> crate::Result<oneshot::Receiver<crate::Result<()>>> {
        let (tx, rx) = oneshot::channel();

        let cmd = decrypt::CtrlCmd::ClosePendingStream {
            stream_id,
            hop: None,
            message,
            done: tx,
        };

        self.0
            .command
            .unbounded_send(CtrlCmd::Decrypting(cmd))
            .map_err(|_| Error::CircuitClosed)?;

        Ok(rx)
    }

    /// Notify the reactors that this relay circuit
    /// got extended to the next hop.
    ///
    /// This function sends control messages to the
    /// underlying [`Forward`] and [`Backward`]
    /// implementations, passing them the writing and reading ends
    /// of the next-hop Tor channel. In addition, this will
    /// cause the [`Backward`] implementation to send
    /// the specified `extended2` cell to the client,
    /// finalizing the EXTEND2 handshake.
    pub(crate) async fn finalize_extend(
        &self,
        outbound: Outbound,
        extended2: Extended2,
        outbound_chan_rx: CircuitRxReceiver,
    ) -> crate::Result<()> {
        let (bwd_tx, bwd_rx) = oneshot::channel();
        let (fwd_tx, fwd_rx) = oneshot::channel();

        let fwd_msg = decrypt::CtrlMsg::Custom(ForwardCtrlMsg::InstallNextHop {
            outbound,
            done_tx: fwd_tx,
        });

        let bwd_msg = encrypt::CtrlMsg::Custom(BackwardCtrlMsg::FinalizeExtend {
            extended2,
            outbound_chan_rx,
            done_tx: bwd_tx,
        });

        // Notify both relay-specific reactors of the EXTENDED2 outcome:
        //
        //   * the BWD needs to send the EXTENDED2 response
        //     towards the client
        //   * the BWD needs the reading end of the outbound chan
        //   * the FWD needs the writing end of the outbound chan
        self.0
            .control
            .unbounded_send(CtrlMsg::Decrypting(fwd_msg))
            .map_err(|_| Error::CircuitClosed)?;
        self.0
            .control
            .unbounded_send(CtrlMsg::Encrypting(bwd_msg))
            .map_err(|_| Error::CircuitClosed)?;

        // Note: because BWD and FWD run in different tasks, there is a race here:
        // we can be in a "split brain" situation for a bit of time,
        // where FWD "knows" about the next hop
        // (because it has finished processing the CtrlMsg we sent),
        // but BWD does not (because it has not yet processed the CtrlMsg),
        // or vice versa.
        //
        // However, that is okay, and shouldn't cause us any issues:
        // if this happens, in the worst case, one of the reactors
        // will start forwarding cells in one direction,
        // before the other reactor gets a chance to.
        // And because CtrlMsgs are processed with the highest priority
        // (because of the select_biased! ordering in the reactor main loop),
        // the slower of the two reactors will only be delayed by ~1
        // reactor run_once() loop.

        bwd_rx.await.map_err(|_| Error::CircuitClosed)?;
        fwd_rx.await.map_err(|_| Error::CircuitClosed)?;

        Ok(())
    }
}

#[cfg(test)]
mod test {
    // @@ begin test lint list maintained by maint/add_warning @@
    #![allow(clippy::bool_assert_comparison)]
    #![allow(clippy::clone_on_copy)]
    #![allow(clippy::dbg_macro)]
    #![allow(clippy::mixed_attributes_style)]
    #![allow(clippy::print_stderr)]
    #![allow(clippy::print_stdout)]
    #![allow(clippy::single_char_pattern)]
    #![allow(clippy::unwrap_used)]
    #![allow(clippy::unchecked_time_subtraction)]
    #![allow(clippy::useless_vec)]
    #![allow(clippy::needless_pass_by_value)]
    #![allow(clippy::string_slice)] // See arti#2571
    //! <!-- @@ end test lint list maintained by maint/add_warning @@ -->

    #[test]
    fn relay_circ_chan_msg() {
        use tor_cell::chancell::msg::{self, AnyChanMsg};
        fn good(m: AnyChanMsg) {
            use crate::relay::RelayCircChanMsg;
            assert!(RelayCircChanMsg::try_from(m).is_ok());
        }
        fn bad(m: AnyChanMsg) {
            use crate::relay::RelayCircChanMsg;
            assert!(RelayCircChanMsg::try_from(m).is_err());
        }

        good(msg::Destroy::new(2.into()).into());
        bad(msg::CreatedFast::new(&b"The great globular mass"[..]).into());
        bad(msg::Created2::new(&b"of protoplasmic slush"[..]).into());
        good(msg::Relay::new(&b"undulated slightly,"[..]).into());
        good(msg::AnyChanMsg::RelayEarly(
            msg::Relay::new(&b"as if aware of him"[..]).into(),
        ));
        bad(msg::Versions::new([1, 2, 3]).unwrap().into());
        good(msg::PaddingNegotiate::start_default().into());
        good(msg::RelayEarly::from(msg::Relay::new(b"snail-like unipedular organism")).into());
    }
}
