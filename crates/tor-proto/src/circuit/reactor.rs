//! Module exposing the circuit reactor subsystem.
//!
//! This module implements the new [multi-reactor circuit subsystem].
//!
// Note: this is currently only used for the relay side,
// but we plan to eventually rewrite client circuit implementation
// to use these new reactor types as well.
//!
//! The entry point of the reactor is [`Reactor::run`], which launches the
//! reactor background tasks, and begins listening for inbound cells on the provided
//! inbound Tor channel.
//!
//! ### Architecture
//!
//! Internally, the circuit reactor consists of multiple reactors,
//! each running in a separate task:
//!
//!   * [`StreamReactor`] (one per hop): handles all messages arriving to,
//!     and coming from the streams of a given hop. The ready stream messages
//!     are sent to the [`EncryptingReactor`]
//!   * [`DecryptingReactor`]: handles incoming cells arriving on the
//!     "inbound" Tor channel (towards the guard, if we are a client, or towards
//!     the client, if we are a relay). If we are a client, it moves stream messages
//!     towards the corresponding [`StreamReactor`]. If we are a relay,
//!     in addition to sending any stream messages to the `StreamReactor`,
//!     this reactor also moves cells in the forward direction
//!     (from the client towards the exit)
//!   * [`EncryptingReactor`]: writes cells to the "inbound" Tor channel:
//!     towards the client if we are a relay, or the towards the exit
//!     if we are a client.
//!
//!
//! If we are an exit relay, the cell flow looks roughly like this:
//!
//! ```text
//!                             <stream_tx
//!                              MPSC (0)>
//!   +--------------> DEC -------------------------+
//!   |                 |                           |
//!   |                 |                           |
//!   |                 |                           |
//!   |                 |                           v
//! relay      EncryptingReactorCmd            StreamReactor
//!   ^             <MPSC (0)>                      |
//!   |                 |                           |
//!   |                 |                           |
//!   |                 |                           |
//!   |                 v                           |
//!   +--------------- ENC <------------------------+
//!     application stream data    <stream_rx
//!                                 MPSC (0)>
//!
//! For a middle relay (the `StreamReactor` is omitted for brevity,
//! but middle relays can have one too, if leaky pipe is in use):
//!
//! ```text                   unrecognized cell
//!   +--------------> DEC -------------------------+
//!   |                 |                           |
//!   |                 |                           |
//!   |                 |                           |
//!   |                 |                           v
//! client      EncryptingReactorCmd                relay
//! or relay        <MPSC (0)>                      |
//!   ^                 |                           |
//!   |                 |                           |
//!   |                 |                           |
//!   |                 |                           |
//!   |                 v                           |
//!   +--------------- ENC <------------------------+
//! ```
//!
//! On the client-side the `DecryptingReactor` reads cells from the Tor channel to the guard,
//! and the `EncryptingReactor` writes to it.
//!
//! ```text
//!   +--------------- DEC <--------------------+
//!   |                 |                       |
//!   |                 |                       |
//!   |                 |                       |
//!   v                 |                       |
//! StreamReactor  EncryptingReactorCmd         guard
//!   |               <MPSC (0)>                ^
//!   |                 |                       |
//!   |                 |                       |
//!   |                 |                       |
//!   |                 v                       |
//!   +--------------> ENC ---------------------+
//! ```
//!
//! Client with leaky pipe (`SR` = `StreamReactor`):
//!
//! ```text
//!   +------------------------------+
//!   |       +--------------------+ | (1 MPSC TX per SR)
//!   |       |                    | |
//!   |       |       +----------- DEC <------------------+
//!   |       |       |             |                     |
//!   |       |       |             |                     |
//!   |       |       |             |                     |
//!   v       v       v             |                     |
//!  SR      SR      SR           EncryptingReactorCmd    guard
//! (hop 4) (hop 3)  (hop 2)      <MPSC (0)>              ^
//!   |       |       |             |                     |
//!   |       |       |             |                     |
//!   |       |       |             |                     |
//!   |       |       |             v                     |
//!   |       |       |            ENC -------------------+
//!   |       |       |             ^
//!   |       |       |             |
//!   |       |       |             | <stream_rx
//!   |       |       |             |  MPSC (0)>
//!   +-------+-------+-------------+
//! ```
//!
// TODO(tuning): The inter-reactor MPSC channels have no buffering,
// which is likely going to be bad for performance,
// so we will need to tune the sizes of these MPSC buffers.
//!
//! The read and write ends of the inbound and outbound Tor channels are "split",
//! such that each reactor holds an `inbound_chan_rx` stream (for reading)
//! and a `inbound_chan_tx` sink (for writing):
//!
//!  * `DecryptingReactor` holds the reading end of the inbound
//!    (coming from the client, if we are a relay, or coming from the guard, if we are a client)
//!    Tor channel, and the writing end of the outbound (towards the exit, if we are a middle relay)
//!    Tor channel, if there is one
//!  * `EncryptingReactor` holds the reading end of the outbound channel, if there is one,
//!    and the writing end of the inbound channel, if there is one
//!
//! #### `DecryptingReactor`
//!
//! It handles forward cells, by delegating to the implementation-dependent
//! [`DecryptingReactorInner::maybe_handle_cell`], which decides
//! whether the cell needs to be handled in `DecryptingReactor`,
//! or in the `DecryptingReactorInner` itself.
//!
//! More concretely:
//!
//! ```text
//!
//! Legend: `D` = "decrypting reactor", `H` = "DecryptingReactorInner"
//!
//! | Message           | Received in | Handled in | Description                            |
//! |-------------------|-------------|------------|----------------------------------------|
//! | DESTROY           | D           | H          | Handled internally by                  |
//! |                   |             |            | DecryptingReactorInner                 |
//! |-------------------|-------------|------------|----------------------------------------|
//! | PADDING_NEGOTIATE | D           | H          | Handled internally by                  |
//! |                   |             |            | DecryptingReactorInner                 |
//! |-------------------|-------------|------------|----------------------------------------|
//! | *unrecognized*    | D           | H          | Unrecognized relay cell handling is    |
//! | RELAY OR          |             |            | implementation-dependent so these are  |
//! | RELAY_EARLY       |             |            | handled in the DecryptingReactorInner. |
//! |                   |             |            |                                        |
//! |                   |             |            | The relay DecryptingReactorInner will  |
//! |                   |             |            | handle these by forwarding them to the |
//! |                   |             |            | next hop, if there is one.             |
//! |                   |             |            |                                        |
//! |                   |             |            | Clients don't yet implement            |
//! |                   |             |            | DecryptingReactorInner, but when they  |
//! |                   |             |            | do, its implementation will simply     |
//! |                   |             |            | reject any messages that can't be      |
//! |                   |             |            | decrypted                              |
//! |-------------------|-------------|------------|----------------------------------------|
//! | *recognized*      | D           | see table  | Handling depends on the cmd            |
//! | RELAY OR          |             | below      |                                        |
//! | RELAY_EARLY       |             |            |                                        |
//! ```
//!
//! Recognized relay cells are handled by splitting each cell into individual messages,
//! and handling each message individually as described in the table below
//! (Note: since prop340 is not yet implemented, in practice there is only 1 message per cell):
//!
//! ```text
//!
//! Legend: `F` = "decrypting reactor", `B` = "encrypting reactor", `S` = "stream reactor"
//!
//! | RELAY cmd         | Received in | Handled in | Description                            |
//! |-------------------|-------------|------------|----------------------------------------|
//! | SENDME            | F           | B          | Sent to EncryptingReactor for handling   |
//! |                   |             |            | (EncryptingReactorCmd::HandleSendme)     |
//! |                   |             |            | because the decrypting reactor doesn't    |
//! |                   |             |            | have access to the inbound_chan_tx part|
//! |                   |             |            | of the inbound (towards the client)    |
//! |                   |             |            | Tor channel, and so cannot obtain the  |
//! |                   |             |            | congestion signals needed for SENDME   |
//! |                   |             |            | handling                               |
//! |-------------------|-------------|------------|----------------------------------------|
//! | Other             | F           | F          | Passed to impl-dependent handler       |
//! | (StreamId = 0)    |             |            |  `DecryptingReactorInner::handle_meta_msg()`   |
//! |-------------------|-------------|------------|----------------------------------------|
//! | Other             | F           | S          | All messages with a non-zero stream ID |
//! | (StreamId != 0)   |             |            | are forwarded to the stream reactor    |
//! |-------------------|-------------|------------|----------------------------------------|
//! ```
//!
//! #### `EncryptingReactor`
//!
//! It handles
//!
//!  * the packaging and delivery of all cells that need to be written to the "inbound" Tor channel
//!    (it writes them to the towards-the-client Tor channel sink) (**partially implemented**)
//!  * incoming cells coming over the "outbound" Tor channel. This channel only exists
//!    if we are a middle relay. These cells are relayed to the "inbound" Tor channel (**not implemented**).
//!  * the sending of padding cells, according to the PaddingController's instructions
//!
//! This multi-reactor architecture should, in theory, have better performance than
//! a single reactor system, because it enables us to parallelize some of the work:
//! the forward and backward directions share little state,
//! because they read from, and write to, different sinks/streams,
//! so they can be run in parallel (as separate tasks).
//! With a single reactor architecture, the reactor would need to drive
//! both the forward and the backward direction, and on each iteration
//! would need to decide which to prioritize, which might prove tricky
//! (though prioritizing one of them at random would've probably been good enough).
//!
//! The monolithic single reactor alternative would also have been significantly
//! more convoluted, and so more difficult to maintain in the long run.
//!
//
// NOTE: The DEC and ENC currently share the hop list containing the per-hop state,
// (including the congestion control object, which is behind a mutex).
//
//! [multi-reactor circuit subsystem]: https://gitlab.torproject.org/tpo/core/arti/-/blob/main/doc/dev/notes/relay-conflux.md
//! [`StreamReactor`]: stream::StreamReactor

pub(crate) mod circ_state;
pub(crate) mod decrypt;
pub(crate) mod encrypt;
pub(crate) mod macros;
pub(crate) mod stream;

use std::result::Result as StdResult;
use std::sync::Arc;

use derive_deftly::Deftly;
use futures::channel::mpsc;
use futures::{FutureExt as _, StreamExt as _, select_biased};
use oneshot_fused_workaround as oneshot;
use tracing::trace;

use tor_cell::chancell::CircId;
use tor_rtcompat::{DynTimeProvider, Runtime};

use crate::channel::Channel;
use crate::circuit::circhop::SendRelayCell;
use crate::circuit::metrics::CircuitMetrics;
use crate::circuit::reactor::circ_state::CircuitState;
use crate::circuit::reactor::decrypt::DecryptingReactorInner;
use crate::circuit::reactor::encrypt::EncryptingReactorInner;
use crate::circuit::reactor::stream::ReadyStreamMsg;
use crate::circuit::{CircuitRxReceiver, UniqId};
use crate::memquota::CircuitAccount;
use crate::util::err::ReactorError;

// TODO(circpad): once padding is stabilized, the padding module will be moved out of client.
use crate::client::circuit::padding::{PaddingController, PaddingEventStream};

use decrypt::DecryptingReactor;
use encrypt::EncryptingReactor;
use macros::derive_deftly_template_CircuitReactor;

/// The type of a oneshot channel used to inform reactor of the result of an operation.
pub(crate) type ReactorResultChannel<T> = oneshot::Sender<crate::Result<T>>;

/// A handle for interacting with a circuit reactor.
#[derive(derive_more::Debug)]
pub(crate) struct CircReactorHandle<D: DecryptingReactorInner, E: EncryptingReactorInner> {
    /// Sender for reactor control messages.
    #[debug(skip)]
    pub(crate) control: mpsc::UnboundedSender<CtrlMsg<D::CtrlMsg, E::CtrlMsg>>,
    /// Sender for reactor control commands.
    #[debug(skip)]
    pub(crate) command: mpsc::UnboundedSender<CtrlCmd<D::CtrlCmd, E::CtrlCmd>>,
    /// The time provider.
    #[allow(unused)] // TODO(relay)
    pub(crate) time_provider: DynTimeProvider,
    /// Memory quota account
    #[allow(unused)] // TODO(relay)
    pub(crate) memquota: CircuitAccount,
}

/// The receiving end for control and command messages
/// sent by a [`CircReactorHandle`].
pub(crate) struct ReactorCmdRx<D: DecryptingReactorInner, E: EncryptingReactorInner> {
    /// Receiver for reactor control messages.
    control: mpsc::UnboundedReceiver<CtrlMsg<D::CtrlMsg, E::CtrlMsg>>,
    /// Receiver for reactor control commands.
    command: mpsc::UnboundedReceiver<CtrlCmd<D::CtrlCmd, E::CtrlCmd>>,
}

impl<D: DecryptingReactorInner, E: EncryptingReactorInner> CircReactorHandle<D, E> {
    /// Create a new [`CircReactorHandle`] and its associated
    /// [`ReactorCmdRx`] channels.
    ///
    /// The [`ReactorCmdRx`] need to be plugged into a circuit [`Reactor`].
    pub(crate) fn new(
        time_provider: DynTimeProvider,
        memquota: CircuitAccount,
    ) -> (Self, ReactorCmdRx<D, E>) {
        let (control_tx, control_rx) = mpsc::unbounded();
        let (command_tx, command_rx) = mpsc::unbounded();
        let handle = CircReactorHandle {
            control: control_tx,
            command: command_tx,
            time_provider,
            memquota,
        };
        let rx = ReactorCmdRx {
            control: control_rx,
            command: command_rx,
        };

        (handle, rx)
    }
}

/// A control command.
///
/// The difference between this and [`CtrlMsg`] is that `CtrlCmd`s
/// never cause cells to be sent on the Tor channel,
/// while `CtrlMsg`s potentially do.
#[allow(unused)] // TODO(relay)
pub(crate) enum CtrlCmd<D, E> {
    /// A control command for the decrypting reactor.
    Decrypting(decrypt::CtrlCmd<D>),
    /// A control command for the encrypting reactor.
    Encrypting(encrypt::CtrlCmd<E>),
    /// Shut down the reactor.
    Shutdown(ReactorError),
}

/// A control message.
#[allow(unused)] // TODO(relay)
#[derive(derive_more::From)]
pub(crate) enum CtrlMsg<D, E> {
    /// A control message for the decrypting reactor.
    Decrypting(decrypt::CtrlMsg<D>),
    /// A control message for the encrypting reactor.
    Encrypting(encrypt::CtrlMsg<E>),
}

/// The entry point of the circuit reactor subsystem.
#[derive(Deftly)]
#[derive_deftly(CircuitReactor)]
#[deftly(reactor_name = "circuit reactor")]
#[deftly(only_run_once)]
#[deftly(run_inner_fn = "Self::run_inner")]
#[must_use = "If you don't call run() on a reactor, the circuit won't work."]
pub(crate) struct Reactor<R: Runtime, D: DecryptingReactorInner, E: EncryptingReactorInner> {
    /// The process-unique identifier of this circuit.
    ///
    /// Used for logging.
    unique_id: UniqId,
    /// The circuit identifier on the inbound Tor channel.
    circ_id: CircId,
    /// The reactor for handling
    ///
    ///   * cells moving in the forward direction (from the client towards exit), if we are a relay
    ///   * incoming cells (coming from the guard), if we are a client
    ///
    /// Optional so we can move it out of self in run().
    forward: Option<DecryptingReactor<R, D>>,
    /// The reactor for handling
    ///
    ///   * cells moving in the backward direction (from the exit towards client), if we are a relay
    ///   * outgoing cells (moving towards the guard), if we are a client
    ///
    /// Optional so we can move it out of self in run().
    backward: Option<EncryptingReactor<E>>,
    /// Receiver for control messages for this reactor, sent by reactor handle objects.
    control: mpsc::UnboundedReceiver<CtrlMsg<D::CtrlMsg, E::CtrlMsg>>,
    /// Receiver for command messages for this reactor, sent by reactor handle objects.
    ///
    /// This MPSC channel is polled in [`run`](Self::run).
    ///
    /// NOTE: this is a separate channel from `control`, because some messages
    /// have higher priority and need to be handled even if the `inbound_chan_tx` is not
    /// ready (whereas `control` messages are not read until the `inbound_chan_tx` sink
    /// is ready to accept cells).
    command: mpsc::UnboundedReceiver<CtrlCmd<D::CtrlCmd, E::CtrlCmd>>,
    /// Control channels for the [`DecryptingReactor`].
    ///
    /// Handles [`CtrlCmd::Decrypting`] and [`CtrlMsg::Decrypting`] messages.
    dec_ctrl: ReactorCtrl<decrypt::CtrlCmd<D::CtrlCmd>, decrypt::CtrlMsg<D::CtrlMsg>>,
    /// Control channels for the [`EncryptingReactor`].
    ///
    /// Handles [`CtrlCmd::Encrypting`] and [`CtrlMsg::Encrypting`] messages.
    enc_ctrl: ReactorCtrl<encrypt::CtrlCmd<E::CtrlCmd>, encrypt::CtrlMsg<E::CtrlMsg>>,
    /// Shared circuit metrics.
    metrics: Arc<CircuitMetrics>,
}

/// A handle for sending control/command messages to a DEC or ENC.
struct ReactorCtrl<C, M> {
    /// Sender for control commands.
    command_tx: mpsc::UnboundedSender<C>,
    /// Sender for control messages.
    control_tx: mpsc::UnboundedSender<M>,
}

impl<C, M> ReactorCtrl<C, M> {
    /// Create a new sender handle.
    fn new(command_tx: mpsc::UnboundedSender<C>, control_tx: mpsc::UnboundedSender<M>) -> Self {
        Self {
            command_tx,
            control_tx,
        }
    }

    /// Send a control command.
    fn send_cmd(&mut self, cmd: C) -> Result<(), ReactorError> {
        self.command_tx
            .unbounded_send(cmd)
            .map_err(|_| ReactorError::Shutdown)
    }

    /// Send a control message.
    fn send_msg(&mut self, msg: M) -> Result<(), ReactorError> {
        self.control_tx
            .unbounded_send(msg)
            .map_err(|_| ReactorError::Shutdown)
    }
}

/// Trait implemented by types that can handle control messages and commands.
pub(crate) trait ControlHandler {
    /// The type of control message expected by the decrypting reactor.
    type CtrlMsg;

    /// The type of control command expected by the decrypting reactor.
    type CtrlCmd;

    // TODO(DEDUP): do these APIs make sense?
    // What should we return here, maybe some instructions for the base reactor
    // to do something?

    /// Handle a control command.
    fn handle_cmd(&mut self, cmd: Self::CtrlCmd) -> StdResult<(), ReactorError>;

    /// Handle a control message.
    ///
    /// Returns a relay message the base reactor should send to the other endpoint.
    //
    // TODO(relay): this return type is a bit questionable.
    fn handle_msg(&mut self, msg: Self::CtrlMsg) -> StdResult<Option<SendRelayCell>, ReactorError>;
}

#[allow(unused)] // TODO(relay)
impl<
    R: Runtime,
    D: DecryptingReactorInner + ControlHandler,
    E: EncryptingReactorInner + ControlHandler,
> Reactor<R, D, E>
{
    /// Create a new circuit reactor.
    ///
    /// The reactor will send outbound messages on `channel`, receive incoming
    /// messages on `inbound_chan_rx`, and identify this circuit by the channel-local
    /// [`CircId`] provided.
    ///
    /// The internal unique identifier for this circuit will be `unique_id`.
    #[allow(clippy::too_many_arguments)] // TODO
    pub(crate) fn new(
        runtime: R,
        channel: &Arc<Channel>,
        circ_id: CircId,
        unique_id: UniqId,
        inbound_chan_rx: CircuitRxReceiver,
        forward_impl: D,
        backward_impl: E,
        circ_state: CircuitState<R>,
        padding_ctrl: PaddingController,
        padding_event_stream: PaddingEventStream,
        // The sending end of this channel should be in CircuitState
        enc_rx: mpsc::Receiver<ReadyStreamMsg>,
        ctrl_rx: ReactorCmdRx<D, E>,
        memquota: &CircuitAccount,
        metrics: Arc<CircuitMetrics>,
    ) -> Self {
        // NOTE: not registering this channel with the memquota subsystem is okay,
        // because it has no buffering (if ever decide to make the size of this buffer
        // non-zero for whatever reason, we must remember to register it with memquota
        // so that it counts towards the total memory usage for the circuit.
        #[allow(clippy::disallowed_methods)]
        let (encrypting_reactor_tx, decrypting_reactor_rx) = mpsc::channel(0);

        let (dec_control_tx, dec_control_rx) = mpsc::unbounded();
        let (dec_command_tx, dec_command_rx) = mpsc::unbounded();
        let (enc_control_tx, enc_control_rx) = mpsc::unbounded();
        let (enc_command_tx, enc_command_rx) = mpsc::unbounded();

        let dec_ctrl = ReactorCtrl::new(dec_command_tx, dec_control_tx);
        let enc_ctrl = ReactorCtrl::new(enc_command_tx, enc_control_tx);

        // Grab a handle to the shared part of the circuit state
        // (it's needed by the ENC)
        let shared = Arc::clone(circ_state.shared());
        let forward = DecryptingReactor::new(
            runtime.clone(),
            unique_id,
            circ_id,
            forward_impl,
            circ_state,
            inbound_chan_rx,
            dec_control_rx,
            dec_command_rx,
            encrypting_reactor_tx,
            padding_ctrl.clone(),
            Arc::clone(&metrics),
        );

        let backward = EncryptingReactor::new(
            runtime,
            channel,
            circ_id,
            unique_id,
            backward_impl,
            shared,
            decrypting_reactor_rx,
            enc_control_rx,
            enc_command_rx,
            padding_ctrl,
            padding_event_stream,
            enc_rx,
            Arc::clone(&metrics),
        );

        Self {
            unique_id,
            circ_id,
            forward: Some(forward),
            backward: Some(backward),
            control: ctrl_rx.control,
            command: ctrl_rx.command,
            dec_ctrl,
            enc_ctrl,
            metrics,
        }
    }

    /// Helper for [`run`](Self::run).
    pub(crate) async fn run_inner(&mut self) -> StdResult<(), ReactorError> {
        // This guard can be dropped if the task panics or if this future is cancelled,
        // in which case the close reason will be recorded as "Unknown".
        let guard = self.metrics.circuit_opened();

        let result = self.run_reactors().await;

        guard.circuit_closed(&result);

        result
    }

    /// Run the decrypting and encrypting reactors, and handle the control messages and commands.
    async fn run_reactors(&mut self) -> StdResult<(), ReactorError> {
        let (forward, backward) = (|| Some((self.forward.take()?, self.backward.take()?)))()
            .expect("relay reactor spawned twice?!");

        let mut forward = Box::pin(forward.run()).fuse();
        let mut backward = Box::pin(backward.run()).fuse();
        loop {
            // If either of these completes, this function returns,
            // dropping dec_ctrl/enc_ctrl channels, which will, in turn,
            // cause the remaining reactor, if there is one, to shut down too
            select_biased! {
                res = self.command.next() => {
                    let Some(cmd) = res else {
                        trace!(
                            circ_uniq_id = %self.unique_id,
                            backward_circ_id = %self.circ_id,
                            reason = "command channel drop",
                            "reactor shutdown",
                        );

                        return Err(ReactorError::Shutdown);
                    };

                    self.handle_command(cmd)?;
                },
                res = self.control.next() => {
                    let Some(msg) = res else {
                        trace!(
                            circ_uniq_id = %self.unique_id,
                            backward_circ_id = %self.circ_id,
                            reason = "control channel drop",
                            "reactor shutdown",
                        );

                        return Err(ReactorError::Shutdown);
                    };

                    self.handle_control(msg)?;
                },
                // No need to log the error here, because it was already logged
                // by the reactor that shut down
                res = forward => return Ok(res?),
                res = backward => return Ok(res?),
            }
        }
    }

    /// Handle a shutdown request.
    fn handle_shutdown(&self, error: ReactorError) -> StdResult<(), ReactorError> {
        trace!(
            tunnel_id = %self.unique_id,
            "reactor shutdown due to explicit request",
        );

        Err(error)
    }

    /// Handle a [`CtrlCmd`].
    fn handle_command(
        &mut self,
        cmd: CtrlCmd<D::CtrlCmd, E::CtrlCmd>,
    ) -> StdResult<(), ReactorError> {
        match cmd {
            CtrlCmd::Decrypting(c) => self.dec_ctrl.send_cmd(c),
            CtrlCmd::Encrypting(c) => self.enc_ctrl.send_cmd(c),
            CtrlCmd::Shutdown(e) => self.handle_shutdown(e),
        }
    }

    /// Handle a [`CtrlMsg`].
    fn handle_control(
        &mut self,
        cmd: CtrlMsg<D::CtrlMsg, E::CtrlMsg>,
    ) -> StdResult<(), ReactorError> {
        match cmd {
            CtrlMsg::Decrypting(c) => self.dec_ctrl.send_msg(c),
            CtrlMsg::Encrypting(c) => self.enc_ctrl.send_msg(c),
        }
    }
}

#[cfg(test)]
pub(crate) mod test {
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

    use tor_basic_utils::test_rng::testing_rng;
    use tor_cell::chancell::{BoxedCellBody, msg as chanmsg};
    use tor_cell::relaycell::{AnyRelayMsgOuter, RelayCellFormat, StreamId, msg as relaymsg};

    use chanmsg::AnyChanMsg;

    #[cfg(any(feature = "hs-service", feature = "relay"))]
    use crate::stream::IncomingStreamRequestFilter;

    pub(crate) fn rmsg_to_ccmsg(
        id: Option<StreamId>,
        msg: relaymsg::AnyRelayMsg,
        early: bool,
    ) -> AnyChanMsg {
        // TODO #1947: test other formats.
        let rfmt = RelayCellFormat::V0;
        let body: BoxedCellBody = AnyRelayMsgOuter::new(id, msg)
            .encode(rfmt, &mut testing_rng())
            .unwrap();
        let chanmsg = chanmsg::Relay::from(body);

        if early {
            let chanmsg = chanmsg::RelayEarly::from(chanmsg);
            AnyChanMsg::RelayEarly(chanmsg)
        } else {
            AnyChanMsg::Relay(chanmsg)
        }
    }

    #[cfg(any(feature = "hs-service", feature = "relay"))]
    pub(crate) struct AllowAllStreamsFilter;
    #[cfg(any(feature = "hs-service", feature = "relay"))]
    impl IncomingStreamRequestFilter for AllowAllStreamsFilter {
        fn disposition(
            &mut self,
            _ctx: &crate::stream::IncomingStreamRequestContext<'_>,
            _circ: &crate::circuit::CircHopSyncView<'_>,
        ) -> crate::Result<crate::stream::IncomingStreamRequestDisposition> {
            Ok(crate::stream::IncomingStreamRequestDisposition::Accept)
        }
    }
}
