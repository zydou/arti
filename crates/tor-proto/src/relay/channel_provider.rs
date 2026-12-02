//! Module exposing the [`ChannelProvider`] trait.
//!
//! Relay circuit reactors use a [`ChannelProvider`] to open outgoing channels.

use crate::Result;
use crate::channel::Channel;
use crate::circuit::UniqId;

use async_trait::async_trait;

use std::sync::Arc;

use tor_linkspec::HasRelayIds;

/// An object that can fulfill outbound channel requests
/// issued by the relay circuit reactor.
///
/// The implementor is responsible for imposing a limit on the
/// number of outbound channels that can be opened on a given circuit.
#[async_trait]
pub trait ChannelProvider {
    /// Type that explains how to build an outgoing channel.
    type BuildSpec: HasRelayIds;

    /// Get a channel corresponding to the identities of `target`, for the circuit reactor with the
    /// specified `reactor_id` which should only be used for logging purposes.
    ///
    /// Returns the requested channel.
    async fn get_or_launch(
        self: Arc<Self>,
        reactor_id: UniqId,
        target: Self::BuildSpec,
    ) -> Result<Arc<Channel>>;
}

/// A no-op channel provider to be used in testing.
///
/// Always returns an error.
#[cfg(test)]
#[derive(Copy, Clone, Debug, Default)]
pub(crate) struct NoOpChannelProvider;

#[cfg(test)]
#[async_trait]
impl ChannelProvider for NoOpChannelProvider {
    // We choose this because it's needed by the relay circuit reactor constructor.
    type BuildSpec = tor_linkspec::OwnedChanTarget;

    async fn get_or_launch(
        self: Arc<Self>,
        _reactor_id: UniqId,
        _target: Self::BuildSpec,
    ) -> Result<Arc<Channel>> {
        Err(tor_error::internal!("NoOpChannelProvider cannot launch channels").into())
    }
}
