//! Heartbeat task of the arti-relay.
//!
//! The [`HeartbeatTask`] regularly logs the status of the relay.
//!
//! Don't treat this as a stable log message format, it is meant to be purely
//! informational for human operators.

use std::sync::Arc;
use std::time::Duration;

use tor_basic_utils::ByteQty;
use tor_relay_stats::bwhist::BwHistory;
use tracing::{debug, info};

/// Heartbeat standalone background task.
pub(crate) struct HeartbeatTask {
    /// The bandwidth history from which we get bandwidth data.
    bw_history: Arc<BwHistory>,
    /// Time between two heartbeats.
    period: Duration,
}

impl HeartbeatTask {
    /// Constructor.
    pub(crate) fn new(period: Duration, bw_history: Arc<BwHistory>) -> Self {
        Self { bw_history, period }
    }

    /// Run the background task.
    fn run(&self) {
        let observed = self.bw_history.observed(Duration::ZERO);
        info!(
            "Heartbeat: Observed bandwidth is {}/s",
            ByteQty(usize::try_from(observed).unwrap_or(usize::MAX))
        );
    }

    /// Start the task.
    pub(crate) async fn start(&self) -> void::Void {
        debug!("Heartbeat task starting.");
        loop {
            // Sleep until next tick.
            tokio::time::sleep(self.period).await;
            self.run();
        }
    }
}
