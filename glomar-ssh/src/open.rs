//! Replies to channel opens from the peer.

use tokio::sync::mpsc;

use crate::{ChannelId, ChannelOpenFailure};

/// The handler's decision on a channel the peer asked to open.
#[derive(Debug)]
pub(crate) struct OpenReply {
    pub(crate) id: ChannelId,
    pub(crate) result: Result<(), ChannelOpenFailure>,
}

/// Accepts or rejects a channel the peer asked to open. Dropping it
/// rejects with [`ChannelOpenFailure::AdministrativelyProhibited`].
#[derive(Debug)]
pub struct ChannelOpenHandle {
    sender: mpsc::UnboundedSender<OpenReply>,
    id: Option<ChannelId>,
}

impl ChannelOpenHandle {
    pub(crate) const fn new(sender: mpsc::UnboundedSender<OpenReply>, id: ChannelId) -> Self {
        Self {
            sender,
            id: Some(id),
        }
    }

    fn reply(&mut self, result: Result<(), ChannelOpenFailure>) {
        if let Some(id) = self.id.take() {
            drop(self.sender.send(OpenReply { id, result }));
        }
    }

    /// Accepts the channel.
    #[allow(clippy::unused_async, reason = "russh's signature")]
    pub async fn accept(mut self) {
        self.reply(Ok(()));
    }

    /// Rejects the channel with `reason`.
    #[allow(clippy::unused_async, reason = "russh's signature")]
    pub async fn reject(mut self, reason: ChannelOpenFailure) {
        self.reply(Err(reason));
    }
}

impl Drop for ChannelOpenHandle {
    fn drop(&mut self) {
        self.reply(Err(ChannelOpenFailure::AdministrativelyProhibited));
    }
}
