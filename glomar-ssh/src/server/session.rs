use std::sync::Arc;

use bytes::Bytes;
use tokio::sync::oneshot;

use super::{Config, Handle};
use crate::client::forward_body;
use crate::session::{Connection, GlobalReply, OpenKind};
use crate::wire::Writer as _;
use crate::{ChannelId, ChannelMsg, ChannelOpenFailure, Disconnect, Error, Sig};

/// The server side of a connection, handed to [`Handler`](super::Handler)
/// callbacks to reply in place.
pub struct Session {
    pub(crate) conn: Connection,
    pub(crate) config: Arc<Config>,
    pub(crate) handle: Handle,
    /// The client sent OpenSSH's `no-more-sessions@openssh.com`.
    pub(crate) no_more_sessions: bool,
}

impl core::fmt::Debug for Session {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Session").finish_non_exhaustive()
    }
}

impl Session {
    /// A handle to send from outside the handler, such as from a task
    /// running the command.
    #[must_use]
    pub fn handle(&self) -> Handle {
        self.handle.clone()
    }

    /// The configuration.
    #[must_use]
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// The client's version string.
    #[must_use]
    pub fn remote_sshid(&self) -> &[u8] {
        self.conn.transport.remote_id()
    }

    /// Sends data on a channel, as its window allows.
    ///
    /// # Errors
    ///
    /// [`Error::WrongChannel`] if the channel doesn't exist or sent EOF.
    /// [`Error::Inconsistent`] if the connection's pending data would exceed 64 MiB.
    pub fn data(&mut self, channel: ChannelId, data: impl Into<Bytes>) -> Result<(), Error> {
        self.conn.data(channel, None, data.into())
    }

    /// Sends extended data, such as stderr (`extended == 1`).
    ///
    /// # Errors
    ///
    /// As [`Self::data`].
    pub fn extended_data(
        &mut self,
        channel: ChannelId,
        extended: u32,
        data: impl Into<Bytes>,
    ) -> Result<(), Error> {
        self.conn.data(channel, Some(extended), data.into())
    }

    /// Sends EOF on a channel, after its pending data.
    ///
    /// # Errors
    ///
    /// [`Error::WrongChannel`] if the channel doesn't exist.
    pub fn eof(&mut self, channel: ChannelId) -> Result<(), Error> {
        self.conn.eof(channel)
    }

    /// Closes a channel, after its pending data.
    ///
    /// # Errors
    ///
    /// [`Error::WrongChannel`] if the channel doesn't exist.
    pub fn close(&mut self, channel: ChannelId) -> Result<(), Error> {
        self.conn.close(channel)
    }

    /// Replies success to a channel request.
    ///
    /// # Errors
    ///
    /// [`Error::WrongChannel`] if the channel doesn't exist.
    pub fn channel_success(&mut self, channel: ChannelId) -> Result<(), Error> {
        self.conn.channel_success(channel)
    }

    /// Replies failure to a channel request.
    ///
    /// # Errors
    ///
    /// [`Error::WrongChannel`] if the channel doesn't exist.
    pub fn channel_failure(&mut self, channel: ChannelId) -> Result<(), Error> {
        self.conn.channel_failure(channel)
    }

    /// Refuses a channel the client asked to open, before its handle
    /// replied.
    #[allow(clippy::needless_pass_by_value, reason = "russh's signature")]
    ///
    /// # Errors
    ///
    /// [`Error::WrongChannel`] if the channel doesn't exist.
    pub fn channel_open_failure(
        &mut self,
        channel: ChannelId,
        reason: ChannelOpenFailure,
        description: &str,
        language: &str,
    ) -> Result<(), Error> {
        let remote = self
            .conn
            .channel_state(channel)
            .ok_or(Error::WrongChannel)?
            .remote_id;
        self.conn
            .send_open_failure(remote, &reason, description, language)?;
        self.conn.remove_channel(channel);
        Ok(())
    }

    /// Replies success to a global request.
    pub fn request_success(&mut self) {
        drop(self.conn.request_success(&[]));
    }

    /// Replies failure to a global request.
    pub fn request_failure(&mut self) {
        drop(self.conn.request_failure());
    }

    /// Reports the command's exit status.
    ///
    /// # Errors
    ///
    /// [`Error::WrongChannel`] if the channel doesn't exist.
    pub fn exit_status_request(
        &mut self,
        channel: ChannelId,
        exit_status: u32,
    ) -> Result<(), Error> {
        self.conn
            .send_channel_msg(channel, ChannelMsg::ExitStatus { exit_status })
    }

    /// Reports that the command was killed by a signal.
    ///
    /// # Errors
    ///
    /// [`Error::WrongChannel`] if the channel doesn't exist.
    pub fn exit_signal_request(
        &mut self,
        channel: ChannelId,
        signal: Sig,
        core_dumped: bool,
        error_message: &str,
        language_tag: &str,
    ) -> Result<(), Error> {
        self.conn.send_channel_msg(
            channel,
            ChannelMsg::ExitSignal {
                signal_name: signal,
                core_dumped,
                error_message: error_message.to_owned(),
                lang_tag: language_tag.to_owned(),
            },
        )
    }

    /// Allows or forbids client flow control.
    ///
    /// # Errors
    ///
    /// [`Error::WrongChannel`] if the channel doesn't exist.
    pub fn xon_xoff_request(
        &mut self,
        channel: ChannelId,
        client_can_do: bool,
    ) -> Result<(), Error> {
        self.conn
            .send_channel_msg(channel, ChannelMsg::XonXoff { client_can_do })
    }

    /// Sends OpenSSH's `keepalive@openssh.com` global request.
    ///
    /// # Errors
    ///
    /// If the transport failed.
    pub fn keepalive_request(&mut self) -> Result<(), Error> {
        self.conn
            .global_request("keepalive@openssh.com", &[], Some(GlobalReply::Ignore))
    }

    /// Sends a keepalive; `reply_channel` fires when the client answers.
    ///
    /// # Errors
    ///
    /// If the transport failed.
    pub fn send_ping(&mut self, reply_channel: oneshot::Sender<()>) -> Result<(), Error> {
        self.conn.global_request(
            "keepalive@openssh.com",
            &[],
            Some(GlobalReply::Ping(reply_channel)),
        )
    }

    /// Tells the client it may open `forwarded-tcpip` channels for
    /// `address:port`; `reply_channel` gets the bound port, or `None` if
    /// refused.
    ///
    /// # Errors
    ///
    /// If the transport failed.
    pub fn tcpip_forward(
        &mut self,
        address: &str,
        port: u32,
        reply_channel: Option<oneshot::Sender<Option<u32>>>,
    ) -> Result<(), Error> {
        let reply = reply_channel.map(|tx| GlobalReply::Forward(tx, port));
        self.conn
            .global_request("tcpip-forward", &forward_body(address, port), reply)
    }

    /// Withdraws a [`Self::tcpip_forward`]; `reply_channel` gets whether it
    /// succeeded.
    ///
    /// # Errors
    ///
    /// If the transport failed.
    pub fn cancel_tcpip_forward(
        &mut self,
        address: &str,
        port: u32,
        reply_channel: Option<oneshot::Sender<bool>>,
    ) -> Result<(), Error> {
        let reply = reply_channel.map(GlobalReply::Done);
        self.conn
            .global_request("cancel-tcpip-forward", &forward_body(address, port), reply)
    }

    /// Opens a session channel to the client. Its events go to the
    /// [`Handler`](super::Handler), starting with `channel_open_confirmation`.
    ///
    /// # Errors
    ///
    /// If the transport failed.
    pub fn channel_open_session(&mut self) -> Result<ChannelId, Error> {
        self.conn.open_detached(&OpenKind::Session)
    }

    /// Opens a `direct-tcpip` channel, as [`Self::channel_open_session`].
    ///
    /// # Errors
    ///
    /// If the transport failed.
    pub fn channel_open_direct_tcpip(
        &mut self,
        host_to_connect: &str,
        port_to_connect: u32,
        originator_address: &str,
        originator_port: u32,
    ) -> Result<ChannelId, Error> {
        self.conn.open_detached(&OpenKind::DirectTcpip {
            host: host_to_connect.to_owned(),
            port: port_to_connect,
            originator: originator_address.to_owned(),
            originator_port,
        })
    }

    /// Opens a channel to a Unix socket on the client's side, as
    /// [`Self::channel_open_session`].
    ///
    /// # Errors
    ///
    /// If the transport failed.
    pub fn channel_open_direct_streamlocal(
        &mut self,
        socket_path: &str,
    ) -> Result<ChannelId, Error> {
        self.conn
            .open_detached(&OpenKind::DirectStreamlocal(socket_path.to_owned()))
    }

    /// Opens a `forwarded-tcpip` channel, as [`Self::channel_open_session`].
    ///
    /// # Errors
    ///
    /// If the transport failed.
    pub fn channel_open_forwarded_tcpip(
        &mut self,
        connected_address: &str,
        connected_port: u32,
        originator_address: &str,
        originator_port: u32,
    ) -> Result<ChannelId, Error> {
        self.conn.open_detached(&OpenKind::ForwardedTcpip {
            address: connected_address.to_owned(),
            port: connected_port,
            originator: originator_address.to_owned(),
            originator_port,
        })
    }

    /// Opens a `forwarded-streamlocal@openssh.com` channel, as
    /// [`Self::channel_open_session`].
    ///
    /// # Errors
    ///
    /// If the transport failed.
    pub fn channel_open_forwarded_streamlocal(
        &mut self,
        socket_path: &str,
    ) -> Result<ChannelId, Error> {
        self.conn
            .open_detached(&OpenKind::ForwardedStreamlocal(socket_path.to_owned()))
    }

    /// Opens an X11 channel, as [`Self::channel_open_session`].
    ///
    /// # Errors
    ///
    /// If the transport failed.
    pub fn channel_open_x11(
        &mut self,
        originator_address: &str,
        originator_port: u32,
    ) -> Result<ChannelId, Error> {
        self.conn.open_detached(&OpenKind::X11 {
            originator: originator_address.to_owned(),
            originator_port,
        })
    }

    /// Opens an agent channel, as [`Self::channel_open_session`].
    ///
    /// # Errors
    ///
    /// If the transport failed.
    pub fn channel_open_agent(&mut self) -> Result<ChannelId, Error> {
        self.conn.open_detached(&OpenKind::Agent)
    }

    /// Sends `SSH_MSG_DEBUG`.
    ///
    /// # Errors
    ///
    /// If the transport failed.
    pub fn debug(
        &mut self,
        always_display: bool,
        message: &str,
        language_tag: &str,
    ) -> Result<(), Error> {
        let mut p = vec![4u8];
        p.put_bool(always_display);
        p.put_string(message);
        p.put_string(language_tag);
        self.conn.transport.send(p)
    }

    /// Disconnects.
    ///
    /// # Errors
    ///
    /// If the transport failed.
    pub fn disconnect(
        &mut self,
        reason: Disconnect,
        description: &str,
        language_tag: &str,
    ) -> Result<(), Error> {
        self.conn
            .transport
            .disconnect(reason, description, language_tag)
    }

    /// Does nothing: messages are flushed as they're made.
    ///
    /// # Errors
    ///
    /// Never.
    pub const fn flush(&mut self) -> Result<(), Error> {
        Ok(())
    }

    /// Sends what of a channel's pending data its window allows; the bytes
    /// sent.
    ///
    /// # Errors
    ///
    /// [`Error::WrongChannel`] if the channel doesn't exist.
    pub fn flush_pending(&mut self, channel: ChannelId) -> Result<usize, Error> {
        self.conn.flush_pending(channel)
    }

    /// Whether a channel has data waiting for window.
    #[must_use]
    pub fn has_pending_data(&self, channel: ChannelId) -> bool {
        self.conn.has_pending_data(channel)
    }

    /// The client's window on a channel.
    #[must_use]
    pub fn sender_window_size(&self, channel: ChannelId) -> usize {
        usize::try_from(self.window_size(&channel)).unwrap_or(0)
    }

    /// The client's window on a channel.
    #[must_use]
    pub fn window_size(&self, channel: &ChannelId) -> u32 {
        self.conn
            .channel_state(*channel)
            .map_or(0, |s| s.window.available())
    }

    /// The client's maximum packet size on a channel.
    #[must_use]
    pub fn max_packet_size(&self, channel: &ChannelId) -> u32 {
        self.conn
            .channel_state(*channel)
            .map_or(0, |s| s.remote_max_packet)
    }

    /// How much data can be sent on a channel now.
    #[must_use]
    pub fn writable_packet_size(&self, channel: &ChannelId) -> u32 {
        self.window_size(channel).min(self.max_packet_size(channel))
    }
}
