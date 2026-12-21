use bytes::Bytes;
use tokio::sync::oneshot;

use super::{forward_body, path_body};
use crate::session::{Connection, GlobalReply, OpenKind};
use crate::{ChannelId, ChannelMsg, CryptoVec, Disconnect, Error, Pty, Sig};

/// The client side of a connection, handed to [`Handler`](super::Handler)
/// callbacks to reply in place.
pub struct Session {
    pub(crate) conn: Connection,
}

impl core::fmt::Debug for Session {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Session").finish_non_exhaustive()
    }
}

impl Session {
    /// Opens a session channel. Its events go to the
    /// [`Handler`](super::Handler), starting with `channel_open_confirmation`.
    ///
    /// # Errors
    ///
    /// If the transport failed.
    pub fn channel_open_session(&mut self) -> Result<ChannelId, Error> {
        self.conn.open_detached(&OpenKind::Session)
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

    /// Opens a channel to a Unix socket, as [`Self::channel_open_session`].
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

    /// Sends data on a channel, as its window allows.
    ///
    /// # Errors
    ///
    /// [`Error::WrongChannel`] if the channel doesn't exist or sent EOF.
    /// [`Error::Inconsistent`] if the connection's pending data would exceed 64 MiB.
    pub fn data(&mut self, channel: ChannelId, data: impl Into<Bytes>) -> Result<(), Error> {
        self.conn.data(channel, None, data.into())
    }

    /// Sends extended data on a channel.
    ///
    /// # Errors
    ///
    /// As [`Self::data`].
    pub fn extended_data(
        &mut self,
        channel: ChannelId,
        ext: u32,
        data: impl Into<Bytes>,
    ) -> Result<(), Error> {
        self.conn.data(channel, Some(ext), data.into())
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

    /// Requests a pseudo-terminal.
    ///
    /// # Errors
    ///
    /// [`Error::WrongChannel`] if the channel doesn't exist.
    #[allow(clippy::too_many_arguments, reason = "as in russh")]
    pub fn request_pty(
        &mut self,
        channel: ChannelId,
        want_reply: bool,
        term: &str,
        col_width: u32,
        row_height: u32,
        pix_width: u32,
        pix_height: u32,
        terminal_modes: &[(Pty, u32)],
    ) -> Result<(), Error> {
        self.conn.send_channel_msg(
            channel,
            ChannelMsg::RequestPty {
                want_reply,
                term: term.to_owned(),
                col_width,
                row_height,
                pix_width,
                pix_height,
                terminal_modes: terminal_modes.to_vec(),
            },
        )
    }

    /// Sets an environment variable.
    ///
    /// # Errors
    ///
    /// [`Error::WrongChannel`] if the channel doesn't exist.
    pub fn set_env(
        &mut self,
        channel: ChannelId,
        want_reply: bool,
        variable_name: &str,
        variable_value: &str,
    ) -> Result<(), Error> {
        self.conn.send_channel_msg(
            channel,
            ChannelMsg::SetEnv {
                want_reply,
                variable_name: variable_name.to_owned(),
                variable_value: variable_value.to_owned(),
            },
        )
    }

    /// Requests a shell.
    ///
    /// # Errors
    ///
    /// [`Error::WrongChannel`] if the channel doesn't exist.
    pub fn request_shell(&mut self, want_reply: bool, channel: ChannelId) -> Result<(), Error> {
        self.conn
            .send_channel_msg(channel, ChannelMsg::RequestShell { want_reply })
    }

    /// Requests that `command` run.
    ///
    /// # Errors
    ///
    /// [`Error::WrongChannel`] if the channel doesn't exist.
    pub fn exec(
        &mut self,
        channel: ChannelId,
        want_reply: bool,
        command: &[u8],
    ) -> Result<(), Error> {
        self.conn.send_channel_msg(
            channel,
            ChannelMsg::Exec {
                want_reply,
                command: command.to_vec(),
            },
        )
    }

    /// Sends a signal.
    ///
    /// # Errors
    ///
    /// [`Error::WrongChannel`] if the channel doesn't exist.
    pub fn signal(&mut self, channel: ChannelId, signal: Sig) -> Result<(), Error> {
        self.conn
            .send_channel_msg(channel, ChannelMsg::Signal { signal })
    }

    /// Requests a subsystem, such as `sftp`.
    ///
    /// # Errors
    ///
    /// [`Error::WrongChannel`] if the channel doesn't exist.
    pub fn request_subsystem(
        &mut self,
        want_reply: bool,
        channel: ChannelId,
        name: &str,
    ) -> Result<(), Error> {
        self.conn.send_channel_msg(
            channel,
            ChannelMsg::RequestSubsystem {
                want_reply,
                name: name.to_owned(),
            },
        )
    }

    /// Reports a terminal resize.
    ///
    /// # Errors
    ///
    /// [`Error::WrongChannel`] if the channel doesn't exist.
    pub fn window_change(
        &mut self,
        channel: ChannelId,
        col_width: u32,
        row_height: u32,
        pix_width: u32,
        pix_height: u32,
    ) -> Result<(), Error> {
        self.conn.send_channel_msg(
            channel,
            ChannelMsg::WindowChange {
                col_width,
                row_height,
                pix_width,
                pix_height,
            },
        )
    }

    /// Requests agent forwarding.
    ///
    /// # Errors
    ///
    /// [`Error::WrongChannel`] if the channel doesn't exist.
    pub fn agent_forward(&mut self, channel: ChannelId, want_reply: bool) -> Result<(), Error> {
        self.conn
            .send_channel_msg(channel, ChannelMsg::AgentForward { want_reply })
    }

    /// Requests X11 forwarding.
    ///
    /// # Errors
    ///
    /// [`Error::WrongChannel`] if the channel doesn't exist.
    pub fn request_x11(
        &mut self,
        channel: ChannelId,
        want_reply: bool,
        single_connection: bool,
        x11_authentication_protocol: &str,
        x11_authentication_cookie: &str,
        x11_screen_number: u32,
    ) -> Result<(), Error> {
        self.conn.send_channel_msg(
            channel,
            ChannelMsg::RequestX11 {
                want_reply,
                single_connection,
                x11_authentication_protocol: x11_authentication_protocol.to_owned(),
                x11_authentication_cookie: x11_authentication_cookie.to_owned(),
                x11_screen_number,
            },
        )
    }

    /// Asks the server to forward connections to `address:port`. With
    /// `reply_channel`, it gets the bound port, or `None` if refused.
    ///
    /// # Errors
    ///
    /// If the transport failed.
    pub fn tcpip_forward(
        &mut self,
        reply_channel: Option<oneshot::Sender<Option<u32>>>,
        address: &str,
        port: u32,
    ) -> Result<(), Error> {
        let reply = reply_channel.map(|tx| GlobalReply::Forward(tx, port));
        self.conn
            .global_request("tcpip-forward", &forward_body(address, port), reply)
    }

    /// Stops a forwarding; `reply_channel` gets whether it succeeded.
    ///
    /// # Errors
    ///
    /// If the transport failed.
    pub fn cancel_tcpip_forward(
        &mut self,
        reply_channel: Option<oneshot::Sender<bool>>,
        address: &str,
        port: u32,
    ) -> Result<(), Error> {
        let reply = reply_channel.map(GlobalReply::Done);
        self.conn
            .global_request("cancel-tcpip-forward", &forward_body(address, port), reply)
    }

    /// Asks the server to forward connections to its Unix socket
    /// `socket_path`; `reply_channel` gets whether it succeeded.
    ///
    /// # Errors
    ///
    /// If the transport failed.
    pub fn streamlocal_forward(
        &mut self,
        reply_channel: Option<oneshot::Sender<bool>>,
        socket_path: &str,
    ) -> Result<(), Error> {
        let reply = reply_channel.map(GlobalReply::Done);
        let name = "streamlocal-forward@openssh.com";
        self.conn
            .global_request(name, &path_body(socket_path), reply)
    }

    /// Stops a Unix socket forwarding; `reply_channel` gets whether it
    /// succeeded.
    ///
    /// # Errors
    ///
    /// If the transport failed.
    pub fn cancel_streamlocal_forward(
        &mut self,
        reply_channel: Option<oneshot::Sender<bool>>,
        socket_path: &str,
    ) -> Result<(), Error> {
        let reply = reply_channel.map(GlobalReply::Done);
        let name = "cancel-streamlocal-forward@openssh.com";
        self.conn
            .global_request(name, &path_body(socket_path), reply)
    }

    /// Sends a global request `name` with request-specific `data`. With
    /// `reply_channel`, it wants a reply: its data on success, `None` on
    /// failure.
    ///
    /// # Errors
    ///
    /// If the transport failed.
    pub fn send_global_request(
        &mut self,
        reply_channel: Option<oneshot::Sender<Option<CryptoVec>>>,
        name: &str,
        data: &[u8],
    ) -> Result<(), Error> {
        let reply = reply_channel.map(GlobalReply::Data);
        self.conn.global_request(name, data, reply)
    }

    /// Sends OpenSSH's `keepalive@openssh.com` global request.
    ///
    /// # Errors
    ///
    /// If the transport failed.
    pub fn send_keepalive(&mut self, want_reply: bool) -> Result<(), Error> {
        let reply = want_reply.then_some(GlobalReply::Ignore);
        self.conn
            .global_request("keepalive@openssh.com", &[], reply)
    }

    /// Sends a keepalive; `reply_channel` fires when the server answers.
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

    /// Tells the server no more session channels will open (OpenSSH's
    /// `no-more-sessions@openssh.com`).
    ///
    /// # Errors
    ///
    /// If the transport failed.
    pub fn no_more_sessions(&mut self, want_reply: bool) -> Result<(), Error> {
        let reply = want_reply.then_some(GlobalReply::Ignore);
        self.conn
            .global_request("no-more-sessions@openssh.com", &[], reply)
    }

    /// Starts a key exchange now.
    ///
    /// # Errors
    ///
    /// If the transport failed.
    pub fn initiate_rekey(&mut self) -> Result<(), Error> {
        self.conn.transport.rekey()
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

    /// Whether a channel has data waiting for window.
    #[must_use]
    pub fn has_pending_data(&self, channel: ChannelId) -> bool {
        self.conn.has_pending_data(channel)
    }

    /// The server's window on a channel.
    #[must_use]
    pub fn sender_window_size(&self, channel: ChannelId) -> usize {
        self.conn
            .channel_state(channel)
            .map_or(0, |s| usize::try_from(s.window.available()).unwrap_or(0))
    }

    /// The server's version string.
    #[must_use]
    pub fn remote_sshid(&self) -> &[u8] {
        self.conn.transport.remote_id()
    }
}
