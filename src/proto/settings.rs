use crate::codec::UserError;
use crate::error::Reason;
use crate::proto::*;
use crate::tracing;
use smallvec::SmallVec;
use std::collections::VecDeque;
use std::io;
use std::task::{Context, Poll};

/// SETTINGS ACKs that may wait for write capacity while reading goes on.
/// Reading stops at this many, so a SETTINGS flood cannot grow the queue.
const MAX_PENDING_ACKS: usize = 16;

#[derive(Debug)]
pub(crate) struct Settings {
    /// Our SETTINGS to send to the remote when the socket is ready, in order. Those sent
    /// await their acknowledgements in the codec, which applies them in the order sent;
    /// several may await one at once (RFC 9113 §6.5.3).
    to_send: VecDeque<frame::Settings>,
    /// Received SETTINGS frames whose ACK is not written yet. They are applied
    /// on receipt, except for the codec, which picks them up with the ACK.
    remote: SmallVec<[frame::Settings; 1]>,
    /// Whether the connection has received the initial SETTINGS frame from the
    /// remote peer.
    has_received_remote_initial_settings: bool,
    /// Latest applied `SETTINGS_ENABLE_CONNECT_PROTOCOL` from the remote peer.
    remote_extended_connect: bool,
}

impl Settings {
    pub(crate) fn new() -> Self {
        Settings {
            // The initial local SETTINGS are already buffered in the codec, which awaits
            // their acknowledgement, and are written by the connection's initial send path.
            to_send: VecDeque::new(),
            remote: SmallVec::new(),
            has_received_remote_initial_settings: false,
            remote_extended_connect: false,
        }
    }

    /// Handles a received SETTINGS frame, a relayed one leaving its ACK to the relayed peer
    /// (see `Control::relay_received`) and applying as that ACK goes out; whether it
    /// acknowledged one the connection didn't send of its own accord (see
    /// `frame::Settings::set_own`).
    pub(crate) fn recv_settings<T, B, C, P>(
        &mut self,
        frame: frame::Settings,
        relayed: bool,
        codec: &mut Codec<T, B>,
        streams: &mut Streams<C, P>,
    ) -> Result<bool, Error>
    where
        T: AsyncWrite + Unpin,
        B: Buf,
        C: Buf,
        P: Peer,
    {
        if frame.is_ack() {
            match codec.take_unacked_settings() {
                Some(local) => {
                    tracing::debug!("received settings ACK; applying {:?}", local);

                    if let Some(max) = local.max_frame_size() {
                        codec.set_max_recv_frame_size(max as usize);
                    }

                    if let Some(max) = local.max_header_list_size().filter(|_| !local.is_wire()) {
                        codec.set_max_recv_header_list_size(max as usize);
                    }

                    if let Some(val) = local.header_table_size() {
                        codec.set_recv_header_table_size(val as usize);
                    }

                    streams.apply_local_settings(&local)?;
                    Ok(!local.is_own())
                }
                None => {
                    // We haven't sent any SETTINGS frames to be ACKed, so
                    // this is very bizarre! Remote is either buggy or malicious.
                    proto_err!(conn: "received unexpected settings ack");
                    Err(Error::library_go_away(Reason::PROTOCOL_ERROR))
                }
            }
        } else {
            if let Some(enabled) = frame.is_extended_connect_protocol_enabled() {
                self.remote_extended_connect = enabled;
            }

            if relayed {
                self.mark_remote_initial_settings_as_received();
                // It applies as the relayed peer's acknowledgement goes out.
                streams.as_dyn().await_relayed_ack(frame);
                return Ok(false);
            }

            // Frames read before the ACK can be written must see these.
            // https://www.rfc-editor.org/rfc/rfc9113.html#section-6.5.3
            let is_initial = self.mark_remote_initial_settings_as_received();
            streams.apply_remote_settings(&frame, is_initial)?;

            // `poll_send` returns ready before more frames are read, so there
            // is room for another ACK.
            assert!(self.remote.len() < MAX_PENDING_ACKS);
            self.remote.push(frame);
            Ok(false)
        }
    }

    /// Queues a SETTINGS frame of the connection's own to send, once none sent before
    /// awaits its acknowledgement; those relayed for a caller don't count.
    pub(crate) fn send_settings<T, B>(
        &mut self,
        mut frame: frame::Settings,
        codec: &Codec<T, B>,
    ) -> Result<(), UserError> {
        assert!(!frame.is_ack());
        if !self.to_send.is_empty() || codec.awaits_own_settings_ack() {
            return Err(UserError::SendSettingsWhilePending);
        }
        frame.set_own();
        tracing::trace!("queue to send local settings: {:?}", frame);
        self.to_send.push_back(frame);
        Ok(())
    }

    /// Sets `true` to `self.has_received_remote_initial_settings`.
    /// Returns `true` if this method is called for the first time.
    /// (i.e. it is the initial SETTINGS frame from the remote peer)
    fn mark_remote_initial_settings_as_received(&mut self) -> bool {
        let has_received = self.has_received_remote_initial_settings;
        self.has_received_remote_initial_settings = true;
        !has_received
    }

    pub(crate) fn poll_send<T, B, C, P>(
        &mut self,
        cx: &mut Context,
        dst: &mut Codec<T, B>,
        streams: &mut Streams<C, P>,
    ) -> Poll<Result<(), Error>>
    where
        T: AsyncWrite + Unpin,
        B: Buf,
        C: Buf,
        P: Peer,
    {
        if self.poll_send_acks(cx, dst, streams)?.is_pending() {
            // Reading goes on while another ACK can be queued.
            return if self.remote.len() < MAX_PENDING_ACKS {
                Poll::Ready(Ok(()))
            } else {
                Poll::Pending
            };
        }

        while let Some(settings) = self.to_send.front() {
            if !dst.poll_send_capacity(cx)?.is_ready() {
                // Our SETTINGS can wait without stopping reads.
                return Poll::Ready(Ok(()));
            }

            // Buffer the settings frame
            dst.buffer(settings.clone().into())
                .expect("invalid settings frame");
            streams.sent_local_settings(settings);
            tracing::trace!("local settings sent; waiting for ack: {:?}", settings);
            self.to_send.pop_front();
        }

        Poll::Ready(Ok(()))
    }

    /// Buffers the ACKs owed for received SETTINGS, and returns `Pending`
    /// until all of them are. Frames that may rely on those settings must
    /// follow their ACK, since the peer applies them only once it reads it.
    /// The ACK goes right ahead of the next request's HEADERS instead while frames wait
    /// for it (see `Streams::defer_settings_ack`).
    pub(crate) fn poll_send_acks<T, B, C, P>(
        &mut self,
        cx: &mut Context,
        dst: &mut Codec<T, B>,
        streams: &mut Streams<C, P>,
    ) -> Poll<io::Result<()>>
    where
        T: AsyncWrite + Unpin,
        B: Buf,
        C: Buf,
        P: Peer,
    {
        while let Some(settings) = self.remote.first() {
            if !streams.defer_settings_ack() {
                if !dst.poll_send_capacity(cx)?.is_ready() {
                    return Poll::Pending;
                }

                // Create an ACK settings frame
                let frame = frame::Settings::ack();

                // Buffer the settings frame
                dst.buffer(frame.into()).expect("invalid settings frame");
            }

            tracing::trace!("ACK sent or deferred; applying codec settings");

            // A new table size is signaled only after the ACK.
            // https://www.rfc-editor.org/rfc/rfc7541.html#section-4.2
            if let Some(val) = settings.header_table_size() {
                // A frame that lowers and then raises the size needs both
                // updates in the next field block, lowest first.
                if let Some(lowest) = settings.lowest_header_table_size() {
                    dst.set_send_header_table_size(lowest as usize);
                }
                dst.set_send_header_table_size(val as usize);
            }

            if let Some(val) = settings.max_frame_size() {
                dst.set_max_send_frame_size(val as usize);
            }

            self.remote.remove(0);
        }

        Poll::Ready(Ok(()))
    }

    /// Returns the remote extended CONNECT setting, or `None` before its initial SETTINGS.
    pub(crate) fn remote_extended_connect(&self) -> Option<bool> {
        self.has_received_remote_initial_settings
            .then_some(self.remote_extended_connect)
    }
}
