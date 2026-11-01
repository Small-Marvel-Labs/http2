use std::{
    collections::VecDeque,
    fmt, io,
    sync::{
        Arc, Weak,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll, Waker},
};

use bytes::{Buf, Bytes};
use http::{HeaderMap, Request, Response};
use tokio::io::AsyncWrite;

use super::{
    Buffer, BufferStatus, ChainLink, Config, Counts, HeadersPriorityPolicy, Prioritized, Recv,
    Send, Stream, StreamId,
    frame::{PseudoOrder, StreamDependency},
    headers_priority,
    recv::RecvHeaderBlockError,
    store::{self, Entry, Resolve, Store},
    sync::Mutex,
};
use crate::ext::HeadersPriority;
use crate::{
    client,
    codec::{Codec, SendError, UserError},
    ext::{
        BodyLayout, DataFrame, ExtendedConnect, FollowingFrame, FrameLog, GiveBack,
        HeaderBlockEncoding, HeaderOrder, HeadersFrame, HeadersFrameOptions, LoggedFrame,
        NeverIndexedPseudo, OwnWindow, PrefaceFrame, Protocol, ReceivedPreface, ReceivedResponse,
        RecordedStream, RefusePushes, ResponsePosition, SendBodyLayout,
    },
    frame::{self, Frame, Reason},
    proto,
    proto::{Error, Initiator, Open, Peer, PrefacePing, WindowSize, peer},
    server, tracing,
};

#[derive(Debug)]
pub(crate) struct Streams<B, P>
where
    P: Peer,
{
    /// Holds most of the connection and stream related state for processing
    /// HTTP/2 frames associated with streams.
    inner: Arc<Mutex<Inner>>,

    /// This is the queue of frames to be written to the wire. This is split out
    /// to avoid requiring a `B` generic on all public API types even if `B` is
    /// not technically required.
    ///
    /// Currently, splitting this out requires a second `Arc` + `Mutex`.
    /// However, it should be possible to avoid this duplication with a little
    /// bit of unsafe code. This optimization has been postponed until it has
    /// been shown to be necessary.
    send_buffer: Arc<SendBuffer<B>>,

    _p: ::std::marker::PhantomData<P>,
}

// Like `Streams` but with a `peer::Dyn` field instead of a static `P: Peer` type parameter.
// Ensures that the methods only get one instantiation, instead of two (client and server)
#[derive(Debug)]
pub(crate) struct DynStreams<'a, B> {
    inner: &'a Mutex<Inner>,

    send_buffer: &'a SendBuffer<B>,

    peer: peer::Dyn,
}

/// Outcome of receiving a frame that can open a stream.
#[derive(Debug)]
#[must_use = "a refused stream must be reset by the connection"]
pub(crate) enum RecvOutcome {
    /// The frame was handled, including any intentional ignoring of it.
    Processed,
    /// The connection must send REFUSED_STREAM for this stream ID.
    Refused(StreamId),
}

/// Reference to the stream state
#[derive(Debug)]
pub(crate) struct StreamRef<B> {
    opaque: OpaqueStreamRef,
    send_buffer: Arc<SendBuffer<B>>,
}

/// Reference to the stream state that hides the send data chunk generic
pub(crate) struct OpaqueStreamRef {
    inner: Arc<Mutex<Inner>>,
    key: store::Key,
}

/// Fields needed to manage state related to managing the set of streams. This
/// is mostly split out to make ownership happy.
///
/// TODO: better name
#[derive(Debug)]
struct Inner {
    /// Tracks send & recv stream concurrency.
    counts: Counts,

    /// Connection level state and performs actions on streams
    actions: Actions,

    /// Stores stream state
    store: Store,

    /// The number of stream refs to this shared state.
    refs: usize,

    /// Connection-level request `HEADERS` priority rules
    headers_priority_policy: HeadersPriorityPolicy,

    /// Pseudo order of the headers stream
    headers_pseudo_order: Option<PseudoOrder>,

    /// Frames to send right ahead of the next request's HEADERS: the first request's
    /// preface frames, and those a [`Control`] adds
    preface_frames: Vec<PrefaceFrame>,

    /// How many of the peer's SETTINGS to acknowledge right after those frames (see
    /// [`Streams::defer_settings_ack`])
    settings_acks: usize,

    /// Frames to send on the live connection (see [`Control`]), in order
    control: VecDeque<Queued>,

    /// The requests, numbered as the connection requests were recorded on numbered them,
    /// that won't be sent on this connection (see [`Control::release_request`]), newest last
    released: VecDeque<u32>,

    /// The requests, numbered so, held before they go out, which the frames following them
    /// don't wait for, but those about their streams do (see [`Control::hold_request`]),
    /// newest last
    held: VecDeque<u32>,

    /// The requests, numbered so, their clients reset before they went out here, each with
    /// the reset's code (see [`Control::cancel_with`]), newest last
    cancels: VecDeque<(u32, Reason)>,

    /// The requests, numbered so, on their way to this connection and not sent here yet,
    /// each with its [`ExpectedRequest`]'s token (see [`Control::expect_request`])
    expected: Vec<(u64, u32)>,

    /// The streams of requests that went out whole their clients reset since, to reset so
    /// (see [`Control::cancel_with`])
    resets: Vec<StreamId>,

    /// Whether a GOAWAY a [`Control`] queued went out: the connection's close sends none of
    /// its own then
    went_away: bool,

    /// Whether closing is left to the connection's caller (see
    /// [`Control::leave_close_to_caller`])
    leaves_close: bool,

    /// Whether the streams dropped end with the connection rather than being reset (see
    /// [`Control::end_streams_with_connection`])
    ends_streams: bool,

    /// Called with each GOAWAY the peer sends (see [`Control::on_go_away`])
    go_away_hook: Option<GoAwayHook>,

    /// Called on the connection error it detects (see [`Control::on_connection_error`])
    error_hook: Option<ErrorHook>,

    /// Whether frames a [`Control`] queued were buffered since the codec was last flushed
    control_unflushed: bool,

    /// The tasks waiting for the frames a [`Control`] queued to go out (see [`Control::sent`])
    sent_tasks: Vec<Waker>,

    /// The tasks waiting for those frames to leave room for more (see [`Control::poll_room`])
    room_tasks: Vec<Waker>,

    /// Whether the connection ended, or failed: it sends nothing more
    ended: bool,

    /// The error code of the peer's GOAWAY, once it sent one with an error code: it then
    /// takes nothing more sent (RFC 9113 §6.8), the connection closing
    go_away_error: Option<Reason>,

    /// Logs the frames sent, when recording them
    frame_log: Option<FrameLog>,

    /// Logs the frames received, when recording them
    received_frame_log: Option<FrameLog>,

    /// The streams opened for requests carrying their recorded stream id (see
    /// [`HeadersFrameOptions::recorded_stream_id`]), by that id, newest last
    recorded_streams: VecDeque<(u32, StreamId)>,

    /// Whether requests open their streams on their recorded stream ids (see
    /// [`HeadersFrameOptions::first_recorded_stream_id`]): decided by the first request,
    /// and no longer once one can't
    recorded_numbering: Option<bool>,

    /// The stream of the first request on the connection the requests were recorded on
    /// (see [`HeadersFrameOptions::first_recorded_stream_id`]), once a request carried it
    first_recorded: Option<u32>,

    /// Where the frames the peer sends past its connection preface go, once relayed (see
    /// [`Control::relay_received`])
    relay: Option<Relay>,

    /// The payloads of the PINGs sent for a relaying caller (a [`Control`]'s, or a
    /// request's preface frames') awaiting the peer's acknowledgements, oldest first
    relayed_pings: VecDeque<[u8; 8]>,

    /// How many of those PINGs no longer have their payloads there (see [`RELAYED_PINGS`])
    /// without their acknowledgements having come
    unrecorded_pings: usize,

    /// The peer's acknowledgements of the SETTINGS and PINGs sent for a relaying caller
    /// received before it relayed (see [`Control::relay_received`]), oldest first: it gets
    /// them first
    unrelayed_acks: VecDeque<LoggedFrame>,

    /// The peer's SETTINGS relayed (see [`Control::relay_received`]) awaiting the relayed
    /// peer's acknowledgements, oldest first: each applies as its acknowledgement goes out
    relayed_settings: VecDeque<frame::Settings>,

    /// The octets of the payloads of `relayed_settings`
    relayed_settings_octets: usize,

    /// The payloads of the peer's PINGs relayed awaiting the relayed peer's
    /// acknowledgements, oldest first
    relayed_peer_pings: VecDeque<[u8; 8]>,

    /// The octets of the payloads of the frames queued in `control`
    control_octets: usize,
}

/// Hands the peer's frames past its connection preface to a caller relaying them.
#[derive(Debug)]
struct Relay {
    frames: Arc<Mutex<RelayedQueue>>,
    preface: ReceivedPreface,
}

/// The frames received for a caller relaying them (see [`Control::relay_received`]).
#[derive(Debug, Default)]
struct RelayedQueue {
    frames: VecDeque<LoggedFrame>,
    /// The octets of the payloads of the SETTINGS and unknown frames among them.
    octets: usize,
    /// Whether no more come: the connection ended.
    ended: bool,
    /// The caller's task waiting for them.
    receiver: Option<Waker>,
    /// The connection's task waiting for the caller to catch up (see
    /// [`Streams::poll_relay_room`]).
    reader: Option<Waker>,
}

/// The frames a [`Control::relay_received`] caller relays, as they come. Once dropped, the
/// connection relays none any longer, and acknowledges itself the SETTINGS and PINGs
/// relayed that the relayed peer didn't.
pub(crate) struct RelayedFrames {
    frames: Arc<Mutex<RelayedQueue>>,
    inner: Arc<Mutex<Inner>>,
}

/// The PRIORITY_UPDATE frame type (RFC 9218).
const PRIORITY_UPDATE: u8 = 0x10;

/// How many PINGs sent for a relaying caller have their payloads kept awaiting
/// acknowledgements at most: past them the oldest's goes, and while any went, an
/// acknowledgement of none kept, nor of the connection's own, goes to the caller.
const RELAYED_PINGS: usize = 1024;

/// How many frames received await the caller relaying them, or relayed SETTINGS the
/// relayed peer's acknowledgements, at most, and the octets of the payloads of the
/// SETTINGS and unknown frames among either: past these the connection reads no more of
/// the peer's frames until the caller catches up (see [`Streams::poll_relay_room`]).
const RELAYED_FRAMES: usize = 1024;
const RELAYED_OCTETS: usize = 1 << 20;

/// How many frames a [`Control`] queued may await their turn, and the octets of their
/// payloads, before it has no room for more (see [`Control::poll_room`]).
const CONTROL_FRAMES: usize = 4096;
const CONTROL_OCTETS: usize = 1 << 20;

/// How many of the streams opened for requests carrying their recorded stream id are
/// kept, to renumber the dependencies of the requests after them: those still open are
/// kept past it.
const RECORDED_STREAMS: usize = 256;

#[derive(Debug)]
struct Actions {
    /// Manages state transitions initiated by receiving frames
    recv: Recv,

    /// Manages state transitions initiated by sending frames
    send: Send,

    /// Task that calls `poll_complete`.
    task: Option<Waker>,

    /// If the connection errors, a copy is kept for any StreamRefs.
    conn_error: Option<proto::Error>,
}

/// Contains the buffer of frames to be written to the wire.
#[derive(Debug)]
struct SendBuffer<B> {
    inner: Mutex<Buffer<Frame<B>>>,
}

// ===== impl Streams =====

impl<B, P> Streams<B, P>
where
    B: Buf,
    P: Peer,
{
    pub fn new(config: Config) -> Self {
        let peer = P::r#dyn();

        Streams {
            inner: Inner::new(peer, config),
            send_buffer: Arc::new(SendBuffer::new()),

            _p: ::std::marker::PhantomData,
        }
    }

    pub fn set_target_connection_window_size(&mut self, size: WindowSize) -> Result<(), Reason> {
        let mut me = self.inner.lock();
        let me = &mut *me;

        me.actions
            .recv
            .set_target_connection_window(size, &mut me.actions.task)?;
        me.counts.set_target_connection_window_size(size);
        Ok(())
    }

    /// Adds the connection-level WINDOW_UPDATE to the client's initial write.
    ///
    /// Stream-level updates and request frames stay in their normal queues and
    /// are not moved into the codec until this write has completed.
    pub(crate) fn buffer_client_initial_window_update<T>(
        &mut self,
        dst: &mut Codec<T, Prioritized<B>>,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin,
    {
        let mut me = self.inner.lock();
        match me.actions.recv.send_connection_window_update(dst)? {
            BufferStatus::Complete => Ok(()),
            BufferStatus::CodecFull => Err(io::Error::other(
                "client initial write buffer has insufficient capacity",
            )),
        }
    }

    pub fn next_incoming(&mut self) -> Option<StreamRef<B>> {
        let mut me = self.inner.lock();
        let me = &mut *me;
        me.actions.recv.next_incoming(&mut me.store).map(|key| {
            let stream = &mut me.store.resolve(key);
            tracing::trace!(
                "next_incoming; id={:?}, state={:?}",
                stream.id,
                stream.state
            );
            // TODO: ideally, OpaqueStreamRefs::new would do this, but we're holding
            // the lock, so it can't.
            me.refs += 1;

            // Pending-accepted remotely-reset streams are counted.
            if stream.state.is_remote_reset() {
                me.counts.dec_num_remote_reset_streams();
            }

            StreamRef {
                opaque: OpaqueStreamRef::new(self.inner.clone(), stream),
                send_buffer: self.send_buffer.clone(),
            }
        })
    }

    /// Count a refused stream toward the local error reset limit.
    pub fn count_pending_refusal(&mut self) -> Result<(), Error> {
        let mut me = self.inner.lock();
        if !me.counts.can_inc_num_local_error_resets() {
            return Err(Error::library_go_away_data(
                Reason::ENHANCE_YOUR_CALM,
                "too_many_internal_resets",
            ));
        }
        me.counts.inc_num_local_error_resets();
        Ok(())
    }

    /// Writes the frames of the caller's choosing whose turn came (see [`Control`]).
    pub fn poll_control<T>(
        &mut self,
        cx: &mut Context,
        dst: &mut Codec<T, Prioritized<B>>,
    ) -> Poll<Result<(), Error>>
    where
        T: AsyncWrite + Unpin,
    {
        loop {
            let status = {
                let mut me = self.inner.lock();
                let mut send_buffer = self.send_buffer.inner.lock();
                me.buffer_control(&mut send_buffer, dst)?
            };
            match status {
                BufferStatus::Complete => return Poll::Ready(Ok(())),
                // Room is made without holding the stream locks.
                BufferStatus::CodecFull => ready!(dst.poll_send_capacity(cx))?,
            }
        }
    }

    /// A handle sending frames on this connection while it lives (see [`Control`]).
    pub fn control(&self) -> Control {
        Control {
            inner: Arc::clone(&self.inner),
            after: 0,
        }
    }

    /// Ready once the data received and not yet released leaves room for more: the
    /// connection reads no more frames meanwhile.
    pub fn poll_buffered_room(&mut self, cx: &Context) -> Poll<()> {
        self.inner.lock().actions.recv.poll_buffered_room(cx)
    }

    pub fn clear_expired_reset_streams(&mut self) {
        let mut me = self.inner.lock();
        let me = &mut *me;
        me.actions
            .recv
            .clear_expired_reset_streams(&mut me.store, &mut me.counts);
    }

    pub fn poll_complete<T>(
        &mut self,
        cx: &mut Context,
        dst: &mut Codec<T, Prioritized<B>>,
        mut preface_ping: Option<&mut PrefacePing>,
    ) -> Poll<Result<(), Error>>
    where
        T: AsyncWrite + Unpin,
    {
        loop {
            // Make any required socket progress before taking stream locks.
            ready!(dst.poll_ready(cx))?;

            let status = {
                let mut me = self.inner.lock();
                let status =
                    me.buffer_pending(&self.send_buffer, dst, preface_ping.as_deref_mut())?;

                // Register the task while holding the same lock used to
                // observe that all pending frames have been buffered. A
                // producer that queues another frame while the codec is being
                // flushed will then take and wake this task.
                if status == BufferStatus::Complete {
                    me.actions.task = Some(cx.waker().clone());
                }

                status
            };

            match status {
                BufferStatus::Complete => {}
                // `poll_ready` only flushes a full codec, but room may also be
                // reserved for a preface PING.
                BufferStatus::CodecFull => {
                    ready!(dst.flush(cx))?;
                    self.inner.lock().flushed();
                    continue;
                }
            }

            // Flush any frames staged by `buffer_pending` without holding the
            // stream-state or send-buffer mutexes.
            ready!(dst.flush(cx))?;

            let reclaimed = {
                let mut me = self.inner.lock();
                me.flushed();
                me.reclaim_written_frame(&self.send_buffer, dst)
            };

            if !reclaimed {
                return Poll::Ready(Ok(()));
            }
        }
    }

    /// Whether to acknowledge the peer's SETTINGS just received after the frames waiting
    /// for the next request (see [`Inner::preface_frames`]), right ahead of its HEADERS, as
    /// a client whose preface they are does, rather than now.
    pub fn defer_settings_ack(&mut self) -> bool {
        let mut me = self.inner.lock();
        if me.preface_frames.is_empty() {
            return false;
        }
        me.settings_acks += 1;
        true
    }

    pub fn apply_remote_settings(
        &mut self,
        frame: &frame::Settings,
        is_initial: bool,
    ) -> Result<(), Error> {
        let mut me = self.inner.lock();
        let me = &mut *me;

        let mut send_buffer = self.send_buffer.inner.lock();
        let send_buffer = &mut *send_buffer;

        me.counts.apply_remote_settings(frame, is_initial);

        me.actions.send.apply_remote_settings(
            frame,
            send_buffer,
            &mut me.store,
            &mut me.counts,
            &mut me.actions.task,
        )
    }

    pub fn apply_local_settings(&mut self, frame: &frame::Settings) -> Result<(), Error> {
        let mut me = self.inner.lock();
        let me = &mut *me;

        me.actions.recv.apply_local_settings(frame, &mut me.store)
    }

    pub fn send_request(
        &mut self,
        mut request: Request<()>,
        end_of_stream: bool,
        pending: Option<&OpaqueStreamRef>,
    ) -> Result<(StreamRef<B>, bool), SendError> {
        use http::Method;

        use super::stream::ContentLength;

        let mut protocol = request.extensions_mut().remove::<Protocol>();
        if let Some(ExtendedConnect(extended)) = request.extensions_mut().remove() {
            *request.method_mut() = Method::CONNECT;
            protocol = Some(extended);
        }
        let request_priority = request.extensions_mut().remove::<HeadersPriority>();
        let order = request.extensions_mut().remove::<HeaderOrder>();
        let never_indexed = request.extensions_mut().remove::<NeverIndexedPseudo>();
        let encoding = request.extensions_mut().remove::<HeaderBlockEncoding>();
        let body_layout = request.extensions_mut().remove::<SendBodyLayout>();
        let refuse_pushes = request.extensions_mut().remove::<RefusePushes>().is_some();
        let own_window = request.extensions_mut().remove::<OwnWindow>().is_some();
        let headers_frame = request.extensions_mut().remove::<HeadersFrameOptions>();
        let recorded_stream = request.extensions_mut().remove::<RecordedStream>();

        // Clear before taking lock, incase extensions contain a StreamRef.
        request.extensions_mut().clear();

        // TODO: There is a hazard with assigning a stream ID before the
        // prioritize layer. If prioritization reorders new streams, this
        // implicitly closes the earlier stream IDs.
        //
        // See: hyperium/h2#11
        let mut me = self.inner.lock();
        let me = &mut *me;

        let mut send_buffer = self.send_buffer.inner.lock();
        let send_buffer = &mut *send_buffer;

        me.actions.ensure_no_conn_error()?;
        let next = me.actions.send.ensure_next_stream_id()?;

        // The `pending` argument is provided by the `Client`, and holds
        // a store `Key` of a `Stream` that may have been not been opened
        // yet.
        //
        // If that stream is still pending, the Client isn't allowed to
        // queue up another pending stream. They should use `poll_ready`.
        if let Some(stream) = pending
            && me.store.resolve(stream.key).is_pending_open
        {
            return Err(UserError::Rejected.into());
        }

        if me.counts.peer().is_server() {
            // Servers cannot open streams. PushPromise must first be reserved.
            return Err(UserError::UnexpectedFrameType.into());
        }

        let recorded = headers_frame
            .as_ref()
            .and_then(|frame| frame.recorded_stream_id)
            .or(recorded_stream.map(|RecordedStream(id)| id));
        let first_recorded = headers_frame
            .as_ref()
            .and_then(|frame| frame.first_recorded_stream_id);
        let numbered = *me
            .recorded_numbering
            .get_or_insert(recorded.is_some() && recorded == first_recorded);
        me.first_recorded = me.first_recorded.or(first_recorded);
        // The streams in between go unused, as on the recorded connection.
        let recorded_id = recorded.map(StreamId::from).filter(|&id| {
            numbered && id >= next && id.is_server_initiated() == next.is_server_initiated()
        });
        let priority = me
            .headers_priority_policy
            .resolve(request_priority, recorded_id.unwrap_or(next))?;
        let stream_id = match recorded_id {
            Some(id) => {
                me.actions.send.maybe_reset_next_stream_id(id);
                id
            }
            None => {
                me.recorded_numbering = Some(false);
                me.actions.send.open()?
            }
        };

        let mut stream = Stream::new(
            stream_id,
            me.actions.send.init_window_sz(),
            me.actions.recv.init_window_sz(),
        );
        // A `Chain` parent depends on which streams are still open when the
        // initial HEADERS is written, which can be later for queued requests.
        // Recorded HEADERS fields replace the connection's.
        stream.chain_link = priority
            .filter(|_| headers_frame.is_none())
            .and_then(ChainLink::pending);
        stream
            .recv_flow
            .set_threshold(me.actions.recv.stream_threshold());
        stream.refuse_pushes = refuse_pushes;
        stream.body_layout = body_layout.map(|layout| layout.0);
        if own_window {
            stream.own_window = true;
            // Past its initial window, it grows to no more than this.
            const OWN_WINDOW: WindowSize = 1 << 20;
            let excess = me.actions.recv.init_window_sz().saturating_sub(OWN_WINDOW);
            if excess > 0 {
                let _res = stream.recv_flow.claim_capacity(excess);
                debug_assert!(_res.is_ok());
            }
        }

        match *request.method() {
            Method::HEAD => stream.content_length = ContentLength::Head,
            Method::CONNECT => stream.content_length = ContentLength::Connect,
            _ => {}
        }

        // Convert the message
        let renumber = |me: &Inner, priority: frame::Priority| match recorded {
            Some(recorded) => me.renumber_priority(priority, recorded, stream_id),
            None => Some(priority),
        };
        let (pseudo_order, stream_dependency, leading, following) = match headers_frame {
            Some(frame) => (
                frame
                    .pseudo_order
                    .or_else(|| me.headers_pseudo_order.clone()),
                frame.priority.map(|priority| match recorded {
                    Some(recorded) => renumbered_dependency(
                        priority,
                        me.renumber(priority.dependency_id().into(), recorded, stream_id),
                        stream_id,
                    ),
                    None => priority,
                }),
                frame.leading,
                frame.following,
            ),
            None => (
                me.headers_pseudo_order.clone(),
                priority.and_then(headers_priority::fixed_dependency),
                Vec::new(),
                Vec::new(),
            ),
        };
        let mut headers = client::Peer::convert_send_message(
            stream_id,
            request,
            protocol,
            order,
            end_of_stream,
            pseudo_order,
            stream_dependency,
        )?;
        if let Some(NeverIndexedPseudo(never_indexed)) = never_indexed {
            headers.set_never_indexed(never_indexed);
        }
        if let Some(encoding) = encoding {
            headers.set_encoding(encoding);
        }
        Send::check_headers(headers.fields())?;

        let following: Vec<FollowingFrame> = following
            .into_iter()
            .filter_map(|frame| {
                Some(match frame {
                    FollowingFrame::Priority(priority) => {
                        FollowingFrame::Priority(renumber(me, priority)?)
                    }
                    FollowingFrame::Unknown {
                        kind: PRIORITY_UPDATE,
                        flags,
                        on_stream: false,
                        payload,
                    } => FollowingFrame::Unknown {
                        kind: PRIORITY_UPDATE,
                        flags,
                        on_stream: false,
                        payload: match recorded {
                            Some(recorded) => {
                                me.renumber_priority_update(payload, recorded, stream_id)?
                            }
                            None => payload,
                        },
                    },
                    frame => frame,
                })
            })
            .collect();
        // Its own window's grants are for the data sent here, not the caller's (see
        // `OwnWindow`).
        let following = following
            .into_iter()
            .filter(|frame| !(own_window && matches!(frame, FollowingFrame::WindowUpdate(_))))
            .map(|frame| match frame {
                FollowingFrame::WindowUpdate(increment) => {
                    stream
                        .recv_flow
                        .inc_recv_window(increment)
                        .map_err(|_| UserError::InvalidWindowUpdate)?;
                    Ok(frame::WindowUpdate::new(stream_id, increment).into())
                }
                FollowingFrame::Priority(priority) => Ok(priority.into()),
                FollowingFrame::Unknown {
                    kind,
                    flags,
                    on_stream,
                    payload,
                } => {
                    if payload.len() > frame::MAX_MAX_FRAME_SIZE as usize {
                        return Err(UserError::PayloadTooBig);
                    }
                    let stream_id = if on_stream { stream_id.into() } else { 0 };
                    Ok(frame::Unknown::new(kind, flags, stream_id, payload).into())
                }
            })
            .collect::<Result<Vec<Frame<B>>, UserError>>()?;

        // The next request carries the frames waiting for it (the first request, the
        // preface frames), numbered as it was recorded. Nothing is taken from the
        // connection before all that can fail did not, so a request failing loses none of
        // those frames.
        let mut leading_frames = Vec::new();
        let mut window_increments = Vec::new();
        for frame in &me.preface_frames {
            leading_frames.push(match frame.clone() {
                PrefaceFrame::WindowUpdate(increment) => {
                    window_increments.push(increment);
                    frame::Leading::WindowUpdate(frame::WindowUpdate::new(
                        StreamId::ZERO,
                        increment,
                    ))
                }
                PrefaceFrame::Priority(priority) => match renumber(me, priority) {
                    Some(priority) => frame::Leading::Priority(priority),
                    None => continue,
                },
                // A preface's SETTINGS and PINGs are the connection's own: a relaying
                // caller's peer acknowledged those it sent before its first request.
                PrefaceFrame::Settings(params) => {
                    let mut settings = frame::Settings::default();
                    settings.set_wire(params);
                    settings.set_own();
                    frame::Leading::Settings(settings)
                }
                PrefaceFrame::Ping(payload) => frame::Leading::Ping(frame::Ping::new(payload)),
                PrefaceFrame::Unknown(f) => {
                    if f.payload.len() > frame::MAX_MAX_FRAME_SIZE as usize {
                        return Err(UserError::PayloadTooBig.into());
                    }
                    frame::Leading::Unknown(frame::Unknown::new(
                        f.kind,
                        f.flags,
                        f.stream_id,
                        f.payload,
                    ))
                }
            });
        }
        me.actions.recv.inc_connection_window(window_increments)?;
        me.preface_frames.clear();
        for _ in 0..std::mem::take(&mut me.settings_acks) {
            leading_frames.push(frame::Leading::Settings(frame::Settings::ack()));
        }
        if let Some(recorded) = recorded {
            // Only released streams' entries go, oldest first: an open one's frames need its,
            // and a closed one's body yet to be taken its mirroring (see
            // `Control::mirror_stream_window`).
            let mut excess = (me.recorded_streams.len() + 1).saturating_sub(RECORDED_STREAMS);
            let store = &me.store;
            me.recorded_streams.retain(|(_, opened)| {
                let evicted = excess > 0 && !store.holds(opened);
                excess -= usize::from(evicted);
                !evicted
            });
            me.recorded_streams.push_back((recorded, stream_id));
            if let Some(at) = me
                .expected
                .iter()
                .position(|(_, expected)| *expected == recorded)
            {
                me.expected.swap_remove(at);
            }
            // The frames queued ahead of it (see `Control`) go out right before its HEADERS,
            // but those about a held request's stream, which wait for it; an acknowledgement
            // of the peer's relayed SETTINGS applies them as it goes (see `poll_control`).
            let mut at = 0;
            while let Some(queued) = me.control.get(at).filter(|queued| queued.after < recorded) {
                if me.awaits_held(&queued.frame, recorded) {
                    at += 1;
                    continue;
                }
                let queued = me.control.remove(at).expect("a frame is queued");
                me.control_octets -= queued.frame.octets();
                let frame = match queued.frame {
                    ControlFrame::SettingsAck => match me.pop_relayed_settings() {
                        Some(settings) => Some(frame::Leading::RelayedAck(settings)),
                        None => me.control_frame(ControlFrame::SettingsAck),
                    },
                    frame => me.control_frame(frame),
                };
                leading_frames.extend(frame);
                me.control_unflushed = true;
            }
        }
        leading_frames.extend(
            leading
                .into_iter()
                .filter_map(|priority| renumber(me, priority).map(frame::Leading::Priority)),
        );

        if let Some(log) = &me.frame_log {
            stream.sent_headers = Some(HeadersFrame {
                stream_id: stream_id.into(),
                priority: headers.stream_dep().map(StreamDependency::to_ext),
                pseudo_order: headers.encoded_pseudo_order(),
                following: following.len(),
                connection: log.clone(),
                received: me.received_frame_log.clone().unwrap_or_else(|| log.clone()),
            });
            stream.records_received = true;
        }

        me.actions.recv.init_request_window(&mut stream);
        stream.leads_connection_frames = !leading_frames.is_empty();

        let mut stream = me.store.insert(stream.id, stream);

        // Leading frames go out encoded with the HEADERS, so nothing comes between, and a
        // second request queued before the connection runs still opens after the first.
        headers.set_leading(leading_frames);
        let sent = me.actions.send.send_headers(
            headers,
            send_buffer,
            &mut stream,
            &mut me.counts,
            &mut me.actions.task,
        );

        // send_headers can return a UserError, if it does,
        // we should forget about this stream.
        if let Err(err) = sent {
            stream.unlink();
            stream.remove();
            return Err(err.into());
        }

        stream.following = following.len();
        me.actions
            .send
            .queue_frames(following, send_buffer, &mut stream, &mut me.actions.task);

        // Given that the stream has been initialized, it should not be in the
        // closed state.
        debug_assert!(!stream.state.is_closed());

        // TODO: ideally, OpaqueStreamRefs::new would do this, but we're holding
        // the lock, so it can't.
        me.refs += 1;

        let is_full = me.counts.next_send_stream_will_reach_capacity();
        let opaque = OpaqueStreamRef::new(self.inner.clone(), &mut stream);
        // Its client's reset, which came first, follows its HEADERS at once when it has no
        // body, else its body's end (see `StreamRef::send_reset`).
        if let Some(at) = recorded.and_then(|recorded| {
            me.cancels
                .iter()
                .position(|(cancelled, _)| *cancelled == recorded)
        }) {
            let (_, reason) = me.cancels.remove(at).expect("a reset is pending");
            stream.cancel_reason = Some(reason);
            if end_of_stream
                && let Err(crate::proto::error::GoAway { .. }) = me.actions.send_reset(
                    stream,
                    reason,
                    Initiator::User,
                    &mut me.counts,
                    send_buffer,
                )
            {
                unreachable!("Initiator::User should not error sending reset");
            }
        }
        Ok((
            StreamRef {
                opaque,
                send_buffer: self.send_buffer.clone(),
            },
            is_full,
        ))
    }

    pub(crate) fn is_extended_connect_protocol_enabled(&self) -> bool {
        self.inner
            .lock()
            .actions
            .send
            .is_extended_connect_protocol_enabled()
    }

    pub fn current_max_send_streams(&self) -> usize {
        let me = self.inner.lock();
        me.counts.max_send_streams()
    }

    pub fn current_max_recv_streams(&self) -> usize {
        let me = self.inner.lock();
        me.counts.max_recv_streams()
    }
}

impl<B> DynStreams<'_, B> {
    pub fn is_buffer_empty(&self) -> bool {
        self.send_buffer.is_empty()
    }

    pub fn is_server(&self) -> bool {
        self.peer.is_server()
    }

    /// Reports whether the connection must refuse the stream opened by the peer.
    pub fn recv_headers(&mut self, frame: frame::Headers) -> Result<RecvOutcome, Error> {
        let mut me = self.inner.lock();

        me.recv_headers(self.peer, self.send_buffer, frame)
    }

    pub fn recv_data(&mut self, frame: frame::Data) -> Result<(), Error> {
        let mut me = self.inner.lock();
        me.recv_data(self.peer, self.send_buffer, frame)
    }

    pub fn recv_reset(&mut self, frame: frame::Reset) -> Result<(), Error> {
        let mut me = self.inner.lock();

        me.recv_reset(self.send_buffer, frame)
    }

    /// Notify all streams that a connection-level error happened.
    pub fn handle_error(&mut self, err: proto::Error) -> StreamId {
        let mut me = self.inner.lock();
        me.handle_error(self.send_buffer, err)
    }

    pub fn recv_go_away(&mut self, frame: &frame::GoAway) -> Result<(), Error> {
        let mut me = self.inner.lock();
        me.recv_go_away(self.send_buffer, frame)
    }

    /// Tells the caller of the connection error the connection detected (see
    /// [`Control::on_connection_error`]).
    pub fn connection_error(&mut self, reason: Reason) {
        let hook = self.inner.lock().error_hook.take();
        if let Some(ErrorHook(hook)) = hook {
            hook(reason);
        }
    }

    pub fn last_processed_id(&self) -> StreamId {
        self.inner.lock().actions.recv.last_processed_id()
    }

    /// Whether the connection's close sends no GOAWAY of its own: a GOAWAY a [`Control`]
    /// queued went out, or closing is left to its caller.
    pub fn closes_without_go_away(&self) -> bool {
        let me = self.inner.lock();
        me.went_away || me.leaves_close
    }

    pub fn recv_window_update(&mut self, frame: frame::WindowUpdate) -> Result<(), Error> {
        let mut me = self.inner.lock();
        me.recv_window_update(self.send_buffer, frame)
    }

    /// Hands `frame`, just received, to the caller relaying the frames past the peer's
    /// connection preface (see [`Control::relay_received`]), if there is one and the
    /// preface is complete; whether it did.
    pub fn relay(&mut self, frame: LoggedFrame) -> bool {
        self.inner.lock().relay(frame)
    }

    /// Hands the peer's acknowledgement of a PING carrying `payload` sent for a relaying
    /// caller (see [`Control::relay_received`]) to that caller; whether it was one, rather
    /// than of the connection's own, which `own` tells awaits one.
    pub fn relay_ping_ack(&mut self, payload: [u8; 8], own: bool) -> bool {
        let mut me = self.inner.lock();
        match me.relayed_pings.iter().position(|sent| *sent == payload) {
            Some(at) => {
                me.relayed_pings.remove(at);
            }
            None if me.unrecorded_pings > 0 && !own => {
                me.unrecorded_pings -= 1;
            }
            None => return false,
        }
        me.relay_ack(LoggedFrame::Ping { ack: true, payload });
        true
    }

    /// Hands the peer's acknowledgement of a SETTINGS frame sent for a relaying caller
    /// (see [`Control::relay_received`]) to that caller.
    pub fn relay_settings_ack(&mut self) {
        self.inner.lock().relay_ack(LoggedFrame::Settings {
            ack: true,
            params: Vec::new(),
        });
    }

    /// Keeps `settings`, the peer's relayed SETTINGS frame just received, to apply as the
    /// relayed peer's acknowledgement of it goes out (see [`Control::send_settings_ack`]).
    pub fn await_relayed_ack(&mut self, settings: frame::Settings) {
        let mut me = self.inner.lock();
        me.relayed_settings_octets += settings.payload_len();
        me.relayed_settings.push_back(settings);
    }

    /// Pending, `cx` woken once it catches up, while the caller relaying the peer's frames
    /// (see [`Control::relay_received`]) lags behind them: while as many as it may hold
    /// await it, or as many relayed SETTINGS or PINGs await the relayed peer's
    /// acknowledgements. The connection reads no more of the peer's frames meanwhile.
    pub fn poll_relay_room(&mut self, cx: &mut Context) -> Poll<()> {
        let me = self.inner.lock();
        let Some(relay) = &me.relay else {
            return Poll::Ready(());
        };
        let mut queue = relay.frames.lock();
        if queue.has_room()
            && me.relayed_settings.len() < RELAYED_FRAMES
            && me.relayed_settings_octets < RELAYED_OCTETS
            && me.relayed_peer_pings.len() < RELAYED_FRAMES
        {
            return Poll::Ready(());
        }
        queue.reader = Some(cx.waker().clone());
        Poll::Pending
    }

    /// Reports whether the connection must refuse the promised stream.
    pub fn recv_push_promise(&mut self, frame: frame::PushPromise) -> Result<RecvOutcome, Error> {
        let mut me = self.inner.lock();
        me.recv_push_promise(self.send_buffer, frame)
    }

    pub fn recv_eof(&mut self, clear_pending_accept: bool) -> Result<(), ()> {
        let mut me = self.inner.lock();
        me.recv_eof(self.send_buffer, clear_pending_accept)
    }

    pub fn send_reset(
        &mut self,
        id: StreamId,
        reason: Reason,
    ) -> Result<(), crate::proto::error::GoAway> {
        let mut me = self.inner.lock();
        me.send_reset(self.send_buffer, id, reason)
    }

    pub fn send_go_away(&mut self, last_processed_id: StreamId) {
        let mut me = self.inner.lock();
        me.actions.recv.go_away(last_processed_id);
    }
}

/// Sends frames of the caller's choosing on a live connection: queues them for the
/// connection's task, which sends them when their turn comes (see [`Queued`]).
#[derive(Clone)]
pub(crate) struct Control {
    inner: Arc<Mutex<Inner>>,
    /// The request the frames it queues follow (see [`Queued::after`]).
    after: u32,
}

/// A frame a [`Control`] queued.
#[derive(Debug)]
pub(crate) struct Queued {
    /// The request, numbered as the connection requests were recorded on numbered it (see
    /// [`HeadersFrameOptions::recorded_stream_id`]), the frame follows, 0 for none: it goes
    /// out once that request's HEADERS did, or once that request won't be sent here, and
    /// right ahead of the HEADERS of a request recorded after it that is sent first.
    after: u32,
    frame: ControlFrame,
}

/// Called with the last stream, numbered as the connection requests were recorded on
/// numbered it, the error code and the debug data of each GOAWAY the peer sends, the
/// requests sent here it leaves unprocessed, and where it came in the responses to those
/// up to its last stream, as recorded.
#[derive(Clone)]
struct GoAwayHook(
    Arc<dyn Fn(u32, Reason, Bytes, &[u32], &[(u32, ResponsePosition)]) + std::marker::Send + Sync>,
);

impl fmt::Debug for GoAwayHook {
    fn fmt(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt.pad("GoAwayHook(..)")
    }
}

/// Called with the error code of the GOAWAY the connection sends on the connection error it
/// detects.
struct ErrorHook(Box<dyn FnOnce(Reason) + std::marker::Send>);

impl fmt::Debug for ErrorHook {
    fn fmt(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt.pad("ErrorHook(..)")
    }
}

/// A frame queued by a [`Control`], its streams numbered as the connection requests were
/// recorded on numbered them.
#[derive(Debug)]
pub(crate) enum ControlFrame {
    Settings(frame::Settings),
    /// The acknowledgement of a relayed SETTINGS frame (see [`Control::relay_received`]).
    SettingsAck,
    Ping([u8; 8]),
    /// The acknowledgement of a relayed PING carrying this payload.
    Pong([u8; 8]),
    /// A frame of a type HTTP/2 doesn't define: its type, flags, stream and payload.
    Unknown(u8, u8, u32, Bytes),
    Priority(frame::Priority),
    /// A PRIORITY_UPDATE frame's prioritized stream and priority field value.
    PriorityUpdate(u32, Bytes),
    /// A WINDOW_UPDATE frame's stream (0 for the connection) and increment.
    WindowUpdate(u32, WindowSize),
    /// A GOAWAY frame's last stream id, error code and debug data.
    GoAway(u32, Reason, Bytes),
}

impl ControlFrame {
    /// The octets of its payload.
    fn octets(&self) -> usize {
        match self {
            ControlFrame::Settings(frame) => frame.payload_len(),
            ControlFrame::Unknown(.., payload)
            | ControlFrame::PriorityUpdate(_, payload)
            | ControlFrame::GoAway(.., payload) => payload.len(),
            _ => 0,
        }
    }
}

impl Relay {
    /// Hands `frame` to the caller.
    fn push(&self, frame: LoggedFrame) {
        let mut queue = self.frames.lock();
        queue.octets += relayed_octets(&frame);
        queue.frames.push_back(frame);
        if let Some(receiver) = queue.receiver.take() {
            receiver.wake();
        }
    }

    /// Tells the caller no more frames come.
    fn end(&self) {
        let mut queue = self.frames.lock();
        queue.ended = true;
        if let Some(receiver) = queue.receiver.take() {
            receiver.wake();
        }
    }

    /// Wakes the connection's task should it wait for the caller to catch up.
    fn wake_reader(&self) {
        if let Some(reader) = self.frames.lock().reader.take() {
            reader.wake();
        }
    }
}

/// The octets of `frame`'s payload that a relaying caller's budget counts: a SETTINGS
/// frame's or an unknown frame's.
fn relayed_octets(frame: &LoggedFrame) -> usize {
    match frame {
        LoggedFrame::Settings { params, .. } => params.len() * 6,
        LoggedFrame::Unknown { payload, .. } => payload.len(),
        _ => 0,
    }
}

impl RelayedQueue {
    /// Whether it holds fewer frames than it may.
    fn has_room(&self) -> bool {
        self.frames.len() < RELAYED_FRAMES && self.octets < RELAYED_OCTETS
    }
}

impl RelayedFrames {
    /// The next frame, in the order received; `None` once the connection ended.
    pub(crate) fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<Option<LoggedFrame>> {
        let mut queue = self.frames.lock();
        let Some(frame) = queue.frames.pop_front() else {
            if queue.ended {
                return Poll::Ready(None);
            }
            queue.receiver = Some(cx.waker().clone());
            return Poll::Pending;
        };
        queue.octets -= relayed_octets(&frame);
        if queue.has_room()
            && let Some(reader) = queue.reader.take()
        {
            reader.wake();
        }
        Poll::Ready(Some(frame))
    }
}

/// A request on its way to a connection (see [`Control::expect_request`]), which it no
/// longer waits for once this is dropped.
pub(crate) struct ExpectedRequest {
    inner: Weak<Mutex<Inner>>,
    token: u64,
}

impl fmt::Debug for ExpectedRequest {
    fn fmt(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt.debug_struct("ExpectedRequest").finish_non_exhaustive()
    }
}

impl Drop for ExpectedRequest {
    fn drop(&mut self) {
        let Some(inner) = self.inner.upgrade() else {
            return;
        };
        let mut me = inner.lock();
        let Some(at) = me
            .expected
            .iter()
            .position(|(token, _)| *token == self.token)
        else {
            return;
        };
        me.expected.swap_remove(at);
        if let Some(task) = me.actions.task.take() {
            task.wake();
        }
    }
}

impl fmt::Debug for RelayedFrames {
    fn fmt(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt.debug_struct("RelayedFrames").finish_non_exhaustive()
    }
}

impl Drop for RelayedFrames {
    fn drop(&mut self) {
        let mut me = self.inner.lock();
        if me
            .relay
            .as_ref()
            .is_some_and(|relay| Arc::ptr_eq(&relay.frames, &self.frames))
        {
            me.end_relay();
        }
    }
}

impl fmt::Debug for Control {
    fn fmt(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt.debug_struct("Control")
            .field("after", &self.after)
            .finish_non_exhaustive()
    }
}

impl Control {
    /// A handle whose frames follow the request recorded as `recorded` (see [`Queued`]).
    pub(crate) fn after_request(&self, recorded: u32) -> Self {
        Control {
            inner: Arc::clone(&self.inner),
            after: recorded,
        }
    }

    /// Queues a SETTINGS frame, whatever SETTINGS sent before await acknowledgement.
    pub(crate) fn send_settings(&self, frame: frame::Settings) {
        self.queue(ControlFrame::Settings(frame));
    }

    /// Queues a PING carrying `payload`.
    pub(crate) fn send_ping(&self, payload: [u8; 8]) {
        self.queue(ControlFrame::Ping(payload));
    }

    /// Queues the acknowledgement of the earliest relayed SETTINGS frame not yet
    /// acknowledged (see [`Self::relay_received`]).
    pub(crate) fn send_settings_ack(&self) {
        self.queue(ControlFrame::SettingsAck);
    }

    /// Queues the acknowledgement of a relayed PING carrying `payload`.
    pub(crate) fn send_ping_ack(&self, payload: [u8; 8]) {
        let mut me = self.inner.lock();
        if let Some(at) = me
            .relayed_peer_pings
            .iter()
            .position(|sent| *sent == payload)
        {
            me.relayed_peer_pings.remove(at);
            if let Some(relay) = &me.relay {
                relay.wake_reader();
            }
        }
        drop(me);
        self.queue(ControlFrame::Pong(payload));
    }

    /// Queues a frame of a type HTTP/2 doesn't define, its stream renumbered as
    /// [`Inner::recorded_stream`] does when it goes out; none for a stream of a request not
    /// sent here.
    pub(crate) fn send_unknown(&self, kind: u8, flags: u8, stream_id: u32, payload: Bytes) {
        self.queue(ControlFrame::Unknown(kind, flags, stream_id, payload));
    }

    /// Makes the request recorded as `recorded`, if sent here, reset with `reason` rather
    /// than its own should its handles be dropped before it ends or reset it, at once if it
    /// went out whole, else once it does (see `StreamRef::send_data`); if sent here later,
    /// reset so as it goes out when it has no body (see [`Self::send_request`]).
    pub(crate) fn cancel_with(&self, recorded: u32, reason: Reason) {
        let mut me = self.inner.lock();
        let Some(id) = me.opened_stream(recorded) else {
            if me.cancels.len() == RECORDED_STREAMS {
                me.cancels.pop_front();
            }
            me.cancels.push_back((recorded, reason));
            return;
        };
        let me = &mut *me;
        if let Some(mut stream) = me.store.find_mut(&id) {
            stream.cancel_reason = Some(reason);
            // Its body, which would end with the reset, ended already, or its handles,
            // dropped, leave it to end with the connection.
            if (stream.state.is_send_closed() || (me.ends_streams && stream.ref_count == 0))
                && !stream.state.is_closed()
            {
                me.resets.push(id);
                if let Some(task) = me.actions.task.take() {
                    task.wake();
                }
            }
        }
    }

    /// Hands the frames the peer sends past its connection `preface` from now on to the
    /// caller (see [`Inner::relay`]), which relays their acknowledgements.
    pub(crate) fn relay_received(&self, preface: ReceivedPreface) -> RelayedFrames {
        let mut me = self.inner.lock();
        // The caller relaying so far relays no more, as though it dropped its frames.
        if me.relay.is_some() {
            me.end_relay();
        }
        let frames = Arc::new(Mutex::new(RelayedQueue {
            frames: std::mem::take(&mut me.unrelayed_acks),
            ended: me.actions.conn_error.is_some(),
            ..RelayedQueue::default()
        }));
        preface.relayed();
        me.relay = Some(Relay {
            frames: Arc::clone(&frames),
            preface,
        });
        RelayedFrames {
            frames,
            inner: Arc::clone(&self.inner),
        }
    }

    /// Ready once the frames it queued (see [`Queued`]) leave room for more, fewer and
    /// smaller than it lets wait their turn, or the connection sends nothing more (see
    /// [`Inner::finished`]); a peer's graceful GOAWAY, after which the requests up to its
    /// last stream go on, leaves the room as it was.
    pub(crate) fn poll_room(&self, cx: &mut Context) -> Poll<()> {
        let mut me = self.inner.lock();
        if !me.backlogged() || me.finished() {
            return Poll::Ready(());
        }
        if !me.room_tasks.iter().any(|task| task.will_wake(cx.waker())) {
            me.room_tasks.push(cx.waker().clone());
        }
        Poll::Pending
    }

    /// The error code of the GOAWAY the peer sent with one, if it did.
    pub(crate) fn go_away_error(&self) -> Option<Reason> {
        self.inner.lock().go_away_error
    }

    /// The flow-controlled octets of the DATA frames the connection sent so far.
    pub(crate) fn data_sent(&self) -> u64 {
        self.inner.lock().actions.send.data_sent()
    }

    /// Whether the request recorded as `recorded` went out on this connection.
    pub(crate) fn carries(&self, recorded: u32) -> bool {
        self.inner.lock().opened_stream(recorded).is_some()
    }

    /// Queues `priority`, renumbered as [`Inner::recorded_stream`] does when it goes out; a
    /// dependency on a stream this connection lacks is on the root instead, and a stream it
    /// lacks gets none.
    pub(crate) fn send_priority(&self, priority: frame::Priority) {
        self.queue(ControlFrame::Priority(priority));
    }

    /// Queues a PRIORITY_UPDATE frame (RFC 9218) giving `stream_id` the priority
    /// `field_value`, renumbered as [`Inner::recorded_stream`] does when it goes out; none
    /// for a stream this connection lacks.
    pub(crate) fn send_priority_update(&self, stream_id: u32, field_value: &[u8]) {
        self.queue(ControlFrame::PriorityUpdate(
            stream_id,
            Bytes::copy_from_slice(field_value),
        ));
    }

    /// Queues a WINDOW_UPDATE of `increment` for the connection (`stream_id` 0) or the
    /// request recorded as `stream_id`, whose window it grows as it goes out; none for a
    /// request not sent here.
    pub(crate) fn send_window_update(&self, stream_id: u32, increment: WindowSize) {
        self.queue(ControlFrame::WindowUpdate(stream_id, increment));
    }

    /// Queues a GOAWAY frame of `reason` and `debug_data` naming `last_stream_id`, a request's
    /// renumbered as [`Inner::recorded_stream`] does when it goes out; the connection's close
    /// then sends no GOAWAY of its own.
    pub(crate) fn send_go_away(&self, last_stream_id: u32, reason: Reason, debug_data: &[u8]) {
        self.queue(ControlFrame::GoAway(
            last_stream_id,
            reason,
            Bytes::copy_from_slice(debug_data),
        ));
    }

    /// Leaves closing the connection to its caller: it sends no GOAWAY of its own, and stays
    /// open past the peer's until the peer closes it or its handles are dropped.
    pub(crate) fn leave_close_to_caller(&self) {
        self.inner.lock().leaves_close = true;
    }

    /// Has the streams dropped, or whose bodies fail, from now on end with the connection
    /// rather than be reset, but for those [`Self::cancel_with`] gave a reason.
    pub(crate) fn end_streams_with_connection(&self) {
        self.inner.lock().ends_streams = true;
    }

    /// Calls `go_away` with each GOAWAY the peer sends: its last stream, numbered as
    /// [`Inner::recorded_id`] does, its error code, its debug data, the open requests sent
    /// here past that stream, which it leaves unprocessed, and where it came in the
    /// response to each request sent here up to that stream, as recorded.
    pub(crate) fn on_go_away(
        &self,
        go_away: impl Fn(u32, Reason, Bytes, &[u32], &[(u32, ResponsePosition)])
        + std::marker::Send
        + Sync
        + 'static,
    ) {
        self.inner.lock().go_away_hook = Some(GoAwayHook(Arc::new(go_away)));
    }

    /// Calls `error` with the error code of the GOAWAY the connection sends on the
    /// connection error it detects in what the peer sent, if it does.
    pub(crate) fn on_connection_error(
        &self,
        error: impl FnOnce(Reason) + std::marker::Send + 'static,
    ) {
        self.inner.lock().error_hook = Some(ErrorHook(Box::new(error)));
    }

    /// Resolves once the frames queued (see [`Queued`]) went out on the transport, and the
    /// requests on their way here (see [`Self::expect_request`]) were sent here, or the
    /// connection ended.
    pub(crate) async fn sent(&self) {
        std::future::poll_fn(|cx| {
            let mut me = self.inner.lock();
            if (me.control.is_empty() && !me.control_unflushed && me.expected.is_empty())
                || me.actions.conn_error.is_some()
            {
                return Poll::Ready(());
            }
            me.sent_tasks.push(cx.waker().clone());
            Poll::Pending
        })
        .await
    }

    /// Queues `frames` to go out right ahead of the next request's HEADERS, after the
    /// preface frames still waiting for it, as those do.
    pub(crate) fn send_before_next_request(&self, frames: Vec<PrefaceFrame>) {
        self.inner.lock().preface_frames.extend(frames);
    }

    /// Tells that the request recorded as `recorded` won't be sent on this connection, so
    /// the frames following it (see [`Queued`]) no longer wait for it.
    pub(crate) fn release_request(&self, recorded: u32) {
        let mut me = self.inner.lock();
        me.held.retain(|held| *held != recorded);
        if me.opened_stream(recorded).is_some() || me.released.contains(&recorded) {
            return;
        }
        if me.released.len() == RECORDED_STREAMS {
            me.released.pop_front();
        }
        me.released.push_back(recorded);
        if let Some(task) = me.actions.task.take() {
            task.wake();
        }
    }

    /// Tells that the request recorded as `recorded` is held before it goes out, here or on
    /// another connection: the frames following it (see [`Queued`]) don't wait for it, but
    /// those about its stream do, until its HEADERS went out here or it is released (see
    /// [`Self::release_request`]).
    pub(crate) fn hold_request(&self, recorded: u32) {
        let mut me = self.inner.lock();
        if me.opened_stream(recorded).is_some() {
            return;
        }
        if me.held.len() == RECORDED_STREAMS {
            me.held.pop_front();
        }
        me.held.push_back(recorded);
        if let Some(task) = me.actions.task.take() {
            task.wake();
        }
    }

    /// Tells that the request recorded as `recorded` is on its way to this connection: until
    /// it is sent here, or the [`ExpectedRequest`] returned is dropped, the frames following
    /// a later request that don't wait for that one's HEADERS here (it was released or held,
    /// see [`Self::release_request`]) wait for this one's (see [`Inner::sent_before`]).
    pub(crate) fn expect_request(&self, recorded: u32) -> ExpectedRequest {
        static TOKENS: AtomicU64 = AtomicU64::new(0);
        let token = TOKENS.fetch_add(1, Ordering::Relaxed);
        self.inner.lock().expected.push((token, recorded));
        ExpectedRequest {
            inner: Arc::downgrade(&self.inner),
            token,
        }
    }

    /// Makes the receive window of the request recorded as `recorded`, if sent here, grow
    /// only by the WINDOW_UPDATEs [`Self::send_window_update`] sends, as the connection's
    /// does for the data it receives (see [`FlowControl::set_mirror`]).
    pub(crate) fn mirror_stream_window(&self, recorded: u32) {
        let mut me = self.inner.lock();
        let me = &mut *me;
        let Some(stream_id) = me.opened_stream(recorded) else {
            return;
        };
        // A response received whole closed its stream, whose data may not be taken yet.
        if let Some(mut stream) = me.store.find_held_mut(&stream_id) {
            stream.recv_flow.set_mirror();
            me.actions
                .recv
                .announce_window_at_once(&mut me.actions.task);
        }
    }

    /// Whether the request recorded as `recorded` went out here with its body laid out as
    /// a [`SendBodyLayout`] said, so with the padding of the frames it gave.
    pub(crate) fn lays_out_body(&self, recorded: u32) -> bool {
        let mut me = self.inner.lock();
        let Some(stream_id) = me.opened_stream(recorded) else {
            return false;
        };
        me.store
            .find_held_mut(&stream_id)
            .is_some_and(|stream| stream.body_layout.is_some())
    }

    /// Queues `frame` for the connection's task, waking it; none once the connection sends
    /// nothing more (see [`Inner::finished`]).
    fn queue(&self, frame: ControlFrame) {
        let mut me = self.inner.lock();
        if me.finished() {
            return;
        }
        // A GOAWAY supersedes one queued that didn't go out yet (RFC 9113 §6.8).
        if matches!(frame, ControlFrame::GoAway(..))
            && let Some(at) = me
                .control
                .iter()
                .position(|queued| matches!(queued.frame, ControlFrame::GoAway(..)))
        {
            let superseded = me.control.remove(at).expect("a frame is queued");
            me.control_octets -= superseded.frame.octets();
        }
        me.control_octets += frame.octets();
        me.control.push_back(Queued {
            after: self.after,
            frame,
        });
        if let Some(task) = me.actions.task.take() {
            task.wake();
        }
    }
}

/// `dependency` depending on `id`, a stream renumbered for `stream`'s priority, instead: on
/// the root when it's none, or `stream` itself.
fn renumbered_dependency(
    dependency: StreamDependency,
    id: Option<StreamId>,
    stream: StreamId,
) -> StreamDependency {
    dependency.depending_on(id.filter(|id| *id != stream).unwrap_or(StreamId::ZERO))
}

/// `frame` as a frame to send.
fn leading_frame<B>(frame: frame::Leading) -> Frame<B> {
    match frame {
        frame::Leading::Priority(frame) => frame.into(),
        frame::Leading::WindowUpdate(frame) => frame.into(),
        frame::Leading::Settings(frame) => frame.into(),
        frame::Leading::Ping(frame) => frame.into(),
        frame::Leading::Unknown(frame) => frame.into(),
        frame::Leading::GoAway(frame) => frame.into(),
        frame::Leading::RelayedAck(_) => frame::Settings::ack().into(),
        frame::Leading::EmptyData(..) => unreachable!("a control frame is no DATA frame"),
    }
}

impl Inner {
    /// Resets the stream `key` refers to, whose request just ended, as its client reset it
    /// before then (see [`Control::cancel_with`]): the client's reset followed its end. A
    /// stream its response ended already is left closed.
    fn reset_as_client_did<B>(&mut self, key: store::Key, send_buffer: &mut Buffer<Frame<B>>) {
        let stream = self.store.resolve(key);
        if let (Some(reason), false) = (stream.cancel_reason, stream.state.is_closed())
            && let Err(crate::proto::error::GoAway { .. }) = self.actions.send_reset(
                stream,
                reason,
                Initiator::User,
                &mut self.counts,
                send_buffer,
            )
        {
            unreachable!("Initiator::User should not error sending reset");
        }
    }

    /// Writes the queued frames (see [`Queued`]) whose turn came, in order, the relayed
    /// SETTINGS an acknowledgement among them acknowledges applying as it goes.
    fn buffer_control<T, B>(
        &mut self,
        send_buffer: &mut Buffer<Frame<B>>,
        dst: &mut Codec<T, Prioritized<B>>,
    ) -> Result<BufferStatus, Error>
    where
        T: AsyncWrite + Unpin,
        B: Buf,
    {
        for id in std::mem::take(&mut self.resets) {
            if let Some(stream) = self.store.find_mut(&id) {
                let reason = stream.cancel_reason.unwrap_or(Reason::CANCEL);
                if let Err(crate::proto::error::GoAway { .. }) = self.actions.send_reset(
                    stream,
                    reason,
                    Initiator::User,
                    &mut self.counts,
                    send_buffer,
                ) {
                    unreachable!("Initiator::User should not error sending reset");
                }
            }
        }
        let mut at = 0;
        while let Some(queued) = self.control.get(at) {
            if !self.follows(queued.after) {
                break;
            }
            // One about a held request's stream waits for it, the frames after it don't.
            if self.awaits_held(&queued.frame, 0) {
                at += 1;
                continue;
            }
            if !dst.has_send_capacity() {
                return Ok(BufferStatus::CodecFull);
            }
            let queued = self.control.remove(at).expect("a frame is queued");
            self.control_octets -= queued.frame.octets();
            let acknowledges = matches!(queued.frame, ControlFrame::SettingsAck);
            if let Some(frame) = self.control_frame(queued.frame) {
                dst.buffer(leading_frame(frame))
                    .expect("invalid control frame");
                self.control_unflushed = true;
            }
            if acknowledges && let Some(settings) = self.pop_relayed_settings() {
                self.apply_relayed_settings(&settings, send_buffer, dst)?;
            }
        }
        if !self.backlogged() {
            for task in self.room_tasks.drain(..) {
                task.wake();
            }
        }
        Ok(BufferStatus::Complete)
    }

    /// Whether the frames a [`Control`] queued are as many, or as large, as it lets wait
    /// their turn.
    fn backlogged(&self) -> bool {
        self.control.len() >= CONTROL_FRAMES || self.control_octets >= CONTROL_OCTETS
    }

    /// Whether the connection sends nothing more that counts: it ended, or failed, or its
    /// peer sent a GOAWAY with an error code.
    fn finished(&self) -> bool {
        self.ended || self.go_away_error.is_some()
    }

    /// The earliest relayed SETTINGS frame awaiting the relayed peer's acknowledgement, which
    /// its acknowledgement going out takes.
    fn pop_relayed_settings(&mut self) -> Option<frame::Settings> {
        let settings = self.relayed_settings.pop_front()?;
        self.relayed_settings_octets -= settings.payload_len();
        Some(settings)
    }

    /// Applies `settings`, a relayed SETTINGS frame of the peer's whose acknowledgement
    /// just went out (see [`Control::send_settings_ack`]): the frames written from now on
    /// follow it, those before didn't, as the peer expects.
    fn apply_relayed_settings<T, B>(
        &mut self,
        settings: &frame::Settings,
        send_buffer: &mut Buffer<Frame<B>>,
        dst: &mut Codec<T, Prioritized<B>>,
    ) -> Result<(), Error>
    where
        T: AsyncWrite + Unpin,
        B: Buf,
    {
        if let Some(val) = settings.header_table_size() {
            if let Some(lowest) = settings.lowest_header_table_size() {
                dst.set_send_header_table_size(lowest as usize);
            }
            dst.set_send_header_table_size(val as usize);
        }
        if let Some(val) = settings.max_frame_size() {
            dst.set_max_send_frame_size(val as usize);
        }
        self.apply_relayed_stream_settings(settings, send_buffer)
    }

    /// Applies `settings`, as [`Self::apply_relayed_settings`] does, but to the codec,
    /// which applied them as their acknowledgement went out leading a request's HEADERS.
    fn apply_relayed_stream_settings<B>(
        &mut self,
        settings: &frame::Settings,
        send_buffer: &mut Buffer<Frame<B>>,
    ) -> Result<(), Error> {
        self.counts.apply_remote_settings(settings, false);
        self.actions.send.apply_remote_settings(
            settings,
            send_buffer,
            &mut self.store,
            &mut self.counts,
            &mut self.actions.task,
        )?;
        if let Some(relay) = &self.relay {
            relay.wake_reader();
        }
        Ok(())
    }

    /// Relays the peer's frames no longer (see [`Control::relay_received`]), acknowledging
    /// the relayed SETTINGS and PINGs whose acknowledgements the relayed peer didn't send.
    fn end_relay(&mut self) {
        if let Some(relay) = self.relay.take() {
            relay.end();
            relay.wake_reader();
        }
        // The relayed peer's acknowledgements waiting for a request that may never go out
        // here give way to the connection's own.
        let mut queued = 0;
        let mut at = 0;
        while let Some(waiting) = self.control.get(at) {
            if !matches!(waiting.frame, ControlFrame::SettingsAck) {
                at += 1;
            } else if self.follows(waiting.after) {
                queued += 1;
                at += 1;
            } else {
                let dropped = self.control.remove(at).expect("a frame is queued");
                self.control_octets -= dropped.frame.octets();
            }
        }
        let acks = self.relayed_settings.len().saturating_sub(queued);
        let pongs = std::mem::take(&mut self.relayed_peer_pings);
        // Ahead of the frames queued, which may wait for a request that never opens.
        let mut control: VecDeque<Queued> = std::iter::repeat_with(|| ControlFrame::SettingsAck)
            .take(acks)
            .chain(pongs.into_iter().map(ControlFrame::Pong))
            .map(|frame| Queued { after: 0, frame })
            .collect();
        control.append(&mut self.control);
        self.control = control;
        if let Some(task) = self.actions.task.take() {
            task.wake();
        }
    }

    /// Whether `frame` is about the stream of a held request but `except` (see
    /// [`Control::hold_request`]) whose HEADERS didn't go out here yet, so waits for it.
    fn awaits_held(&self, frame: &ControlFrame, except: u32) -> bool {
        let recorded = match frame {
            ControlFrame::Unknown(_, _, stream_id, _)
            | ControlFrame::PriorityUpdate(stream_id, _)
            | ControlFrame::WindowUpdate(stream_id, _) => *stream_id,
            ControlFrame::Priority(priority) => priority.stream_id().into(),
            _ => return false,
        };
        recorded != 0
            && recorded != except
            && self.held.contains(&recorded)
            && self
                .opened_stream(recorded)
                .is_none_or(|opened| opened > self.actions.send.headers_sent())
    }

    /// Whether the frames following the request recorded as `after` may go out (see
    /// [`Queued::after`]).
    fn follows(&self, after: u32) -> bool {
        after == 0
            || ((self.released.contains(&after) || self.held.contains(&after))
                && self.sent_before(after))
            || match self.opened_stream(after) {
                Some(opened) => opened <= self.actions.send.headers_sent(),
                None => self
                    .recorded_streams
                    .iter()
                    .any(|(recorded, _)| *recorded > after),
            }
    }

    /// `frame` as this connection sends it, its streams renumbered (see
    /// [`Self::recorded_stream`]) and a WINDOW_UPDATE's window grown by its increment;
    /// `None` for one about a request this connection didn't send, or an increment the
    /// window can't take.
    fn control_frame(&mut self, frame: ControlFrame) -> Option<frame::Leading> {
        Some(match frame {
            ControlFrame::Settings(frame) => frame::Leading::Settings(frame),
            ControlFrame::SettingsAck => frame::Leading::Settings(frame::Settings::ack()),
            ControlFrame::Ping(payload) => {
                self.sent_relayed_ping(payload);
                frame::Leading::Ping(frame::Ping::new(payload))
            }
            ControlFrame::Pong(payload) => frame::Leading::Ping(frame::Ping::pong(payload)),
            ControlFrame::Unknown(kind, flags, stream_id, payload) => {
                let stream_id = match stream_id {
                    0 => 0,
                    id => self.recorded_stream(id)?.into(),
                };
                frame::Leading::Unknown(frame::Unknown::new(kind, flags, stream_id, payload))
            }
            ControlFrame::Priority(priority) => {
                let stream_id = self.recorded_stream(priority.stream_id().into())?;
                let dependency = priority.dependency();
                frame::Leading::Priority(frame::Priority::new(
                    stream_id,
                    renumbered_dependency(
                        dependency,
                        self.recorded_stream(dependency.dependency_id().into()),
                        stream_id,
                    ),
                ))
            }
            ControlFrame::PriorityUpdate(stream_id, field_value) => {
                let stream_id = self.recorded_stream(stream_id)?;
                let payload = [&u32::from(stream_id).to_be_bytes()[..], &field_value[..]].concat();
                frame::Leading::Unknown(frame::Unknown::new(PRIORITY_UPDATE, 0, 0, payload.into()))
            }
            ControlFrame::WindowUpdate(0, increment) => {
                self.actions.recv.inc_connection_window([increment]).ok()?;
                frame::Leading::WindowUpdate(frame::WindowUpdate::new(StreamId::ZERO, increment))
            }
            ControlFrame::WindowUpdate(stream_id, increment) => {
                let stream_id = self.opened_stream(stream_id)?;
                if let Some(mut stream) = self.store.find_mut(&stream_id) {
                    if stream.own_window {
                        return None;
                    }
                    stream.recv_flow.inc_recv_window(increment).ok()?;
                }
                frame::Leading::WindowUpdate(frame::WindowUpdate::new(stream_id, increment))
            }
            ControlFrame::GoAway(last_stream_id, reason, debug_data) => {
                self.went_away = true;
                // A client-initiated stream is a request's.
                let renumbered = Some(last_stream_id)
                    .filter(|id| id % 2 == 1)
                    .and_then(|id| self.recorded_stream(id));
                frame::Leading::GoAway(frame::GoAway::with_debug_data(
                    renumbered.unwrap_or(StreamId::from(last_stream_id)),
                    reason,
                    debug_data,
                ))
            }
        })
    }

    /// Hands `frame`, just received, to the caller relaying the frames past the peer's
    /// connection preface (see [`Control::relay_received`]), if there is one and the
    /// preface didn't take it, a request's stream numbered as it was recorded (see
    /// [`HeadersFrameOptions::recorded_stream_id`]); a WINDOW_UPDATE or unknown frame for a
    /// stream of no such request goes to no one. Whether it did; a caller gone relays nothing more.
    fn relay(&mut self, mut frame: LoggedFrame) -> bool {
        let Some(relay) = &self.relay else {
            return false;
        };
        if relay.preface.took_latest() {
            return false;
        }
        // Its grants for an own window are for the data sent here, not the relayed peer's.
        if let LoggedFrame::WindowUpdate { stream_id, .. } = frame
            && matches!(self.store.find_mut(&StreamId::from(stream_id)), Some(stream) if stream.own_window)
        {
            return false;
        }
        match &mut frame {
            LoggedFrame::WindowUpdate { stream_id, .. }
            | LoggedFrame::Unknown { stream_id, .. }
                if *stream_id != 0 =>
            {
                match self.recorded_request(StreamId::from(*stream_id)) {
                    Some(recorded) => *stream_id = recorded,
                    None => {
                        tracing::debug!(
                            stream_id = *stream_id,
                            "frame on a stream of no recorded request"
                        );
                        return false;
                    }
                }
            }
            LoggedFrame::Priority {
                stream_id,
                priority,
            } => {
                let recorded = |id: u32| match id {
                    0 => Some(0),
                    id => self.recorded_request(StreamId::from(id)),
                };
                match (recorded(*stream_id), recorded(priority.dependency)) {
                    (Some(recorded), Some(dependency)) => {
                        *stream_id = recorded;
                        priority.dependency = dependency;
                    }
                    _ => {
                        tracing::debug!(
                            stream_id = *stream_id,
                            "PRIORITY about a stream of no recorded request"
                        );
                        return false;
                    }
                }
            }
            _ => {}
        }
        if let LoggedFrame::Ping {
            ack: false,
            payload,
        } = frame
        {
            self.relayed_peer_pings.push_back(payload);
        }
        relay.push(frame);
        true
    }

    /// Hands `ack`, the peer's acknowledgement of a SETTINGS frame or PING sent for a
    /// relaying caller, to that caller (see [`Self::relay`]), or keeps it for the caller
    /// relaying from now on, as the first frames it gets, while none does yet.
    fn relay_ack(&mut self, ack: LoggedFrame) {
        if self.relay.is_none() {
            if self.unrelayed_acks.len() == RELAYED_PINGS {
                self.unrelayed_acks.pop_front();
            }
            self.unrelayed_acks.push_back(ack);
            return;
        }
        self.relay(ack);
    }

    /// Notes a PING carrying `payload` sent for a relaying caller, awaiting its
    /// acknowledgement.
    fn sent_relayed_ping(&mut self, payload: [u8; 8]) {
        if self.relayed_pings.len() == RELAYED_PINGS {
            self.relayed_pings.pop_front();
            self.unrecorded_pings += 1;
        }
        self.relayed_pings.push_back(payload);
    }

    /// The request, as recorded (see [`HeadersFrameOptions::recorded_stream_id`]), that went
    /// out on `opened` here, if one did.
    fn recorded_request(&self, opened: StreamId) -> Option<u32> {
        self.recorded_streams
            .iter()
            .rev()
            .find(|(_, id)| *id == opened)
            .map(|(recorded, _)| *recorded)
    }

    /// Whether the requests recorded below `after` that come here went out as far as they go
    /// now: none is still on its way (see [`Control::expect_request`]) nor has its HEADERS
    /// waiting to go. While the peer's limit on concurrent streams keeps one from opening,
    /// which those behind it wait for too, they needn't: the peer's streams may need the
    /// frames following them to end.
    fn sent_before(&self, after: u32) -> bool {
        if self.actions.send.has_pending_open(&self.store)
            && !self.counts.can_inc_num_send_streams()
        {
            return true;
        }
        let headers_sent = self.actions.send.headers_sent();
        !self.expected.iter().any(|(_, expected)| *expected < after)
            && self.recorded_streams.iter().all(|(recorded, opened)| {
                *recorded >= after
                    || *opened <= headers_sent
                    || !self
                        .store
                        .find(opened)
                        .is_some_and(|stream| stream.is_pending_open || stream.is_pending_send)
            })
    }

    /// The stream the request recorded as `recorded` (see
    /// [`HeadersFrameOptions::recorded_stream_id`]) went out on here, if it did.
    fn opened_stream(&self, recorded: u32) -> Option<StreamId> {
        self.recorded_streams
            .iter()
            .rev()
            .find(|(id, _)| *id == recorded)
            .map(|(_, opened)| *opened)
    }

    /// `id`, a stream of this connection's, numbered as the connection requests were
    /// recorded on numbered it: as the latest request sent here on it or below it was (see
    /// [`HeadersFrameOptions::recorded_stream_id`]); `id` itself when none was, and for the
    /// highest stream.
    fn recorded_id(&self, id: StreamId) -> u32 {
        if id == StreamId::MAX {
            return id.into();
        }
        self.recorded_streams
            .iter()
            .filter(|(_, opened)| *opened <= id)
            .map(|(recorded, _)| *recorded)
            .max()
            .unwrap_or(id.into())
    }

    /// The stream this connection uses for `id`, a stream as the connection requests were
    /// recorded on numbered it: that of the request recorded as `id` (see
    /// [`HeadersFrameOptions::recorded_stream_id`]); `id` itself below the first request's
    /// (see [`Self::first_request`]), a stream only PRIORITY frames name; and past the
    /// latest such request's, a
    /// stream no request opened yet, as far past the stream that request went out on, as
    /// requests sent in order open it. `None` for a stream of a request not sent here.
    fn recorded_stream(&self, id: u32) -> Option<StreamId> {
        let Some(first) = self.first_request() else {
            return Some(StreamId::from(id));
        };
        if id < first {
            return Some(StreamId::from(id));
        }
        if let Some(opened) = self.opened_stream(id) {
            return Some(opened);
        }
        let (latest, opened) = self
            .recorded_streams
            .iter()
            .max_by_key(|(recorded, _)| *recorded)?;
        (id > *latest).then(|| {
            StreamId::from(
                (id - latest).saturating_add(u32::from(*opened)) & u32::from(StreamId::MAX),
            )
        })
    }

    /// The stream of the first request, as the connection requests were recorded on
    /// numbered it (see [`HeadersFrameOptions::first_recorded_stream_id`]), else of the
    /// first recorded here: those below it are idle streams.
    fn first_request(&self) -> Option<u32> {
        self.first_recorded
            .or_else(|| self.recorded_streams.front().map(|(id, _)| *id))
    }

    /// The stream this connection uses for `id`, a stream as the connection a request was
    /// recorded on numbered it, where that request (`recorded`) is sent as `opened` (see
    /// [`HeadersFrameOptions::recorded_stream_id`]); `None` for a stream of a request not
    /// sent here.
    fn renumber(&self, id: u32, recorded: u32, opened: StreamId) -> Option<StreamId> {
        if id == 0 {
            return Some(StreamId::ZERO);
        }
        if id == recorded {
            return Some(opened);
        }
        if id > recorded {
            return Some(StreamId::from(
                (id - recorded).saturating_add(opened.into()) & u32::from(StreamId::MAX),
            ));
        }
        if id < self.first_request().unwrap_or(recorded) {
            return Some(StreamId::from(id));
        }
        self.opened_stream(id)
    }

    /// `payload`, a PRIORITY_UPDATE frame's, with its prioritized stream renumbered (see
    /// [`Self::renumber`]); `None` for a stream of a request not sent here.
    fn renumber_priority_update(
        &self,
        payload: Bytes,
        recorded: u32,
        opened: StreamId,
    ) -> Option<Bytes> {
        if payload.len() < 4 {
            return Some(payload);
        }
        let mut field_value = payload;
        let id = field_value.get_u32() & u32::from(StreamId::MAX);
        let id = u32::from(self.renumber(id, recorded, opened)?);
        Some([&id.to_be_bytes()[..], &field_value[..]].concat().into())
    }

    /// `priority` with its stream and dependency renumbered (see [`Self::renumber`]);
    /// `None` for a stream of a request not sent here.
    fn renumber_priority(
        &self,
        priority: frame::Priority,
        recorded: u32,
        opened: StreamId,
    ) -> Option<frame::Priority> {
        let stream_id = self.renumber(priority.stream_id().into(), recorded, opened)?;
        let dependency = priority.dependency();
        Some(frame::Priority::new(
            stream_id,
            renumbered_dependency(
                dependency,
                self.renumber(dependency.dependency_id().into(), recorded, opened),
                stream_id,
            ),
        ))
    }

    fn new(peer: peer::Dyn, config: Config) -> Arc<Mutex<Self>> {
        Arc::new(Mutex::new(Inner {
            counts: Counts::new(peer, &config),
            actions: Actions {
                recv: Recv::new(peer, &config),
                send: Send::new(&config),
                task: None,
                conn_error: None,
            },
            store: Store::new(),
            refs: 1,
            headers_priority_policy: config.headers_priority_policy,
            headers_pseudo_order: config.headers_pseudo_order,
            preface_frames: config.preface_frames,
            settings_acks: 0,
            control: VecDeque::new(),
            released: VecDeque::new(),
            held: VecDeque::new(),
            cancels: VecDeque::new(),
            expected: Vec::new(),
            resets: Vec::new(),
            went_away: false,
            leaves_close: false,
            ends_streams: false,
            go_away_hook: None,
            error_hook: None,
            control_unflushed: false,
            sent_tasks: Vec::new(),
            room_tasks: Vec::new(),
            ended: false,
            go_away_error: None,
            frame_log: config.frame_log,
            received_frame_log: config.received_frame_log,
            recorded_streams: VecDeque::new(),
            recorded_numbering: None,
            first_recorded: None,
            relay: None,
            relayed_pings: VecDeque::new(),
            unrecorded_pings: 0,
            unrelayed_acks: VecDeque::new(),
            relayed_settings: VecDeque::new(),
            relayed_settings_octets: 0,
            relayed_peer_pings: VecDeque::new(),
            control_octets: 0,
        }))
    }

    fn recv_headers<B>(
        &mut self,
        peer: peer::Dyn,
        send_buffer: &SendBuffer<B>,
        frame: frame::Headers,
    ) -> Result<RecvOutcome, Error> {
        let id = frame.stream_id();

        // The GOAWAY process has begun. All streams with a greater ID than
        // specified as part of GOAWAY should be ignored.
        if id > self.actions.recv.max_stream_id() {
            tracing::trace!(
                "id ({:?}) > max_stream_id ({:?}), ignoring HEADERS",
                id,
                self.actions.recv.max_stream_id()
            );
            return Ok(RecvOutcome::Processed);
        }

        let key = match self.store.find_entry(id) {
            Entry::Occupied(e) => e.key(),
            Entry::Vacant(e) => {
                // Client: it's possible to send a request, and then send
                // a RST_STREAM while the response HEADERS were in transit.
                //
                // Server: we can't reset a stream before having received
                // the request headers, so don't allow.
                if !peer.is_server() {
                    if self.counts.reset_forgotten(id) {
                        tracing::trace!("recv_headers for reset stream={:?}, ignoring", id);
                        return Ok(RecvOutcome::Processed);
                    }
                    // This may be response headers for a stream we've already
                    // forgotten about...
                    if self.actions.may_have_forgotten_stream(peer, id) {
                        tracing::debug!(
                            "recv_headers for old stream={:?}, sending STREAM_CLOSED",
                            id,
                        );
                        return Err(Error::library_reset(id, Reason::STREAM_CLOSED));
                    }
                }

                match self
                    .actions
                    .recv
                    .open(id, Open::Headers, &mut self.counts)?
                {
                    Some(stream_id) => {
                        let stream = Stream::new(
                            stream_id,
                            self.actions.send.init_window_sz(),
                            self.actions.recv.init_window_sz(),
                        );

                        e.insert(stream)
                    }
                    None => return Ok(RecvOutcome::Refused(id)),
                }
            }
        };

        let stream = self.store.resolve(key);

        if stream.is_pending_open {
            proto_err!(conn: "recv_headers: received frame on idle stream {:?}", id);
            return Err(Error::library_go_away(Reason::PROTOCOL_ERROR));
        }

        if stream.state.is_local_error() {
            // Locally reset streams must ignore frames "for some time".
            // This is because the remote may have sent trailers before
            // receiving the RST_STREAM frame.
            tracing::trace!("recv_headers; ignoring trailers on {:?}", stream.id);
            return Ok(RecvOutcome::Processed);
        }

        let actions = &mut self.actions;

        self.counts.transition(stream, |counts, stream| {
            tracing::trace!(
                "recv_headers; stream={:?}; state={:?}",
                stream.id,
                stream.state
            );

            let res = if stream.state.is_recv_headers() {
                match actions.recv.recv_headers(frame, stream, counts) {
                    Ok(()) => Ok(()),
                    Err(RecvHeaderBlockError::Oversize) => {
                        if peer.is_server() {
                            let mut resp = frame::Headers::new(
                                stream.id,
                                frame::Pseudo::response(
                                    ::http::StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
                                ),
                                HeaderMap::new(),
                            );
                            resp.set_end_stream();
                            let mut send_buffer = send_buffer.inner.lock();
                            let sent = actions.send.send_headers(
                                resp,
                                &mut send_buffer,
                                stream,
                                counts,
                                &mut actions.task,
                            );
                            debug_assert!(sent.is_ok(), "oversize response should not fail");

                            actions.send.schedule_implicit_reset(
                                stream,
                                Reason::PROTOCOL_ERROR,
                                counts,
                                &mut actions.task,
                            );

                            actions.recv.enqueue_reset_expiration(stream, counts);

                            Ok(())
                        } else {
                            Err(Error::library_reset(stream.id, Reason::PROTOCOL_ERROR))
                        }
                    },
                    Err(RecvHeaderBlockError::State(err)) => Err(err),
                }
            } else {
                if !frame.is_end_stream() {
                    // Receiving trailers that don't set EOS is a "malformed"
                    // message. Malformed messages are a stream error.
                    proto_err!(stream: "recv_headers: trailers frame was not EOS; stream={:?}", stream.id);
                    return Err(Error::library_reset(stream.id, Reason::PROTOCOL_ERROR));
                }

                actions.recv.recv_trailers(frame, stream)
            };

            actions.reset_on_recv_stream_err_deferred(send_buffer, stream, counts, res)
        })?;

        Ok(RecvOutcome::Processed)
    }

    fn recv_data<B>(
        &mut self,
        peer: peer::Dyn,
        send_buffer: &SendBuffer<B>,
        frame: frame::Data,
    ) -> Result<(), Error> {
        let id = frame.stream_id();

        let stream = match self.store.find_mut(&id) {
            Some(stream) => stream,
            None => {
                // The GOAWAY process has begun. All streams with a greater ID
                // than specified as part of GOAWAY should be ignored.
                if id > self.actions.recv.max_stream_id() {
                    tracing::trace!(
                        "id ({:?}) > max_stream_id ({:?}), ignoring DATA",
                        id,
                        self.actions.recv.max_stream_id()
                    );

                    // We still need to account for connection-level flow control.
                    let sz = frame.flow_controlled_len();
                    assert!(sz <= super::MAX_WINDOW_SIZE as usize);
                    let sz = sz as WindowSize;
                    self.actions.recv.ignore_data(sz)?;

                    return Ok(());
                }

                if self.counts.reset_forgotten(id) {
                    tracing::trace!("recv_data for reset stream={:?}, ignoring", id);
                    let sz = frame.flow_controlled_len() as WindowSize;
                    self.actions.recv.ignore_data(sz)?;
                    return Ok(());
                }

                if self.actions.may_have_forgotten_stream(peer, id) {
                    tracing::debug!("recv_data for old stream={:?}, sending STREAM_CLOSED", id,);

                    let sz = frame.flow_controlled_len();
                    // This should have been enforced at the codec::FramedRead layer, so
                    // this is just a sanity check.
                    assert!(sz <= super::MAX_WINDOW_SIZE as usize);
                    let sz = sz as WindowSize;
                    self.actions.recv.ignore_data(sz)?;

                    return Err(Error::library_reset(id, Reason::STREAM_CLOSED));
                }

                proto_err!(conn: "recv_data: stream not found; id={:?}", id);
                return Err(Error::library_go_away(Reason::PROTOCOL_ERROR));
            }
        };

        let actions = &mut self.actions;

        self.counts.transition(stream, |counts, stream| {
            let sz = frame.flow_controlled_len();
            let is_end_stream = frame.is_end_stream();
            let payload_len = frame.payload().len();
            // Only DATA retained for the application contributes to the
            // buffering budget. Empty frames keep their separate consecutive
            // limit even when the stream is no longer receiving.
            let should_record_data_frame =
                payload_len == 0 || (stream.is_recv && !stream.state.is_local_error());
            let mut res = actions.recv.recv_data(frame, stream);
            // A stream can receive at most one final DATA frame, so it cannot
            // be used to create unbounded framing overhead on that stream.
            if res.is_ok() && !is_end_stream && should_record_data_frame {
                res = counts.record_data_frame(payload_len).map_err(|_| {
                    tracing::debug!("too many small DATA frames");
                    Error::library_go_away_data(Reason::ENHANCE_YOUR_CALM, "too_many_data_frames")
                });
            }
            // Any accepted payload ends a run of empty frames, including
            // payload still in flight after the stream was reset or released.
            if res.is_ok() && payload_len != 0 {
                counts.reset_empty_data_frames();
            }

            // Any stream error after receiving a DATA frame means
            // we won't give the data to the user, and so they can't
            // release the capacity. We do it automatically.
            if let Err(Error::Reset(..)) = res {
                actions
                    .recv
                    .release_connection_capacity(sz as WindowSize, &mut None);
            }
            actions.reset_on_recv_stream_err_deferred(send_buffer, stream, counts, res)
        })
    }

    fn recv_reset<B>(
        &mut self,
        send_buffer: &SendBuffer<B>,
        frame: frame::Reset,
    ) -> Result<(), Error> {
        let id = frame.stream_id();

        if id.is_zero() {
            proto_err!(conn: "recv_reset: invalid stream ID 0");
            return Err(Error::library_go_away(Reason::PROTOCOL_ERROR));
        }

        // The GOAWAY process has begun. All streams with a greater ID than
        // specified as part of GOAWAY should be ignored.
        if id > self.actions.recv.max_stream_id() {
            tracing::trace!(
                "id ({:?}) > max_stream_id ({:?}), ignoring RST_STREAM",
                id,
                self.actions.recv.max_stream_id()
            );
            return Ok(());
        }

        let stream = match self.store.find_mut(&id) {
            Some(stream) => stream,
            None => {
                // TODO: Are there other error cases?
                self.actions
                    .ensure_not_idle(self.counts.peer(), id)
                    .map_err(Error::library_go_away)?;

                return Ok(());
            }
        };

        if stream.is_pending_open {
            proto_err!(conn: "recv_reset: received frame on idle stream {:?}", id);
            return Err(Error::library_go_away(Reason::PROTOCOL_ERROR));
        }

        let mut send_buffer = send_buffer.inner.lock();
        let send_buffer = &mut *send_buffer;

        let actions = &mut self.actions;

        self.counts.transition(stream, |counts, stream| {
            actions.recv.recv_reset(frame, stream, counts)?;
            actions.send.handle_error(send_buffer, stream, counts);
            assert!(stream.state.is_closed());
            Ok(())
        })
    }

    fn recv_window_update<B>(
        &mut self,
        send_buffer: &SendBuffer<B>,
        frame: frame::WindowUpdate,
    ) -> Result<(), Error> {
        let id = frame.stream_id();

        let mut send_buffer = send_buffer.inner.lock();
        let send_buffer = &mut *send_buffer;

        if id.is_zero() {
            self.actions
                .send
                .recv_connection_window_update(frame, &mut self.store, &mut self.counts)
                .map_err(Error::library_go_away)?;
        } else {
            // The remote may send window updates for streams that the local now
            // considers closed. It's ok...
            if let Some(mut stream) = self.store.find_mut(&id) {
                if stream.is_pending_open {
                    proto_err!(conn: "recv_window_update: received frame on idle stream {:?}", id);
                    return Err(Error::library_go_away(Reason::PROTOCOL_ERROR));
                }

                let Err(reason) = self.actions.send.recv_stream_window_update(
                    frame.size_increment(),
                    send_buffer,
                    &mut stream,
                    &mut self.counts,
                    &mut self.actions.task,
                ) else {
                    return Ok(());
                };

                // A flow-control reset closes the stream, so run the same
                // transition bookkeeping as every other reset path.
                let res = Err(Error::library_reset(id, reason));
                let actions = &mut self.actions;
                return self.counts.transition(stream, |counts, stream| {
                    actions.reset_on_recv_stream_err(send_buffer, stream, counts, res)
                });
            } else {
                self.actions
                    .ensure_not_idle(self.counts.peer(), id)
                    .map_err(Error::library_go_away)?;
            }
        }

        Ok(())
    }

    fn handle_error<B>(&mut self, send_buffer: &SendBuffer<B>, err: proto::Error) -> StreamId {
        let actions = &mut self.actions;
        let counts = &mut self.counts;
        let mut send_buffer = send_buffer.inner.lock();
        let send_buffer = &mut *send_buffer;

        let last_processed_id = actions.recv.last_processed_id();

        self.store.for_each(|stream| {
            counts.transition(stream, |counts, stream| {
                actions.recv.handle_error(&err, &mut *stream);
                actions.send.handle_error(send_buffer, stream, counts);
            })
        });

        actions.conn_error = Some(err);
        self.ended = true;
        // The caller relaying the peer's frames gets no more.
        if let Some(relay) = self.relay.take() {
            relay.end();
        }
        for task in self.room_tasks.drain(..) {
            task.wake();
        }

        last_processed_id
    }

    fn recv_go_away<B>(
        &mut self,
        send_buffer: &SendBuffer<B>,
        frame: &frame::GoAway,
    ) -> Result<(), Error> {
        let recorded = self.recorded_id(frame.last_stream_id());
        let actions = &mut self.actions;
        let counts = &mut self.counts;
        let mut send_buffer = send_buffer.inner.lock();
        let send_buffer = &mut *send_buffer;

        let last_stream_id = frame.last_stream_id();

        actions.send.recv_go_away(last_stream_id)?;

        if let Some(hook) = &self.go_away_hook {
            let refused: Vec<u32> = self
                .recorded_streams
                .iter()
                .filter(|(_, opened)| *opened > last_stream_id && self.store.contains(opened))
                .map(|(recorded, _)| *recorded)
                .collect();
            // Those whose streams are gone were received whole.
            let store = &mut self.store;
            let positions: Vec<(u32, ResponsePosition)> = self
                .recorded_streams
                .iter()
                .filter(|(_, opened)| *opened <= last_stream_id)
                .map(|(recorded, opened)| {
                    let position = match store.find_mut(opened) {
                        Some(stream) if stream.state.is_recv_headers() => {
                            ResponsePosition::BeforeHead
                        }
                        Some(stream) if stream.state.is_recv_streaming() => {
                            ResponsePosition::InBody(stream.data_received)
                        }
                        _ => ResponsePosition::Ended,
                    };
                    (*recorded, position)
                })
                .collect();
            (hook.0)(
                recorded,
                frame.reason(),
                frame.debug_data().clone(),
                &refused,
                &positions,
            );
        }

        let err = Error::remote_go_away(frame.debug_data().clone(), frame.reason());
        if frame.reason() != Reason::NO_ERROR {
            self.go_away_error = Some(frame.reason());
            for task in self.room_tasks.drain(..) {
                task.wake();
            }
        }

        let peer = counts.peer();
        self.store.for_each(|stream| {
            if stream.id > last_stream_id && peer.is_local_init(stream.id) {
                counts.transition(stream, |counts, stream| {
                    actions.recv.handle_error(&err, &mut *stream);
                    actions.send.handle_error(send_buffer, stream, counts);
                })
            }
        });

        actions.conn_error = Some(err);

        Ok(())
    }

    fn recv_push_promise<B>(
        &mut self,
        send_buffer: &SendBuffer<B>,
        frame: frame::PushPromise,
    ) -> Result<RecvOutcome, Error> {
        let id = frame.stream_id();
        let promised_id = frame.promised_id();

        // First, ensure that the initiating stream is still in a valid state.
        let (parent_key, refused) = match self.store.find_mut(&id) {
            Some(stream) => {
                // The GOAWAY process has begun. All streams with a greater ID
                // than specified as part of GOAWAY should be ignored.
                if id > self.actions.recv.max_stream_id() {
                    tracing::trace!(
                        "id ({:?}) > max_stream_id ({:?}), ignoring PUSH_PROMISE",
                        id,
                        self.actions.recv.max_stream_id()
                    );
                    return Ok(RecvOutcome::Processed);
                }

                if stream.is_pending_open {
                    proto_err!(conn: "recv_push_promise: received frame on idle stream {:?}", id);
                    return Err(Error::library_go_away(Reason::PROTOCOL_ERROR));
                }

                // The stream must be receive open, unless reset here: a PUSH_PROMISE sent
                // before the peer saw the reset still reserves its promised stream, which is
                // then refused (RFC 9113 §5.1).
                let reset = stream.state.is_local_error();
                if !reset && !stream.state.ensure_recv_open()? {
                    proto_err!(conn: "recv_push_promise: initiating stream is not opened");
                    return Err(Error::library_go_away(Reason::PROTOCOL_ERROR));
                }

                (stream.key(), reset || stream.refuse_pushes)
            }
            None => {
                proto_err!(conn: "recv_push_promise: initiating stream is in an invalid state");
                return Err(Error::library_go_away(Reason::PROTOCOL_ERROR));
            }
        };

        // Ensure that we can reserve streams
        self.actions.recv.ensure_can_reserve()?;

        // Next, open the stream.
        //
        // If `None` is returned, then the stream is being refused. There is no
        // further work to be done.
        if self
            .actions
            .recv
            .open(promised_id, Open::PushPromise, &mut self.counts)?
            .is_none()
        {
            return Ok(RecvOutcome::Refused(promised_id));
        }

        // Try to handle the frame and create a corresponding key for the pushed stream
        // this requires a bit of indirection to make the borrow checker happy.
        let child_key: Option<store::Key> = {
            // Create state for the stream
            let mut stream = self.store.insert(promised_id, {
                Stream::new(
                    promised_id,
                    self.actions.send.init_window_sz(),
                    self.actions.recv.init_window_sz(),
                )
            });
            stream.records_received = self.frame_log.is_some();

            let actions = &mut self.actions;

            self.counts.transition(stream, |counts, stream| {
                // RFC 9113 excludes reserved streams from the concurrent stream
                // count. Still, account reserved remote streams against the local
                // receive limit so a peer cannot create an unbounded number of
                // them by withholding the response HEADERS. `recv_headers` will
                // see `is_counted` and avoid counting the stream a second time.
                // https://www.rfc-editor.org/rfc/rfc9113.html#section-5.1.2
                counts.inc_num_recv_streams(stream);
                let stream_valid = actions.recv.recv_push_promise(frame, stream);

                match stream_valid {
                    Ok(()) if refused => {
                        maybe_cancel(stream, actions, counts);
                        Ok(None)
                    }
                    Ok(()) => Ok(Some(stream.key())),
                    _ => {
                        let mut send_buffer = send_buffer.inner.lock();
                        actions
                            .reset_on_recv_stream_err(
                                &mut *send_buffer,
                                stream,
                                counts,
                                stream_valid,
                            )
                            .map(|()| None)
                    }
                }
            })?
        };
        // If we're successful, push the headers and stream...
        if let Some(child) = child_key {
            let mut ppp = self.store[parent_key].pending_push_promises.take();
            ppp.push(&mut self.store.resolve(child));

            let parent = &mut self.store.resolve(parent_key);
            parent.pending_push_promises = ppp;
            parent.notify_push();
        };

        Ok(RecvOutcome::Processed)
    }

    fn recv_eof<B>(
        &mut self,
        send_buffer: &SendBuffer<B>,
        clear_pending_accept: bool,
    ) -> Result<(), ()> {
        let actions = &mut self.actions;
        let counts = &mut self.counts;
        let mut send_buffer = send_buffer.inner.lock();
        let send_buffer = &mut *send_buffer;

        if actions.conn_error.is_none() {
            actions.conn_error = Some(
                io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "connection closed because of a broken pipe",
                )
                .into(),
            );
        }

        tracing::trace!("Streams::recv_eof");

        self.ended = true;
        for task in self.sent_tasks.drain(..).chain(self.room_tasks.drain(..)) {
            task.wake();
        }
        if let Some(relay) = self.relay.take() {
            relay.end();
        }

        self.store.for_each(|stream| {
            counts.transition(stream, |counts, stream| {
                actions.recv.recv_eof(stream);

                // This handles resetting send state associated with the
                // stream
                actions.send.handle_error(send_buffer, stream, counts);
            })
        });

        actions.clear_queues(clear_pending_accept, &mut self.store, counts);
        Ok(())
    }

    fn buffer_pending<T, B>(
        &mut self,
        send_buffer: &SendBuffer<B>,
        dst: &mut Codec<T, Prioritized<B>>,
        mut preface_ping: Option<&mut PrefacePing>,
    ) -> Result<BufferStatus, Error>
    where
        T: AsyncWrite + Unpin,
        B: Buf,
    {
        // A preface PING armed by an already buffered frame goes out first.
        if let Some(preface_ping) = preface_ping.as_deref_mut()
            && !preface_ping.buffer_pending(dst)
        {
            return Ok(BufferStatus::CodecFull);
        }

        let mut send_buffer = send_buffer.inner.lock();
        let send_buffer = &mut *send_buffer;

        // The caller's frames queued ahead of the HEADERS about to go out.
        if self.buffer_control(send_buffer, dst)? == BufferStatus::CodecFull {
            return Ok(BufferStatus::CodecFull);
        }

        // Send WINDOW_UPDATE frames first
        //
        // TODO: It would probably be better to interleave updates w/ data
        // frames.
        if self
            .actions
            .recv
            .buffer_pending(&mut self.store, &mut self.counts, dst)?
            == BufferStatus::CodecFull
        {
            return Ok(BufferStatus::CodecFull);
        }

        // Send any other pending frames, the relayed SETTINGS a request's HEADERS
        // acknowledged applying before those after it.
        loop {
            let status = self.actions.send.buffer_pending(
                send_buffer,
                &mut self.store,
                &mut self.counts,
                &mut self.actions.recv,
                dst,
                preface_ping.as_deref_mut(),
            )?;
            let acked = self.actions.send.take_relayed_acked();
            for settings in &acked {
                self.apply_relayed_stream_settings(settings, send_buffer)?;
            }
            if status == BufferStatus::CodecFull {
                return Ok(BufferStatus::CodecFull);
            }
            if acked.is_empty() {
                break;
            }
        }

        // Those following the HEADERS that just went out.
        if self.buffer_control(send_buffer, dst)? == BufferStatus::CodecFull {
            return Ok(BufferStatus::CodecFull);
        }

        Ok(BufferStatus::Complete)
    }

    /// Runs once the codec flushed what was buffered: the `on_sent` callbacks of the
    /// streams whose frames all went (see `SendStream::on_sent`), and the tasks waiting for
    /// the frames a [`Control`] queued to go out.
    fn flushed(&mut self) {
        self.control_unflushed = false;
        self.actions.send.run_flushed();
        if self.control.is_empty() {
            for task in self.sent_tasks.drain(..) {
                task.wake();
            }
        }
    }

    fn reclaim_written_frame<T, B>(
        &mut self,
        send_buffer: &SendBuffer<B>,
        dst: &mut Codec<T, Prioritized<B>>,
    ) -> bool
    where
        B: Buf,
    {
        let mut send_buffer = send_buffer.inner.lock();
        let send_buffer = &mut *send_buffer;

        self.actions
            .send
            .reclaim_written_frame(send_buffer, &mut self.store, dst)
    }

    fn send_reset<B>(
        &mut self,
        send_buffer: &SendBuffer<B>,
        id: StreamId,
        reason: Reason,
    ) -> Result<(), crate::proto::error::GoAway> {
        let key = match self.store.find_entry(id) {
            Entry::Occupied(e) => e.key(),
            Entry::Vacant(e) => {
                // Resetting a stream we don't know about? That could be OK...
                //
                // 1. As a server, we just received a request, but that request was bad, so we're
                //    resetting before even accepting it. This is totally fine.
                //
                // 2. The remote may have sent us a frame on new stream that it's *not* supposed to
                //    have done, and thus, we don't know the stream. In that case, sending a reset
                //    will "open" the stream in our store. Maybe that should be a connection error
                //    instead? At least for now, we need to update what our vision of the next
                //    stream is.
                if self.counts.peer().is_local_init(id) {
                    // We normally would open this stream, so update our
                    // next-send-id record.
                    self.actions.send.maybe_reset_next_stream_id(id);
                } else {
                    // We normally would recv this stream, so update our
                    // next-recv-id record.
                    self.actions.recv.maybe_reset_next_stream_id(id);
                }

                let stream = Stream::new(id, 0, 0);

                e.insert(stream)
            }
        };

        let stream = self.store.resolve(key);
        let mut send_buffer = send_buffer.inner.lock();
        let send_buffer = &mut *send_buffer;
        self.actions.send_reset(
            stream,
            reason,
            Initiator::Library,
            &mut self.counts,
            send_buffer,
        )
    }
}

impl<B> Streams<B, client::Peer>
where
    B: Buf,
{
    pub fn poll_pending_open(
        &mut self,
        cx: &Context,
        pending: Option<&OpaqueStreamRef>,
    ) -> Poll<Result<(), crate::Error>> {
        let mut me = self.inner.lock();
        let me = &mut *me;

        me.actions.ensure_no_conn_error()?;
        me.actions.send.ensure_next_stream_id()?;

        if let Some(pending) = pending {
            let mut stream = me.store.resolve(pending.key);
            tracing::trace!("poll_pending_open; stream = {:?}", stream.is_pending_open);
            if stream.is_pending_open {
                stream.wait_open(cx);
                return Poll::Pending;
            }
        }
        Poll::Ready(Ok(()))
    }

    /// Returns whether a stream is counted or a live request waits to open.
    pub fn has_streams_or_pending_open(&self) -> bool {
        let me = self.inner.lock();
        me.counts.has_streams() || me.actions.send.has_pending_open(&me.store)
    }

    pub(crate) fn validate_initial_stream_window_size_update(
        &self,
        size: WindowSize,
    ) -> Result<(), UserError> {
        self.inner
            .lock()
            .actions
            .recv
            .validate_initial_stream_window_size_update(size)
    }

    pub(crate) fn set_initial_stream_window_size(
        &mut self,
        target: WindowSize,
        advertised: WindowSize,
    ) {
        self.inner
            .lock()
            .actions
            .recv
            .set_initial_stream_window_target(target, advertised);
    }
}

impl<B, P> Streams<B, P>
where
    P: Peer,
{
    pub fn as_dyn(&self) -> DynStreams<'_, B> {
        let Self {
            inner,
            send_buffer,
            _p,
            ..
        } = self;
        DynStreams {
            inner,
            send_buffer,
            peer: P::r#dyn(),
        }
    }

    /// This function is safe to call multiple times.
    ///
    /// A `Result` is returned to avoid panicking if the mutex is poisoned.
    pub fn recv_eof(&mut self, clear_pending_accept: bool) -> Result<(), ()> {
        self.as_dyn().recv_eof(clear_pending_accept)
    }

    pub(crate) fn max_send_streams(&self) -> usize {
        self.inner.lock().counts.max_send_streams()
    }

    pub(crate) fn max_recv_streams(&self) -> usize {
        self.inner.lock().counts.max_recv_streams()
    }

    #[cfg(feature = "unstable")]
    pub fn num_active_streams(&self) -> usize {
        let me = self.inner.lock();
        me.store.num_active_streams()
    }

    pub fn has_streams(&self) -> bool {
        let me = self.inner.lock();
        me.counts.has_streams()
    }

    /// Whether closing is left to the connection's caller (see
    /// [`Control::leave_close_to_caller`]).
    pub fn leaves_close(&self) -> bool {
        self.inner.lock().leaves_close
    }

    pub fn has_streams_or_other_references(&self) -> bool {
        let me = self.inner.lock();
        me.counts.has_streams() || me.refs > 1
    }

    #[cfg(feature = "unstable")]
    pub fn num_wired_streams(&self) -> usize {
        let me = self.inner.lock();
        me.store.num_wired_streams()
    }

    pub(crate) fn sent_local_settings(&mut self, settings: &frame::Settings) {
        self.inner.lock().actions.recv.sent_local_settings(settings);
    }
}

// no derive because we don't need B and P to be Clone.
impl<B, P> Clone for Streams<B, P>
where
    P: Peer,
{
    fn clone(&self) -> Self {
        self.inner.lock().refs += 1;
        Streams {
            inner: self.inner.clone(),
            send_buffer: self.send_buffer.clone(),
            _p: ::std::marker::PhantomData,
        }
    }
}

impl<B, P> Drop for Streams<B, P>
where
    P: Peer,
{
    fn drop(&mut self) {
        let mut inner = self.inner.lock();
        inner.refs -= 1;
        if inner.refs == 1
            && let Some(task) = inner.actions.task.take()
        {
            task.wake();
        }
    }
}

// ===== impl StreamRef =====

/// The frames a body's chunk of `len` bytes goes as, after `index` chunks carrying data,
/// as the DATA frames `layout` tells, held in `pending` until their chunk comes (see
/// [`SendBodyLayout`]); empty for one frame carrying it unpadded.
fn plan_data(
    layout: &dyn BodyLayout,
    pending: &mut VecDeque<DataFrame>,
    index: u64,
    len: usize,
    end_stream: bool,
) -> VecDeque<frame::PlannedFrame> {
    let planned = |data, received: DataFrame| frame::PlannedFrame {
        data,
        padding: received.padding,
    };
    let empty = |received: &&DataFrame| {
        received.index == index && received.len == 0 && !received.end_stream
    };
    pending.extend(layout.take((!end_stream).then_some(index)));
    // The padding of the frames whose data went otherwise, or that came after the body's
    // end, goes nowhere.
    let mut unsent = 0;
    pending.retain(|received| {
        let kept = received.index >= index;
        if !kept {
            unsent += padding_octets(received);
        }
        kept
    });
    let mut plan = VecDeque::new();
    if len == 0 && !end_stream {
        // A chunk carrying nothing goes as the empty frame it stands for.
        if let Some(received) = pending.front().filter(empty).copied() {
            pending.pop_front();
            plan.push_back(planned(true, received));
        }
    } else {
        while let Some(received) = pending.front().filter(empty).copied() {
            pending.pop_front();
            plan.push_back(planned(false, received));
        }
        let carrying = pending.front().copied().filter(|received| {
            received.index == index && received.len == len && (len > 0 || received.end_stream)
        });
        if carrying.is_some() {
            pending.pop_front();
        }
        plan.push_back(frame::PlannedFrame {
            data: true,
            padding: carrying.and_then(|received| received.padding),
        });
        if end_stream && len > 0 {
            for received in pending.drain(..) {
                if received.len == 0 {
                    plan.push_back(planned(false, received));
                } else {
                    unsent += padding_octets(&received);
                }
            }
        }
    }
    if end_stream {
        unsent += pending
            .drain(..)
            .map(|received| padding_octets(&received))
            .sum::<usize>();
    }
    if unsent > 0 {
        layout.padding_unsent(unsent);
    }
    if plan.iter().all(|frame| frame.padding.is_none()) && plan.len() <= 1 {
        plan.clear();
    }
    plan
}

/// The window `received`'s padding takes, its pad length field included.
fn padding_octets(received: &DataFrame) -> usize {
    received.padding.map_or(0, |pad| usize::from(pad) + 1)
}

impl<B> StreamRef<B> {
    pub fn send_data(&mut self, data: B, end_stream: bool) -> Result<(), UserError>
    where
        B: Buf,
    {
        let mut me = self.opaque.inner.lock();
        let me = &mut *me;

        let stream = me.store.resolve(self.opaque.key);
        let actions = &mut me.actions;
        let mut send_buffer = self.send_buffer.inner.lock();
        let send_buffer = &mut *send_buffer;

        me.counts.transition(stream, |counts, stream| {
            // Create the data frame
            let mut frame = frame::Data::new(stream.id, data);
            frame.set_end_stream(end_stream);
            if let Some(layout) = stream.body_layout.clone() {
                let len = frame.payload().remaining();
                let index = stream.body_chunks;
                *frame.plan_mut() =
                    plan_data(&*layout, &mut stream.body_frames, index, len, end_stream);
                if len > 0 {
                    stream.body_chunks += 1;
                }
            }

            // Send the data frame
            actions
                .send
                .send_data(frame, send_buffer, stream, counts, &mut actions.task)
        })?;
        if end_stream {
            me.reset_as_client_did(self.opaque.key, send_buffer);
        }
        Ok(())
    }

    pub fn send_trailers(
        &mut self,
        trailers: HeaderMap,
        order: HeaderOrder,
    ) -> Result<(), UserError> {
        let mut me = self.opaque.inner.lock();
        let me = &mut *me;

        let stream = me.store.resolve(self.opaque.key);
        let actions = &mut me.actions;
        let mut send_buffer = self.send_buffer.inner.lock();
        let send_buffer = &mut *send_buffer;

        me.counts.transition(stream, |counts, stream| {
            // Create the trailers frame
            let mut frame = frame::Headers::trailers(stream.id, trailers);
            frame.set_header_order(order);
            if let Some(layout) = stream.body_layout.clone() {
                // The empty frames after the body's last data go right ahead of them; the
                // padding of the others left goes nowhere.
                let id = stream.id;
                let mut empty = Vec::new();
                let mut unsent = 0;
                for received in stream.body_frames.drain(..).chain(layout.take(None)) {
                    if received.len == 0 && !received.end_stream {
                        empty.push(frame::Leading::EmptyData(id, received.padding));
                    } else {
                        unsent += padding_octets(&received);
                    }
                }
                frame.set_leading(empty);
                if unsent > 0 {
                    layout.padding_unsent(unsent);
                }
                if let Some(encoding) = layout.take_trailers() {
                    frame.set_encoding(encoding);
                }
            }

            // Send the trailers frame
            actions
                .send
                .send_trailers(frame, send_buffer, stream, counts, &mut actions.task)
        })?;
        me.reset_as_client_did(self.opaque.key, send_buffer);
        Ok(())
    }

    pub fn send_reset(&mut self, reason: Reason) {
        let mut me = self.opaque.inner.lock();
        let me = &mut *me;

        let stream = me.store.resolve(self.opaque.key);
        let reason = stream.cancel_reason.unwrap_or(reason);
        let mut send_buffer = self.send_buffer.inner.lock();
        let send_buffer = &mut *send_buffer;

        match me
            .actions
            .send_reset(stream, reason, Initiator::User, &mut me.counts, send_buffer)
        {
            Ok(()) => (),
            Err(crate::proto::error::GoAway { .. }) => {
                // this should never happen, because Initiator::User resets do
                // not count toward the local limit.
                // we could perhaps make this state impossible, if we made the
                // initiator argument a generic, and so this could return
                // Infallible instead of an impossible GoAway, but oh well.
                unreachable!("Initiator::User should not error sending reset");
            }
        }
    }

    /// Resets the stream as [`Self::send_reset`] does, after the DATA it queued, as a reset
    /// relayed from its client goes (see `Control::cancel_with`).
    pub fn send_reset_after_data(&mut self, reason: Reason) {
        {
            let mut me = self.opaque.inner.lock();
            let ends_streams = me.ends_streams;
            let mut stream = me.store.resolve(self.opaque.key);
            if ends_streams && stream.cancel_reason.is_none() {
                return;
            }
            stream.cancel_reason.get_or_insert(reason);
        }
        self.send_reset(reason);
    }

    /// Calls `sent` once nothing the stream queued is still to go (see
    /// `SendStream::on_sent`).
    pub fn on_sent(&mut self, sent: Box<dyn FnOnce() + std::marker::Send>) {
        let mut me = self.opaque.inner.lock();
        let me = &mut *me;
        let mut stream = me.store.resolve(self.opaque.key);
        me.actions
            .send
            .on_sent(sent, &mut stream, &mut me.actions.task);
    }

    pub fn send_informational_headers(&mut self, frame: frame::Headers) -> Result<(), UserError> {
        let mut me = self.opaque.inner.lock();
        let me = &mut *me;

        let stream = me.store.resolve(self.opaque.key);
        let actions = &mut me.actions;
        let mut send_buffer = self.send_buffer.inner.lock();
        let send_buffer = &mut *send_buffer;

        me.counts.transition(stream, |counts, stream| {
            // For informational responses (1xx), we need to send headers without
            // changing the stream state. This allows multiple informational responses
            // to be sent before the final response.

            // Validate that this is actually an informational response
            debug_assert!(
                frame.is_informational(),
                "Frame must be informational after conversion from informational response"
            );

            // Ensure the frame is not marked as end_stream for informational responses
            if frame.is_end_stream() {
                return Err(UserError::UnexpectedFrameType);
            }

            // Send the interim informational headers directly to the buffer without state changes
            // This bypasses the normal send_headers flow that would transition the stream state
            actions.send.send_interim_informational_headers(
                frame,
                send_buffer,
                stream,
                counts,
                &mut actions.task,
            )
        })
    }

    pub fn send_response(
        &mut self,
        mut response: Response<()>,
        end_of_stream: bool,
    ) -> Result<(), UserError> {
        let order = response.extensions_mut().remove::<HeaderOrder>();
        // Clear before taking lock, incase extensions contain a StreamRef.
        response.extensions_mut().clear();
        let mut me = self.opaque.inner.lock();
        let me = &mut *me;

        let stream = me.store.resolve(self.opaque.key);
        let actions = &mut me.actions;
        let mut send_buffer = self.send_buffer.inner.lock();
        let send_buffer = &mut *send_buffer;

        me.counts.transition(stream, |counts, stream| {
            let frame =
                server::Peer::convert_send_message(stream.id, response, order, end_of_stream);

            actions
                .send
                .send_headers(frame, send_buffer, stream, counts, &mut actions.task)
        })
    }

    pub fn send_push_promise(
        &mut self,
        mut request: Request<()>,
    ) -> Result<StreamRef<B>, UserError> {
        // Clear before taking lock, incase extensions contain a StreamRef.
        request.extensions_mut().clear();
        let mut me = self.opaque.inner.lock();
        let me = &mut *me;

        let mut send_buffer = self.send_buffer.inner.lock();
        let send_buffer = &mut *send_buffer;

        let actions = &mut me.actions;
        let promised_id = actions.send.reserve_local()?;

        let child_key = {
            let mut child_stream = me.store.insert(
                promised_id,
                Stream::new(
                    promised_id,
                    actions.send.init_window_sz(),
                    actions.recv.init_window_sz(),
                ),
            );
            child_stream.state.reserve_local()?;
            child_stream.is_pending_push = true;
            child_stream.key()
        };

        let pushed = {
            let mut stream = me.store.resolve(self.opaque.key);

            let frame = crate::server::Peer::convert_push_message(stream.id, promised_id, request)?;

            actions
                .send
                .send_push_promise(frame, send_buffer, &mut stream, &mut actions.task)
        };

        if let Err(err) = pushed {
            let mut child_stream = me.store.resolve(child_key);
            child_stream.unlink();
            child_stream.remove();
            return Err(err);
        }

        me.refs += 1;
        let opaque =
            OpaqueStreamRef::new(self.opaque.inner.clone(), &mut me.store.resolve(child_key));

        Ok(StreamRef {
            opaque,
            send_buffer: self.send_buffer.clone(),
        })
    }

    /// Called by the server after the stream is accepted. Given that clients
    /// initialize streams by sending HEADERS, the request will always be
    /// available.
    ///
    /// # Panics
    ///
    /// This function panics if the request isn't present.
    pub fn take_request(&self) -> Request<()> {
        let mut me = self.opaque.inner.lock();
        let me = &mut *me;

        let mut stream = me.store.resolve(self.opaque.key);
        me.actions.recv.take_request(&mut stream)
    }

    /// Called by a client to see if the current stream is pending open
    pub fn is_pending_open(&self) -> bool {
        let mut me = self.opaque.inner.lock();
        me.store.resolve(self.opaque.key).is_pending_open
    }

    /// Request capacity to send data
    pub fn reserve_capacity(&mut self, capacity: WindowSize) {
        let mut me = self.opaque.inner.lock();
        let me = &mut *me;

        let mut stream = me.store.resolve(self.opaque.key);

        me.actions
            .send
            .reserve_capacity(capacity, &mut stream, &mut me.counts)
    }

    /// Returns the stream's current send capacity.
    pub fn capacity(&self) -> WindowSize {
        let mut me = self.opaque.inner.lock();
        let me = &mut *me;

        let mut stream = me.store.resolve(self.opaque.key);

        me.actions.send.capacity(&mut stream)
    }

    /// Request to be notified when the stream's capacity increases
    pub fn poll_capacity(&mut self, cx: &Context) -> Poll<Option<Result<WindowSize, UserError>>> {
        let mut me = self.opaque.inner.lock();
        let me = &mut *me;

        let mut stream = me.store.resolve(self.opaque.key);

        me.actions.send.poll_capacity(cx, &mut stream)
    }

    /// Request to be notified for if a `RST_STREAM` is received for this stream.
    pub(crate) fn poll_reset(
        &mut self,
        cx: &Context,
        mode: proto::PollReset,
    ) -> Poll<Result<Reason, crate::Error>> {
        let mut me = self.opaque.inner.lock();
        let me = &mut *me;

        let mut stream = me.store.resolve(self.opaque.key);

        me.actions.send.poll_reset(cx, &mut stream, mode)
    }

    pub fn clone_to_opaque(&self) -> OpaqueStreamRef {
        self.opaque.clone()
    }

    pub fn stream_id(&self) -> StreamId {
        self.opaque.stream_id()
    }
}

impl<B> Clone for StreamRef<B> {
    fn clone(&self) -> Self {
        StreamRef {
            opaque: self.opaque.clone(),
            send_buffer: self.send_buffer.clone(),
        }
    }
}

// ===== impl OpaqueStreamRef =====

impl OpaqueStreamRef {
    fn new(inner: Arc<Mutex<Inner>>, stream: &mut store::Ptr) -> OpaqueStreamRef {
        stream.ref_inc();
        OpaqueStreamRef {
            inner,
            key: stream.key(),
        }
    }
    /// Called by a client to check for a received response.
    pub fn poll_response(&mut self, cx: &Context) -> Poll<Result<Response<()>, crate::Error>> {
        let mut me = self.inner.lock();
        let me = &mut *me;

        let mut stream = me.store.resolve(self.key);

        me.actions
            .recv
            .poll_response(cx, &mut stream)
            // Only the stream's own reset tells of the size; a connection error that came
            // after it (such as too many local resets) is reported as it is.
            .map_err(|err| match err {
                Error::Reset(_, Reason::PROTOCOL_ERROR, Initiator::Library)
                    if stream.header_list_too_large =>
                {
                    crate::Error::header_list_too_large()
                }
                err => err.into(),
            })
            .map_ok(|mut response| {
                if let Some(sent) = stream.sent_headers.take() {
                    response.extensions_mut().insert(sent);
                }
                if let Some((encoding, body)) = &mut stream.received {
                    response.extensions_mut().insert(ReceivedResponse {
                        encoding: std::mem::take(encoding),
                        body: body.clone(),
                    });
                }
                response
            })
    }

    /// Called by a client to check for informational responses (1xx status codes)
    pub fn poll_informational(
        &mut self,
        cx: &Context,
    ) -> Poll<Option<Result<Response<()>, proto::Error>>> {
        let mut me = self.inner.lock();
        let me = &mut *me;

        let mut stream = me.store.resolve(self.key);

        me.actions.recv.poll_informational(cx, &mut stream)
    }
    /// Called by a client to check for a pushed request.
    pub fn poll_pushed(
        &mut self,
        cx: &Context,
    ) -> Poll<Option<Result<(Request<()>, OpaqueStreamRef), proto::Error>>> {
        let mut me = self.inner.lock();
        let me = &mut *me;

        let mut stream = me.store.resolve(self.key);
        me.actions
            .recv
            .poll_pushed(cx, &mut stream)
            .map_ok(|(h, key)| {
                me.refs += 1;
                let opaque_ref =
                    OpaqueStreamRef::new(self.inner.clone(), &mut me.store.resolve(key));
                (h, opaque_ref)
            })
    }

    pub fn is_end_stream(&self) -> bool {
        let mut me = self.inner.lock();
        let me = &mut *me;

        let stream = me.store.resolve(self.key);

        me.actions.recv.is_end_stream(&stream)
    }

    pub fn poll_data(&mut self, cx: &Context) -> Poll<Option<Result<Bytes, proto::Error>>> {
        let mut me = self.inner.lock();
        let me = &mut *me;

        let mut stream = me.store.resolve(self.key);

        me.actions
            .recv
            .poll_data(cx, &mut stream, &mut me.actions.task)
            .map(|result| match result {
                Some(Ok(data)) => {
                    if data.is_budgeted {
                        me.counts.release_data_frame(data.payload.len());
                    }
                    Some(Ok(data.payload))
                }
                Some(Err(err)) => Some(Err(err)),
                None => None,
            })
    }

    pub fn poll_trailers(
        &mut self,
        cx: &Context,
    ) -> Poll<Option<Result<(HeaderMap, HeaderOrder), proto::Error>>> {
        let mut me = self.inner.lock();
        let me = &mut *me;

        let mut stream = me.store.resolve(self.key);

        me.actions.recv.poll_trailers(cx, &mut stream)
    }

    pub(crate) fn available_recv_capacity(&self) -> isize {
        let me = self.inner.lock();
        let me = &*me;

        let stream = &me.store[self.key];
        stream.recv_flow.available().into()
    }

    pub(crate) fn used_recv_capacity(&self) -> WindowSize {
        let me = self.inner.lock();
        let me = &*me;

        let stream = &me.store[self.key];
        stream.in_flight_recv_data
    }

    /// Releases recv capacity back to the peer. This may result in sending
    /// WINDOW_UPDATE frames on both the stream and connection.
    pub fn release_capacity(&mut self, capacity: WindowSize) -> Result<(), UserError> {
        let mut me = self.inner.lock();
        let me = &mut *me;

        let mut stream = me.store.resolve(self.key);

        me.actions
            .recv
            .release_capacity(capacity, &mut stream, &mut me.actions.task)?;
        stream.take_data(capacity);
        Ok(())
    }

    /// Clear the receive queue and set the status to no longer receive data frames.
    pub(crate) fn clear_recv_buffer(&mut self) {
        let mut me = self.inner.lock();
        let me = &mut *me;

        let mut stream = me.store.resolve(self.key);
        stream.is_recv = false;
        me.actions
            .recv
            .clear_recv_buffer(&mut stream, &mut me.actions.task, &mut me.counts);
    }

    pub fn stream_id(&self) -> StreamId {
        self.inner.lock().store[self.key].id
    }
}

impl fmt::Debug for OpaqueStreamRef {
    fn fmt(&self, fmt: &mut fmt::Formatter) -> fmt::Result {
        #[cfg(feature = "parking_lot")]
        let lock_result = self.inner.try_lock();
        #[cfg(not(feature = "parking_lot"))]
        let lock_result = self.inner.try_lock().ok();

        match lock_result {
            Some(me) => {
                let stream = &me.store[self.key];
                fmt.debug_struct("OpaqueStreamRef")
                    .field("stream_id", &stream.id)
                    .field("ref_count", &stream.ref_count)
                    .finish()
            }
            None => fmt
                .debug_struct("OpaqueStreamRef")
                .field("inner", &"<Locked>")
                .finish(),
        }
    }
}

impl Clone for OpaqueStreamRef {
    fn clone(&self) -> Self {
        // Increment the ref count
        let mut inner = self.inner.lock();
        inner.store.resolve(self.key).ref_inc();
        inner.refs += 1;

        OpaqueStreamRef {
            inner: self.inner.clone(),
            key: self.key,
        }
    }
}

impl Drop for OpaqueStreamRef {
    fn drop(&mut self) {
        drop_stream_ref(&self.inner, self.key);
    }
}

// TODO: Move back in fn above
fn drop_stream_ref(inner: &Arc<Mutex<Inner>>, key: store::Key) {
    let mut me = inner.lock();

    let me = &mut *me;
    me.refs -= 1;
    let mut stream = me.store.resolve(key);

    tracing::trace!("drop_stream_ref; stream={:?}", stream);

    // decrement the stream's ref count by 1.
    stream.ref_dec();

    let actions = &mut me.actions;
    let ends_streams = me.ends_streams;

    // If the stream is not referenced and it is already
    // closed (does not have to go through logic below
    // of canceling the stream), we should notify the task
    // (connection) so that it can close properly
    if stream.ref_count == 0
        && stream.is_closed()
        && let Some(task) = actions.task.take()
    {
        task.wake();
    }

    me.counts.transition(stream, |counts, stream| {
        if !ends_streams || stream.cancel_reason.is_some() {
            maybe_cancel(stream, actions, counts);
        }

        if stream.ref_count == 0 {
            // Release any recv window back to connection, no one can access
            // it anymore.
            actions
                .recv
                .release_closed_capacity(stream, &mut actions.task, counts, || give_back(inner));

            // We won't be able to reach our push promises anymore
            let mut ppp = stream.pending_push_promises.take();
            while let Some(promise) = ppp.pop(stream.store_mut()) {
                counts.transition(promise, |counts, stream| {
                    maybe_cancel(stream, actions, counts);
                    // Discard unreachable push data and return connection credit.
                    // https://www.rfc-editor.org/rfc/rfc9113.html#section-6.9.1
                    actions
                        .recv
                        .release_closed_capacity(stream, &mut actions.task, counts, || {
                            give_back(inner)
                        });
                });
            }
        }
    });
}

/// Grows the receive window of `inner`'s connection, while it lives, by the octets given
/// (see `BodyFrames::relay_reset`).
fn give_back(inner: &Arc<Mutex<Inner>>) -> GiveBack {
    let inner = Arc::downgrade(inner);
    GiveBack(Box::new(move |octets| {
        if let Some(inner) = inner.upgrade() {
            let mut me = inner.lock();
            let me = &mut *me;
            me.actions.recv.give_back(octets, &mut me.actions.task);
        }
    }))
}

fn maybe_cancel(stream: &mut store::Ptr, actions: &mut Actions, counts: &mut Counts) {
    if stream.is_canceled_interest() {
        // Server is allowed to early respond without fully consuming the client input stream
        // But per the RFC, must send a RST_STREAM(NO_ERROR) in such cases. https://www.rfc-editor.org/rfc/rfc7540#section-8.1
        // Some other http2 implementation may interpret other error code as fatal if not respected (i.e: nginx https://trac.nginx.org/nginx/ticket/2376)
        let reason = stream.cancel_reason.unwrap_or_else(|| {
            if counts.peer().is_server()
                && stream.state.is_send_closed()
                && stream.state.is_recv_streaming()
            {
                Reason::NO_ERROR
            } else {
                Reason::CANCEL
            }
        });

        actions
            .send
            .schedule_implicit_reset(stream, reason, counts, &mut actions.task);
        actions.recv.enqueue_reset_expiration(stream, counts);
    }
}

// ===== impl SendBuffer =====

impl<B> SendBuffer<B> {
    fn new() -> Self {
        let inner = Mutex::new(Buffer::new());
        SendBuffer { inner }
    }

    pub fn is_empty(&self) -> bool {
        let buf = self.inner.lock();
        buf.is_empty()
    }
}

// ===== impl Actions =====

impl Actions {
    fn send_reset<B>(
        &mut self,
        stream: store::Ptr,
        reason: Reason,
        initiator: Initiator,
        counts: &mut Counts,
        send_buffer: &mut Buffer<Frame<B>>,
    ) -> Result<(), crate::proto::error::GoAway> {
        counts.transition(stream, |counts, stream| {
            if initiator.is_library() {
                if counts.can_inc_num_local_error_resets() {
                    counts.inc_num_local_error_resets();
                } else {
                    tracing::warn!(
                        "locally-reset streams reached limit ({:?})",
                        counts.max_local_error_resets().unwrap(),
                    );
                    return Err(crate::proto::error::GoAway {
                        reason: Reason::ENHANCE_YOUR_CALM,
                        debug_data: "too_many_internal_resets".into(),
                    });
                }
            }

            self.send.send_reset(
                reason,
                initiator,
                send_buffer,
                stream,
                counts,
                &mut self.task,
            );
            self.recv.enqueue_reset_expiration(stream, counts);
            // if a RecvStream is parked, ensure it's notified
            stream.notify_recv();

            Ok(())
        })
    }

    fn reset_on_recv_stream_err_deferred<B>(
        &mut self,
        send_buffer: &SendBuffer<B>,
        stream: &mut store::Ptr,
        counts: &mut Counts,
        res: Result<(), Error>,
    ) -> Result<(), Error> {
        if matches!(res, Err(Error::Reset(..))) {
            let mut send_buffer = send_buffer.inner.lock();
            self.reset_on_recv_stream_err(&mut send_buffer, stream, counts, res)
        } else {
            res
        }
    }

    fn reset_on_recv_stream_err<B>(
        &mut self,
        buffer: &mut Buffer<Frame<B>>,
        stream: &mut store::Ptr,
        counts: &mut Counts,
        res: Result<(), Error>,
    ) -> Result<(), Error> {
        if let Err(Error::Reset(stream_id, reason, initiator)) = res {
            debug_assert_eq!(stream_id, stream.id);

            if counts.can_inc_num_local_error_resets() {
                counts.inc_num_local_error_resets();

                // Reset the stream.
                self.send
                    .send_reset(reason, initiator, buffer, stream, counts, &mut self.task);
                self.recv.enqueue_reset_expiration(stream, counts);
                // if a RecvStream is parked, ensure it's notified
                stream.notify_recv();
                Ok(())
            } else {
                tracing::warn!(
                    "reset_on_recv_stream_err; locally-reset streams reached limit ({:?})",
                    counts.max_local_error_resets().unwrap(),
                );
                Err(Error::library_go_away_data(
                    Reason::ENHANCE_YOUR_CALM,
                    "too_many_internal_resets",
                ))
            }
        } else {
            res
        }
    }

    fn ensure_not_idle(&mut self, peer: peer::Dyn, id: StreamId) -> Result<(), Reason> {
        if peer.is_local_init(id) {
            self.send.ensure_not_idle(id)
        } else {
            self.recv.ensure_not_idle(id)
        }
    }

    fn ensure_no_conn_error(&self) -> Result<(), proto::Error> {
        if let Some(ref err) = self.conn_error {
            Err(err.clone())
        } else {
            Ok(())
        }
    }

    /// Check if we possibly could have processed and since forgotten this stream.
    ///
    /// If we send a RST_STREAM for a stream, we will eventually "forget" about
    /// the stream to free up memory. It's possible that the remote peer had
    /// frames in-flight, and by the time we receive them, our own state is
    /// gone. We *could* tear everything down by sending a GOAWAY, but it
    /// is more likely to be latency/memory constraints that caused this,
    /// and not a bad actor. So be less catastrophic, the spec allows
    /// us to send another RST_STREAM of STREAM_CLOSED.
    fn may_have_forgotten_stream(&self, peer: peer::Dyn, id: StreamId) -> bool {
        if id.is_zero() {
            return false;
        }
        if peer.is_local_init(id) {
            self.send.may_have_created_stream(id)
        } else {
            self.recv.may_have_created_stream(id)
        }
    }

    fn clear_queues(&mut self, clear_pending_accept: bool, store: &mut Store, counts: &mut Counts) {
        self.recv.clear_queues(clear_pending_accept, store, counts);
        self.send.clear_queues(store, counts);
    }
}
