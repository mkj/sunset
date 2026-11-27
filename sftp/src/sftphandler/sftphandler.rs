use core::cell::RefCell;
use core::future::poll_fn;
use core::task::{Poll, Waker};

use crate::error::SftpError;
use crate::proto::{
    self, FSetStat, InitVersionClient, InitVersionLowest, LStat, MAX_REQUEST_LEN,
    MAX_RESPONSE_LEN, MkDir, Remove, Rename, ReqId, RmDir, SFTP_VERSION, SetStat,
    SftpPacket, Stat, StatusCode,
};
use crate::server::DirReadHeaderReply;
use crate::sftperror::SftpResult;
use crate::sftphandler::sftpoutputchannelhandler::SftpOutputProducer;
use crate::sftpserver::{DirHandle, FileHandle, ReadHeaderReply, SftpServer};
use crate::sftpserver::{FileOrDirHandle, decode_opaque_handle};
use crate::sftpsource::{SftpDecoded, SftpSource};

use sunset::error::TrapBug;

use embassy_futures::select::{Either, select};
use embedded_io_async::{Read, Write};
#[allow(unused_imports)]
use log::{debug, error, info, log, trace, warn};

/// FSM for handling SFTP requests during [`SftpHandler::process`].
#[derive(Debug, PartialEq, Eq)]
enum HandlerState {
    /// Processing first packet, Init or Version.
    First,
    /// Processing standard packets.
    Normal,
    /// A Write request.
    ///
    /// Write request data is provided directly to the `SftpServer`,
    /// not included in the packet struct.
    ProcessWriteRequest {
        req_id: ReqId,
        handle: FileHandle,
        offset: u64,
        remaining: usize,
    },
    /// Used to drain input in cases where there is still
    /// data to be process but no longer required
    Drain { remaining: usize },
}

/// Size of the input BBQueue
///
/// The queue is used to avoid a deadlock during SFTP Read where process_packet()
/// needs to send response data, but has no SSH send window available.
/// The window adjust has been sent by the SFTP client, but it
/// hasn't yet been seen/processed by the Sunset core because the
/// current SFTP packet processing hasn't completed.
///
/// By adding a queue, the packets being processed can be drained allowing
/// sunset core process the send window adjust, allowing responses to be sent.
///
/// OpenSSH sftp client keeps 64 pipelined 32768 byte read requests.
/// It sends a window adjust every 3*32768 bytes received,
/// so we allow to receive a buffer of 5 read requests for some leeway
/// (also for BBQueue wraparound behaviour).
/// 30 is the size of a Read SFTP packet including all headers.
/// There may be other other pathological cases, in theory up to
/// TrafIn.buf.len() bytes might need to be buffered by SFTP.
///
/// The deadlock can be reproduced with
/// demo/sftp/std/testing/test_get_file_long.sh
const INPUT_BUF: usize = 30 * 5;

/// A SFTP server implementation.
///
/// Parameter `RESP_BUF` sizes an output buffer to send responses.
/// Must be sufficiently to create responses such as file entries
/// (size will depend on maximum file length).
/// 512 would be a typical small buffer.
///
/// `REQ_BUF` is the input buffer that must be able to hold
/// an input request.
///
/// These buffer sizes don't include read/write file data, which is
/// handled separately.
///
/// Default values can be used with [`SftpServerHandler::new_default_buffers()`].
/// `SftpServerHandler` has const constructors so it can be placed in static storage.
///
/// Application specific handling is provided as a [`SftpServer`] argument
/// to [`SftpServerHandler::run`].
pub struct SftpServerHandler<const REQ_BUF: usize, const RESP_BUF: usize> {
    /// Queue to avoid deadlock. See INPUT_BUF docs.
    in_queue: SFTPBBQueue<INPUT_BUF>,

    /// Buffer for one input packet
    in_buf: [u8; REQ_BUF],
    /// Buffer for one output packet
    out_buf: [u8; RESP_BUF],
}

impl SftpServerHandler<MAX_REQUEST_LEN, MAX_RESPONSE_LEN> {
    /// Create a new `SftpServerHandler` with default buffers.
    ///
    /// The request buffer is sized as [`MAX_REQUEST_LEN`] and the response
    /// buffer as [`MAX_RESPONSE_LEN`].
    pub const fn new_default_buffers() -> Self {
        Self::new()
    }
}

impl Default for SftpServerHandler<MAX_REQUEST_LEN, MAX_RESPONSE_LEN> {
    /// Calls [`SftpServerHandler::new_default_buffers`].
    fn default() -> Self {
        Self::new_default_buffers()
    }
}

impl<const REQ_BUF: usize, const RESP_BUF: usize>
    SftpServerHandler<REQ_BUF, RESP_BUF>
{
    /// Create a new `SftpServerHandler`.
    ///
    /// [`SftpServerHandler::new_default_buffers()`] can be used
    /// for default sized buffers.
    pub const fn new() -> Self {
        Self { in_queue: SFTPBBQueue::new(), in_buf: [0; _], out_buf: [0; _] }
    }

    /// Runs the SFTP server loop to completion.
    ///
    /// Takes an [`embedded_io_async::Read`] and [`embedded_io_async::Write`].
    /// Processes all the requests from `chan_in` until an EOF is received.
    ///
    /// Will delegate requests to an [`SftpServer`]
    /// implemented by the library user taking into account the local system details.
    ///
    /// `run` may only be called once for each SFTP session, any failures
    /// are fatal. It is OK to reuse a `SftpServerHandler` with a new
    /// SFTP session.
    pub async fn run(
        &mut self,
        file_server: &mut impl SftpServer,
        chan_in: impl Read,
        chan_out: impl Write,
    ) -> SftpResult<()> {
        // Reset state in case of reuse.
        // in_buf/out_buf content shouldn't matter, but zeroing them
        // avoids some risk from bugs.
        *self = Self::new();

        Handler::new(file_server)
            .process_loop(
                chan_in,
                chan_out,
                &self.in_queue,
                &mut self.in_buf,
                &mut self.out_buf,
            )
            .await
    }
}

/// Inner structure, without storage.
struct Handler<'a, S>
where
    S: SftpServer,
{
    /// Holds the internal state if the SFTP handle
    state: HandlerState,

    /// The local SFTP File server implementing the basic SFTP requests
    /// defined by [`crate::sftpserver::SftpServer`]
    file_server: &'a mut S,
}

impl<'a, S> Handler<'a, S>
where
    S: SftpServer,
{
    /// Creates a new instance of the structure.
    ///
    /// Requires:
    ///
    /// - `file_server` (implementing [`crate::sftpserver::SftpServer`] ): to execute
    ///   the request in the local system
    /// - `request_buffer`: used to deal with fragmented
    ///   packets during [`SftpHandler::process_loop`]
    fn new(file_server: &'a mut S) -> Self {
        Handler { file_server, state: HandlerState::First }
    }

    /// Runs the SFTP server loop.
    ///
    /// Takes an [`embedded_io_async::Read`] and [`embedded_io_async::Write`].
    /// Processes all the request from `chan_in` until an EOF is received.
    async fn process_loop(
        &mut self,
        mut chan_in: impl Read,
        mut chan_out: impl Write,
        in_queue: &SFTPBBQueue<INPUT_BUF>,
        in_buf: &mut [u8],
        out_buf: &mut [u8],
    ) -> SftpResult<()> {
        // A single request should be adequate for progress.
        let mut output_producer = SftpOutputProducer::new(&mut chan_out, out_buf);

        // Docs for `INPUT_BUF` describe the queue's purpose.
        // in_buf may not be shared between futures.

        let read_loop = async {
            let prod = in_queue.stream_producer();
            loop {
                let mut input = prod.wait_grant_max_remaining(usize::MAX).await;
                trace!("SFTP: About to read bytes from SSH Channel");

                let lr = chan_in
                    .read(&mut input)
                    .await
                    .map_err(SftpError::from_embedded_io)?;

                debug!("SFTP <---- received: {:?} bytes", lr);
                trace!("SFTP <---- received: {:?}", &input[0..lr]);
                if lr == 0 {
                    debug!("client disconnected");
                    return Err(SftpError::Disconnected);
                }

                input.commit(lr);
            }
            #[allow(unreachable_code)]
            SftpResult::Ok(())
        };

        let process = self.process(in_queue, in_buf, &mut output_producer);

        // TODO: on read_loop error, should wait for in_buf to drain,
        // with wait_grant_exact(IN_BUF), then can cancel
        // the handler. (Or in future have a nicer cleanup for the
        // SftpServer perhaps).
        //
        // Or perhaps it doesn't matter given SFTP is request/response,
        // and a peer won't disconnect until it's received all the
        // responses its waiting for...

        match select(read_loop, process).await {
            Either::First(r) => {
                error!("Read returned: {:?}", r);
                r
            }
            Either::Second(r) => {
                error!("Processing returned: {:?}", r);
                r
            }
        }
    }

    async fn process_first_packet<W>(
        &mut self,
        sftp_packet: SftpPacket<'_>,
        output_producer: &mut SftpOutputProducer<'_, W>,
    ) -> SftpResult<()>
    where
        W: Write,
    {
        self.state = HandlerState::Normal;

        match sftp_packet {
            SftpPacket::Init(InitVersionClient { version: SFTP_VERSION }) => {
                output_producer
                    .send_packet(&SftpPacket::Version(InitVersionLowest {
                        version: SFTP_VERSION,
                    }))
                    .await?;
                Ok(())
            }
            SftpPacket::Init(InitVersionClient { version }) => {
                error!(
                    "Incompatible SFTP Version: {version:?} expected {SFTP_VERSION:?}"
                );
                Err(SftpError::NotSupported)
            }
            _ => {
                error!("Wrong SFTP Packet before Init");
                Err(SftpError::NotInitialized)
            }
        }
    }

    async fn process_packet<W>(
        &mut self,
        sftp_packet: SftpPacket<'_>,
        output_producer: &mut SftpOutputProducer<'_, W>,
    ) -> SftpResult<()>
    where
        W: Write,
    {
        if !sftp_packet.sftp_num().is_request() {
            // SSH_FX_BAD_MESSAGE response would also be OK, but getting
            // the req_id is awkward and it shouldn't happen.
            error!("Unexpected SftpPacket: {:?}", sftp_packet.sftp_num());
            return Err(sunset::error::SSHProto.build().into());
        }

        match sftp_packet {
            SftpPacket::Read(req_id, ref read) => {
                debug!("Read request: {:?}", sftp_packet);

                let reply = ReadHeaderReply::new(req_id, output_producer);

                let res = match FileHandle::try_from(read.handle) {
                    Ok(h) => {
                        self.file_server.read(h, read.offset, read.len, reply).await
                    }
                    Err(e) => Err(e.into()),
                };

                if let Err(error) = res {
                    error!("Error reading data: {:?}", error);
                    if let SftpError::FileServerError(status) = error {
                        output_producer.send_status(req_id, status, "").await?;
                    } else {
                        output_producer
                            .send_status(
                                req_id,
                                StatusCode::SSH_FX_FAILURE,
                                "Read failed",
                            )
                            .await?;
                    }
                };
            }
            SftpPacket::LStat(req_id, LStat { file_path: path }) => {
                match self.file_server.attrs(false, path.to_str()?).await {
                    Ok(attrs) => {
                        debug!("List stats for {} is {:?}", path, attrs);

                        output_producer
                            .send_packet(&SftpPacket::Attrs(req_id, attrs))
                            .await?;
                    }
                    Err(status) => {
                        error!("Error listing stats for {}: {:?}", path, status);
                        output_producer
                            .send_status(req_id, status, "Could not list attributes")
                            .await?;
                    }
                };
            }
            SftpPacket::Stat(req_id, Stat { file_path: path }) => {
                match self.file_server.attrs(true, path.to_str()?).await {
                    Ok(attrs) => {
                        debug!("List stats for {} is {:?}", path, attrs);

                        output_producer
                            .send_packet(&SftpPacket::Attrs(req_id, attrs))
                            .await?;
                    }
                    Err(status) => {
                        error!("Error listing stats for {}: {:?}", path, status);
                        output_producer
                            .send_status(req_id, status, "Could not list attributes")
                            .await?;
                    }
                };
            }
            SftpPacket::SetStat(req_id, SetStat { file_path, attrs }) => {
                let res = match file_path.to_str() {
                    Ok(path) => self.file_server.setstat(path, &attrs).await,
                    Err(_) => Err(StatusCode::SSH_FX_BAD_MESSAGE),
                };
                let code = res.err().unwrap_or(StatusCode::SSH_FX_OK);
                output_producer.send_status(req_id, code, "").await?;
            }
            SftpPacket::FSetStat(req_id, FSetStat { handle, attrs }) => {
                let res = match decode_opaque_handle(handle) {
                    Ok(FileOrDirHandle::File(h)) => {
                        self.file_server.fsetstat(h, &attrs).await
                    }
                    Ok(FileOrDirHandle::Dir(h)) => {
                        self.file_server.fsetstatdir(h, &attrs).await
                    }
                    Err(e) => Err(e),
                };
                let code = res.err().unwrap_or(StatusCode::SSH_FX_OK);
                output_producer.send_status(req_id, code, "").await?;
            }
            SftpPacket::Remove(req_id, Remove { file_path }) => {
                let res = match file_path.to_str() {
                    Ok(path) => self.file_server.remove(path).await,
                    Err(_) => Err(StatusCode::SSH_FX_BAD_MESSAGE),
                };
                let code = res.err().unwrap_or(StatusCode::SSH_FX_OK);
                output_producer.send_status(req_id, code, "").await?;
            }
            SftpPacket::Rename(req_id, Rename { old_path, new_path }) => {
                let res = match (old_path.to_str(), new_path.to_str()) {
                    (Ok(old), Ok(new)) => self.file_server.rename(old, new).await,
                    _ => Err(StatusCode::SSH_FX_BAD_MESSAGE),
                };
                let code = res.err().unwrap_or(StatusCode::SSH_FX_OK);
                output_producer.send_status(req_id, code, "").await?;
            }
            SftpPacket::MkDir(req_id, MkDir { dir_path, attrs }) => {
                let res = match dir_path.to_str() {
                    Ok(path) => self.file_server.mkdir(path, &attrs).await,
                    Err(_) => Err(StatusCode::SSH_FX_BAD_MESSAGE),
                };
                let code = res.err().unwrap_or(StatusCode::SSH_FX_OK);
                output_producer.send_status(req_id, code, "").await?;
            }
            SftpPacket::RmDir(req_id, RmDir { dir_path }) => {
                let res = match dir_path.to_str() {
                    Ok(path) => self.file_server.rmdir(path).await,
                    Err(_) => Err(StatusCode::SSH_FX_BAD_MESSAGE),
                };
                let code = res.err().unwrap_or(StatusCode::SSH_FX_OK);
                output_producer.send_status(req_id, code, "").await?;
            }
            SftpPacket::ReadDir(req_id, read_dir) => {
                let dir_read_header_reply =
                    DirReadHeaderReply::new(req_id, output_producer);

                let res = match DirHandle::try_from(read_dir.handle) {
                    Ok(h) => {
                        self.file_server.readdir(h, dir_read_header_reply).await
                    }
                    Err(e) => Err(e),
                };

                if let Err(status) = res {
                    error!("Open failed: {:?}", status);

                    output_producer
                        .send_status(req_id, status, "Error Reading Directory")
                        .await?;
                };
            }
            SftpPacket::OpenDir(req_id, open_dir) => {
                match self.file_server.opendir(open_dir.dirname.as_str()?).await {
                    Ok(dirh) => {
                        let mut buf = DirHandle::buffer();
                        let handle = dirh.encode(&mut buf);
                        let response =
                            SftpPacket::Handle(req_id, proto::Handle { handle });
                        output_producer.send_packet(&response).await?;
                    }
                    Err(status_code) => {
                        error!("OpenDir failed: {:?}", status_code);
                        output_producer.send_status(req_id, status_code, "").await?;
                    }
                };
            }
            SftpPacket::Close(req_id, close) => {
                let res = {
                    match decode_opaque_handle(close.handle) {
                        Ok(FileOrDirHandle::File(h)) => {
                            self.file_server.close(h).await
                        }
                        Ok(FileOrDirHandle::Dir(h)) => {
                            self.file_server.closedir(h).await
                        }
                        Err(e) => Err(e),
                    }
                };

                match res {
                    Ok(_) => {
                        output_producer
                            .send_status(req_id, StatusCode::SSH_FX_OK, "")
                            .await?;
                    }
                    Err(e) => {
                        error!("SFTP Close thrown: {:?}", e);
                        output_producer
                            .send_status(req_id, e, "Could not Close the handle")
                            .await?;
                    }
                }
            }
            SftpPacket::Write(req_id, write) => {
                debug!("Got write: {:?}", write);

                match FileHandle::try_from(write.handle) {
                    Ok(handle) => {
                        self.state = HandlerState::ProcessWriteRequest {
                            req_id,
                            handle,
                            offset: write.offset,
                            remaining: write.data_len as usize,
                        };
                    }
                    Err(_) => {
                        output_producer
                            .send_status(
                                req_id,
                                StatusCode::SSH_FX_FAILURE,
                                "Bad handle",
                            )
                            .await?;
                        // The payload follows the header and must not be
                        // parsed as further requests.
                        self.state = HandlerState::Drain {
                            remaining: write.data_len as usize,
                        };
                    }
                };
            }
            SftpPacket::Open(req_id, open) => {
                match self
                    .file_server
                    .open(open.filename.as_str()?, &open.pflags)
                    .await
                {
                    Ok(fh) => {
                        let mut buf = FileHandle::buffer();
                        let handle = fh.encode(&mut buf);
                        let response =
                            SftpPacket::Handle(req_id, proto::Handle { handle });
                        output_producer.send_packet(&response).await?;
                    }
                    Err(status_code) => {
                        error!("Open failed: {:?}", status_code);
                        output_producer.send_status(req_id, status_code, "").await?;
                    }
                };
            }
            SftpPacket::PathInfo(req_id, path_info) => {
                match self.file_server.realpath(path_info.path.to_str()?).await {
                    Ok(name_entry) => {
                        let dir_read_header_reply =
                            DirReadHeaderReply::new(req_id, output_producer);
                        let encoded_len =
                            crate::sftpserver::helpers::get_name_entry_len(
                                &name_entry,
                            )?;
                        debug!("PathInfo encoded length: {:?}", encoded_len);
                        trace!("PathInfo Response content: {:?}", encoded_len);
                        let dir_read_data_reply = dir_read_header_reply
                            .send_header(encoded_len, 1)
                            .await?;
                        dir_read_data_reply
                            .send_data(|mut sender| async move {
                                sender.send_item(&name_entry).await?;
                                sender.completed().trap().map_err(|e| e.into())
                            })
                            .await?;
                    }
                    Err(code) => {
                        output_producer.send_status(req_id, code, "").await?;
                    }
                }
            }
            SftpPacket::Init(..)
            | SftpPacket::Version(..)
            | SftpPacket::Status(..)
            | SftpPacket::Handle(..)
            | SftpPacket::Data(..)
            | SftpPacket::Name(..)
            | SftpPacket::Attrs(..) => {
                // Should have been caught by is_request() above.
                sunset::Error::bug()?;
            }
        }
        Ok(())
    }

    /// Process write data.
    ///
    /// Must be called with `HandlerState::ProcessWriteRequest`
    async fn process_write<W>(
        &mut self,
        input: &SFTPBBQueue<INPUT_BUF>,
        output_producer: &mut SftpOutputProducer<'_, W>,
    ) -> SftpResult<()>
    where
        W: Write,
    {
        let HandlerState::ProcessWriteRequest {
            req_id,
            handle,
            mut offset,
            mut remaining,
        } = self.state
        else {
            sunset::Error::bug()?
        };
        self.state = HandlerState::Normal;

        let cons = input.stream_consumer();

        while remaining > 0 {
            // Read from input channel
            let inp = cons.wait_read().await;
            let data = &inp[..remaining.min(inp.len())];

            if let Err(e) = self.file_server.write(handle, offset, data).await {
                error!("SFTP write thrown: {:?}", e);
                output_producer.send_status(req_id, e, "error writing").await?;
                self.state = HandlerState::Drain { remaining };
                return Ok(());
            }

            offset += data.len() as u64;
            remaining -= data.len();
            let d = data.len();
            inp.release(d);
        }

        output_producer.send_status(req_id, StatusCode::SSH_FX_OK, "").await
    }

    /// Discard `len` bytes of a write payload, then resume normal processing.
    ///
    /// Must be called with `HandlerState::Drain`
    async fn drain(
        &mut self,
        input: &SFTPBBQueue<INPUT_BUF>,
        mut len: usize,
    ) -> SftpResult<()> {
        let cons = input.stream_consumer();
        while len > 0 {
            let inp = cons.wait_read().await;
            let l = inp.len().min(len);
            inp.release(l);
            len -= l;
        }
        self.state = HandlerState::Normal;

        Ok(())
    }

    /// - Decodes the buffer_in request
    /// - Process the request delegating
    ///   operations to a [`SftpServer`] implementation
    /// - Serializes an answer in `output_producer`
    ///
    /// Returns the amount of data consumed.
    async fn process<W>(
        &mut self,
        input: &SFTPBBQueue<INPUT_BUF>,
        in_buf: &mut [u8],
        output_producer: &mut SftpOutputProducer<'_, W>,
    ) -> SftpResult<()>
    where
        W: Write,
    {
        loop {
            match self.state {
                HandlerState::First | HandlerState::Normal => {
                    // TODO error handling
                    let first = matches!(self.state, HandlerState::First);
                    self.process_one(input, output_producer, in_buf, first).await?;
                }
                HandlerState::ProcessWriteRequest { .. } => {
                    self.process_write(input, output_producer).await?;
                }
                HandlerState::Drain { remaining } => {
                    self.drain(input, remaining).await?;
                }
            }
        }
    }

    async fn process_one<W>(
        &mut self,
        input: &SFTPBBQueue<INPUT_BUF>,
        output_producer: &mut SftpOutputProducer<'_, W>,
        in_buf: &mut [u8],
        first: bool,
    ) -> SftpResult<()>
    where
        W: Write,
    {
        let mut source = SftpSource::empty(in_buf);
        match source.fill(input).await {
            SftpDecoded::Packet(pkt) => {
                if first {
                    self.process_first_packet(pkt, output_producer).await?;
                } else {
                    self.process_packet(pkt, output_producer).await?;
                }
                output_producer.flush().await?;
            }
            SftpDecoded::UnknownPacket { req_id, number: _ } => {
                output_producer
                    .send_status(req_id, StatusCode::SSH_FX_OP_UNSUPPORTED, "")
                    .await?;
            }
            SftpDecoded::BadMessage { req_id } => {
                output_producer
                    .send_status(req_id, StatusCode::SSH_FX_BAD_MESSAGE, "")
                    .await?;
            }
            SftpDecoded::Failure { req_id } => {
                output_producer
                    .send_status(req_id, StatusCode::SSH_FX_FAILURE, "")
                    .await?;
            }
            SftpDecoded::FillError { error } => return Err(error),
        }

        Ok(())
    }
}

// Platforms like thumbv6m-none-eabi can't atomics, so instead
// use critical-section.
// cfg_select format varies with rust nightly
#[rustfmt::skip]
type SFTPCoord =
    cfg_select! {
        target_has_atomic = "ptr" => bbqueue::traits::coordination::cas::AtomicCoord,
        _ => bbqueue::traits::coordination::cs::CsCoord,
    };

/// An async bbqueue with inline storage
///
/// This must only be used within a single `Future`, so it
/// can use a simple `Notifier`.
pub type SFTPBBQueue<const N: usize> =
    bbqueue::BBQueue<bbqueue::traits::storage::Inline<N>, SFTPCoord, OneFutNotifier>;

pub struct OneFutNotifier {
    /// Only used within a single future, so one `Waker` is enough.
    waker: RefCell<Option<Waker>>,
}

impl bbqueue::export::ConstInit for OneFutNotifier {
    const INIT: Self = OneFutNotifier { waker: RefCell::new(None) };
}

impl bbqueue::traits::notifier::Notifier for OneFutNotifier {
    fn wake_one_consumer(&self) {
        if let Some(w) = self.waker.take() {
            w.wake_by_ref()
        }
    }

    fn wake_one_producer(&self) {
        self.wake_one_consumer();
    }
}

impl bbqueue::traits::notifier::AsyncNotifier for OneFutNotifier {
    async fn wait_for_not_empty<T, F: FnMut() -> Option<T>>(&self, mut f: F) -> T {
        poll_fn(|cx| match f() {
            Some(t) => Poll::Ready(t),
            None => {
                if !self
                    .waker
                    .borrow()
                    .as_ref()
                    .is_some_and(|w| w.will_wake(cx.waker()))
                {
                    self.waker.replace(Some(cx.waker().clone()));
                }
                Poll::Pending
            }
        })
        .await
    }
    async fn wait_for_not_full<T, F: FnMut() -> Option<T>>(&self, f: F) -> T {
        self.wait_for_not_empty(f).await
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use core::future::Future;
    use core::pin::pin;
    use core::task::Context;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::task::Wake;
    use std::vec::Vec;

    use super::*;
    use crate::proto::SftpNum::{
        SSH_FXP_HANDLE, SSH_FXP_INIT, SSH_FXP_MKDIR, SSH_FXP_OPEN, SSH_FXP_REALPATH,
        SSH_FXP_REMOVE, SSH_FXP_RENAME, SSH_FXP_RMDIR, SSH_FXP_STATUS,
        SSH_FXP_VERSION, SSH_FXP_WRITE,
    };
    use crate::proto::{NameEntry, PFlags, SftpNum};
    use crate::sftphandler::MockWriter;
    use crate::sftpserver::SftpOpResult;
    use sunset::sshwire::BinString;

    /// Serves a fixed request stream, then stays pending (never EOF), so
    /// the handler is only stopped by the test.
    struct ScriptReader {
        data: Vec<u8>,
        pos: usize,
    }

    impl embedded_io_async::ErrorType for ScriptReader {
        type Error = sunset::Error;
    }

    impl Read for ScriptReader {
        async fn read(&mut self, buf: &mut [u8]) -> Result<usize, sunset::Error> {
            if self.pos == self.data.len() {
                core::future::pending::<()>().await;
            }
            let n = buf.len().min(self.data.len() - self.pos);
            buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }

    fn packet(ty: SftpNum, body: &[u8]) -> Vec<u8> {
        let mut p = ((body.len() + 1) as u32).to_be_bytes().to_vec();
        p.push(ty.into());
        p.extend_from_slice(body);
        p
    }

    fn string(b: &[u8]) -> Vec<u8> {
        let mut s = (b.len() as u32).to_be_bytes().to_vec();
        s.extend_from_slice(b);
        s
    }

    fn init() -> Vec<u8> {
        packet(SSH_FXP_INIT, &SFTP_VERSION.to_be_bytes())
    }

    fn write(req_id: u32, handle: &[u8], offset: u64, data: &[u8]) -> Vec<u8> {
        let mut b = req_id.to_be_bytes().to_vec();
        b.extend(string(handle));
        b.extend(offset.to_be_bytes());
        b.extend(string(data));
        packet(SSH_FXP_WRITE, &b)
    }

    fn realpath(req_id: u32, path: &str) -> Vec<u8> {
        let mut b = req_id.to_be_bytes().to_vec();
        b.extend(string(path.as_bytes()));
        packet(SSH_FXP_REALPATH, &b)
    }

    /// Wire encoding of `FileHandle(n)`.
    fn file_handle(n: u32) -> Vec<u8> {
        let mut buf = FileHandle::buffer();
        FileHandle(n).encode(&mut buf).0.0.to_vec()
    }

    /// `(packet type, request id, status code)` for each reply;
    /// request id and status are 0 where they do not apply.
    fn replies(out: &[u8]) -> Vec<(SftpNum, u32, u32)> {
        let mut v = Vec::new();
        let mut rest = out;
        while rest.len() >= 5 {
            let len = u32::from_be_bytes(rest[..4].try_into().unwrap()) as usize;
            assert!(len > 0 && len <= rest.len() - 4, "invalid response length");
            let body = &rest[4..4 + len];
            let id =
                |i: usize| u32::from_be_bytes(body[i..i + 4].try_into().unwrap());
            v.push(match SftpNum::from(body[0]) {
                SSH_FXP_STATUS => (SSH_FXP_STATUS, id(1), id(5)),
                SSH_FXP_VERSION => (SSH_FXP_VERSION, 0, 0),
                t => (t, id(1), 0),
            });
            rest = &rest[4 + len..];
        }
        assert!(rest.is_empty(), "incomplete response packet");
        v
    }

    #[derive(Default)]
    struct TestWake(AtomicBool);

    impl Wake for TestWake {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::Relaxed);
        }
    }

    /// Run the handler over `input` until it has nothing left to do.
    fn run(
        server: &mut impl SftpServer,
        input: Vec<u8>,
    ) -> Vec<(SftpNum, u32, u32)> {
        let mut handler = SftpServerHandler::new_default_buffers();
        let mut out = MockWriter::new();
        let reader = ScriptReader { data: input, pos: 0 };
        {
            let wake = Arc::new(TestWake::default());
            let waker = Waker::from(wake.clone());
            let mut cx = Context::from_waker(&waker);
            let mut fut = pin!(handler.run(server, reader, &mut out));
            // All mock I/O is immediate except for the reader at end of input.
            // Poll until pending without another wake from the handler's queue.
            loop {
                wake.0.store(false, Ordering::Relaxed);
                match fut.as_mut().poll(&mut cx) {
                    Poll::Ready(r) => panic!("handler stopped: {r:?}"),
                    Poll::Pending if !wake.0.load(Ordering::Relaxed) => break,
                    Poll::Pending => {}
                }
            }
        }
        replies(&out.buffer)
    }

    /// Accepts any handle; every write fails.
    struct FailingWrites;

    impl SftpServer for FailingWrites {
        async fn open(&mut self, _: &str, _: &PFlags) -> SftpOpResult<FileHandle> {
            Ok(FileHandle(0))
        }

        async fn write(
            &mut self,
            _: FileHandle,
            _: u64,
            _: &[u8],
        ) -> SftpOpResult<()> {
            Err(StatusCode::SSH_FX_FAILURE)
        }

        async fn realpath(&mut self, _: &str) -> SftpOpResult<NameEntry<'_>> {
            Err(StatusCode::SSH_FX_NO_SUCH_FILE)
        }
    }

    #[test]
    fn open_with_longest_path_and_all_attributes() {
        let path = "p".repeat(crate::proto::MAX_PATH_LEN);
        let mut b = 1u32.to_be_bytes().to_vec();
        b.extend(string(path.as_bytes()));
        b.extend(1u32.to_be_bytes()); // read
        // SIZE | UIDGID | PERMISSIONS | ACMODTIME: the largest Attrs.
        b.extend((0x1u32 | 0x2 | 0x4 | 0x8).to_be_bytes());
        b.extend(1234u64.to_be_bytes());
        for v in [0u32, 0, 0o100644, 1, 2] {
            b.extend(v.to_be_bytes());
        }
        let mut input = init();
        input.extend(packet(SSH_FXP_OPEN, &b));

        let r = run(&mut FailingWrites, input);
        assert_eq!(r, [(SSH_FXP_VERSION, 0, 0), (SSH_FXP_HANDLE, 1, 0)]);
    }

    #[test]
    fn requests_after_a_failed_write_are_answered() {
        // Larger than the input queue, so the failure happens mid-payload
        // and the rest of the write must be drained.
        let mut input = init();
        input.extend(write(1, &file_handle(0), 0, &[0xaa; 600]));
        input.extend(write(2, &file_handle(0), 600, &[0xbb; 600]));
        input.extend(realpath(3, "/"));

        let r = run(&mut FailingWrites, input);
        let failure = u32::from(&StatusCode::SSH_FX_FAILURE);
        let no_such_file = u32::from(&StatusCode::SSH_FX_NO_SUCH_FILE);
        assert_eq!(
            r,
            [
                (SSH_FXP_VERSION, 0, 0),
                (SSH_FXP_STATUS, 1, failure),
                (SSH_FXP_STATUS, 2, failure),
                (SSH_FXP_STATUS, 3, no_such_file),
            ]
        );
    }

    #[test]
    fn write_with_bad_handle_skips_its_payload() {
        let mut input = init();
        // A 3 byte handle is not a valid FileHandle encoding. The payload
        // looks like packets and must not be parsed as such.
        let bogus = realpath(99, "/payload");
        input.extend(write(1, &[1, 2, 3], 0, &bogus));
        input.extend(realpath(2, "/"));

        let r = run(&mut FailingWrites, input);
        let failure = u32::from(&StatusCode::SSH_FX_FAILURE);
        let no_such_file = u32::from(&StatusCode::SSH_FX_NO_SUCH_FILE);
        assert_eq!(
            r,
            [
                (SSH_FXP_VERSION, 0, 0),
                (SSH_FXP_STATUS, 1, failure),
                (SSH_FXP_STATUS, 2, no_such_file),
            ]
        );
    }

    #[derive(Default)]
    struct FileOps {
        calls: Vec<std::string::String>,
    }

    impl SftpServer for FileOps {
        async fn open(&mut self, _: &str, _: &PFlags) -> SftpOpResult<FileHandle> {
            unreachable!()
        }

        async fn remove(&mut self, path: &str) -> SftpOpResult<()> {
            self.calls.push(std::format!("remove {path}"));
            Ok(())
        }

        async fn rename(&mut self, old: &str, new: &str) -> SftpOpResult<()> {
            self.calls.push(std::format!("rename {old} {new}"));
            if new == "/exists" { Err(StatusCode::SSH_FX_FAILURE) } else { Ok(()) }
        }

        async fn mkdir(
            &mut self,
            path: &str,
            attrs: &proto::Attrs,
        ) -> SftpOpResult<()> {
            assert_eq!(
                attrs,
                &proto::Attrs { permissions: Some(0o755), ..Default::default() }
            );
            self.calls.push(std::format!("mkdir {path}"));
            Ok(())
        }

        async fn rmdir(&mut self, path: &str) -> SftpOpResult<()> {
            self.calls.push(std::format!("rmdir {path}"));
            Ok(())
        }
    }

    fn file_op(ty: SftpNum, id: u32, fields: &[&[u8]]) -> Vec<u8> {
        let mut body = id.to_be_bytes().to_vec();
        for field in fields {
            body.extend_from_slice(field);
        }
        packet(ty, &body)
    }

    #[test]
    fn remove_rename_mkdir_rmdir() {
        let old = "a".repeat(proto::MAX_PATH_LEN);
        let new = "b".repeat(proto::MAX_PATH_LEN);
        let perms = [0, 0, 0, 4, 0, 0, 1, 0xed]; // 0755
        let rename = file_op(
            SSH_FXP_RENAME,
            2,
            &[&string(old.as_bytes()), &string(new.as_bytes())],
        );
        assert_eq!(rename.len(), MAX_REQUEST_LEN);

        let mut input = init();
        input.extend(file_op(SSH_FXP_REMOVE, 1, &[&string(b"/f")]));
        input.extend(rename);
        input.extend(file_op(SSH_FXP_MKDIR, 3, &[&string(b"/d"), &perms]));
        input.extend(file_op(SSH_FXP_RMDIR, 4, &[&string(b"/d")]));
        input.extend(file_op(
            SSH_FXP_RENAME,
            5,
            &[&string(b"/f"), &string(b"/exists")],
        ));
        input.extend(file_op(SSH_FXP_REMOVE, 6, &[&string(b"/other")]));

        let mut server = FileOps::default();
        let r = run(&mut server, input);
        let ok = u32::from(&StatusCode::SSH_FX_OK);
        let failure = u32::from(&StatusCode::SSH_FX_FAILURE);
        assert_eq!(
            r,
            [
                (SSH_FXP_VERSION, 0, 0),
                (SSH_FXP_STATUS, 1, ok),
                (SSH_FXP_STATUS, 2, ok),
                (SSH_FXP_STATUS, 3, ok),
                (SSH_FXP_STATUS, 4, ok),
                (SSH_FXP_STATUS, 5, failure),
                (SSH_FXP_STATUS, 6, ok),
            ]
        );
        assert_eq!(
            server.calls,
            [
                std::string::String::from("remove /f"),
                std::format!("rename {old} {new}"),
                "mkdir /d".into(),
                "rmdir /d".into(),
                "rename /f /exists".into(),
                "remove /other".into(),
            ]
        );
    }

    #[test]
    fn file_ops_with_invalid_utf8_do_not_stop_session() {
        let bad = string(&[0xff]);
        let good = string(b"/f");
        let mut input = init();
        input.extend(file_op(SSH_FXP_REMOVE, 1, &[&bad]));
        input.extend(file_op(SSH_FXP_RENAME, 2, &[&bad, &good]));
        input.extend(file_op(SSH_FXP_RENAME, 3, &[&good, &bad]));
        input.extend(file_op(SSH_FXP_MKDIR, 4, &[&bad, &[0; 4]]));
        input.extend(file_op(SSH_FXP_RMDIR, 5, &[&bad]));
        input.extend(file_op(SSH_FXP_REMOVE, 6, &[&good]));

        let mut server = FileOps::default();
        let r = run(&mut server, input);
        let bad_message = u32::from(&StatusCode::SSH_FX_BAD_MESSAGE);
        let ok = u32::from(&StatusCode::SSH_FX_OK);
        assert_eq!(
            r,
            [
                (SSH_FXP_VERSION, 0, 0),
                (SSH_FXP_STATUS, 1, bad_message),
                (SSH_FXP_STATUS, 2, bad_message),
                (SSH_FXP_STATUS, 3, bad_message),
                (SSH_FXP_STATUS, 4, bad_message),
                (SSH_FXP_STATUS, 5, bad_message),
                (SSH_FXP_STATUS, 6, ok),
            ]
        );
        assert_eq!(server.calls, ["remove /f"]);
    }

    #[test]
    fn file_ops_default_to_unsupported() {
        let mut input = init();
        let path = string(b"/f");
        input.extend(file_op(SSH_FXP_REMOVE, 1, &[&path]));
        input.extend(file_op(SSH_FXP_RENAME, 2, &[&path, &string(b"/g")]));
        input.extend(file_op(SSH_FXP_MKDIR, 3, &[&path, &[0; 4]]));
        input.extend(file_op(SSH_FXP_RMDIR, 4, &[&path]));

        let r = run(&mut Refusing, input);
        let unsupported = u32::from(&StatusCode::SSH_FX_OP_UNSUPPORTED);
        assert_eq!(
            r,
            [
                (SSH_FXP_VERSION, 0, 0),
                (SSH_FXP_STATUS, 1, unsupported),
                (SSH_FXP_STATUS, 2, unsupported),
                (SSH_FXP_STATUS, 3, unsupported),
                (SSH_FXP_STATUS, 4, unsupported),
            ]
        );
    }

    /// Returns specific errors for SFTP requests.
    struct Refusing;

    impl SftpServer for Refusing {
        async fn open(&mut self, _: &str, _: &PFlags) -> SftpOpResult<FileHandle> {
            Err(StatusCode::SSH_FX_NO_SUCH_FILE)
        }

        async fn opendir(&mut self, _: &str) -> SftpOpResult<DirHandle> {
            Err(StatusCode::SSH_FX_PERMISSION_DENIED)
        }

        async fn close(&mut self, _: FileHandle) -> SftpOpResult<()> {
            Err(StatusCode::SSH_FX_PERMISSION_DENIED)
        }

        async fn write(
            &mut self,
            _: FileHandle,
            _: u64,
            _: &[u8],
        ) -> SftpOpResult<()> {
            Err(StatusCode::SSH_FX_PERMISSION_DENIED)
        }
    }

    fn check_status(packet: SftpPacket<'_>, data: &[u8], code: u32) {
        let mut server = Refusing;
        let mut handler = Handler::new(&mut server);
        handler.state = HandlerState::Normal;
        let mut mock = MockWriter::new();
        let mut buf = [0u8; 128];
        let mut producer = SftpOutputProducer::new(&mut mock, &mut buf);

        embassy_futures::block_on(async {
            handler.process_packet(packet, &mut producer).await.unwrap();
            if !data.is_empty() {
                let queue = SFTPBBQueue::<INPUT_BUF>::new();
                let prod = queue.stream_producer();
                let mut grant = prod.wait_grant_max_remaining(data.len()).await;
                grant[..data.len()].copy_from_slice(data);
                grant.commit(data.len());
                handler.process_write(&queue, &mut producer).await.unwrap();
            }
        });

        let buf = &mock.buffer;
        assert_eq!(buf[4], 101, "expected SSH_FXP_STATUS packet type");
        assert_eq!(u32::from_be_bytes(buf[5..9].try_into().unwrap()), 42);
        assert_eq!(u32::from_be_bytes(buf[9..13].try_into().unwrap()), code);
        assert_eq!(
            buf.len(),
            4 + u32::from_be_bytes(buf[..4].try_into().unwrap()) as usize
        );
    }

    #[test]
    fn failures_report_the_servers_status_code() {
        const NO_SUCH_FILE: u32 = 2;
        const PERMISSION_DENIED: u32 = 3;
        const BAD_MESSAGE: u32 = 5;
        const OP_UNSUPPORTED: u32 = 8;

        let req_id = ReqId(42);
        let mut file_buf = FileHandle::buffer();
        let file = FileHandle(0).encode(&mut file_buf);
        let mut dir_buf = DirHandle::buffer();
        let dir = DirHandle(0).encode(&mut dir_buf);

        check_status(
            SftpPacket::Open(
                req_id,
                proto::Open {
                    filename: "/missing".into(),
                    pflags: PFlags::SSH_FXF_READ,
                    attrs: proto::Attrs::default(),
                },
            ),
            &[],
            NO_SUCH_FILE,
        );
        check_status(
            SftpPacket::OpenDir(
                req_id,
                proto::OpenDir { dirname: "/secret".into() },
            ),
            &[],
            PERMISSION_DENIED,
        );
        check_status(
            SftpPacket::Close(req_id, proto::Close { handle: file }),
            &[],
            PERMISSION_DENIED,
        );
        // Exercise the default closedir implementation.
        check_status(
            SftpPacket::Close(req_id, proto::Close { handle: dir }),
            &[],
            OP_UNSUPPORTED,
        );
        check_status(
            SftpPacket::Close(
                req_id,
                proto::Close { handle: proto::OpaqueHandle(BinString(&[0])) },
            ),
            &[],
            BAD_MESSAGE,
        );
        check_status(
            SftpPacket::Write(
                req_id,
                proto::Write { handle: file, offset: 0, data_len: 4 },
            ),
            b"data",
            PERMISSION_DENIED,
        );
    }
}

#[cfg(test)]
mod attribute_tests {
    extern crate std;

    use super::*;
    use crate::proto::{Attrs, PFlags};
    use crate::server::SftpOpResult;
    use crate::sftphandler::MockWriter;

    // Feed wire-format requests through the real decoder and dispatcher.
    // Process one request at a time so the input EOF cannot race the reply.
    fn check_request(
        server: &mut impl SftpServer,
        packet_type: u8,
        target: &[u8],
        attrs: &[u8],
        expected_code: u32,
    ) {
        const REQ_ID: u32 = 42;
        let len = 1 + 4 + 4 + target.len() + attrs.len();
        let mut request = (len as u32).to_be_bytes().to_vec();
        request.push(packet_type);
        request.extend(REQ_ID.to_be_bytes());
        request.extend((target.len() as u32).to_be_bytes());
        request.extend(target);
        request.extend(attrs);

        let queue = SFTPBBQueue::<INPUT_BUF>::new();
        let mut handler = Handler::new(server);
        let mut in_buf = [0; MAX_REQUEST_LEN];
        let mut out_buf = [0; MAX_RESPONSE_LEN];
        let mut writer = MockWriter::new();
        let mut output = SftpOutputProducer::new(&mut writer, &mut out_buf);

        embassy_futures::block_on(async {
            let feed = async {
                let prod = queue.stream_producer();
                let mut remaining = request.as_slice();
                while !remaining.is_empty() {
                    let mut grant =
                        prod.wait_grant_max_remaining(remaining.len()).await;
                    let n = grant.len().min(remaining.len());
                    grant[..n].copy_from_slice(&remaining[..n]);
                    grant.commit(n);
                    remaining = &remaining[n..];
                }
            };
            let (_, result) = embassy_futures::join::join(
                feed,
                handler.process_one(&queue, &mut output, &mut in_buf, false),
            )
            .await;
            result.unwrap();
        });

        // One SSH_FXP_STATUS response, with the original request ID.
        let mut expected = 17u32.to_be_bytes().to_vec();
        expected.push(101);
        expected.extend(REQ_ID.to_be_bytes());
        expected.extend(expected_code.to_be_bytes());
        expected.extend([0; 8]); // Empty message and language strings.
        assert_eq!(writer.buffer, expected);
    }

    const SETSTAT: u8 = 9;
    const FSETSTAT: u8 = 10;
    const FILE_HANDLE: &[u8] = &[0, 0, 0, 0, 7];
    const DIR_HANDLE: &[u8] = &[1, 0, 0, 0, 7];
    const NO_ATTRS: &[u8] = &[0; 4];
    const ALL_ATTRS: &[u8] = &[
        0, 0, 0, 15, // flags: size, uid/gid, permissions, atime/mtime
        0, 0, 0, 1, 0, 0, 0, 2, // size
        0, 0, 0, 3, // uid
        0, 0, 0, 4, // gid
        0, 0, 0x81, 0xa4, // permissions (0100644)
        0, 0, 0, 5, // atime
        0, 0, 0, 6, // mtime
    ];

    struct Recorder<'a> {
        path: &'a str,
        attrs: Attrs,
        fail: bool,
        setstat_calls: usize,
        fsetstat_calls: usize,
        fsetstatdir_calls: usize,
    }

    impl SftpServer for Recorder<'_> {
        async fn open(&mut self, _: &str, _: &PFlags) -> SftpOpResult<FileHandle> {
            unreachable!()
        }

        async fn setstat(&mut self, path: &str, attrs: &Attrs) -> SftpOpResult<()> {
            assert_eq!(path, self.path);
            assert_eq!(attrs, &self.attrs);
            self.setstat_calls += 1;
            if self.fail {
                Err(StatusCode::SSH_FX_PERMISSION_DENIED)
            } else {
                Ok(())
            }
        }

        async fn fsetstat(
            &mut self,
            handle: FileHandle,
            attrs: &Attrs,
        ) -> SftpOpResult<()> {
            assert_eq!(handle, FileHandle(7));
            assert_eq!(attrs, &self.attrs);
            self.fsetstat_calls += 1;
            if self.fail { Err(StatusCode::SSH_FX_NO_SUCH_FILE) } else { Ok(()) }
        }

        async fn fsetstatdir(
            &mut self,
            handle: DirHandle,
            attrs: &Attrs,
        ) -> SftpOpResult<()> {
            assert_eq!(handle, DirHandle(7));
            assert_eq!(attrs, &self.attrs);
            self.fsetstatdir_calls += 1;
            if self.fail { Err(StatusCode::SSH_FX_NO_SUCH_FILE) } else { Ok(()) }
        }
    }

    #[test]
    fn setstat_and_fsetstat_dispatch() {
        let path = "/a/file";
        let mut server = Recorder {
            path,
            attrs: Attrs {
                size: Some(0x1_0000_0002),
                uid: Some(3),
                gid: Some(4),
                permissions: Some(0o100644),
                atime: Some(5),
                mtime: Some(6),
                ..Attrs::default()
            },
            fail: false,
            setstat_calls: 0,
            fsetstat_calls: 0,
            fsetstatdir_calls: 0,
        };
        check_request(&mut server, SETSTAT, path.as_bytes(), ALL_ATTRS, 0);
        check_request(&mut server, FSETSTAT, FILE_HANDLE, ALL_ATTRS, 0);
        check_request(&mut server, FSETSTAT, DIR_HANDLE, ALL_ATTRS, 0);
        assert_eq!((server.setstat_calls, server.fsetstat_calls), (1, 1));
        assert_eq!(server.fsetstatdir_calls, 1);

        // Only permissions are present; every other field must remain None.
        let permissions = [0, 0, 0, 4, 0, 0, 1, 0x80];
        server.attrs = Attrs { permissions: Some(0o600), ..Attrs::default() };
        check_request(&mut server, SETSTAT, path.as_bytes(), &permissions, 0);
        check_request(&mut server, FSETSTAT, FILE_HANDLE, &permissions, 0);
        check_request(&mut server, FSETSTAT, DIR_HANDLE, &permissions, 0);
        assert_eq!((server.setstat_calls, server.fsetstat_calls), (2, 2));
        assert_eq!(server.fsetstatdir_calls, 2);

        server.attrs = Attrs::default();
        server.fail = true;
        check_request(&mut server, SETSTAT, path.as_bytes(), NO_ATTRS, 3);
        check_request(&mut server, FSETSTAT, FILE_HANDLE, NO_ATTRS, 2);
        check_request(&mut server, FSETSTAT, DIR_HANDLE, NO_ATTRS, 2);
        assert_eq!((server.setstat_calls, server.fsetstat_calls), (3, 3));
        assert_eq!(server.fsetstatdir_calls, 3);
    }

    #[test]
    fn invalid_attribute_request_targets() {
        let mut server = Recorder {
            path: "",
            attrs: Attrs::default(),
            fail: false,
            setstat_calls: 0,
            fsetstat_calls: 0,
            fsetstatdir_calls: 0,
        };
        for handle in
            [&[][..], &FILE_HANDLE[..4], &[0, 0, 0, 0, 7, 0], &[2, 0, 0, 0, 7]]
        {
            check_request(&mut server, FSETSTAT, handle, NO_ATTRS, 5);
        }
        check_request(&mut server, SETSTAT, &[0xff], NO_ATTRS, 5);
        assert_eq!((server.setstat_calls, server.fsetstat_calls), (0, 0));
        assert_eq!(server.fsetstatdir_calls, 0);
    }

    #[test]
    fn attribute_requests_default_to_unsupported() {
        struct Unsupported;
        impl SftpServer for Unsupported {
            async fn open(
                &mut self,
                _: &str,
                _: &PFlags,
            ) -> SftpOpResult<FileHandle> {
                unreachable!()
            }
        }

        check_request(&mut Unsupported, SETSTAT, b"file", NO_ATTRS, 8);
        check_request(&mut Unsupported, FSETSTAT, FILE_HANDLE, NO_ATTRS, 8);
        check_request(&mut Unsupported, FSETSTAT, DIR_HANDLE, NO_ATTRS, 8);
    }
}
