//! Presents SSH channels as async
use core::future::poll_fn;

#[allow(unused_imports)]
use log::{debug, error, info, log, trace, warn};

use embedded_io_async::{ErrorType, Read, Write};

use crate::*;
use sunset::{ChanData, ChanNum, Result};

/// Common implementation
pub(crate) struct ChanIO<'g> {
    num: ChanNum,
    dt: ChanData,
    sunset: &'g dyn async_sunset::ChanCore,
}

impl<'g> ChanIO<'g> {
    /// Create a new Normal ChanIO.
    ///
    /// Only to be called by add_channel(), which has already set
    /// the initial refcount = 1.
    pub(crate) fn new_normal(
        num: ChanNum,
        sunset: &'g dyn async_sunset::ChanCore,
    ) -> Self {
        Self { num, dt: ChanData::Normal, sunset }
    }

    pub(crate) fn clone_stderr(&self) -> Self {
        let mut c = self.clone();
        c.dt = ChanData::Stderr;
        c
    }
}

impl core::fmt::Debug for ChanIO<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ChanIO")
            .field("num", &self.num)
            .field("dt", &self.dt)
            .finish_non_exhaustive()
    }
}

impl ChanIO<'_> {
    pub async fn until_closed(&self) -> Result<()> {
        poll_fn(|cx| self.sunset.poll_until_channel_closed(cx, self.num)).await
    }

    pub async fn term_window_change(
        &self,
        winch: sunset::packets::WinChange,
    ) -> Result<()> {
        poll_fn(|cx| self.sunset.poll_term_window_change(cx, self.num, &winch)).await
    }

    pub async fn send_eof(&self) -> Result<()> {
        poll_fn(|cx| self.sunset.poll_send_eof(cx, self.num)).await
    }

    pub async fn close_channel(&self) -> Result<()> {
        poll_fn(|cx| self.sunset.poll_close_channel(cx, self.num)).await
    }

    pub async fn send_exit_status(&self, status: u32) -> Result<()> {
        poll_fn(|cx| self.sunset.poll_send_exit_status(cx, self.num, status)).await
    }
}

impl Drop for ChanIO<'_> {
    fn drop(&mut self) {
        self.sunset.dec_chan(self.num)
    }
}

// ChanIO implements Clone to share between ChanIn/ChanOut/ChanInOut.
// There's only one waker for each of in/out/ext, so allowing clone
// on the ChanInOut etc isn't desirable - having two instances polling
// the same direction/dt will just result in churn between wakers if they're
// in different tasks.
impl Clone for ChanIO<'_> {
    fn clone(&self) -> Self {
        self.sunset.inc_chan(self.num);
        Self { num: self.num, dt: self.dt, sunset: self.sunset }
    }
}

impl ErrorType for ChanIO<'_> {
    type Error = sunset::Error;
}

impl Read for ChanIO<'_> {
    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, sunset::Error> {
        poll_fn(|cx| self.sunset.poll_read_channel(cx, self.num, self.dt, buf)).await
    }
}

impl Write for ChanIO<'_> {
    async fn write(&mut self, buf: &[u8]) -> Result<usize, sunset::Error> {
        poll_fn(|cx| self.sunset.poll_write_channel(cx, self.num, self.dt, buf))
            .await
    }

    async fn flush(&mut self) -> Result<()> {
        // TODO: could this wait for the packet to get sent out?
        Ok(())
    }
}

// Public wrappers for In only

/// An input-only SSH channel.
///
/// This is used as stderr for a client.
///
/// <div class="warning">
///
/// This must be read, otherwise the SSH session will block.
/// Alternatively drop this `ChanIn` and incoming data will be discarded.
///
/// </div>
///
/// `Clone` is implemented for convenience, but only one instance each
/// should be read from.
/// Otherwise ordering will be arbitrary, and if competing readers or writers
/// are in different tasks, there will be churn as they continually wake
/// each other up. Simultaneous single-reader and single-writer is fine.
#[derive(Debug)]
pub struct ChanIn<'g>(ChanIO<'g>);

impl<'g> ChanIn<'g> {
    pub(crate) fn new(io: ChanIO<'g>) -> Self {
        io.sunset.inc_read_chan(io.num, io.dt);
        Self(io)
    }

    /// Return the channel number.
    pub fn num(&self) -> ChanNum {
        self.0.num
    }

    /// Wait until the channel closes.
    pub async fn until_closed(&self) -> Result<()> {
        self.0.until_closed().await
    }
}

impl Drop for ChanIn<'_> {
    fn drop(&mut self) {
        self.0.sunset.dec_read_chan(self.0.num, self.0.dt)
    }
}

impl Clone for ChanIn<'_> {
    fn clone(&self) -> Self {
        Self::new(self.0.clone())
    }
}

impl<'g> From<ChanInOut<'g>> for ChanIn<'g> {
    fn from(ch: ChanInOut<'g>) -> Self {
        ChanIn::new(ch.0.clone())
    }
}

/// An output-only SSH channel.
///
/// This is used as stderr for a server, or can also be obtained using
/// [`ChanInOut::split()`] for cases where a channel's input should
/// be discarded.
///
/// `Clone` is implemented for convenience, but only one instance each
/// should be read from or written to (this applies to `split()` instances too).
/// Otherwise ordering will be arbitrary, and if competing readers or writers
/// are in different tasks, there will be churn as they continually wake
/// each other up. Simultaneous single-reader and single-writer is fine.
#[derive(Debug, Clone)]
pub struct ChanOut<'g>(ChanIO<'g>);

impl<'g> ChanOut<'g> {
    pub(crate) fn new(io: ChanIO<'g>) -> Self {
        Self(io)
    }

    /// Return the channel number.
    pub fn num(&self) -> ChanNum {
        self.0.num
    }

    /// Wait until the channel closes.
    pub async fn until_closed(&self) -> Result<()> {
        self.0.until_closed().await
    }

    /// Send a terminal size change notification
    ///
    /// Only applicable to client shell channels with a PTY
    pub async fn term_window_change(
        &self,
        winch: sunset::packets::WinChange,
    ) -> Result<()> {
        self.0.term_window_change(winch).await
    }

    /// Send EOF, leaving the channel open for reading.
    ///
    /// Further non-empty writes (including stderr) fail with
    /// `sunset::Error::ChannelEOF`.
    /// Repeated calls have no effect.
    ///
    /// Do not overlap with writes or channel-control operations on the
    /// same channel, as this shares the normal write waker.
    pub async fn send_eof(&self) -> Result<()> {
        self.0.send_eof().await
    }

    /// Close the channel.
    ///
    /// Sends EOF and Close, further writes will fail.
    /// Dropping all handles also closes the channel.
    pub async fn close_channel(&self) -> Result<()> {
        self.0.close_channel().await
    }

    /// Send the session's exit status
    ///
    /// Only applicable to server session channels.
    /// Should be followed by [`close_channel()`](Self::close_channel).
    pub async fn send_exit_status(&self, status: u32) -> Result<()> {
        self.0.send_exit_status(status).await
    }
}

impl<'g> From<ChanInOut<'g>> for ChanOut<'g> {
    fn from(ch: ChanInOut<'g>) -> Self {
        ChanOut::new(ch.0.clone())
    }
}

/// A bidirectional SSH channel.
///
/// Used as stdin/stdout for a shell/exec/subsystem.
/// Represents other forwarded transports.
///
/// <div class="warning">
///
/// This must be read, otherwise the SSH session will block.
/// If input isn't required, use [`split()`](Self::split) and
/// discard the input half.
///
/// </div>
///
/// `Clone` is implemented for convenience, but only one instance each
/// should be read from or written to (this applies to `split()` instances too).
/// Otherwise ordering will be arbitrary, and if competing readers or writers
/// are in different tasks, there will be churn as they continually wake
/// each other up. Simultaneous single-reader and single-writer is fine.
#[derive(Debug)]
pub struct ChanInOut<'g>(ChanIO<'g>);

impl<'g> ChanInOut<'g> {
    pub(crate) fn new(io: ChanIO<'g>) -> Self {
        io.sunset.inc_read_chan(io.num, io.dt);
        Self(io)
    }

    /// Return the channel number.
    pub fn num(&self) -> ChanNum {
        self.0.num
    }

    /// Convert this into separate input and output.
    ///
    /// Note the warning above against simultaneous use and `Clone`.
    pub fn split(&self) -> (ChanIn<'g>, ChanOut<'g>) {
        (ChanIn::new(self.0.clone()), ChanOut::new(self.0.clone()))
    }

    /// Wait until the channel closes.
    pub async fn until_closed(&self) -> Result<()> {
        self.0.until_closed().await
    }

    /// Send a terminal size change notification
    ///
    /// Only applicable to client shell channels with a PTY
    pub async fn term_window_change(
        &self,
        winch: sunset::packets::WinChange,
    ) -> Result<()> {
        self.0.term_window_change(winch).await
    }

    /// Send EOF, leaving the channel open for reading.
    ///
    /// Further non-empty writes (including stderr) fail with
    /// `sunset::Error::ChannelEOF`.
    /// Repeated calls have no effect.
    ///
    /// Do not overlap with writes or channel-control operations on the
    /// same channel, as this shares the normal write waker.
    pub async fn send_eof(&self) -> Result<()> {
        self.0.send_eof().await
    }

    /// Close the channel.
    ///
    /// Sends EOF and Close, further writes will fail.
    /// Dropping all handles also closes the channel.
    pub async fn close_channel(&self) -> Result<()> {
        self.0.close_channel().await
    }

    /// Send the session's exit status
    ///
    /// Only applicable to server session channels.
    /// Should be followed by [`close_channel()`](Self::close_channel).
    pub async fn send_exit_status(&self, status: u32) -> Result<()> {
        self.0.send_exit_status(status).await
    }
}

impl Drop for ChanInOut<'_> {
    fn drop(&mut self) {
        self.0.sunset.dec_read_chan(self.0.num, self.0.dt)
    }
}

impl Clone for ChanInOut<'_> {
    fn clone(&self) -> Self {
        Self::new(self.0.clone())
    }
}

impl ErrorType for ChanInOut<'_> {
    type Error = sunset::Error;
}

impl ErrorType for ChanIn<'_> {
    type Error = sunset::Error;
}

impl ErrorType for ChanOut<'_> {
    type Error = sunset::Error;
}

impl Read for ChanInOut<'_> {
    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, sunset::Error> {
        self.0.read(buf).await
    }
}

impl Write for ChanInOut<'_> {
    async fn write(&mut self, buf: &[u8]) -> Result<usize, sunset::Error> {
        self.0.write(buf).await
    }

    async fn flush(&mut self) -> Result<()> {
        // TODO: could this wait for the packet to get sent out?
        Ok(())
    }
}

impl Read for ChanIn<'_> {
    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, sunset::Error> {
        self.0.read(buf).await
    }
}

impl Write for ChanOut<'_> {
    async fn write(&mut self, buf: &[u8]) -> Result<usize, sunset::Error> {
        self.0.write(buf).await
    }

    async fn flush(&mut self) -> Result<()> {
        // TODO: could this wait for the packet to get sent out?
        Ok(())
    }
}
