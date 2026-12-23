//! Remote port forwarding, [RFC4254](https://datatracker.ietf.org/doc/html/rfc4254#section-7) section 7.

#[allow(unused_imports)]
use {
    crate::error::{Error, Result, TrapBug},
    log::{debug, error, info, log, trace, warn},
};

use heapless::{Deque, Vec};

use crate::*;
use config::MAX_FORWARDS;
use packets::{GlobalRequest, GlobalRequestMethod, TcpipForward};
use traffic::TrafSend;

#[derive(Debug, Clone, Copy)]
enum Pending {
    Forward(u16),
    Cancel(u16),
}

/// Client state for forwarded ports. Unused by a server.
#[derive(Debug)]
pub(crate) struct Forwards {
    /// Requests awaiting a reply. The server replies in request order.
    pending: Deque<Pending, MAX_FORWARDS>,
    /// Ports that the server is listening on for us.
    ports: Vec<u16, MAX_FORWARDS>,
}

impl Forwards {
    pub fn new() -> Self {
        Self { pending: Deque::new(), ports: Vec::new() }
    }

    pub fn request(
        &mut self,
        address: &str,
        port: u16,
        s: &mut TrafSend,
    ) -> Result<()> {
        let requested =
            self.pending.iter().filter(|p| matches!(p, Pending::Forward(_))).count();
        if self.pending.is_full() || self.ports.len() + requested >= MAX_FORWARDS {
            return error::NoRoom.fail();
        }

        let req = TcpipForward { address: address.into(), port: port.into() };
        s.send(GlobalRequest {
            want_reply: true,
            req: GlobalRequestMethod::TcpipForward(req),
        })?;
        self.pending.push_back(Pending::Forward(port)).ok().trap()
    }

    pub fn cancel(
        &mut self,
        address: &str,
        port: u16,
        s: &mut TrafSend,
    ) -> Result<()> {
        if self.pending.is_full() {
            return error::NoRoom.fail();
        }

        let req = TcpipForward { address: address.into(), port: port.into() };
        s.send(GlobalRequest {
            want_reply: true,
            req: GlobalRequestMethod::CancelTcpipForward(req),
        })?;
        self.pending.push_back(Pending::Cancel(port)).ok().trap()
    }

    /// Handles a reply to a global request.
    ///
    /// `bound_port` is the port number carried by a success reply, if any.
    /// Returns `(port, success)` for a reply to [`request()`](Self::request).
    pub fn reply(
        &mut self,
        success: bool,
        bound_port: Option<u32>,
    ) -> Result<Option<(u16, bool)>> {
        match self.pending.pop_front() {
            Some(Pending::Forward(port)) => {
                if !success {
                    return Ok(Some((port, false)));
                }
                // The server only reports the port when it chose it
                let port = match port {
                    0 => bound_port
                        .and_then(|p| u16::try_from(p).ok())
                        .ok_or_else(|| error::SSHProto.build())?,
                    p => p,
                };
                self.ports.push(port).ok().trap()?;
                Ok(Some((port, true)))
            }
            Some(Pending::Cancel(port)) => {
                // Connections may arrive until the reply, so remove it only now.
                if success {
                    if let Some(i) = self.ports.iter().position(|p| *p == port) {
                        self.ports.swap_remove(i);
                    }
                } else {
                    debug!("Server refused to cancel forwarding of port {port}");
                }
                Ok(None)
            }
            None => {
                debug!("Unexpected global request reply");
                Ok(None)
            }
        }
    }

    pub fn is_forwarded(&self, port: u32) -> bool {
        self.ports.iter().any(|p| u32::from(*p) == port)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pending(f: &mut Forwards, p: Pending) {
        f.pending.push_back(p).unwrap();
    }

    #[test]
    fn replies_match_requests_in_order() {
        let mut f = Forwards::new();
        pending(&mut f, Pending::Forward(2000));
        pending(&mut f, Pending::Forward(2001));

        assert_eq!(f.reply(false, None).unwrap(), Some((2000, false)));
        assert!(!f.is_forwarded(2001));
        assert_eq!(f.reply(true, None).unwrap(), Some((2001, true)));
        assert!(f.is_forwarded(2001));
        assert!(!f.is_forwarded(2000));
    }

    #[test]
    fn server_chooses_port() {
        let mut f = Forwards::new();
        pending(&mut f, Pending::Forward(0));
        assert_eq!(f.reply(true, Some(40000)).unwrap(), Some((40000, true)));
        assert!(f.is_forwarded(40000));

        pending(&mut f, Pending::Forward(0));
        assert!(f.reply(true, None).is_err());
        pending(&mut f, Pending::Forward(0));
        assert!(f.reply(true, Some(70000)).is_err());
    }

    #[test]
    fn cancel_applies_on_reply() {
        let mut f = Forwards::new();
        pending(&mut f, Pending::Forward(2000));
        f.reply(true, None).unwrap();

        pending(&mut f, Pending::Cancel(2000));
        assert!(f.is_forwarded(2000));
        assert_eq!(f.reply(false, None).unwrap(), None);
        assert!(f.is_forwarded(2000));

        pending(&mut f, Pending::Cancel(2000));
        assert_eq!(f.reply(true, None).unwrap(), None);
        assert!(!f.is_forwarded(2000));
    }

    #[test]
    fn unrequested_reply_ignored() {
        let mut f = Forwards::new();
        assert_eq!(f.reply(true, Some(22)).unwrap(), None);
        assert!(!f.is_forwarded(22));
    }
}
