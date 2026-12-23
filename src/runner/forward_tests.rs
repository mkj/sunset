//! Remote port forwarding between a client and server `Runner` in memory.
//!
//! The server side of forwarding isn't implemented, so these tests consume the
//! client's packets and send the server's packets by hand.

use std::vec::Vec;

use super::*;
use crate::packets::{
    ChannelData, ChannelOpen, ChannelOpenType, ForwardedTcpip, GlobalRequestMethod,
    Packet, RequestFailure, RequestSuccess, TcpPort,
};
use crate::sshwire::BinString;

fn transfer<A: CliServ, B: CliServ>(from: &mut Runner<A>, to: &mut Runner<B>) {
    while from.is_output_pending() && to.is_input_ready() {
        let n = to.input(from.output_buf()).unwrap();
        from.consume_output(n);
        if n == 0 {
            break;
        }
    }
}

struct Pair {
    cli: Runner<'static, client::Client>,
    serv: Runner<'static, server::Server>,
}

fn buffer() -> &'static mut [u8] {
    Vec::leak(vec![0; 40000])
}

impl Pair {
    /// A connected and authenticated client and server.
    fn new() -> Self {
        let mut p = Pair {
            cli: Runner::new_client(buffer(), buffer()),
            serv: Runner::new_server(buffer(), buffer()),
        };
        let key = SignKey::generate(KeyType::Ed25519, None).unwrap();
        let mut authed = false;

        for _ in 0..100 {
            match p.cli.progress().unwrap() {
                Event::Cli(CliEvent::Hostkey(h)) => h.accept().unwrap(),
                Event::Cli(CliEvent::Username(u)) => u.username("u").unwrap(),
                Event::Cli(CliEvent::Authenticated) => authed = true,
                _ => (),
            }
            transfer(&mut p.cli, &mut p.serv);
            match p.serv.progress().unwrap() {
                Event::Serv(ServEvent::Hostkeys(h)) => h.hostkeys(&[&key]).unwrap(),
                Event::Serv(ServEvent::FirstAuth(a)) => a.allow().unwrap(),
                _ => (),
            }
            transfer(&mut p.serv, &mut p.cli);
            if authed {
                // Release the events still pending on both sides
                p.cli.progress().unwrap();
                p.serv.progress().unwrap();
                return p;
            }
        }
        panic!("not authenticated");
    }

    /// Passes the client's next packet to `f` instead of the server's handling.
    fn server_receives<R>(&mut self, f: impl FnOnce(Packet) -> R) -> R {
        transfer(&mut self.cli, &mut self.serv);
        let r = f(self.serv.packet().unwrap().expect("no packet from client"));
        self.serv.traf_in.done_payload();
        r
    }

    fn server_sends<'p>(&mut self, p: impl Into<Packet<'p>>) {
        self.serv.traf_out.sender(&mut self.serv.keys).send(p.into()).unwrap();
        // The client takes no input while it holds an event
        self.cli.progress().unwrap();
        transfer(&mut self.serv, &mut self.cli);
        assert!(!self.serv.is_output_pending(), "client took no input");
    }

    fn server_opens_forwarded(&mut self, port: u32) {
        self.server_sends(ChannelOpen {
            sender_num: 7,
            initial_window: 1000,
            max_packet: 1000,
            ty: ChannelOpenType::ForwardedTcpip(ForwardedTcpip {
                address: "localhost".into(),
                port,
                origin: "192.0.2.1".into(),
                origin_port: 50000,
            }),
        });
    }

    fn client_expects_reply(&mut self) -> (u16, bool) {
        match self.cli.progress().unwrap() {
            Event::Cli(CliEvent::RemoteForward { port, success }) => (port, success),
            e => panic!("unexpected {e:?}"),
        }
    }

    /// Forwards a port, with the server choosing `bound` for port 0.
    fn forward(&mut self, port: u16, bound: Option<u32>) -> u16 {
        self.cli.remote_forward("localhost", port).unwrap();
        self.server_receives(|p| match p {
            Packet::GlobalRequest(r) => {
                assert!(r.want_reply);
                match r.req {
                    GlobalRequestMethod::TcpipForward(f) => {
                        assert_eq!(f.address.to_str().unwrap(), "localhost");
                        assert_eq!(f.port, u32::from(port));
                    }
                    m => panic!("unexpected {m:?}"),
                }
            }
            p => panic!("unexpected {p:?}"),
        });
        match bound {
            Some(port) => {
                self.server_sends(RequestSuccess::TcpPort(TcpPort { port }))
            }
            None => self.server_sends(RequestSuccess::SuccessEmpty),
        }
        let (port, success) = self.client_expects_reply();
        assert!(success);
        port
    }

    fn expect_open_failure(&mut self) {
        assert!(matches!(self.cli.progress().unwrap(), Event::None));
        self.server_receives(|p| match p {
            Packet::ChannelOpenFailure(f) => {
                assert_eq!(f.num, 7);
                assert_eq!(
                    f.reason,
                    ChanFail::SSH_OPEN_ADMINISTRATIVELY_PROHIBITED as u32
                );
            }
            p => panic!("unexpected {p:?}"),
        });
    }
}

#[test]
fn forwarded_connection_carries_data() {
    let mut p = Pair::new();
    assert_eq!(p.forward(2000, None), 2000);

    p.server_opens_forwarded(2000);
    let ch = match p.cli.progress().unwrap() {
        Event::Cli(CliEvent::ForwardedTcpip(o)) => {
            assert_eq!(o.address().unwrap(), "localhost");
            assert_eq!(o.port().unwrap(), 2000);
            assert_eq!(o.origin().unwrap(), "192.0.2.1");
            assert_eq!(o.origin_port().unwrap(), 50000);
            o.accept().unwrap()
        }
        e => panic!("unexpected {e:?}"),
    };

    let num = p.server_receives(|p| match p {
        Packet::ChannelOpenConfirmation(c) => {
            assert_eq!(c.num, 7);
            c.sender_num
        }
        p => panic!("unexpected {p:?}"),
    });

    p.server_sends(ChannelData { num, data: BinString(b"ping") });
    p.cli.progress().unwrap();
    let mut buf = [0; 16];
    let n = p.cli.read_channel(&ch, ChanData::Normal, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"ping");

    assert_eq!(p.cli.write_channel(&ch, ChanData::Normal, b"pong").unwrap(), 4);
    p.server_receives(|p| match p {
        Packet::ChannelData(d) => {
            assert_eq!(d.num, 7);
            assert_eq!(d.data.0, b"pong");
        }
        p => panic!("unexpected {p:?}"),
    });

    p.cli.channel_done(ch).unwrap();
}

#[test]
fn unrequested_port_is_rejected() {
    let mut p = Pair::new();
    p.server_opens_forwarded(2000);
    p.expect_open_failure();

    p.forward(2000, None);
    p.server_opens_forwarded(2001);
    p.expect_open_failure();
}

#[test]
fn dropped_event_rejects() {
    let mut p = Pair::new();
    p.forward(2000, None);
    p.server_opens_forwarded(2000);
    assert!(matches!(
        p.cli.progress().unwrap(),
        Event::Cli(CliEvent::ForwardedTcpip(_))
    ));
    assert!(matches!(p.cli.progress().unwrap(), Event::None));
    p.server_receives(|p| assert!(matches!(p, Packet::ChannelOpenFailure(_))));
}

#[test]
fn server_chosen_port_and_cancel() {
    let mut p = Pair::new();
    let port = p.forward(0, Some(40000));
    assert_eq!(port, 40000);

    p.cli.cancel_remote_forward("localhost", port).unwrap();
    p.server_receives(|p| match p {
        Packet::GlobalRequest(r) => {
            assert!(matches!(r.req, GlobalRequestMethod::CancelTcpipForward(_)))
        }
        p => panic!("unexpected {p:?}"),
    });
    p.server_sends(RequestSuccess::SuccessEmpty);
    assert!(matches!(p.cli.progress().unwrap(), Event::None));

    p.server_opens_forwarded(40000);
    p.expect_open_failure();
}

#[test]
fn refused_request() {
    let mut p = Pair::new();
    p.cli.remote_forward("localhost", 80).unwrap();
    p.server_receives(|_| ());
    p.server_sends(RequestFailure {});
    assert_eq!(p.client_expects_reply(), (80, false));
}

#[test]
fn unimplemented_server_refuses() {
    let mut p = Pair::new();
    p.cli.remote_forward("localhost", 2000).unwrap();
    transfer(&mut p.cli, &mut p.serv);
    p.serv.progress().unwrap();
    transfer(&mut p.serv, &mut p.cli);
    assert_eq!(p.client_expects_reply(), (2000, false));
}

#[test]
fn forward_limit() {
    let mut p = Pair::new();
    for port in 0..config::MAX_FORWARDS as u16 {
        p.forward(2000 + port, None);
    }
    assert!(matches!(
        p.cli.remote_forward("localhost", 3000),
        Err(Error::NoRoom { .. })
    ));
}

#[test]
fn forward_before_authentication() {
    let mut cli = Runner::new_client(buffer(), buffer());
    assert!(matches!(
        cli.remote_forward("localhost", 2000),
        Err(Error::BadUsage { .. })
    ));
}
