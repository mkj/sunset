//! A packet that arrives between an event and the next `progress()` call.

use sunset::{CliEvent, CliServ, Event, KeyType, Runner, ServEvent, SignKey};

fn transfer<A: CliServ, B: CliServ>(from: &mut Runner<A>, to: &mut Runner<B>) {
    while from.is_output_pending() && to.is_input_ready() {
        let n = to.input(from.output_buf()).unwrap();
        from.consume_output(n);
        if n == 0 {
            break;
        }
    }
}

#[test]
fn packet_after_authenticated_is_handled() {
    let mut buffers = vec![0; 4 * 40000];
    let mut buffers = buffers.chunks_mut(40000);
    let mut buffer = || buffers.next().unwrap();
    let mut cli = Runner::new_client(buffer(), buffer());
    let mut serv = Runner::new_server(buffer(), buffer());
    let key = SignKey::generate(KeyType::Ed25519, None).unwrap();

    let mut cli_authed = false;
    let mut serv_authed = false;
    for _ in 0..100 {
        match cli.progress().unwrap() {
            Event::Cli(CliEvent::Hostkey(h)) => h.accept().unwrap(),
            Event::Cli(CliEvent::Username(u)) => u.username("u").unwrap(),
            Event::Cli(CliEvent::Authenticated) => cli_authed = true,
            _ => (),
        }
        transfer(&mut cli, &mut serv);
        if !serv_authed {
            match serv.progress().unwrap() {
                Event::Serv(ServEvent::Hostkeys(h)) => h.hostkeys(&[&key]).unwrap(),
                Event::Serv(ServEvent::FirstAuth(a)) => a.allow().unwrap(),
                Event::Serv(ServEvent::Authenticated) => serv_authed = true,
                _ => (),
            }
        }
        transfer(&mut serv, &mut cli);
        if cli_authed && serv_authed {
            break;
        }
    }
    assert!(cli_authed && serv_authed);

    // The server has returned Authenticated, and now receives the client's
    // next packet before progress() is called again.
    cli.progress().unwrap();
    cli.open_client_session().unwrap();
    assert!(cli.is_output_pending());
    transfer(&mut cli, &mut serv);
    assert!(!cli.is_output_pending(), "server took no input");

    match serv.progress().unwrap() {
        Event::Serv(ServEvent::OpenSession(o)) => drop(o.accept().unwrap()),
        e => panic!("session open was lost, got {e:?}"),
    }
}
