//! A compile-time contract: the types a socket layer shares between threads are `Send + Sync`.
//!
//! `pxeserve` (see `docs/pxekit-adoption.md`) holds one `Arc<Responder>` for its UDP and TCP threads. If a later change
//! adds an `Rc`, a `Cell` or a `RefCell` to one of these types, this file stops compiling.

use dnskit::server::{Config, Responder};
use dnskit::zone::{Zone, ZoneSet};

fn assert_send_sync<T: Send + Sync>() {}

#[test]
fn shared_types_are_send_and_sync() {
    assert_send_sync::<Responder>();
    assert_send_sync::<ZoneSet>();
    assert_send_sync::<Zone>();
    assert_send_sync::<Config>();
}

#[test]
fn a_responder_can_be_moved_into_a_thread() {
    let responder = Responder::new(ZoneSet::new(), Config::default());
    let handle = std::thread::spawn(move || {
        // an empty zone set refuses everything; the point is that the move compiles and runs.
        let ctx = dnskit::server::RequestContext::udp();
        matches!(
            responder.handle(
                &[
                    0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1
                ],
                &ctx
            ),
            dnskit::server::Reply::Send(_)
        )
    });
    assert!(handle.join().expect("thread"));
}
