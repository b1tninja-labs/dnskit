//! The exit status of `examples/resolve`.

#[path = "../examples/resolve.rs"]
#[allow(dead_code)] // the example's `main`
mod resolve;

#[test]
fn a_failed_lookup_is_a_non_zero_exit() {
    // A server that is bound and never answers.
    let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let server = silent.local_addr().unwrap().to_string();
    let words = [
        server.as_str(),
        "x.test",
        "--attempts",
        "1",
        "--timeout-ms",
        "20",
    ];
    assert_eq!(resolve::run_words(words.map(String::from).into_iter()), 1);
}
