//! Row resp.referral: referrals, glue and the parent side of a cut (RFC 1034 4.3.2 step 3b; RFC 2181 6.1, 9;
//! RFC 9471 3; RFC 4035 3.1.4.1; RFC 9499 4, "Referrals").

#[path = "delegation_fixture/mod.rs"]
mod fx;
#[path = "lab/mod.rs"]
mod lab;

use dnskit::server::{AnyPolicy, Config, MAX_CNAME_HOPS, Responder};
use dnskit::wire::{Message, Rcode, Rdata, Record, Type};
use dnskit::zone::{Zone, ZoneSet};
use fx::*;
use lab::{Req, parse, tcp, udp};

fn responder(zones: impl IntoIterator<Item = Zone>, config: Config) -> Responder {
    Responder::new(set_of(zones), config)
}

fn host() -> Responder {
    responder([hosting().build().unwrap()], Config::default())
}

/// The size limit alone, with the amplification cap out of the way.
fn uncapped() -> Config {
    Config {
        amplification_multiple: 1000,
        ..Config::default()
    }
}

fn ask(r: &Responder, name: &str, t: Type) -> Message {
    parse(&udp(r, &Req::new(name, t)))
}

/// `owner type`, lower case, in order.
fn owners(records: &[Record]) -> Vec<String> {
    records
        .iter()
        .filter(|r| r.rtype() != Type::OPT)
        .map(|r| {
            format!(
                "{} {}",
                r.name.to_string().to_ascii_lowercase(),
                r.rtype().0
            )
        })
        .collect()
}

fn is_referral(m: &Message, cut: &str) {
    assert_eq!(m.header.rcode, Rcode::NOERROR);
    assert!(!m.header.aa, "a referral is not authoritative");
    assert!(m.answers.is_empty(), "{:?}", m.answers);
    assert_eq!(owners(&m.authority), [format!("{cut} 2")]);
}

#[test]
fn resp_referral_for_everything_at_and_below_a_cut() {
    for any in [AnyPolicy::Hinfo, AnyPolicy::SingleRrset] {
        let r = responder(
            [hosting().build().unwrap()],
            Config {
                any,
                ..Config::default()
            },
        );
        for name in [
            "sub.host.test",
            "www.sub.host.test",
            "ns1.sub.host.test",
            "hidden.sub.host.test",
            "a.b.c.SUB.host.test",
        ] {
            for t in [
                Type::A,
                Type::AAAA,
                Type::NS,
                Type::TXT,
                Type::SOA,
                Type::MX,
                Type::CNAME,
                Type::ANY,
            ] {
                let m = ask(&r, name, t);
                is_referral(&m, "sub.host.test.");
                assert!(!m.header.tc);
                assert_eq!(
                    owners(&m.additional),
                    ["ns1.sub.host.test. 1", "ns1.sub.host.test. 28"],
                    "{name} {t:?}"
                );
            }
        }
    }
    let m = ask(&host(), "www.sub.host.test", Type::A);
    assert_eq!(m.authority[0].rdata, ns("ns1.sub.host.test"));
    assert_eq!(m.authority[0].ttl.get(), 600);
    assert_eq!(m.additional[0].rdata, a(1));
}

#[test]
fn resp_referral_glue_by_kind_of_name_server() {
    let r = host();
    // A sibling's glue.
    let m = ask(&r, "x.sib.host.test", Type::A);
    is_referral(&m, "sib.host.test.");
    assert_eq!(
        owners(&m.additional),
        ["ns1.sub.host.test. 1", "ns1.sub.host.test. 28"]
    );
    // A name server outside every zone, and one that should have glue and has none: NS alone, TC clear.
    for (name, cut) in [
        ("x.far.host.test", "far.host.test."),
        ("x.lame.host.test", "lame.host.test."),
        ("x.tok.ns1.host.test", "tok.ns1.host.test."),
    ] {
        let m = ask(&r, name, Type::A);
        is_referral(&m, cut);
        assert!(!m.header.tc && m.additional.is_empty());
    }
}

#[test]
fn resp_referral_ds_is_answered_by_the_parent() {
    let r = host();
    let m = ask(&r, "sub.host.test", DS);
    assert_eq!(m.header.rcode, Rcode::NOERROR);
    assert!(m.header.aa);
    assert_eq!(m.answers.len(), 1);
    assert_eq!(m.answers[0].rdata, ds());
    assert!(m.authority.is_empty() && m.additional.is_empty());
    let m = ask(&r, "sib.host.test", DS);
    assert!(m.header.aa && m.answers.is_empty());
    assert_eq!(owners(&m.authority), ["host.test. 6"]);
}

#[test]
fn resp_referral_never_in_an_authoritative_answer() {
    let r = host();
    // The apex MX target is below a cut: its glue is for referrals only (RFC 1034 4.2.1).
    let m = ask(&r, "host.test", Type::MX);
    assert!(m.header.aa && m.answers.len() == 1);
    assert!(m.additional.is_empty(), "{:?}", m.additional);
    // The same from another zone on this server.
    let other = plain("other.test")
        .add(
            n("other.test"),
            60,
            Rdata::Mx {
                preference: 1,
                exchange: n("ns1.sub.host.test"),
            },
        )
        .build()
        .unwrap();
    let r = responder([hosting().build().unwrap(), other], Config::default());
    let m = ask(&r, "other.test", Type::MX);
    assert!(m.answers.len() == 1 && m.additional.is_empty());
}

#[test]
fn resp_referral_after_a_cname() {
    let r = host();
    let m = ask(&r, "into.host.test", Type::A);
    assert_eq!(m.header.rcode, Rcode::NOERROR);
    // RFC 9499 4: AA speaks for the first owner, which this zone is authoritative for.
    assert!(m.header.aa);
    assert_eq!(owners(&m.answers), ["into.host.test. 5"]);
    assert_eq!(owners(&m.authority), ["sub.host.test. 2"]);
    assert_eq!(
        owners(&m.additional),
        ["ns1.sub.host.test. 1", "ns1.sub.host.test. 28"]
    );

    // The longest chain the responder follows, ending in the cut.
    let mut b = plain("host.test")
        .add(n("sub.host.test"), 60, ns("ns.provider.example"))
        .enable_delegation();
    for i in 0..MAX_CNAME_HOPS {
        let next = if i + 1 == MAX_CNAME_HOPS {
            "x.sub.host.test".to_owned()
        } else {
            format!("c{}.host.test", i + 1)
        };
        b = b.add(n(&format!("c{i}.host.test")), 60, Rdata::Cname(n(&next)));
    }
    let r = responder([b.build().unwrap()], uncapped());
    let m = ask(&r, "c0.host.test", Type::A);
    assert_eq!(m.answers.len(), MAX_CNAME_HOPS);
    assert_eq!(owners(&m.authority), [""; 0]);
    let m = ask(&r, "c1.host.test", Type::A);
    assert_eq!(m.answers.len(), MAX_CNAME_HOPS - 1);
    assert_eq!(owners(&m.authority), ["sub.host.test. 2"]);
}

#[test]
fn resp_referral_below_a_cut_no_wildcard() {
    let r = responder(
        [hosting()
            .enable_wildcards()
            .add(n("*.host.test"), 60, a(7))
            .add(n("*.sub.host.test"), 60, a(8))
            .build()
            .unwrap()],
        Config::default(),
    );
    for t in [Type::A, Type::ANY] {
        is_referral(&ask(&r, "x.sub.host.test", t), "sub.host.test.");
    }
    assert_eq!(ask(&r, "x.host.test", Type::A).answers.len(), 1);
}

/// `n` name servers for `sub`, all in-domain, each with an A and an AAAA; `sib` shares them.
fn wide(count: u16) -> Zone {
    let mut b = plain("host.test").enable_delegation();
    for i in 0..count {
        let server = format!("n{i:02}.sub.host.test");
        b = b
            .add(n("sub.host.test"), 60, ns(&server))
            .add(n("sib.host.test"), 60, ns(&server))
            .add(n(&server), 60, a(1))
            .add(n(&server), 60, aaaa(i));
    }
    b.build().unwrap()
}

#[test]
fn resp_referral_in_domain_glue_that_does_not_fit_sets_tc() {
    let r = responder([wide(12)], uncapped());
    let bytes = udp(&r, &Req::new("x.sub.host.test", Type::A));
    assert!(bytes.len() <= 512);
    let m = parse(&bytes);
    assert!(m.header.tc, "RFC 9471 3.1");
    assert!(!m.header.aa);
    assert_eq!(m.authority.len(), 12);
    assert!(!m.additional.is_empty() && m.additional.len() < 24);
    // Room for all of it: no TC.
    for m in [
        parse(&udp(&r, &Req::new("x.sub.host.test", Type::A).edns(1232))),
        parse(&tcp(&r, &Req::new("x.sub.host.test", Type::A))),
    ] {
        assert!(!m.header.tc);
        assert_eq!(owners(&m.additional).len(), 24);
    }
}

#[test]
fn resp_referral_sibling_glue_that_does_not_fit_is_dropped_without_tc() {
    let r = responder([wide(12)], uncapped());
    let m = ask(&r, "x.sib.host.test", Type::A);
    assert!(!m.header.tc, "RFC 9471 3.2 leaves TC optional");
    assert_eq!(m.authority.len(), 12);
    assert!(m.additional.len() < 24);
}

#[test]
fn resp_referral_obeys_the_amplification_cap() {
    let r = responder([wide(12)], Config::default());
    for name in ["x.sub.host.test", "x.sib.host.test"] {
        let req = Req::new(name, Type::A).edns(1232).bytes();
        let reply = lab::send(&r, &req, dnskit::server::RequestContext::udp());
        let m = parse(&reply);
        assert!(m.header.tc, "{name}");
        assert!(reply.len() <= req.len() * 5, "{name}: {}", reply.len());
        assert!(m.authority.is_empty() && !m.header.aa);
    }
    // Sibling glue gives way to the cap without costing the referral: a multiple that covers the NS set alone.
    let r = responder(
        [wide(3)],
        Config {
            amplification_multiple: 3,
            ..Config::default()
        },
    );
    let m = ask(&r, "x.sib.host.test", Type::A);
    assert!(!m.header.tc && m.authority.len() == 3 && m.additional.len() < 6);
    // In-domain glue is not optional: the same cap turns that referral into a retry over TCP.
    let m = ask(&r, "x.sub.host.test", Type::A);
    assert!(m.header.tc);
}

#[test]
fn resp_referral_authority_that_does_not_fit() {
    let r = responder([wide(40)], uncapped());
    let m = ask(&r, "x.sub.host.test", Type::A);
    assert!(m.header.tc && !m.header.aa);
    assert!(m.authority.is_empty() && m.additional.is_empty());
}

#[test]
fn resp_referral_parent_and_child_both_served() {
    let child = plain("sub.host.test")
        .add(n("www.sub.host.test"), 60, a(2))
        // The child's own address for its name server, which differs from the parent's glue.
        .add(n("ns1.sub.host.test"), 60, a(9))
        .build()
        .unwrap();
    let r = responder([hosting().build().unwrap(), child], Config::default());
    let m = ask(&r, "www.sub.host.test", Type::A);
    assert!(m.header.aa && m.answers.len() == 1);
    let m = ask(&r, "sub.host.test", DS);
    assert!(m.header.aa && m.answers[0].rdata == ds());
    // A referral to a sibling takes the address from the authoritative data this server holds (RFC 1034 4.3.2 3b).
    let m = ask(&r, "x.sib.host.test", Type::A);
    is_referral(&m, "sib.host.test.");
    // Type by type: the child has no AAAA, so the parent's glue for that type stays.
    assert_eq!(
        owners(&m.additional),
        ["ns1.sub.host.test. 1", "ns1.sub.host.test. 28"]
    );
    assert_eq!(m.additional[0].rdata, a(9));
    assert_eq!(m.additional[1].rdata, aaaa(1));
    // And glue where the child holds no address.
    let mut set = ZoneSet::new();
    set.insert(hosting().build().unwrap()).unwrap();
    set.insert(plain("sub.host.test").build().unwrap()).unwrap();
    let m = ask(
        &Responder::new(set, Config::default()),
        "x.sib.host.test",
        Type::A,
    );
    assert_eq!(m.additional[0].rdata, a(1));
}

#[test]
fn resp_referral_hidden_child_is_not_served() {
    let child = plain("www.host.test").build().unwrap();
    let r = responder([hosting().build().unwrap(), child], Config::default());
    let m = ask(&r, "www.host.test", Type::A);
    assert!(m.header.aa);
    assert_eq!(m.answers[0].rdata, a(80));
    let m = ask(&r, "ns.www.host.test", Type::A);
    assert_eq!(m.header.rcode, Rcode::NXDOMAIN);
    assert_eq!(owners(&m.authority), ["host.test. 6"]);
}
