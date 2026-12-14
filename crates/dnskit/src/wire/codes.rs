//! Numeric code spaces. Each is a newtype over the raw integer so unknown values stay representable; named constants
//! come from RFC 1035 and the IANA registry (`dns-parameters.xml`, updated 2026-12-07).

macro_rules! code_type {
    ($(#[$m:meta])* $name:ident($inner:ty) { $($(#[$cm:meta])* $c:ident = $v:literal => $s:literal,)* }) => {
        $(#[$m])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(pub $inner);
        impl $name {
            $($(#[$cm])* pub const $c: Self = Self($v);)*
            /// The registry mnemonic, if one is assigned to this value.
            #[must_use]
            pub const fn mnemonic(self) -> Option<&'static str> {
                match self.0 {
                    $($v => Some($s),)*
                    _ => None,
                }
            }
        }
    };
}

code_type! {
    /// A resource record TYPE or QTYPE (RFC 1035 3.2.2, 3.2.3; RFC 3596; RFC 6891).
    Type(u16) {
        /// Host address.
        A = 1 => "A",
        /// Authoritative name server.
        NS = 2 => "NS",
        /// Mail destination (obsolete).
        MD = 3 => "MD",
        /// Mail forwarder (obsolete).
        MF = 4 => "MF",
        /// Canonical name.
        CNAME = 5 => "CNAME",
        /// Start of authority.
        SOA = 6 => "SOA",
        /// Mailbox domain name.
        MB = 7 => "MB",
        /// Mail group member.
        MG = 8 => "MG",
        /// Mail rename domain name.
        MR = 9 => "MR",
        /// Null record.
        NULL = 10 => "NULL",
        /// Well-known service description.
        WKS = 11 => "WKS",
        /// Domain name pointer.
        PTR = 12 => "PTR",
        /// Host information.
        HINFO = 13 => "HINFO",
        /// Mailbox or mail list information.
        MINFO = 14 => "MINFO",
        /// Mail exchange.
        MX = 15 => "MX",
        /// Text strings.
        TXT = 16 => "TXT",
        /// IPv6 address.
        AAAA = 28 => "AAAA",
        /// Service location (RFC 2782).
        SRV = 33 => "SRV",
        /// EDNS(0) OPT pseudo-record.
        OPT = 41 => "OPT",
        /// TLS certificate association (RFC 6698).
        TLSA = 52 => "TLSA",
        /// Transaction signature (query-only).
        TSIG = 250 => "TSIG",
        /// Incremental zone transfer (query-only).
        IXFR = 251 => "IXFR",
        /// Full zone transfer (query-only).
        AXFR = 252 => "AXFR",
        /// Mailbox-related records (query-only).
        MAILB = 253 => "MAILB",
        /// Mail agent records (obsolete, query-only).
        MAILA = 254 => "MAILA",
        /// All records (query-only).
        ANY = 255 => "*",
    }
}

code_type! {
    /// A CLASS or QCLASS.
    Class(u16) {
        /// Internet.
        IN = 1 => "IN",
        /// Chaos.
        CH = 3 => "CH",
        /// Hesiod.
        HS = 4 => "HS",
        /// QCLASS NONE.
        NONE = 254 => "NONE",
        /// QCLASS ANY.
        ANY = 255 => "ANY",
    }
}

code_type! {
    /// The 4-bit OPCODE.
    Opcode(u8) {
        /// Standard query.
        QUERY = 0 => "Query",
        /// Inverse query (obsolete).
        IQUERY = 1 => "IQuery",
        /// Server status request.
        STATUS = 2 => "Status",
        /// Zone change notification (RFC 1996).
        NOTIFY = 4 => "Notify",
        /// Dynamic update (RFC 2136).
        UPDATE = 5 => "Update",
        /// DNS Stateful Operations (RFC 8490).
        DSO = 6 => "DSO",
    }
}

code_type! {
    /// A response code. The header carries the low 4 bits; with EDNS the OPT TTL adds the upper 8 (RFC 6891 6.1.3).
    Rcode(u16) {
        /// No error.
        NOERROR = 0 => "NoError",
        /// Format error.
        FORMERR = 1 => "FormErr",
        /// Server failure.
        SERVFAIL = 2 => "ServFail",
        /// Name error.
        NXDOMAIN = 3 => "NXDomain",
        /// Not implemented.
        NOTIMP = 4 => "NotImp",
        /// Refused.
        REFUSED = 5 => "Refused",
        /// Name exists when it should not.
        YXDOMAIN = 6 => "YXDomain",
        /// `RRset` exists when it should not.
        YXRRSET = 7 => "YXRRSet",
        /// `RRset` that should exist does not.
        NXRRSET = 8 => "NXRRSet",
        /// Not authoritative.
        NOTAUTH = 9 => "NotAuth",
        /// Name not in zone.
        NOTZONE = 10 => "NotZone",
        /// `DSO-TYPE` not implemented.
        DSOTYPENI = 11 => "DSOTYPENI",
        /// Bad OPT version; the registry shares 16 with BADSIG.
        BADVERS = 16 => "BADVERS",
        /// Bad cookie.
        BADCOOKIE = 23 => "BADCOOKIE",
    }
}

impl Rcode {
    /// TSIG signature failure; the registry assigns it the same value as BADVERS.
    pub const BADSIG: Self = Self(16);
}

code_type! {
    /// An EDNS(0) option code.
    OptionCode(u16) {
        /// Name server identifier.
        NSID = 3 => "NSID",
        /// Client subnet.
        CLIENT_SUBNET = 8 => "edns-client-subnet",
        /// DNS cookie.
        COOKIE = 10 => "COOKIE",
        /// TCP keepalive.
        TCP_KEEPALIVE = 11 => "edns-tcp-keepalive",
        /// Padding.
        PADDING = 12 => "Padding",
        /// Extended DNS error.
        EXTENDED_DNS_ERROR = 15 => "Extended DNS Error",
    }
}
