//! Wildcard expansion: the next closer name an RRSIG's Labels field implies (RFC 4035 section 5.3.4, RFC 5155 section
//! 8.8).

use dnskit::wire::Name;

use super::{Context, Denial, InvalidProof, Nsec3Record, NsecRecord, names, nsec, nsec3};

/// The name one label longer than the wildcard's closest encloser. The RRSIG Labels field counts the labels of the
/// closest encloser; the answer's owner has more (RFC 4034 section 3.1.3), and the closest encloser has at least the
/// zone's.
fn next_closer(ctx: &Context<'_>, owner: &Name, rrsig_labels: u8) -> Result<Name, InvalidProof> {
    let labels = usize::from(rrsig_labels);
    if labels >= names::label_count(owner) || labels < names::label_count(ctx.zone) {
        return Err(InvalidProof::NotAWildcardExpansion);
    }
    Ok(names::rightmost(owner, labels + 1))
}

/// A wildcard answer from NSEC records.
pub(super) fn nsec_answer(
    ctx: &Context<'_>,
    recs: &[&NsecRecord],
    owner: &Name,
    rrsig_labels: u8,
) -> Denial {
    match next_closer(ctx, owner, rrsig_labels) {
        Ok(nc) => nsec::answer(ctx, recs, &nc),
        Err(e) => Denial::Invalid(e),
    }
}

/// A wildcard answer from NSEC3 records.
pub(super) fn nsec3_answer(
    ctx: &Context<'_>,
    recs: &[&Nsec3Record],
    owner: &Name,
    rrsig_labels: u8,
) -> Denial {
    match next_closer(ctx, owner, rrsig_labels) {
        Ok(nc) => nsec3::answer(ctx, recs, &nc),
        Err(e) => Denial::Invalid(e),
    }
}
