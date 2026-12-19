//! Name arithmetic the proofs share: label counts, suffix tests, the wildcard of a name.

use dnskit::wire::Name;

/// The number of labels, not counting the root.
pub(super) fn label_count(name: &Name) -> usize {
    name.labels().count()
}

/// The labels of a name, leftmost first.
fn label_vec(name: &Name) -> Vec<&[u8]> {
    name.labels().collect()
}

/// Whether the two labels are equal with ASCII case folded.
fn label_eq(a: &[u8], b: &[u8]) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// Whether `name` is `ancestor` or below it.
pub(super) fn is_at_or_below(name: &Name, ancestor: &Name) -> bool {
    let n = label_vec(name);
    let a = label_vec(ancestor);
    n.len() >= a.len()
        && n[n.len() - a.len()..]
            .iter()
            .zip(&a)
            .all(|(x, y)| label_eq(x, y))
}

/// Whether `name` is below `ancestor` and not equal to it.
pub(super) fn is_proper_subdomain(name: &Name, ancestor: &Name) -> bool {
    label_count(name) > label_count(ancestor) && is_at_or_below(name, ancestor)
}

/// Whether the leftmost label is `*`.
pub(super) fn is_wildcard_owner(name: &Name) -> bool {
    name.labels().next().is_some_and(|l| l == b"*")
}

/// The label count an RRSIG's Labels field holds for an owner name: a leading `*` is not counted (RFC 4034 3.1.3).
pub(super) fn labels_without_wildcard(name: &Name) -> usize {
    label_count(name) - usize::from(is_wildcard_owner(name))
}

/// The rightmost `k` labels of `name`, or the whole name when it has fewer.
pub(super) fn rightmost(name: &Name, k: usize) -> Name {
    let labels = label_vec(name);
    let skip = labels.len().saturating_sub(k);
    // A suffix of a valid name is a valid name.
    Name::from_labels(labels[skip..].iter().copied()).unwrap_or_else(|_| Name::root())
}

/// The name with its leftmost label removed; `None` for the root.
pub(super) fn parent(name: &Name) -> Option<Name> {
    let n = label_count(name);
    (n > 0).then(|| rightmost(name, n - 1))
}

/// `*.` followed by `closest_encloser`, or `None` when that is not a valid name.
pub(super) fn wildcard_below(closest_encloser: &Name) -> Option<Name> {
    let labels = label_vec(closest_encloser);
    Name::from_labels(core::iter::once(&b"*"[..]).chain(labels.iter().copied())).ok()
}

/// How many labels the two names share at the right, ignoring case.
pub(super) fn common_suffix_len(a: &Name, b: &Name) -> usize {
    let x = label_vec(a);
    let y = label_vec(b);
    x.iter()
        .rev()
        .zip(y.iter().rev())
        .take_while(|(p, q)| label_eq(p, q))
        .count()
}
