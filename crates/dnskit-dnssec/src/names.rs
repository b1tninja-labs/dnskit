//! Small operations on names that the chain of trust needs: ancestors, descendants and the names between a zone and a
//! name below it. Case is folded as `Name` equality does.

use dnskit::wire::Name;

/// The number of labels, the root not counted.
pub(crate) fn label_count(name: &Name) -> usize {
    name.labels().count()
}

/// The name made of the rightmost `keep` labels of `name`.
fn suffix(name: &Name, keep: usize) -> Name {
    let labels: Vec<&[u8]> = name.labels().collect();
    let skip = labels.len().saturating_sub(keep);
    // A suffix of a valid name is a valid name.
    Name::from_labels(&labels[skip..]).unwrap_or_else(|_| Name::root())
}

/// Whether `name` is `zone` or below it.
pub(crate) fn at_or_below(name: &Name, zone: &Name) -> bool {
    let n = label_count(name);
    let z = label_count(zone);
    n >= z && suffix(name, z) == *zone
}

/// Whether `name` is strictly below `zone`.
pub(crate) fn below(name: &Name, zone: &Name) -> bool {
    label_count(name) > label_count(zone) && at_or_below(name, zone)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(s: &str) -> Name {
        Name::from_dotted(s).unwrap()
    }

    #[test]
    fn ancestors_and_descendants() {
        assert!(at_or_below(&n("WWW.Example.COM"), &n("example.com")));
        assert!(at_or_below(&n("example.com"), &n("example.com")));
        assert!(!below(&n("example.com"), &n("example.com")));
        assert!(below(&n("a.b"), &Name::root()));
        assert!(!at_or_below(&n("example.org"), &n("example.com")));
        assert!(!at_or_below(&n("com"), &n("example.com")));
    }
}
