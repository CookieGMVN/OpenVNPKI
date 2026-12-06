use serde::{Deserialize, Serialize};

/// Identifiers extracted from a certificate subject UID attribute.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VnIds {
    pub tax_code: Option<String>,
    pub personal_id: Option<String>,
}

/// Parse a Vietnamese subject UID such as `MST:0101234567`, `CCCD:...` or `CMND:...`.
/// The prefix is matched case-insensitively; whitespace around prefix and value is trimmed.
/// Unknown prefixes or empty values yield no ids.
pub fn parse_vn_uid(uid: &str) -> VnIds {
    let mut ids = VnIds::default();
    let Some((prefix, value)) = uid.split_once(':') else {
        return ids;
    };
    let value = value.trim();
    if value.is_empty() {
        return ids;
    }
    match prefix.trim().to_ascii_uppercase().as_str() {
        "MST" => ids.tax_code = Some(value.to_string()),
        "CCCD" | "CMND" => ids.personal_id = Some(value.to_string()),
        _ => {}
    }
    ids
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_tax_code() {
        assert_eq!(
            parse_vn_uid("MST:0101234567").tax_code.as_deref(),
            Some("0101234567")
        );
    }
    #[test]
    fn parses_branch_tax_code() {
        assert_eq!(
            parse_vn_uid("MST:0101234567-001").tax_code.as_deref(),
            Some("0101234567-001")
        );
    }
    #[test]
    fn parses_cccd_and_cmnd() {
        assert_eq!(
            parse_vn_uid("CCCD:001090000789").personal_id.as_deref(),
            Some("001090000789")
        );
        assert_eq!(
            parse_vn_uid("CMND:012345678").personal_id.as_deref(),
            Some("012345678")
        );
    }
    #[test]
    fn ignores_unknown_and_tolerates_spaces() {
        assert_eq!(
            parse_vn_uid("FOO:1"),
            VnIds {
                tax_code: None,
                personal_id: None
            }
        );
        assert_eq!(
            parse_vn_uid(" mst: 0101234567 ").tax_code.as_deref(),
            Some("0101234567")
        );
    }
}
