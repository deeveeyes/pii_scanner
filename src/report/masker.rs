use crate::types::PiiType;

pub fn mask_value(pii_type: PiiType, raw: &str, strict_mask: bool, unmask: bool) -> String {
    if unmask {
        return raw.to_string();
    }

    match pii_type {
        PiiType::Aadhaar => {
            if strict_mask {
                return "XXXX-XXXX-XXXX".to_string();
            }
            let digits: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
            if digits.len() >= 4 {
                format!("XXXX-XXXX-{}", &digits[digits.len() - 4..])
            } else {
                "XXXX-XXXX-XXXX".to_string()
            }
        }
        PiiType::Pan => {
            let chars: Vec<char> = raw.trim().chars().collect();
            if chars.len() >= 10 {
                let mid: String = chars[5..9].iter().collect();
                format!("XXXXX{mid}X")
            } else {
                "XXXXXXXXXX".to_string()
            }
        }
        PiiType::Mobile => {
            let digits: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
            if digits.len() >= 4 {
                format!("XXXXXX{}", &digits[digits.len() - 4..])
            } else {
                "XXXXXXXXXX".to_string()
            }
        }
        PiiType::Email => {
            let trimmed = raw.trim();
            if let Some((local, domain)) = trimmed.split_once('@')
                && !local.is_empty()
                && !domain.is_empty()
            {
                let first = local.chars().next().unwrap_or('*');
                format!("{first}***@{domain}")
            } else {
                "***@***".to_string()
            }
        }
        PiiType::Dob => {
            if let Some(year) = extract_dob_year(raw) {
                format!("XX/XX/{year:04}")
            } else {
                "XX/XX/XXXX".to_string()
            }
        }
    }
}

fn extract_dob_year(raw: &str) -> Option<u16> {
    raw.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|tok| tok.len() == 4 && tok.bytes().all(|b| b.is_ascii_digit()))
        .filter_map(|tok| tok.parse::<u16>().ok())
        .find(|&year| (1920..=2100).contains(&year))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_all_five_pii_types_default() {
        assert_eq!(
            mask_value(PiiType::Aadhaar, "2345 6789 0123", false, false),
            "XXXX-XXXX-0123"
        );
        assert_eq!(
            mask_value(PiiType::Aadhaar, "2345-6789-0123", false, false),
            "XXXX-XXXX-0123"
        );
        assert_eq!(
            mask_value(PiiType::Pan, "ABCDE1234F", false, false),
            "XXXXX1234X"
        );
        assert_eq!(
            mask_value(PiiType::Mobile, "+91 9876543210", false, false),
            "XXXXXX3210"
        );
        assert_eq!(
            mask_value(PiiType::Mobile, "9876543210", false, false),
            "XXXXXX3210"
        );
        assert_eq!(
            mask_value(PiiType::Email, "john.doe@domain.com", false, false),
            "j***@domain.com"
        );
        assert_eq!(
            mask_value(PiiType::Dob, "15/08/1995", false, false),
            "XX/XX/1995"
        );
        assert_eq!(
            mask_value(PiiType::Dob, "1995-08-15", false, false),
            "XX/XX/1995"
        );
        assert_eq!(
            mask_value(PiiType::Dob, "August 15, 1995", false, false),
            "XX/XX/1995"
        );
    }

    #[test]
    fn strict_mask_and_unmask_behave_per_spec() {
        assert_eq!(
            mask_value(PiiType::Aadhaar, "2345 6789 0123", true, false),
            "XXXX-XXXX-XXXX"
        );
        // strict_mask does not alter non-Aadhaar types
        assert_eq!(
            mask_value(PiiType::Pan, "ABCDE1234F", true, false),
            "XXXXX1234X"
        );

        // --unmask overrides strict_mask and returns raw value
        assert_eq!(
            mask_value(PiiType::Aadhaar, "2345 6789 0123", true, true),
            "2345 6789 0123"
        );
        assert_eq!(
            mask_value(PiiType::Pan, "ABCDE1234F", false, true),
            "ABCDE1234F"
        );
        assert_eq!(
            mask_value(PiiType::Dob, "15/08/1995", false, true),
            "15/08/1995"
        );
        assert_eq!(
            mask_value(PiiType::Email, "john@domain.com", false, true),
            "john@domain.com"
        );
        assert_eq!(
            mask_value(PiiType::Mobile, "+91 9876543210", false, true),
            "+91 9876543210"
        );
    }
}
