/// Dihedral group D5 multiplication table.
const D: [[u8; 10]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
    [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
    [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
];

/// Verhoeff permutation table.
const P: [[u8; 10]; 8] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
    [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
    [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
];

/// Multiplicative inverse table in D5.
const INV: [u8; 10] = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9];

/// Validates a 12-digit Aadhaar candidate (allowing spaces or hyphens) using the Verhoeff checksum.
///
/// Enforces:
/// - Exactly 12 ASCII digits after stripping spaces and hyphens
/// - First digit in `'2'..='9'`
/// - Zero heap allocations
/// - Final Verhoeff accumulator `c == 0`
pub fn is_valid_verhoeff_aadhaar(raw: &str) -> bool {
    let mut digits = [0u8; 12];
    let mut len = 0usize;

    for b in raw.bytes() {
        match b {
            b' ' | b'-' => continue,
            b'0'..=b'9' => {
                if len == 12 {
                    return false;
                }
                digits[len] = b - b'0';
                len += 1;
            }
            _ => return false,
        }
    }

    if len != 12 || digits[0] < 2 {
        return false;
    }

    let mut c: u8 = 0;
    for (i, &digit) in digits.iter().rev().enumerate() {
        c = D[c as usize][P[i % 8][digit as usize] as usize];
    }

    c == 0
}

/// Computes the Verhoeff check digit (`0..=9`) for an 11-digit prefix (spaces/hyphens allowed).
///
/// Iterates `prefix11` right-to-left with `P[(i + 1) % 8][digit]` (since the appended check digit
/// occupies `i = 0`) and returns `INV[c]`.
pub fn compute_verhoeff_check_digit(prefix11: &str) -> Option<u8> {
    let mut digits = [0u8; 11];
    let mut len = 0usize;

    for b in prefix11.bytes() {
        match b {
            b' ' | b'-' => continue,
            b'0'..=b'9' => {
                if len == 11 {
                    return None;
                }
                digits[len] = b - b'0';
                len += 1;
            }
            _ => return None,
        }
    }

    if len != 11 {
        return None;
    }

    let mut c: u8 = 0;
    for (i, &digit) in digits.iter().rev().enumerate() {
        c = D[c as usize][P[(i + 1) % 8][digit as usize] as usize];
    }

    Some(INV[c as usize])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_valid_aadhaar(prefix11: &str) -> String {
        let check = compute_verhoeff_check_digit(prefix11).expect("11 digits");
        format!("{prefix11}{check}")
    }

    #[test]
    fn generated_aadhaar_passes_and_single_digit_error_fails() {
        for prefix in ["23456789012", "98765432109", "51234567890", "30000000001"] {
            let valid = make_valid_aadhaar(prefix);
            assert!(
                is_valid_verhoeff_aadhaar(&valid),
                "expected {valid} to pass Verhoeff"
            );

            let spaced = format!("{} {} {}", &valid[0..4], &valid[4..8], &valid[8..12]);
            let hyphenated = format!("{}-{}-{}", &valid[0..4], &valid[4..8], &valid[8..12]);
            assert!(is_valid_verhoeff_aadhaar(&spaced));
            assert!(is_valid_verhoeff_aadhaar(&hyphenated));

            // Mutate every single digit position and verify Verhoeff catches all single-digit errors.
            let orig_bytes = valid.as_bytes();
            for pos in 0..12 {
                let mut mutated = orig_bytes.to_vec();
                let alt = if orig_bytes[pos] == b'9' {
                    b'8'
                } else {
                    orig_bytes[pos] + 1
                };
                // Skip leading '0' or '1' check separately; here '2'..'9' stays >= 2 unless pos==0 & orig=='2'
                if pos == 0 && alt < b'2' {
                    continue;
                }
                mutated[pos] = alt;
                let s = std::str::from_utf8(&mutated).unwrap();
                assert!(
                    !is_valid_verhoeff_aadhaar(s),
                    "single-digit mutation at {pos} ({s}) should fail"
                );
            }
        }
    }

    #[test]
    fn adjacent_transposition_is_caught() {
        let valid = make_valid_aadhaar("23456789012");
        let bytes = valid.as_bytes();
        for pos in 0..11 {
            if bytes[pos] == bytes[pos + 1] {
                continue;
            }
            let mut swapped = bytes.to_vec();
            swapped.swap(pos, pos + 1);
            if swapped[0] >= b'2' {
                let s = std::str::from_utf8(&swapped).unwrap();
                assert!(
                    !is_valid_verhoeff_aadhaar(s),
                    "transposition at {pos} ({s}) should fail Verhoeff"
                );
            }
        }
    }

    #[test]
    fn rejects_invalid_lengths_prefixes_and_characters() {
        assert!(!is_valid_verhoeff_aadhaar("000000000000"));
        assert!(!is_valid_verhoeff_aadhaar("123456789012"));
        assert!(!is_valid_verhoeff_aadhaar("23456789012")); // 11 digits
        assert!(!is_valid_verhoeff_aadhaar("2345678901234")); // 13 digits
        assert!(!is_valid_verhoeff_aadhaar("2345-6789-012A"));

        assert_eq!(compute_verhoeff_check_digit("1234567890"), None);
        assert_eq!(compute_verhoeff_check_digit("123456789012"), None);
        assert_eq!(compute_verhoeff_check_digit("1234567890A"), None);
    }
}
