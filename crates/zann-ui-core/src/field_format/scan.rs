//! On-device OCR line parser for scanned payment cards.
//!
//! Takes raw recognized text lines from a platform camera/OCR adapter (e.g.
//! Apple Vision) and extracts a Luhn-validated card number, the latest
//! `MM/YY` expiry date, and a likely cardholder name.

use std::fmt;

use super::{luhn_valid, parse_year};

/// Candidate fields extracted from on-device OCR text lines.
/// `Debug` is redacted so scanned card numbers never appear in logs.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct ScannedCard {
    pub number: Option<String>,
    pub expiry: Option<String>,
    pub cardholder: Option<String>,
}

impl fmt::Debug for ScannedCard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ScannedCard(<redacted>)")
    }
}

/// Words commonly printed on payment cards that are not cardholder names.
const BOILERPLATE_WORDS: &[&str] = &[
    "VISA",
    "MASTERCARD",
    "MASTER",
    "CARD",
    "MIR",
    "AMEX",
    "AMERICAN",
    "EXPRESS",
    "DISCOVER",
    "UNIONPAY",
    "JCB",
    "MAESTRO",
    "DEBIT",
    "CREDIT",
    "PREPAID",
    "BUSINESS",
    "CORPORATE",
    "PLATINUM",
    "GOLD",
    "CLASSIC",
    "BLACK",
    "SIGNATURE",
    "INFINITE",
    "WORLD",
    "ELITE",
    "SELECT",
    "REWARDS",
    "BANK",
    "VALID",
    "THRU",
    "THROUGH",
    "FROM",
    "EXP",
    "EXPIRES",
    "GOOD",
    "MONTH",
    "YEAR",
    "MEMBER",
    "SINCE",
    "ELECTRONIC",
    "USE",
    "ONLY",
    "AUTHORIZED",
    "NUMBER",
    "SECURITY",
    "CODE",
    "CVV",
    "CVC",
    "PRIORITY",
    "DIGITAL",
    "VIRTUAL",
];

/// Parses recognized text lines from a payment card into candidate fields.
#[must_use]
pub fn parse_scanned_card(lines: &[String]) -> ScannedCard {
    ScannedCard {
        number: extract_card_number(lines),
        expiry: extract_latest_expiry(lines),
        cardholder: extract_cardholder(lines),
    }
}

fn extract_card_number(lines: &[String]) -> Option<String> {
    // 1. Single-line candidates (standard horizontal cards).
    for line in lines {
        if let Some(number) = extract_number_from_text(line) {
            return Some(number);
        }
    }

    // 2. Vertical / stacked card layouts (e.g. four 4-digit lines or two 8-digit lines).
    let digit_groups: Vec<String> = lines
        .iter()
        .filter_map(|line| {
            let digits: String = line.chars().filter(char::is_ascii_digit).collect();
            let non_sep = line
                .chars()
                .filter(|c| !c.is_ascii_digit() && !c.is_whitespace() && *c != '-')
                .count();
            (non_sep == 0 && (4..=8).contains(&digits.len())).then_some(digits)
        })
        .collect();

    for start in 0..digit_groups.len() {
        let mut combined = String::new();
        for group in &digit_groups[start..] {
            combined.push_str(group);
            if (13..=19).contains(&combined.len()) && luhn_valid(&combined) {
                return Some(combined);
            }
            if combined.len() >= 19 {
                break;
            }
        }
    }

    None
}

fn extract_number_from_text(text: &str) -> Option<String> {
    // Strip spaces/dashes within contiguous digit-separator runs.
    let mut digits = String::new();
    let mut best: Option<String> = None;

    let check = |buf: &str, best: &mut Option<String>| {
        if (13..=19).contains(&buf.len()) && luhn_valid(buf) {
            let prefer = best.as_ref().is_none_or(|prev| {
                let prev_standard = prev.len() == 16 || prev.len() == 15;
                let cur_standard = buf.len() == 16 || buf.len() == 15;
                cur_standard && !prev_standard
            });
            if prefer {
                *best = Some(buf.to_string());
            }
        }
    };

    for ch in text.chars() {
        if ch.is_ascii_digit() {
            digits.push(ch);
        } else if ch == ' ' || ch == '-' {
            continue;
        } else {
            check(&digits, &mut best);
            digits.clear();
        }
    }
    check(&digits, &mut best);
    best
}

fn extract_latest_expiry(lines: &[String]) -> Option<String> {
    let mut best: Option<(i32, u32)> = None;

    for line in lines {
        let bytes = line.as_bytes();
        for idx in 0..bytes.len() {
            if bytes[idx] != b'/' {
                continue;
            }
            // Collect up to 2 digits before '/' and 2 or 4 digits after '/'.
            let left = &line[..idx].trim_end();
            let right = &line[idx + 1..].trim_start();
            let month_digits: String = left
                .chars()
                .rev()
                .take_while(char::is_ascii_digit)
                .collect::<String>()
                .chars()
                .rev()
                .collect();
            let year_digits: String = right.chars().take_while(char::is_ascii_digit).collect();

            if !(1..=2).contains(&month_digits.len())
                || !(year_digits.len() == 2 || year_digits.len() == 4)
            {
                continue;
            }
            let Ok(month) = month_digits.parse::<u32>() else {
                continue;
            };
            if !(1..=12).contains(&month) {
                continue;
            }
            let Some(year) = parse_year(&year_digits) else {
                continue;
            };
            if !(2000..=2099).contains(&year) {
                continue;
            }
            if best.is_none_or(|prev| (year, month) > prev) {
                best = Some((year, month));
            }
        }
    }

    best.map(|(year, month)| format!("{month:02}/{:02}", year.rem_euclid(100)))
}

fn extract_cardholder(lines: &[String]) -> Option<String> {
    for line in lines {
        let trimmed = line.trim();
        if !(5..=40).contains(&trimmed.len()) {
            continue;
        }
        if !trimmed
            .chars()
            .all(|c| c.is_ascii_alphabetic() || c == ' ' || c == '-' || c == '\'')
        {
            continue;
        }
        let words: Vec<&str> = trimmed.split_whitespace().collect();
        if !(2..=4).contains(&words.len()) {
            continue;
        }
        if words.iter().any(|w| w.len() < 2) {
            continue;
        }
        if words
            .iter()
            .any(|w| BOILERPLATE_WORDS.contains(&w.to_ascii_uppercase().as_str()))
        {
            continue;
        }
        return Some(words.join(" "));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(raw: &[&str]) -> Vec<String> {
        raw.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn parses_standard_horizontal_card_and_picks_latest_expiry() {
        let scanned = parse_scanned_card(&lines(&[
            "ACME BANK",
            "DEBIT PLATINUM",
            "4242 4242 4242 4242",
            "VALID FROM 05/24  VALID THRU 05/28",
            "JANE DOE",
            "VISA",
        ]));
        assert_eq!(scanned.number.as_deref(), Some("4242424242424242"));
        assert_eq!(scanned.expiry.as_deref(), Some("05/28"));
        assert_eq!(scanned.cardholder.as_deref(), Some("JANE DOE"));
        assert!(!format!("{scanned:?}").contains("4242"));
    }

    #[test]
    fn parses_vertical_stacked_card_numbers() {
        let scanned = parse_scanned_card(&lines(&[
            "WORLD ELITE",
            "4242",
            "4242",
            "4242",
            "4242",
            "EXP 11/2029",
            "ALEX SMITH",
        ]));
        assert_eq!(scanned.number.as_deref(), Some("4242424242424242"));
        assert_eq!(scanned.expiry.as_deref(), Some("11/29"));
        assert_eq!(scanned.cardholder.as_deref(), Some("ALEX SMITH"));
    }

    #[test]
    fn rejects_non_luhn_digit_noise() {
        let scanned = parse_scanned_card(&lines(&[
            "CUSTOMER SERVICE 800 555 1234 5678",
            "4242 4242 4242 4241",
            "MEMBER SINCE 1998",
        ]));
        assert!(scanned.number.is_none());
        assert!(scanned.expiry.is_none());
        assert!(scanned.cardholder.is_none());
    }
}
