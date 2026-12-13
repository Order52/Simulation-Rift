//! String similarity for lookalike names: Damerau-Levenshtein, Jaro-Winkler
//! and a normaliser for the character swaps attackers use.
//!
//! The matrices are indexed by loop counters bounded by the input lengths,
//! which the callers cap (host labels are at most 63 bytes).
#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

/// Edit distance counting insert, delete, substitute and adjacent swap as 1.
pub fn damerau_levenshtein(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let (n, m) = (a.len(), b.len());
    let mut d = vec![vec![0usize; m + 1]; n + 1];
    for (i, row) in d.iter_mut().enumerate() {
        row[0] = i;
    }
    for (j, cell) in d[0].iter_mut().enumerate() {
        *cell = j;
    }
    for i in 1..=n {
        for j in 1..=m {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            d[i][j] = (d[i - 1][j] + 1)
                .min(d[i][j - 1] + 1)
                .min(d[i - 1][j - 1] + cost);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                d[i][j] = d[i][j].min(d[i - 2][j - 2] + 1);
            }
        }
    }
    d[n][m]
}

/// Jaro similarity, 0.0 to 1.0.
fn jaro(a: &[char], b: &[char]) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 1.0;
    }
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let window = (a.len().max(b.len()) / 2).saturating_sub(1);
    let mut a_hit = vec![false; a.len()];
    let mut b_hit = vec![false; b.len()];
    let mut matches = 0usize;
    for i in 0..a.len() {
        let lo = i.saturating_sub(window);
        let hi = (i + window + 1).min(b.len());
        for j in lo..hi {
            if !b_hit[j] && a[i] == b[j] {
                a_hit[i] = true;
                b_hit[j] = true;
                matches += 1;
                break;
            }
        }
    }
    if matches == 0 {
        return 0.0;
    }
    let mut transpositions = 0usize;
    let mut j = 0usize;
    for i in 0..a.len() {
        if a_hit[i] {
            while !b_hit[j] {
                j += 1;
            }
            if a[i] != b[j] {
                transpositions += 1;
            }
            j += 1;
        }
    }
    let m = matches as f64;
    (m / a.len() as f64 + m / b.len() as f64 + (m - (transpositions / 2) as f64) / m) / 3.0
}

/// Jaro-Winkler similarity, 0.0 to 1.0 (prefix scale 0.1, prefix up to 4).
pub fn jaro_winkler(a: &str, b: &str) -> f64 {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let j = jaro(&a, &b);
    let prefix = a.iter().zip(&b).take(4).take_while(|(x, y)| x == y).count();
    j + prefix as f64 * 0.1 * (1.0 - j)
}

/// Maps the look-alike characters of a name onto the letters they imitate:
/// digits and symbols (`paypa1` -> `paypal`, `g00gle` -> `google`) and
/// letter pairs (`rn` -> `m`, `vv` -> `w`). Hyphens are kept.
pub fn deconfuse(name: &str) -> String {
    let mapped: String = name
        .chars()
        .map(|c| match c {
            '0' => 'o',
            '1' | '!' | '|' => 'l',
            '3' => 'e',
            '4' | '@' => 'a',
            '5' | '$' => 's',
            '7' => 't',
            '8' => 'b',
            other => other,
        })
        .collect();
    mapped.replace("rn", "m").replace("vv", "w")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distances() {
        assert_eq!(damerau_levenshtein("paypal", "paypal"), 0);
        assert_eq!(damerau_levenshtein("paypal", "paypa1"), 1);
        assert_eq!(damerau_levenshtein("paypal", "pyapal"), 1); // swap
        assert_eq!(damerau_levenshtein("google", "gogle"), 1);
        assert_eq!(damerau_levenshtein("kitten", "sitting"), 3);
    }

    #[test]
    fn jaro_winkler_reference_values() {
        // Published reference values for the algorithm.
        assert!((jaro_winkler("martha", "marhta") - 0.961).abs() < 0.001);
        assert!((jaro_winkler("dixon", "dicksonx") - 0.813).abs() < 0.001);
        assert!(jaro_winkler("abc", "xyz") < 0.01);
        assert!((jaro_winkler("same", "same") - 1.0).abs() < f64::EPSILON);
    }

    #[test]
    fn deconfuse_maps_digits_and_pairs() {
        assert_eq!(deconfuse("paypa1"), "paypal");
        assert_eq!(deconfuse("g00gle"), "google");
        assert_eq!(deconfuse("rnicrosoft"), "microsoft");
        assert_eq!(deconfuse("netf1ix"), "netflix");
    }
}
