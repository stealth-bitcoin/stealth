//! What is left of Bitcoin Core's message for a call that carried the user's descriptors.
//!
//! Core quotes the descriptor it refuses, or the key inside it, and a descriptor may hold a
//! private key typed in any shape (whole, cut into groups, with a stray character). So the
//! message is cut by structure, not by what a key looks like: every quoted span goes, every
//! run of 16 or more letters and digits goes (a key, or a public key Core derived from it,
//! which discloses the wallet), and so does every run of four or more characters the
//! message shares with a parameter of the call: in its own case, or in any case for a run
//! that holds a digit or a lower case letter before an upper case one. Descriptor function names
//! (`wpkh`, `multi`) do not count as shared, so Core's own wording stays readable.

use std::collections::HashSet;

use serde_json::Value;

/// The methods whose parameters carry the user's descriptors.
pub(crate) const INPUT_METHODS: [&str; 3] =
    ["getdescriptorinfo", "deriveaddresses", "importdescriptors"];

/// Where a removed span was.
const MARKER: &str = "[input]";

/// The shortest run shared with an input that is taken out.
const SHARED_RUN: usize = 4;

/// The shortest run of letters and digits taken out whatever it shares, when it holds a
/// digit or mixes cases: hex, base58 and bech32 keys and hashes do and are longer, while
/// Core's words and method names (`getdescriptorinfo`) are lower case letters.
const ENCODED_RUN: usize = 16;

/// Descriptor functions, which stay readable when written as `name(`.
const KEYWORDS: [&str; 32] = [
    "sh",
    "wsh",
    "pk",
    "pkh",
    "wpkh",
    "combo",
    "multi",
    "sortedmulti",
    "multi_a",
    "sortedmulti_a",
    "tr",
    "addr",
    "raw",
    "rawtr",
    "pk_k",
    "pk_h",
    "older",
    "after",
    "sha256",
    "hash256",
    "ripemd160",
    "hash160",
    "andor",
    "and_v",
    "and_b",
    "and_n",
    "or_b",
    "or_c",
    "or_d",
    "or_i",
    "thresh",
    "musig",
];

/// Every string in `params`, at any depth: what the node may quote back.
pub(crate) fn texts_of(params: &[Value]) -> Vec<String> {
    fn walk(value: &Value) -> Vec<String> {
        match value {
            Value::String(text) => vec![text.clone()],
            Value::Array(items) => items.iter().flat_map(walk).collect(),
            Value::Object(fields) => fields.values().flat_map(walk).collect(),
            _ => Vec::new(),
        }
    }
    params.iter().flat_map(walk).collect()
}

/// The sentence for a stage whose message keeps nothing once the input is out.
pub(crate) fn refused_by(method: &str) -> &'static str {
    match method {
        "deriveaddresses" => "the node cannot derive addresses from this descriptor",
        "importdescriptors" => "the node refused to import this descriptor",
        _ => "the node refused this descriptor",
    }
}

/// `message` with every quoted span, every run of [`ENCODED_RUN`] letters and digits, and
/// every run of four or more characters shared with one of `inputs` replaced by a marker;
/// `None` when no word of the node's is left.
pub(crate) fn without_inputs(message: &str, inputs: &[String]) -> Option<String> {
    let shown = masked(message, inputs);
    has_words(&shown).then_some(shown)
}

/// `message` with every span [`without_inputs`] takes out replaced by a marker, whatever
/// is left.
pub(crate) fn masked(message: &str, inputs: &[String]) -> String {
    let chars: Vec<char> = without_encoded_runs(&without_quoted_spans(message))
        .chars()
        .collect();
    let windows: HashSet<Vec<char>> = inputs
        .iter()
        .flat_map(|input| input_windows(input))
        .collect();
    // A server may echo the input in another case. Only key-like windows are compared
    // case-blind: a plain word of Core's must match in its own case to go.
    let folded: HashSet<Vec<char>> = windows
        .iter()
        .filter(|window| key_like(window))
        .map(|window| lowered(window))
        .collect();
    let kept = readable_keywords(&chars);
    let masked: HashSet<usize> = chars
        .windows(SHARED_RUN)
        .enumerate()
        .filter(|(_, window)| {
            windows.contains(*window) || (key_like(window) && folded.contains(&lowered(window)))
        })
        .flat_map(|(start, _)| start..start + SHARED_RUN)
        .filter(|at| !kept.contains(at))
        .collect();
    let shown = chars
        .iter()
        .enumerate()
        .fold(String::new(), |shown, (at, c)| {
            match (masked.contains(&at), shown.ends_with(MARKER)) {
                (true, true) => shown,
                (true, false) => shown + MARKER,
                (false, _) => shown + &c.to_string(),
            }
        });
    collapsed(&shown)
}

/// `shown` with markers that only spaces or `-_.:/+` separate merged into one, as a key
/// typed in groups reads; a comma still separates two inputs.
fn collapsed(shown: &str) -> String {
    let parts: Vec<&str> = shown.split(MARKER).collect();
    let last = parts.len() - 1;
    let gap = |part: &str| part.chars().all(|c| " -_.:/+".contains(c));
    parts
        .iter()
        .enumerate()
        .fold((String::new(), false), |(out, after_gap), (i, part)| {
            let marker = if i == 0 || after_gap { "" } else { MARKER };
            if i > 0 && i < last && gap(part) {
                (out + marker, true)
            } else {
                (out + marker + part, false)
            }
        })
        .0
}

/// The runs of four characters of `input` that count as shared: those that touch no
/// descriptor function name written as `name(`.
fn input_windows(input: &str) -> Vec<Vec<char>> {
    let chars: Vec<char> = input.chars().collect();
    let names: HashSet<usize> = function_names(&chars).into_iter().flatten().collect();
    chars
        .windows(SHARED_RUN)
        .enumerate()
        .filter(|(start, _)| !(*start..start + SHARED_RUN).any(|at| names.contains(&at)))
        .map(|(_, window)| window.to_vec())
        .collect()
}

/// Whether a window reads like part of a key rather than a word: it holds a digit, or a
/// lower case letter followed by an upper case one.
fn key_like(window: &[char]) -> bool {
    window.iter().any(char::is_ascii_digit)
        || window
            .windows(2)
            .any(|pair| pair[0].is_ascii_lowercase() && pair[1].is_ascii_uppercase())
}

fn lowered(window: &[char]) -> Vec<char> {
    window.iter().map(char::to_ascii_lowercase).collect()
}

/// `text` with every run of [`ENCODED_RUN`] or more ASCII letters and digits that holds a
/// digit or mixes cases replaced by a marker.
fn without_encoded_runs(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let runs = chars
        .chunk_by(|a, b| a.is_ascii_alphanumeric() == b.is_ascii_alphanumeric())
        .map(|run| {
            let encoded = run.len() >= ENCODED_RUN
                && run.iter().all(char::is_ascii_alphanumeric)
                && (run.iter().any(char::is_ascii_digit)
                    || (run.iter().any(char::is_ascii_uppercase)
                        && run.iter().any(char::is_ascii_lowercase)));
            if encoded {
                MARKER.to_owned()
            } else {
                run.iter().collect()
            }
        });
    runs.collect()
}

/// `message` with each `'...'` span replaced by a marker; an unclosed quote runs to the end.
fn without_quoted_spans(message: &str) -> String {
    message
        .split('\'')
        .enumerate()
        .map(|(i, part)| if i % 2 == 1 { MARKER } else { part })
        .collect()
}

/// The positions of each descriptor function name written as `name(`.
fn function_names(chars: &[char]) -> Vec<std::ops::Range<usize>> {
    let word = |c: &char| c.is_ascii_alphanumeric() || *c == '_';
    (0..chars.len())
        .filter(|&start| start == 0 || chars.get(start - 1).is_none_or(|c| !word(c)))
        .filter_map(|start| {
            let end = (start..chars.len())
                .find(|&at| chars.get(at).is_none_or(|c| !word(c)))
                .unwrap_or(chars.len());
            let name: String = chars.get(start..end)?.iter().collect();
            let opens = chars.get(end) == Some(&'(');
            (opens && KEYWORDS.contains(&name.as_str())).then_some(start..end)
        })
        .collect()
}

/// Positions of descriptor functions written as `name(`, and of that parenthesis and the
/// one closing it right after: Core's own wording around the input, never the input's text
/// by itself.
fn readable_keywords(chars: &[char]) -> HashSet<usize> {
    function_names(chars)
        .into_iter()
        .flat_map(|name| {
            let closes = usize::from(chars.get(name.end + 1) == Some(&')'));
            name.start..name.end + 1 + closes
        })
        .collect()
}

/// Whether the node's own wording is left: two words of three letters or more outside the
/// markers.
fn has_words(shown: &str) -> bool {
    shown
        .replace(MARKER, " ")
        .split(|c: char| !c.is_ascii_alphabetic())
        .filter(|word| word.len() >= 3)
        .count()
        >= 2
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::PUBLISHED_KEYS;

    /// A small deterministic generator, so a failing case can be replayed.
    struct Cases(u64);

    impl Cases {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn below(&mut self, n: usize) -> usize {
            usize::try_from(self.next() % n as u64).unwrap()
        }
    }

    const SEPARATORS: [&str; 9] = [" ", "-", "_", ".", ":", "/", ",", "+", "  "];

    /// `key` cut into groups of 1 to 5 characters joined by random separators.
    fn grouped(key: &str, cases: &mut Cases) -> String {
        let chars: Vec<char> = key.chars().collect();
        let mut out = String::new();
        let mut at = 0;
        while at < chars.len() {
            let size = 1 + cases.below(5);
            let end = (at + size).min(chars.len());
            if at > 0 {
                out.push_str(SEPARATORS[cases.below(SEPARATORS.len())]);
            }
            out.extend(&chars[at..end]);
            at = end;
        }
        out
    }

    fn templates(key: &str) -> Vec<String> {
        vec![
            key.to_owned(),
            format!("wpkh({key})"),
            format!("wpkh({key}/0/*)"),
            format!("wpkh({key})x"),
            format!("sh(wpkh({key}))"),
            format!("tr({key},pk({key}))"),
            format!("wsh(sortedmulti(1,{key},{key}))"),
            format!("wpkh([d34db33f/84h/0h/0h]{key}/0/*)#zzzzzzzz"),
        ]
    }

    /// The ways Core quotes back a descriptor or a key, quoted or not.
    fn echoes(descriptor: &str, key: &str) -> Vec<String> {
        vec![
            format!("'{descriptor}' is not a valid descriptor function"),
            format!("wpkh(): key '{key}' is not valid"),
            format!("key {key} is not valid"),
            format!("Invalid descriptor: {descriptor}"),
            format!("Multi: key '{key}' is not valid"),
            descriptor.to_owned(),
            format!(
                "Could not add descriptor '{descriptor}': new range must include current range"
            ),
        ]
    }

    fn assert_no_trace(shown: &str, key: &str, typed: &str) {
        assert!(!shown.contains(key), "{shown}");
        let windows = |text: &str| -> Vec<String> {
            let chars: Vec<char> = text.chars().collect();
            // Four characters: what the scrubber guarantees.
            chars.windows(4).map(|w| w.iter().collect()).collect()
        };
        for window in windows(key).into_iter().chain(windows(typed)) {
            assert!(!shown.contains(&window), "{window:?} in {shown}");
        }
    }

    #[test]
    fn a_key_cut_into_groups_leaves_no_trace_in_any_echo() {
        let mut cases = Cases(0x5eed_cafe_f00d_1234);
        for key in PUBLISHED_KEYS {
            for _ in 0..60 {
                let typed = grouped(key, &mut cases);
                for descriptor in templates(&typed) {
                    for echo in echoes(&descriptor, &typed) {
                        let shown = without_inputs(&echo, std::slice::from_ref(&descriptor))
                            .unwrap_or_default();
                        assert_no_trace(&shown, key, &typed);
                    }
                }
            }
        }
    }

    #[test]
    fn the_grouped_shapes_with_every_separator_leave_no_trace() {
        for key in PUBLISHED_KEYS {
            let chars: Vec<char> = key.chars().collect();
            for size in 1..=5 {
                for separator in SEPARATORS {
                    let typed = chars
                        .chunks(size)
                        .map(|group| group.iter().collect::<String>())
                        .collect::<Vec<_>>()
                        .join(separator);
                    for descriptor in templates(&typed) {
                        for echo in echoes(&descriptor, &typed) {
                            let shown = without_inputs(&echo, std::slice::from_ref(&descriptor))
                                .unwrap_or_default();
                            assert_no_trace(&shown, key, &typed);
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn the_nodes_own_wording_and_descriptor_functions_stay() {
        let descriptor = format!("wpkh({})", PUBLISHED_KEYS[0]);
        assert_eq!(
            without_inputs(
                &format!("wpkh(): key '{}' is not valid", PUBLISHED_KEYS[0]),
                std::slice::from_ref(&descriptor)
            )
            .as_deref(),
            Some("wpkh(): key [input] is not valid")
        );
        assert_eq!(
            without_inputs("Address is not valid", &["addr(bogus)".into()]).as_deref(),
            Some("Address is not valid")
        );
        assert_eq!(
            without_inputs(
                "Provided checksum 'zzzzzzzz' does not match computed checksum 'qvnrzae8'",
                &["wpkh(x)#zzzzzzzz".into()]
            )
            .as_deref(),
            Some("Provided checksum [input] does not match computed checksum [input]")
        );
    }

    #[test]
    fn any_four_characters_of_the_input_go_and_a_keyword_stays_only_as_a_function() {
        // Four characters shared with the input, outside any quote, are taken out.
        assert_eq!(
            without_inputs("failed near wq9Z in the descriptor", &["wpkh(wq9Z)".into()]).as_deref(),
            Some("failed near [input] in the descriptor")
        );
        // A function name the input writes as `name(` is Core's vocabulary, not the input.
        assert_eq!(
            without_inputs("Multi: key 'k' is not valid", &["wsh(multi(1,k))".into()]).as_deref(),
            Some("Multi: key [input] is not valid")
        );
        assert_eq!(
            without_inputs("Address is not valid", &["addr(bc1qmistyped)".into()]).as_deref(),
            Some("Address is not valid")
        );
        // The same letters not written as a function count as the input's.
        assert_eq!(
            without_inputs(
                "failed near multi in the key list",
                &["wsh(k,multi)".into()]
            )
            .as_deref(),
            Some("failed near [input] in the key list")
        );
        assert_eq!(
            without_inputs(
                "failed near abcd( in the key list",
                &["wsh(abcd(1,k))".into()]
            )
            .as_deref(),
            Some("failed near [input] in the key list")
        );
    }

    #[test]
    fn a_long_run_of_letters_and_digits_goes_whatever_it_shares() {
        // A public key Core derived from the user's key shares nothing with the input.
        let derived = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjq";
        assert_eq!(
            without_inputs(&format!("key {derived} has no address"), &[]).as_deref(),
            Some("key [input] has no address")
        );
        // Fifteen characters stay, and so do a method's lower case letters.
        assert_eq!(
            without_inputs("abcdef0123456789 has no address", &[]).as_deref(),
            Some("[input] has no address")
        );
        assert_eq!(
            without_inputs("abcdef012345678 has no address", &[]).as_deref(),
            Some("abcdef012345678 has no address")
        );
        assert_eq!(
            without_inputs("getdescriptorinfo: AbcdefghijklmnoP has no address", &[]).as_deref(),
            Some("getdescriptorinfo: [input] has no address")
        );
    }

    #[test]
    fn a_reflector_that_changes_the_case_leaves_no_key_like_trace() {
        for key in PUBLISHED_KEYS {
            // In groups of three, no run is long enough for the encoded-run rule.
            let chars: Vec<char> = key.chars().collect();
            let typed = chars
                .chunks(3)
                .map(|g| g.iter().collect::<String>())
                .collect::<Vec<_>>()
                .join(" ");
            let descriptor = format!("wpkh({typed}/0/*)");
            for echo in [descriptor.to_uppercase(), descriptor.to_lowercase()] {
                let message = format!("bad descriptor {echo} given");
                let shown = without_inputs(&message, std::slice::from_ref(&descriptor))
                    .unwrap_or_default()
                    .to_lowercase();
                // A window with a digit goes in any case; letters alone only in their own
                // case, so Core's words stay readable (a case change also undoes a
                // lower-upper change, so only digits survive one).
                let chars: Vec<char> = typed.chars().collect();
                for window in chars
                    .windows(4)
                    .filter(|window| window.iter().any(char::is_ascii_digit))
                {
                    let window: String = window.iter().collect::<String>().to_lowercase();
                    assert!(!shown.contains(&window), "{window:?} in {shown}");
                }
            }
        }
    }

    #[test]
    fn cores_long_rescan_message_keeps_its_words_whatever_the_key() {
        // Core's message names no key; a random key must not mask its words.
        const RESCAN: &str = "Rescan failed for descriptor with timestamp 0. There was an \
            error reading a block from time 1700000000, which is after or within 7200 seconds \
            of key creation, and could contain transactions pertaining to the desc. As a \
            result, transactions and coins using this desc may not appear in the wallet. This \
            error could be caused by pruning or data corruption (see bitcoind log for details) \
            and could be dealt with by downloading and rescanning the relevant blocks (see \
            -reindex option and rescanblockchain RPC).";
        const BASE58: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
        let mut cases = Cases(0x0bad_5eed_1234_5678);
        let keys = 1000;
        let strays = (0..keys)
            .filter(|_| {
                let key: String = (0..107)
                    .map(|_| char::from(BASE58[cases.below(BASE58.len())]))
                    .collect();
                let input = format!("wpkh(tpub{key}/0/*)");
                without_inputs(RESCAN, &[input]).as_deref() != Some(RESCAN)
            })
            .count();
        // A key may hold one of Core's words in the same case: rare, and never more.
        assert!(
            strays * 200 <= keys,
            "{strays} of {keys} keys masked Core's words"
        );
    }

    #[test]
    fn markers_next_to_each_other_read_as_one() {
        let inputs = ["wpkh(aaaa)".to_owned(), "wpkh(bbbb)".to_owned()];
        assert_eq!(
            without_inputs("the keys aaaa-bbbb, 'cccc' 'dddd' are not valid", &inputs).as_deref(),
            Some("the keys [input], [input] are not valid")
        );
    }

    #[test]
    fn a_function_core_names_stays_readable_where_the_input_has_its_letters() {
        // The input holds "multi" but not as a function; Core's own "multi(" stays.
        assert_eq!(
            without_inputs("multi(): threshold not valid", &["sh(k,multi)".into()]).as_deref(),
            Some("multi(): threshold not valid")
        );
    }

    #[test]
    fn an_unclosed_quote_runs_to_the_end() {
        assert_eq!(
            without_inputs("bad key here 'xy z", &[]).as_deref(),
            Some("bad key here [input]")
        );
    }

    #[test]
    fn every_string_of_the_params_is_an_input_at_any_depth() {
        let params = [
            serde_json::json!("first"),
            serde_json::json!([{ "desc": "nested", "range": [["deeper"]] }]),
            serde_json::json!(7),
        ];
        let mut texts = texts_of(&params);
        texts.sort();
        assert_eq!(texts, ["deeper", "first", "nested"]);
    }

    #[test]
    fn the_windows_of_every_input_are_taken_out() {
        let inputs = ["wpkh(aaaa)".to_owned(), "wpkh(bbbb)".to_owned()];
        assert_eq!(
            without_inputs("keys aaaa and bbbb are not valid", &inputs).as_deref(),
            Some("keys [input] and [input] are not valid")
        );
    }

    #[test]
    fn a_message_that_is_all_input_is_no_message() {
        let descriptor = format!("wpkh({})", PUBLISHED_KEYS[1]);
        assert_eq!(
            without_inputs(&descriptor, std::slice::from_ref(&descriptor)),
            None
        );
        assert_eq!(
            refused_by("getdescriptorinfo"),
            "the node refused this descriptor"
        );
        assert_eq!(
            refused_by("deriveaddresses"),
            "the node cannot derive addresses from this descriptor"
        );
        assert_eq!(
            refused_by("importdescriptors"),
            "the node refused to import this descriptor"
        );
    }
}
