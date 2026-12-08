//! Support functions for testing, also expoeted
// @@ begin test lint list maintained by maint/add_warning @@
#![allow(clippy::bool_assert_comparison)]
#![allow(clippy::clone_on_copy)]
#![allow(clippy::dbg_macro)]
#![allow(clippy::mixed_attributes_style)]
#![allow(clippy::print_stderr)]
#![allow(clippy::print_stdout)]
#![allow(clippy::single_char_pattern)]
#![allow(clippy::unwrap_used)]
#![allow(clippy::unchecked_time_subtraction)]
#![allow(clippy::useless_vec)]
#![allow(clippy::needless_pass_by_value)]
#![allow(clippy::string_slice)] // See arti#2571
//! <!-- @@ end test lint list maintained by maint/add_warning @@ -->

use crate::doc::netstatus::vote::NetworkStatusUnverified as NetworkStatusVoteUnverified;
use crate::parse2::{
    NetdocParseable, NetdocParseableFields, NetdocParseableUnverified as _, ParseInput,
    parse_netdoc, parse_netdoc_multiple_with_offsets,
};
use crate::types::IfThorough;
use derive_deftly::Deftly;
use itertools::chain;
use std::any::{Any, TypeId};
use std::collections::HashMap;
use std::fmt::Display;
use std::sync::Mutex;

/// Assert that `$a = $b`; if not, panic with a unidiff
//
// implementation is in fn assert_eq_or_diff, at the bottom of the file
#[macro_export]
macro_rules! assert_eq_or_diff {
    { $a:expr, $b:expr $(,)? } => {
        assert_eq_or_diff!($a, $b, "")
    };
    { $a:expr, $b:expr , $($message:tt)*} => {
        $crate::assert_eq_or_diff(
            &$a,
            stringify!($a),
            &$b,
            stringify!($b),
            &format_args!($($message)*),
        )
    };
}

/// Assert that `a = b`; if not, panic with a unidiff mentioning `a_what`, `b_what` and `message`
///
/// Normally it is more convenient to use the [`assert_eq_or_diff!`] macro.
pub fn assert_eq_or_diff(a: &str, a_what: &str, b: &str, b_what: &str, message: &dyn Display) {
    use imara_diff::{Algorithm, BasicLineDiffPrinter, Diff, InternedInput, UnifiedDiffConfig};

    if a == b {
        return;
    }
    let input = InternedInput::new(a, b);
    let mut diff = Diff::compute(Algorithm::Histogram, &input);
    diff.postprocess_lines(&input);
    panic!(
        // rustdoc insists on this unhelpful formatting
        "===== document {a_what} =====
{a}
===== document {b_what} =====
{b}
===== diff ====
{}
===== documents differ: {a_what} != {b_what} =====
{message}
",
        diff.unified_diff(
            &BasicLineDiffPrinter(&input.interner),
            UnifiedDiffConfig::default(),
            &input,
        ),
    );
}

/// Substitute all `re` in `update` with `repl`
///
/// **Note** that `re` is processed in "multiple lines mode"
/// (`(?m)` is prepended.)
///
/// Convenience wrapper around [`regex::Regex::replace_all`].
pub fn regsub(update: &mut String, re: &str, repl: impl regex::Replacer) {
    *update = regex::Regex::new(&format!("(?m){re}"))
        .expect(re)
        .replace_all(update, repl)
        .to_string();
}

/// Parse a test case from a netdoc-style test case string
///
/// `T` must be `NetdocParseableFields`.
/// (a surrounding document type with an intro item will be used internally.)
///
/// The input string is preprocessed:
///
///  - `#`-comments are stripped
///  - each line is trimmed (so the input can be inden ted)
///  - blank lines are removed
pub fn parse_testcase_from_netdoc<T: NetdocParseableFields>(input_doc: &str) -> T {
    #[derive(Deftly)]
    #[derive_deftly(NetdocParseable)]
    struct Document<T: NetdocParseableFields> {
        /// Intro item, not present in test case doc strings
        #[allow(unused)]
        parse_testcase_from_netdoc_intro: (),

        #[deftly(netdoc(flatten))]
        fields: T,
    }

    eprintln!("\n&&&&&&& input test case\n{input_doc}");
    let doc = chain!(
        ["parse-testcase-from-netdoc-intro\n"],
        input_doc
            .lines()
            .map(|l| l.split_once('#').map(|(l, _)| l).unwrap_or(l).trim())
            .filter(|l| !l.is_empty())
            .flat_map(|l| [l, "\n"]),
    )
    .collect::<String>();

    eprintln!(
        "---- tidied \n{}----",
        doc.split_inclusive('\n')
            // show line numbers in case of parse errors, what a faff
            .enumerate()
            .map(|(lno, l)| format!("| {:5} {l}", lno + 1))
            .collect::<String>()
    );

    let pinput = ParseInput::new(&doc, "<input doc>");
    let case: Document<T> = parse_netdoc(&pinput).expect("parse failed");

    case.fields
}

/// Parse `text` as document type `D`, for use in testing
///
/// Parses with retain unknown values enabled, iff the corresponding cargo feature is enabled;
/// always parses with thorough parsing.
///
/// Memoises the parsing (so, leaking the parsed document),
/// so that we don't reparse these documents once for each test case that uses them.
///
/// # Panics
///
/// Panics if the parsing fails.
pub fn parse_test_document<D>(text: &'static str) -> &'static D
where
    D: NetdocParseable + Sync,
{
    /// Keys in the memo table
    type MemoKey = (&'static str, TypeId);

    /// Memo table
    static MEMO: Mutex<Option<HashMap<MemoKey, &'static (dyn Any + Sync)>>> = Mutex::new(None);

    // With this locking strategy, we can run only one actual parser at once.
    // That seems fine for testing.
    let mut memo = MEMO.lock().unwrap_or_else(|poison| poison.into_inner());
    let key = (text, TypeId::of::<D>());

    let map_entry = memo.get_or_insert_default().entry(key).or_insert_with(|| {
        let mut input = ParseInput::new(text, "<test document>");

        input.options_mut().if_thorough = IfThorough::Retained(());

        #[cfg(feature = "retain-unknown")]
        let input = input.retain_unknown_values();

        let doc = parse_netdoc::<D>(&input).expect(text);

        Box::leak(Box::new(doc))
    });

    (*map_entry as &dyn Any)
        .downcast_ref::<D>()
        .expect("wrong type is impossible")
}

/// Regex for the start of the item with keyword `kw` in a raw document
pub fn raw_item_start_regex(kw: &str) -> regex::Regex {
    regex::Regex::new(&format!(r#"(?m)^{kw}[ \n]"#)).expect(kw)
}

/// Finds the item with keyword `kw` in a raw document, using raw strings, not the parser
///
/// Returns the keyword line, and the rest of the doc.
///
/// If there are several items, finds the first.
pub fn raw_item_count<'d>(doc: &'d str, kw: &str) -> usize {
    raw_item_start_regex(kw).find_iter(doc).count()
}

/// Finds the item with keyword `kw` in a raw document, using raw strings, not the parser
///
/// Returns the keyword line, and the rest of the doc.
pub fn raw_find_item<'d>(doc: &'d str, kw: &str) -> (&'d str, &'d str) {
    let p = raw_item_start_regex(kw).find(doc).expect(kw).start();

    doc[p..].split_once('\n').expect(kw)
}

/// Finds the arguments to keyword `kw`, using raw strings, not the parser
pub fn raw_find_item_rhs<'d>(doc: &'d str, kw: &str) -> &'d str {
    let l = raw_find_item(doc, kw).0;
    let a = l.strip_prefix(kw).expect(l);

    let b = a.trim_start();
    assert!(a.is_empty() || a != b);
    b
}
/// Finds the object after keyword `kw`, using raw strings, not the parser
pub fn raw_find_object<'d>(doc: &'d str, kw: &str) -> &'d str {
    let l = raw_find_item(doc, kw).1;
    let r = l
        .split_once("\n-----END")
        .expect("END not found")
        .1
        .split_once("\n")
        .expect("no newline after END")
        .1;
    &l[0..(l.len() - r.len())]
}

/// Given a file of votes, find the vote for a specific authority
///
/// Returns the parsed form, and the raw vote text.
///
/// Useful to pick a particular vote out of [`crate::testdata2::V3_STATUS_VOTES`].
/// (The ordering there isn't stable, so `V3_STATUS_VOTES__1` is often not suitable.)
pub fn find_vote_by_authority_id<'t>(
    input: &'t ParseInput<'t>,
    authority_id: tor_llcrypto::pk::rsa::RsaIdentity,
) -> (NetworkStatusVoteUnverified, &'t str) {
    let (doc, start, end) =
        parse_netdoc_multiple_with_offsets::<NetworkStatusVoteUnverified>(input)
            .expect("parse")
            .into_iter()
            .find(|(doc, _, _)| {
                *doc.inspect_unverified()
                    .0
                    .authority
                    .authority
                    .dir_source
                    .identity
                    == authority_id
            })
            .expect("missing");
    (doc, &input.input()[start..end])
}
