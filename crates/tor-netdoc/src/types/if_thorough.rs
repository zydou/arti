//! `IfThorugh`

use void::{ResultVoidExt as _, Void};

/// Information about values, which are only parsed if we are being thorough
///
/// Used as a wrapper/adopter type for fields in network documents.
///
/// During parsing, will be parsed as `IfThorough::Retained`
/// iff [`ParseOptions::if_thorough`] is also `Retained`.
// XXXX implement parsing
///
/// Otherwise (which is the default), this item (or object) will be completely ignored.
///
/// ### Semantics and purpose
///
/// In non-thorough parsing, we do not check this item or object at all.
/// We don't then even check that it appears the right number of times.
/// In the case of objects we don't even check that the base64 is legal.
///
/// This simulates the behaviour of a parser which doesn't have this field at all.
/// Clients are configured in the default (relaxed) parsing mode.
/// The directory authorities are configured in thorough mode.
///
/// It allows us to phase out a field, as follows:
///
///  1. In the network document, wrap the field in `IfThorough`.
///
///     Now, clients will start to ignore the field.
///     In particular, clients with the field present as `IfThorough`
///     won't mind if the field is malformed, or appears the wrong number of times.
///
///     Directory authorities will continue to check the field.
///     So they will continue to reject documents (eg bridgedescs) where the field is bad.
///     This will continue to defend clients from seeing bad documents.
///
///  2. When every supported client has `IfThorough`, the field can be removed.
///
///     Directory authorities will start to allow through documents where this
///     field is bad (because unknown fields cannot be checked and are ignored).
///
///     Clients might be exposed to documents with bad data for the field, but
///     only unsupported clients, where the field isn't `IfThorough`,
///     will break.  Others will ignore it.
///
/// During encoding, `IfThorough::Ignored` is silently tolerated, emitting nothing.
/// (This is on a field-by-field basis: there is no global option.)
/// When `IfIgnored` is applied to a (previously-)mandatory element,
/// the re-encoded document will not be accepted by thorough parsers.
// XXXX implement encoding
///
/// ### Usage
///
/// Use `IfThorugh` as the wrapper for the field type for an Item or Object.
///
/// `IfThorough` can't be used for arguments because arguments generally can't
///  be omitted without disrupting parsing,  `IfThorough` would need to know
/// what (if anything) to emit instead of the (discarded) value.
/// Currently, applying `IfThorough` to an argument may compile, but for *encoding* only.
// We could implement this later but we'd probably have to have the argument type
// implement a trait saying what to encode.  It might be easier to deal with this "by hand".
///
/// Parsing behaviour is controlled by [`ParseOptions.if_thorough`].
///
/// Put the `IfThorough` *outside*.  So `IfThorough<Option<Item>>`, not `Option<IfThorough<Item>>`.
/// The latter would ignore the item's syntax and content, but insist that it occurs
/// at most once.  That is not correct because the purpose of `IfThorough` is to simulate
/// code where the field is completely unknown.  (The wrong version won't compile.)
//
// If we need multiple switches, each switch would need to be encoded in the *type*
// of the field.  One way to do this would be to add a marker type parameter to IfThorough.
//
#[derive(Debug, Clone, Copy, Eq, PartialEq, Ord, PartialOrd, Hash, Default)]
#[allow(clippy::exhaustive_enums)] // this isn't going to change
pub enum IfThorough<T> {
    /// The parsing discarded these item(s), if there were any
    #[default]
    Ignored,

    /// We did parse thoroughly, including whether this appeared and what its value was
    Retained(T),
}

impl<T> IfThorough<T> {
    /// Create an `IfThorough` which specifies that the values weren't parsed
    pub fn new_ignored() -> Self {
        IfThorough::Ignored
    }

    /// Create an `IfThorough` which specifies a value
    pub fn new_retained(t: T) -> Self {
        IfThorough::Retained(t)
    }

    /// Create an `IfThorough` from an optional value
    ///
    /// `None` is taken to mean "presence (if any) ignored"
    /// (which is not the same as "not present").
    pub fn from_option(retained: Option<T>) -> Self {
        match retained {
            None => IfThorough::Ignored,
            Some(t) => IfThorough::Retained(t),
        }
    }

    /// Map the `Retained`, if there is one
    pub fn map<U>(self, f: impl FnOnce(T) -> U) -> IfThorough<U> {
        self.try_map(move |t| Ok::<_, Void>(f(t))).void_unwrap()
    }

    /// Map the `Retained`, fallibly
    pub fn try_map<U, E>(self, f: impl FnOnce(T) -> Result<U, E>) -> Result<IfThorough<U>, E> {
        Ok(match self {
            IfThorough::Ignored => IfThorough::Ignored,
            IfThorough::Retained(t) => IfThorough::Retained(f(t)?),
        })
    }

    /// Obtain an `IfThorough` containing (maybe) a reference
    pub fn as_ref(&self) -> IfThorough<&T> {
        match self {
            IfThorough::Ignored => IfThorough::Ignored,
            IfThorough::Retained(t) => IfThorough::Retained(t),
        }
    }

    /// Return the retained data, giving `None` if presence and content wasn't recorded
    ///
    /// `None` means "presence (if any) ignored"
    /// (which is not the same as "not present").
    pub fn into_option(self) -> Option<T> {
        match self {
            IfThorough::Ignored => None,
            IfThorough::Retained(t) => Some(t),
        }
    }
}
