//! `IfThorugh`

use void::{ResultVoidExt as _, Void};

use crate::encode as e;
use crate::parse2::{
    ErrorProblem as EP, ItemValueParseable, ParseOptions, UnparsedItem, multiplicity as p2m,
};

/// Information about values, which are only parsed if we are being thorough
///
/// Used as a wrapper/adopter type for fields in network documents.
///
/// During parsing, will be parsed as `IfThorough::Retained`
/// iff [`ParseOptions::if_thorough`] is also `Retained`.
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
/// Parsing behaviour is controlled by
/// [`ParseOptions.if_thorough`](crate::parse2::ParseOptions::if_thorough).
///
/// Put the `IfThorough` *outside*.  So `IfThorough<Option<Item>>`, not `Option<IfThorough<Item>>`.
/// The latter would ignore the item's syntax and content, but insist that it occurs
/// at most once.  That is not correct because the purpose of `IfThorough` is to simulate
/// code where the field is completely unknown.  (The wrong version won't compile.)
///
/// `IfThorough<Item>` does not work with `#[netdoc(default)]`.
/// Use `IfThorough<Option<Item>>` instead.
// Technically, this isn't true for an Item `IfThorough<Vec<_>>`, or an Object
// `Option<IfThorough<_>>`,  But regularity is good, and we'd have to make arrangements
// for dispatch and haven't done so.
//
// ### Note about the future
//
// If we ever need multiple thoroughness switches, each switch would need to be encoded in the
// *type* of the field.  We could add a marker type parameter to `IfThorough`.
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

//============================== parsing ==============================

//---------- IfThoroughItem helper ----------

/// Helper type for parsing an item within an `IfThorugh`
///
/// **For use by macros and [`IfThorough`]'s trait impls**.
///
/// We don't implement `ItemValueParseable for IfThorough` because that would allow
/// mis-wrapped multiplicities like `Vec<IfThorough<T>>`.
/// This helper type is used in the parsing multiplicity impls for
/// `IfThorough<Collection<T>>`.
pub struct IfThoroughItem<T>(IfThorough<T>);

impl<T: ItemValueParseable> ItemValueParseable for IfThoroughItem<T> {
    fn from_unparsed(item: UnparsedItem<'_>) -> Result<Self, EP> {
        item.parse_options()
            .if_thorough
            .try_map(|()| T::from_unparsed(item))
            .map(IfThoroughItem)
    }
}

//---------- item_set_methods, for implementing ItemSetMethods ----------

/// Helper for implementing one of the required methods of `ItemSetMethods`
///
/// Used only within `item_set_methods!`, to deal with the way that
/// `can_accumulate`, `accumulate`, and `finish`,
/// all need to do rather similar checks and transformations.
///
///  1. Checks to see if we're supposed to be parsing thoroughly.
///     If not, returns `$ignored_ret`.
///
///  2. Looks in `$acc`, which is supposed to be the implementation's `acc` argument
///     (or its value).  `$acc` is evaluated only if we are actually doing thorough parsing.
///
///     The `IfThorough` in `$acc` is unwrapped and the result is returned
///     as `acc_inner`, which is the inner multiplicity's accumulator type.
///
///     Match ergonomics arranges that the reference-ness of `$acc`
///     is reflected in `acc_inner`.
///
///  3. Returns `(acc_inner, selector)` where `selector` is the inner multiplicity's selector.
///
/// The expansion site then knows that parsing is supposed to be done, and
/// can then call the inner multiplicity's method.
///
/// `$opts` is the `&ParseOptions`.  `$M` is as for `item_set_methods!`.
macro_rules! if_thorough_then_prep { {
    $opts:expr, $acc:expr, $ignored_ret:expr, $M:ty $(,)?
} => { {
    match $opts.if_thorough {
        IfThorough::Ignored => return Ok($ignored_ret),
        IfThorough::Retained(()) => {},
    };
    let acc_inner = match $acc {
        None => None,
        Some(IfThorough::Retained(inner)) => Some(inner),
        // options somehow changed halfway through?  should be impossible.  Never mind.
        Some(IfThorough::Ignored) => return Ok($ignored_ret),
    };
    let selector_inner = p2m::MultiplicitySelector::<$M>::default();
    (acc_inner, selector_inner)
} } }

/// Defines the required methods of `ItemSetMethods`
///
/// `$M` is the inner multiplicity, that `IfThorough` is wrapping -
/// possibly a collection, or possibly directly a singleton item type `T`.
macro_rules! item_set_methods { {
    $M:ty
} => {

    fn can_accumulate(self, opts: &ParseOptions, acc: Option<&Self::Field>) -> Result<(), EP> {
        let (acc_inner, selector_inner) = if_thorough_then_prep!(opts, acc, (), $M);
        selector_inner.can_accumulate(opts, acc_inner)
    }

    fn accumulate(
        self,
        opts: &ParseOptions,
        acc: &mut Option<Self::Field>,
        one: Self::Each,
    ) -> Result<(), EP> {
        let (mut acc_inner, selector_inner) = if_thorough_then_prep!(opts, acc.take(), (), $M);
        let one = match one.0 {
            IfThorough::Retained(y) => y,
            // options somehow changed halfway through?  should be impossible.  Never mind.
            IfThorough::Ignored => return Ok(()),
        };
        let r = selector_inner.accumulate(opts, &mut acc_inner, one);
        *acc = acc_inner.map(IfThorough::Retained);
        r
    }

    fn finish(
        self,
        opts: &ParseOptions,
        acc: Option<Self::Field>,
        item_keyword: &'static str,
    ) -> Result<Self::Field, EP> {
        let (acc_inner, selector_inner) =
            if_thorough_then_prep!(opts, acc, IfThorough::Ignored, $M);
        let field_inner = selector_inner.finish(opts, acc_inner, item_keyword)?;
        Ok(IfThorough::Retained(field_inner))
    }
} }

//---------- parsing multiplicity impls ----------

impl<M> p2m::ItemSetMethods for p2m::MultiplicitySelector<IfThorough<M>>
where
    p2m::MultiplicitySelector<M>: p2m::ItemSetMethods,
{
    type Each = IfThoroughItem<<p2m::MultiplicitySelector<M> as p2m::ItemSetMethods>::Each>;
    type Field = IfThorough<<p2m::MultiplicitySelector<M> as p2m::ItemSetMethods>::Field>;

    item_set_methods! { M }

    fn debug_core(self) -> &'static str {
        "IfThorough<_>"
    }
}

impl<T> p2m::ItemSetMethods for &'_ p2m::MultiplicitySelector<IfThorough<T>>
where
    p2m::SingletonMultiplicitySelector<IfThoroughItem<T>>: p2m::ItemSetMethods,
{
    type Each = IfThoroughItem<T>;
    type Field = IfThorough<T>;

    item_set_methods! { T }

    fn debug_core(self) -> &'static str {
        "IfThorough<..>"
    }
}

impl<T> p2m::ObjectSetMethods for p2m::MultiplicitySelector<IfThorough<Option<T>>> {
    type Field = IfThorough<Option<T>>;
    type Each = T;

    fn resolve_option(
        self,
        opts: &ParseOptions,
        found: Result<Option<Self::Each>, EP>,
    ) -> Result<Self::Field, EP> {
        let selector_inner = p2m::MultiplicitySelector::<Option<T>>::default();
        opts.if_thorough
            .try_map(|()| selector_inner.resolve_option(opts, found))
    }

    fn debug_core(self) -> &'static str {
        "IfThorough<_>"
    }
}

impl<T> p2m::ObjectSetMethods for &'_ p2m::MultiplicitySelector<IfThorough<T>> {
    type Field = IfThorough<T>;
    type Each = T;

    fn resolve_option(
        self,
        opts: &ParseOptions,
        found: Result<Option<Self::Each>, EP>,
    ) -> Result<Self::Field, EP> {
        let selector_inner = p2m::MultiplicitySelector::<T>::default();
        opts.if_thorough
            .try_map(|()| selector_inner.resolve_option(opts, found))
    }

    fn debug_core(self) -> &'static str {
        "IfThorough<_>"
    }
}

//============================== encoding ==============================

impl<'f, C> e::MultiplicityMethods<'f> for e::MultiplicitySelector<IfThorough<C>>
where
    e::DeterminedMultiplicitySelector<C>: e::MultiplicityMethods<'f>,
{
    type Each = <e::DeterminedMultiplicitySelector<C> as e::MultiplicityMethods<'f>>::Each;
    type Field =
        IfThorough<<e::DeterminedMultiplicitySelector<C> as e::MultiplicityMethods<'f>>::Field>;
    fn iter_ordered(self, f: &'f Self::Field) -> impl Iterator<Item = &'f Self::Each> + 'f {
        let selector_inner = e::DeterminedMultiplicitySelector::<C>::default();
        f.as_ref()
            .into_option()
            .map(|inner| selector_inner.iter_ordered(inner))
            .into_iter()
            .flatten()
    }
}

impl<'f, T: 'f> e::MultiplicityMethods<'f> for &'_ e::MultiplicitySelector<IfThorough<T>> {
    type Each = T;
    type Field = IfThorough<T>;

    fn iter_ordered(self, f: &'f Self::Field) -> impl Iterator<Item = &'f Self::Each> + 'f {
        f.as_ref().into_option().into_iter()
    }
}

impl<T: 'static> e::OptionalityMethods for e::MultiplicitySelector<IfThorough<Option<T>>> {
    type Each = T;
    type Field = IfThorough<Option<T>>;
    fn as_option<'f>(self, f: &'f Self::Field) -> Option<&'f Self::Each> {
        let selector_inner = e::MultiplicitySelector::<Option<T>>::default();
        f.as_ref()
            .into_option()
            .and_then(|inner| selector_inner.as_option(inner))
    }
}

impl<T: 'static> e::OptionalityMethods for &'_ e::MultiplicitySelector<IfThorough<T>> {
    type Each = T;
    type Field = IfThorough<T>;

    fn as_option<'f>(self, f: &'f Self::Field) -> Option<&'f Self::Each> {
        f.as_ref().into_option()
    }
}
