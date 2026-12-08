//! Shared imports for this crate

pub(crate) use std::cell::Cell;
pub(crate) use std::cmp::{self, Ordering};
pub(crate) use std::collections::{BTreeMap, HashMap, HashSet};
pub(crate) use std::fmt::{self, Debug, Display};
pub(crate) use std::hash::Hash;
pub(crate) use std::marker::PhantomData;
pub(crate) use std::net::{Ipv4Addr, SocketAddr};
pub(crate) use std::ops::{RangeBounds, RangeInclusive};
pub(crate) use std::sync::Arc;
pub(crate) use std::time::{Duration, SystemTime};

pub(crate) use derive_deftly::{Deftly, define_derive_deftly};
pub(crate) use educe::Educe;
pub(crate) use extend::ext;
pub(crate) use ipnet::{IpNet, Ipv4Net};
pub(crate) use itertools::{Itertools, chain};
pub(crate) use paste::paste;
pub(crate) use rangemap::RangeInclusiveMap;
pub(crate) use static_assertions::const_assert;
pub(crate) use tracing::{debug, info, warn};
pub(crate) use typed_index_collections::{TiSlice, TiVec, ti_vec};

pub(crate) use tor_basic_utils::intern::{GloballyInternable as _, Intern};
pub(crate) use tor_basic_utils::iter::{IteratorExt as _, IteratorExtFlattenUnzip as _};
pub(crate) use tor_error::{Bug, internal, into_internal};
pub(crate) use tor_netdoc::{
    doc::microdesc::{Microdesc, MicrodescConstructor},
    doc::netstatus::ConsensusMethod,
    doc::routerdesc::RouterDesc,
    encode::encode_netdoc_unsigned,
    rangemap_mutate_range,
    types::family::HappyFamilyIds,
    types::policy::PortPolicy,
    types::{Base64Fingerprint, Ed25519Public, FixedB64, Iso8601TimeSp, Nickname},
};

pub(crate) use crate::threshold::*;
pub(crate) use crate::utils::*;

#[cfg(test)]
pub(crate) use tor_netdoc::{
    derive_deftly_template_NetdocParseable,
    parse2::{ParseInput, parse_netdoc_multiple},
};
#[cfg(test)]
pub(crate) use tracing_test::traced_test;
