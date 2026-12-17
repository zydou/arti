//! Directory Mirror Operation.
//!
//! # Specifications
//!
//! * [Directory cache operation](https://spec.torproject.org/dir-spec/directory-cache-operation.html).
//!
//! # Rationale
//!
//! This module implements the "core operation" of a directory mirror.
//! "Core operation" primarily refers to the logic involved in downloading
//! network documents from an upstream authority and inserting them into the
//! database.  This module notably **DOES NOT** provide any public (in the HTTP
//! sense) endpoints for querying documents.  This is purposely behind a different
//! module, so that the directory authority implementation can also make use of it.
//! You can think of this module as the one implementing the things unique
//! to directory mirrors.

use std::{
    collections::{HashMap, HashSet, VecDeque},
    fmt::Debug,
    hash::Hash,
    marker::PhantomData,
    mem,
    net::SocketAddr,
    time::{Duration, Instant, SystemTime},
};

use educe::Educe;
use r2d2::Pool;
use r2d2_sqlite::SqliteConnectionManager;
use rand::Rng;
use regex::Regex;
use rusqlite::Transaction;
use thiserror::Error;
use tokio::net::TcpStream;
use tokio_util::compat::TokioAsyncReadCompatExt;
use tor_checkable::TimeBound;
use tor_dirclient::{
    Error as DirClientError, RequestError, RequestFailedError,
    request::{
        AuthCertRequest, ConsensusRequest, MicrodescRequest, Requestable, RouterDescRequest,
    },
};
use tor_dircommon::{authority::AuthorityContacts, config::DirTolerance};
use tor_error::{Bug, internal, void::Void};
use tor_netdoc::{
    doc::{
        authcert::{AuthCert, AuthCertKeyIds, AuthCertUnverified},
        microdesc::Microdesc,
        netstatus::{ConsensusFlavor, ConsensusVerifiabilityError},
        routerdesc::{RouterDescUnverified, RouterDescUnverifiedParsedBody},
    },
    parse2::{
        self, NetdocParseable, NetdocParseableUnverified, ParseError, ParseInput, VerifyFailed,
    },
};
use tor_rtcompat::PreferredRuntime;
use tracing::{debug, info, instrument, warn};
use web_time_compat::{InstantExt, SystemTimeExt};

use crate::{
    database::{
        self as db, AuthCertMeta, ConsensusMeta, ContentEncoding, DatabaseError, DescriptorMeta,
        Sha1, Sha256, Timestamp,
    },
    retry::{NotReadyYet, RetrySet, ValuesAreEmpty},
    types::{
        FlavoredConsensusBody, FlavoredConsensusUnverified, FlavoredDescriptor,
        FlavoredDescriptorMd, FlavoredDescriptorPlain,
    },
};

/// The duration to try verifying an unverified consensus.
///
/// This exists primarily to properly handle the
/// [`ConsensusVerifiabilityError::InsufficientTrustedSigners`] error.  Besides,
/// it also serves as an upper-limit for the time we can spend in the phase for
/// fetching authority certificates, which could otherwise run for a very long
/// time, as long as every request makes progress and finishes before a
/// connection timeout is reached.
///
/// Obviously, we cannot use the values inside the consensus, as they are
/// untrusted.
const UNVERIFIED_TTL: Duration = Duration::from_mins(10);

/// Query a maximum.
const DESCRIPTOR_LIMIT: Option<u64> = Some(92);

/// The endpoint(s) of a download authority identifying it.
type DownloadAuthority = [SocketAddr];

/// Successful return from [`StaticEngine::execute()`].
///
/// It indicates how the caller should proceed.
enum ExecSuccess {
    /// We made progress and should continue immediately with the same instance
    /// of [`ConsensusBoundData`].
    Continue,

    /// We must discard the [`ConsensusBoundData`] before the next run and must
    /// optionally wait until `restart_time` in the case that it is [`Some`].
    Finished {
        /// The point in time at which we should start again.
        restart_time: Timestamp,
    },
}

/// Errors from a main execution iterator.
///
// Might or might not be fatal, as determined by [`ExecError::disposition()`].
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ExecError {
    /// TCP connection failure.
    #[error("TCP connection failure: {0}")]
    TcpConnect(std::io::Error),

    /// [`tor_dirclient`] failed at performing the request.
    #[error("dirclient error: {0}")]
    Request(Box<tor_dirclient::RequestFailedError>),

    /// More than one document received.  May happen if we request one
    /// consensus but end up obtaining two.
    ///
    /// The surrounding error context provides more information about the
    /// requested document.
    #[error("received multiple (n={have}) netdocs but expecting only one")]
    MultipleNetdocsReceived {
        /// Number of netdocs we got instead.
        have: usize,
    },

    /// An unparseable netdoc was received.
    // TODO DIRMIRROR: Include at least a part of the netdoc in this error msg.
    #[error("unparseable netdoc received: {err}")]
    UnparseableNetdocReceived {
        /// The netdoc as it was received.
        raw: String,
        /// The reason on why we were unable to parse it.
        err: ParseError,
    },

    /// A netdoc is cryptographically invalid.
    // TODO DIRMIRROR: Include at least a part of the netdoc in this error msg.
    #[error("cryptographically invalid netdoc found: {err}")]
    InvalidNetdocReceived {
        /// The original unverified netdoc for debug information.
        unverified: String,
        /// The reason why the verification failed.
        err: VerifyFailed,
    },

    /// A request led to no progress being made.
    ///
    /// This is the case if the response only consists of netdocs we did not
    /// request or no netdocs at all, leading to no progress.
    ///
    /// The correct error handling strategy for this case is to pick a different
    /// endpoint, as the current one is either not useful for us anymore or
    /// is maliciously tricking us into something that should not happen.
    #[error("request resulted in no progress")]
    NoRequestedDocumentsReturned,

    /// Error accessing the database, almost always fatal.
    #[error("database error: {0}")]
    Database(#[from] DatabaseError),

    /// An internal error that should not have happened.
    #[error("internal error: {0}")]
    Bug(#[from] tor_error::Bug),
}

/// Fatal error token type returned by [`ExecError::disposition()`].
#[derive(Debug)]
struct ErrorIsFatal;

impl ExecError {
    /// Determines whether the [`ExecError`] is fatal or not.
    fn disposition(&self) -> Result<(), ErrorIsFatal> {
        match &self {
            Self::TcpConnect(..)
            | Self::Request(..)
            | Self::MultipleNetdocsReceived { .. }
            | Self::UnparseableNetdocReceived { .. }
            | Self::InvalidNetdocReceived { .. }
            | Self::NoRequestedDocumentsReturned => Ok(()),
            Self::Database(..) | Self::Bug(..) => Err(ErrorIsFatal),
        }
    }
}

/// Public facing type indicating that the directory mirror cannot continue.
#[derive(Debug)]
pub(crate) struct FatalError {
    /// The underlying error.
    pub error: ExecError,

    /// ZST serving as a promise that the error is actually fatal.
    ///
    /// Obtained via. [`ExecError::disposition()`].
    is_fatal: ErrorIsFatal,

    /// Additional logging information regarding the error.
    report: ExecReportInfo,
}

impl FatalError {
    /// Returns a [`FatalError`] from an [`ExecError`] if the error is actually
    /// fatal.  Otherwise it returns the arguments passed to it.
    fn new(
        error: ExecError,
        report: ExecReportInfo,
    ) -> Result<FatalError, (ExecError, ExecReportInfo)> {
        match error.disposition().err() {
            Some(is_fatal) => Ok(FatalError {
                error,
                is_fatal,
                report,
            }),
            None => Err((error, report)),
        }
    }
}

impl From<Bug> for FatalError {
    fn from(value: Bug) -> Self {
        let error = ExecError::from(value);
        let is_fatal = error.disposition().expect_err("bug should be fatal");
        Self {
            error,
            is_fatal,
            report: Default::default(),
        }
    }
}

/// Supplementary information returned by [`StaticEngine::execute()`].
///
/// Purpose of this is to periodically inform the caller about the current
/// status.  Right now, we are only using it for error reporting, but in the
/// longer run, we could expose an abstracted version of this to retrieve a
/// stream of bootstrapping events.
///
/// It can safely be discarded.
#[derive(Debug, Default)]
struct ExecReportInfo {
    /// The state we have operated in.
    state: Option<State>,
    // TODO: Add the request we performed.
    // TODO: Add additional errors with RetryError.
}

/// The various states for the [`StaticEngine`].
// TODO 2881: Document the state transitions once the refactoring is done.
#[derive(Debug, Clone, Copy, PartialEq, Eq, strum::Display)]
enum State {
    /// Loads the most recent valid (and verified) consensus from the database
    /// into memory.
    LoadConsensus,

    /// Downloads the most recent consensus from a directory authority.
    // TODO DIRMIRROR: What to do in the case of getting an invalid consensus
    // such as junk data?  The normal retry logic sounds reasonable here.
    FetchConsensus,

    /// Downloads, validates, and stores the missing authority certificates from
    /// the downloaded unvalidated consensus into the database.
    AuthCerts,

    /// Validates and stores the downloaded unvalidated consensus into the
    /// database.
    StoreConsensus,

    /// Downloads missing network documents (descriptors) from a directory
    /// authority.
    Descriptors,

    /// Final end state signalizing that the FSM is finished.
    ///
    /// What this means is that no further processing is done, such as because
    /// we have downloaded all descriptors.
    ///
    /// The caller should drop [`ConsensusBoundData`] and wait a given time, as
    /// implied by [`ExecSuccess`].
    End,
}

/// The execution engine for the finite state machine.
///
/// The states themselves are explained in [`State`].
///
/// This data structure itself is static and contains no state, but merely
/// configuration primitives that stay constant throughout the runtime of the
/// program, such as the [`AuthorityContacts`], and the
/// [`DirTolerance`].  It can be kept throughout the entire runtime and only
/// consists for convenience in order to not give each state machine related
/// (then static) method a super long signature containing these fields.
///
/// Besides these dynamic fields, there is also a generic parameter specifying
/// the consensus flavor that is being used.
///
/// The state itself is computed fully deterministically from the data found
/// within the database and [`ConsensusBoundData`].
///
/// This is the reason on why this structure is not called `StateMachine`,
/// because this implies that the type in itself carries state, which is not
/// true, because the state is stored entirely external, with this engine
/// only processing and modifying it.
///
/// See [`StaticEngine::determine_state()`] for more details.
#[derive(Debug)]
struct StaticEngine<T> {
    /// The authorities we are acknowledging.
    authorities: AuthorityContacts,

    /// The document tolerance we are accepting.
    tolerance: DirTolerance,

    /// The preferred runtime for compatibility with other arti crates.
    ///
    /// Generally obtained through [`PreferredRuntime::current()`].
    rt: PreferredRuntime,

    /// The content encodings we apply to documents.
    encodings: HashSet<ContentEncoding>,

    /// Utilizes the generic type parameter.
    _phantom: PhantomData<T>,
}

/// Additional state machine data concerning a single consensus.
///
/// This data type exists to store data that cannot be stored in the database,
/// including the consensus that is currently verified, the consensus that is
/// currently served, the timestamp until we will serve it, etc.
///
/// # Field Requirements
///
/// In order for a field to be contained here, at least one of the following
/// criteria should be met:
/// * The item needs to persist between multiple invocation and cannot be
///   obtained from the database.
/// * The item itself serves as an identifier to the database and querying it
///   it again can not be done in a pure fashion, e.g. a [`ConsensusMeta`]
///   identifier.
/// * The item exists purely for optimization purposes and can be thrown away
///   at any time without data loss, such as content-addressable caches.
///   These caches must be pure in the sense that a cache miss must always
///   return the same result as a cache hit and vice versa.
#[derive(Debug, Clone)]
struct ConsensusBoundData<T: FlavoredConsensusUnverified> {
    /// The consensus we are currently serving.
    consensus: ActiveConsensus<T>,

    /// Descriptors we refuse to further download.
    ///
    /// Right now, this state gets cleaned, everytime we restart or obtain
    /// a new consensus.  This is probably okay, as we most likely do not
    /// want to store it on disk.
    futile: Box<FutileDescriptors>,

    /// The point in time when this struct was created.
    ///
    /// We are using this to have an anchor for calculating the time to live
    /// in the case we have never been able to bootstrap a consensus in the
    /// first place.
    ///
    /// Right now, this is a [`Timestamp`] instead of an Instant because it
    /// is used for a purpose similar to [`ConsensusMeta::serve_until`] which is
    /// also of the same type.
    creation_time: Timestamp,
}

impl<T: FlavoredConsensusUnverified> ConsensusBoundData<T> {
    /// Creates a new ConsensusBoundData from a timestamp.
    fn new(now: Timestamp) -> ConsensusBoundData<T> {
        ConsensusBoundData {
            consensus: ActiveConsensus::None,
            futile: Default::default(),
            creation_time: now,
        }
    }

    /// Returns the time until the current consensus shall be served.
    ///
    /// Intercepts from either [`ConsensusMeta::serve_until`] or
    /// [`ConsensusBoundData::creation_time`] + [`UNVERIFIED_TTL`].
    // TODO DIRMIRROR: The name is a bit misleading, consider naming it
    // something like restart_time or perhaps serve_until?
    fn ttl(&self) -> Timestamp {
        match &self.consensus {
            ActiveConsensus::None | ActiveConsensus::Unverified { .. } => {
                self.creation_time + UNVERIFIED_TTL
            }
            ActiveConsensus::Verified { consensus } => consensus.serve_until,
        }
    }
}

/// The consensus that is currently actively served.
///
/// This is stored as an enum because the FSM can track a consensus in multiple
/// stages which are mutually exclusive to each other.
#[derive(Debug, Clone)]
enum ActiveConsensus<T: FlavoredConsensusUnverified> {
    /// No state is loaded in memory at the moment.
    None,

    /// We have downloaded a consensus but it is not yet verified.
    Unverified {
        /// The unverified parsed consensus we have.
        consensus: T,

        /// The unparsed raw consensus we have.
        raw: String,
    },

    /// We have downloaded and verified a consensus.
    Verified {
        /// The verified consensus we have.
        ///
        /// Contained in this structure because it is the only way we can
        /// uniquely identify a consensus, which is crucial for operation, as
        /// things like the `ttl` are derived from it.
        ///
        /// While methods like [`ConsensusMeta::query`] would probably also
        /// work correctly, relying on them feels rather wrong, as they were
        /// not made to be pure.
        consensus: ConsensusMeta<T>,
    },
}

impl<T: FlavoredConsensusUnverified> StaticEngine<T> {
    /// Determines the [`State`] only from the database and [`ConsensusBoundData`].
    ///
    /// This method is fully idempotent, meaning it only depends upon the data
    /// found within the database and the [`ConsensusBoundData`]; there is no
    /// internal `state` variable or something contained within [`StaticEngine`].
    fn determine_state(
        &self,
        tx: &Transaction<'_>,
        data: &ConsensusBoundData<T>,
        now: Timestamp,
    ) -> Result<State, DatabaseError> {
        // Determine the state primarily upon ConsensusBoundData combined with
        // a few database queries, as well as the current time of course.
        let state = match &data.consensus {
            // ActiveConsensus::None means that we currently have no
            // consensus in memory.  This may be the case because we just
            // started up or because we just downloaded, validated, and inserted
            // a consensus into the database and reset ConsensusBoundData to
            // None afterwards.
            ActiveConsensus::None => {
                // Check whether there is a valid consensus in the database at all.
                match self.recent_consensus(tx, now)? {
                    // Some consensus means we can load it.
                    Some(_) => State::LoadConsensus,

                    // None means we must download it.
                    None => State::FetchConsensus,
                }
            }

            // ActiveConsensus::Unverified means that we recently downloaded
            // a consensus through State::FetchConsensus.  It is not fully
            // validated yet and we may not even be able due to missing
            // authority certificates.
            ActiveConsensus::Unverified { consensus, .. } => {
                let certs_already = self.certs_already(tx, now)?;
                match consensus.can_verify(self.authorities.v3idents(), &certs_already) {
                    // We can verify and insert the consensus.
                    Ok(()) => State::StoreConsensus,

                    // We will never be able to verify the consensus, better
                    // times may come ...
                    Err(ConsensusVerifiabilityError::InsufficientTrustedSigners) => State::End,

                    // We need to fetch more authority certificates from the
                    // network.
                    Err(ConsensusVerifiabilityError::MissingAuthCerts { .. }) => State::AuthCerts,
                }
            }

            // ActiveConsensus::Verified means that we have successfully
            // loaded a recent valid consensus from the database using
            // State::LoadConsensus.  Depending on this, we download the missing
            // network documents (descriptors) from a directory authority, if
            // any.
            ActiveConsensus::Verified { consensus } => {
                // See if there are any missing descriptors that are not Refused
                // yet.  It is important to not exclude the NotFound descriptors
                // here because they may be available at a different authority.
                //
                // TODO DIRMIRROR: What to do in the case there is no authority
                // left in our list of endpoints?  Right now, this module of the
                // code is not aware of the endpoints to try and it is the
                // responsibility of the caller to check this.  Perhaps we
                // should provide a possibility to force hibernate, as in passing
                // an Option<DownloadAuthority> or an empty list.  An alternative
                // worth exploring might also be to perform the RetryDelay
                // wait logic, as in to not let the caller perform any timeouts
                // themselves.  Either way, we want to wait to hibernate and
                // wait for the next consensus in the case that no authority
                // is left.
                //
                // TODO DIRMIRROR: This appears to be prone to copy and paste
                // errors, we should do something about it, as in macros and/or
                // traits.
                let (missing_routers, missing_micros) = (
                    consensus.missing_routers(tx, data.futile.routers.refused(), Some(1))?,
                    consensus.missing_micros(tx, data.futile.micros.refused(), Some(1))?,
                );

                if missing_routers.is_empty() && missing_micros.is_empty() {
                    // All queues are empty, meaning we are done.
                    State::End
                } else {
                    // The ttl has not been surpassed and we have stuff
                    // to download, so we need to obtain the descriptors.
                    State::Descriptors
                }
            }
        };
        Ok(state)
    }

    /// Executes a single state iteration in the finite state machine.
    // TODO 2881: Explain how this is called externally.
    // TODO: Use tracing instrumentation here.
    // TODO DIRMIRROR: Document the state transition check which we have to do
    // because of database invariances no longer holding true.
    async fn execute<R: Rng>(
        &self,
        pool: &Pool<SqliteConnectionManager>,
        data: &mut ConsensusBoundData<T>,
        endpoint: &DownloadAuthority,
        now: Timestamp,
        rng: &mut R,
    ) -> (Result<ExecSuccess, ExecError>, ExecReportInfo) {
        let mut report = ExecReportInfo { state: None };
        // If the TTL has been surpassed, we signal a finish immediately and
        // instruct the caller to start again asap while re-initializing the
        // ConsensusBoundData.
        if now >= data.ttl() {
            return (
                Ok(ExecSuccess::Finished {
                    restart_time: data.ttl(),
                }),
                report,
            );
        }

        // TODO DIRMIRROR: Right now, we pass around the pool object which is
        // not very nice.  Instead, we should match based on the following
        // criteria: Needs write transaction, needs read transaction, needs
        // pool, needs no database access.

        // TODO: Should we return DatabaseError or something like
        // StateDeterminationError?  Either way, both cases should be seriously
        // fatal.
        let state = report.state.insert(
            match db::read_tx(pool, |tx| self.determine_state(tx, data, now)).flatten() {
                Ok(state) => state,
                Err(e) => return (Err(e.into()), report),
            },
        );
        debug!("state is {state}");

        let res = match state {
            State::LoadConsensus => self.load_consensus(pool, data, now),
            State::FetchConsensus => self.fetch_consensus(data, endpoint).await,
            State::AuthCerts => self.auth_certs(pool, data, endpoint, now).await,
            State::StoreConsensus => self.store_consensus(pool, data, now, rng),
            State::Descriptors => self.descriptors(pool, data, endpoint, now).await,
            State::End => {
                return (
                    Ok(ExecSuccess::Finished {
                        restart_time: data.ttl(),
                    }),
                    report,
                );
            }
        };

        (res.map(|()| ExecSuccess::Continue), report)
    }

    /// Executes [`State::LoadConsensus`].
    ///
    /// This method does the following:
    /// * Load the most recent valid consensus from the database.
    /// * Compute the missing descriptors for it.
    fn load_consensus(
        &self,
        pool: &Pool<SqliteConnectionManager>,
        data: &mut ConsensusBoundData<T>,
        now: Timestamp,
    ) -> Result<(), ExecError> {
        // Load the most recent valid consensus from the database.
        //
        // If there is no consensus, we should have not entered the state, which
        // means that the database must have been externally verified.
        // In this case, it is probably better to return a bug, as external
        // applications arbitrarily modifying the database while we are running
        // leaves too much room for wrong/weird behavior.
        let consensus = db::read_tx(pool, |tx| self.recent_consensus(tx, now))??
            .ok_or_else(|| internal!("database externally modified?"))?;

        data.consensus = ActiveConsensus::Verified { consensus };
        Ok(())
    }

    /// Fetches a consensus from an upstream authority.
    // TODO DIRMIRROR: Add logging.
    #[allow(clippy::string_slice)] // TODO
    async fn fetch_consensus(
        &self,
        data: &mut ConsensusBoundData<T>,
        endpoint: &DownloadAuthority,
    ) -> Result<(), ExecError> {
        // Obtain the consensus.
        let (raw, consensus) = self
            .send_request(endpoint, ConsensusRequest::new(T::flavor()))
            .await?;
        let mut consensus = consensus.into_iter().collect::<VecDeque<_>>();

        // Check for the correct number of results.
        if consensus.len() != 1 {
            Err(ExecError::MultipleNetdocsReceived {
                have: consensus.len(),
            })?;
        }
        let (consensus, start, end) = match consensus.pop_front().expect("pop failed?") {
            (Ok(consensus), start, end) => (consensus, start, end),
            // We do not mark unparseable consensuses as futile because they
            // cannot be referenced in a semi-unique fashion but rather depend
            // on the time only.
            //
            // TODO DIRMIRROR: Return a more descriptive error; ideally in
            // all places where only one document was returned and that document
            // failed to parse.
            (Err(err), _, _) => Err(ExecError::UnparseableNetdocReceived {
                raw: raw.clone(),
                err,
            })?,
        };
        let raw = raw[start..end].to_string();

        // TODO DIRMIRROR: Ideally, we should check here whether or not we
        // already have that consensus in the database and return a no progress
        // error if that is the case, so we handle consensus computation
        // failures properly.  This probably requires more thought though.

        // And store it.
        data.consensus = ActiveConsensus::Unverified { consensus, raw };

        Ok(())
    }

    /// Fetches, validates, and stores authority certificates.
    #[allow(clippy::string_slice)] // TODO
    async fn auth_certs(
        &self,
        pool: &Pool<SqliteConnectionManager>,
        data: &mut ConsensusBoundData<T>,
        endpoint: &DownloadAuthority,
        now: Timestamp,
    ) -> Result<(), ExecError> {
        let certs_already = db::read_tx(pool, |tx| self.certs_already(tx, now))??;

        // Obtain the missing authority certificate identifiers.
        let missing = match &data.consensus {
            ActiveConsensus::Unverified { consensus, .. } => {
                match consensus.can_verify(self.authorities.v3idents(), &certs_already) {
                    Err(ConsensusVerifiabilityError::MissingAuthCerts { missing, .. }) => missing,
                    _ => Err(ExecError::Bug(internal!("we have all auth certs")))?,
                }
            }
            _ => Err(ExecError::Bug(internal!("data is not unverified")))?,
        };

        // Compose the request.
        let mut requ = AuthCertRequest::new();
        for kp in missing.iter().copied() {
            requ.push(kp);
        }

        // Fire it off.
        let (resp, certs) = self
            .send_request::<_, AuthCertUnverified>(endpoint, requ)
            .await?;

        // Verify each certificate.  Invalid certificates and other problems get
        // logged and filtered out, with the result being then inserted into
        // the database.
        let certs = certs
            .into_iter()
            .filter_map(|(unverified, start, end)| {
                let unverified = match unverified {
                    Ok(v) => v,
                    Err(e) => {
                        // We do not mark unparseable authority certificates as
                        // futile because they do not have an authoritative
                        // digest we could ad-hoc compare them against.
                        debug!("ignoring invalid authority certificate: {e}");
                        return None;
                    }
                };
                let kp = unverified.inspect_unverified().0.key_ids();

                // Skip certificates we did not asked for.
                //
                // Not much of an issue because certificate verification will
                // usually fail anyways, except for this weird edge-case where we
                // actually have that id fingerprint in the v3idents.
                if !missing.contains(&kp) {
                    debug!("authority returned certificate we did not asked for: {kp:?}");
                    return None;
                }

                let verified = match unverified.verify(self.authorities.v3idents()) {
                    Ok(c) => c,
                    Err(e) => {
                        debug!("received invalid auth cert ({kp:?}): {e}");
                        return None;
                    }
                };

                let timely = match self
                    .tolerance
                    .extend_tolerance(verified)
                    .if_valid_at(&now.into())
                {
                    Ok(c) => c,
                    Err(e) => {
                        debug!("received non-timely auth cert ({kp:?}): {e}");
                        return None;
                    }
                };

                Some((timely, &resp[start..end]))
            })
            .collect::<Vec<_>>();

        // When we have reached this, it means that this call made no progress,
        // i.e. the authority only returned certificates we were not interested
        // in.
        if certs.is_empty() {
            Err(ExecError::NoRequestedDocumentsReturned)?;
        }

        // Finally, insert them all into the database.
        db::rw_tx(pool, |tx| {
            for (cert, data) in certs {
                AuthCertMeta::insert(tx, self.encodings.iter().copied(), &cert, data)?;
            }
            Ok::<_, DatabaseError>(())
        })??;

        Ok(())
    }

    /// Verifies a consensus and inserts it into the database.
    fn store_consensus<R: Rng>(
        &self,
        pool: &Pool<SqliteConnectionManager>,
        data: &mut ConsensusBoundData<T>,
        now: Timestamp,
        rng: &mut R,
    ) -> Result<(), ExecError> {
        // It is fine to replace data with ActiveConsensus::None because in
        // both cases, the following state of this will always be LoadConsensus
        // or FetchConsensus, both of them no longer requiring the previous data.
        //
        // Yes, we want to explicitly discard this in the case of a recoverable
        // error in order to retry again by fetching a new consensus from a
        // different authority.
        let (unverified, raw) = match mem::replace(&mut data.consensus, ActiveConsensus::None) {
            ActiveConsensus::Unverified { consensus, raw, .. } => (consensus, raw),
            _ => Err(ExecError::Bug(internal!("data is not unverified")))?,
        };

        // TODO DIRMIRROR: Somewhere in here, we should generate the consensus
        // diffs.  However, this is a CPU intensive task and needs further
        // coordination with the orport developers.  See arti#2706

        db::rw_tx(pool, |tx| {
            let certs_already = self.certs_already(tx, now)?;
            let (verified, sigs) = self
                .verify_consensus(unverified, &certs_already, now)
                .map_err(|err| ExecError::InvalidNetdocReceived {
                    unverified: raw.clone(),
                    err,
                })?;
            ConsensusMeta::<T>::insert(
                tx,
                self.encodings.iter().copied(),
                (&verified, &sigs),
                verified.choose_ttl(rng),
                &raw,
            )?;
            Ok::<_, ExecError>(())
        })?
    }

    /// Downloads, verifies, and inserts the descriptors associated with the
    /// currently served consensus.
    async fn descriptors(
        &self,
        pool: &Pool<SqliteConnectionManager>,
        data: &mut ConsensusBoundData<T>,
        endpoint: &DownloadAuthority,
        now: Timestamp,
    ) -> Result<(), ExecError> {
        match T::flavor() {
            ConsensusFlavor::Plain => {
                // TODO DIRMIRROR: Add extras.
                self.descriptors_rd(pool, data, endpoint, now).await
            }
            ConsensusFlavor::Microdesc => self.descriptors_md(pool, data, endpoint, now).await,
        }
    }

    /// Router descriptor part of [`StaticEngine::descriptors()`].
    async fn descriptors_rd(
        &self,
        pool: &Pool<SqliteConnectionManager>,
        data: &mut ConsensusBoundData<T>,
        endpoint: &DownloadAuthority,
        now: Timestamp,
    ) -> Result<(), ExecError> {
        debug_assert_eq!(T::flavor(), ConsensusFlavor::Plain);
        self.descriptors_agnostic::<RdDownloader>(pool, data, endpoint, now)
            .await
    }

    /// Micro descriptor part of [`StaticEngine::descriptors()`].
    async fn descriptors_md(
        &self,
        pool: &Pool<SqliteConnectionManager>,
        data: &mut ConsensusBoundData<T>,
        endpoint: &DownloadAuthority,
        now: Timestamp,
    ) -> Result<(), ExecError> {
        debug_assert_eq!(T::flavor(), ConsensusFlavor::Microdesc);
        self.descriptors_agnostic::<MdDownloader>(pool, data, endpoint, now)
            .await
    }

    /// Descriptor flavor agnostic engine driving the download, verification,
    /// and insertion of descriptors using [`DescriptorDownloader`].
    async fn descriptors_agnostic<D: DescriptorDownloader<T>>(
        &self,
        pool: &Pool<SqliteConnectionManager>,
        data: &mut ConsensusBoundData<T>,
        endpoint: &DownloadAuthority,
        now: Timestamp,
    ) -> Result<(), ExecError> {
        let meta = match &mut data.consensus {
            ActiveConsensus::Verified { consensus } => consensus,
            _ => Err(ExecError::Bug(internal!("data not verified")))?,
        };
        let futile = &mut data.futile;

        // Obtain the missing descriptors.
        let descriptors = db::read_tx(pool, |tx| D::query(tx, meta, futile, endpoint))??;
        if descriptors.is_empty() {
            // This is equivalent to sending off an empty request and failing
            // afterwards because no progress was made, but it saves us
            // bandwidth by not doing a redundant HTTP request.  We may enter
            // this branch if there are no descriptors left that are not marked
            // as not found or refused, in which case we must try the next
            // authority as it may have the not found descriptors.
            debug!("not downloading any descriptors");
            Err(ExecError::NoRequestedDocumentsReturned)?;
        }

        debug!("downloading the following descriptors: {descriptors:?}");
        let requ = D::make_request(&descriptors);
        let (raw, docs) = self.send_request::<_, D::Response>(endpoint, requ).await?;

        // Verify each descriptor.
        // Process all downloads isolated, so that we do not return early
        // on accident.  While we still have one minor exception below with
        // regard to DatabaseError, that one is well documented.
        let downloads = DescriptorDownloads::from_missing(descriptors.into_iter());
        let downloads = D::process_downloads(self, downloads, docs, raw, now);

        // Determine if we made progress by checking whether we have any
        // descriptors that are either found or refused.  If this is the case,
        // we will return later, once the descriptors are marked as such.
        let progress = downloads
            .values()
            .find(|x| !matches!(x, DescriptorDownloadResult::NotFound))
            .map(|_| ()); // Do not borrow.

        // Insert the obtained descriptors in one large bulk transaction or
        // mark them as futile.
        //
        // It is okay if we fail before setting the descriptors as futile here,
        // because database failures are pretty much irrecoverable anyways.
        // Doing this together in the same loop saves us from having to
        // filter and split the large HashMap into multiple ones.  It should be
        // secure because the inner closure has the return error type of
        // DatabaseError, meaning only these fatal errors can return early.
        db::rw_tx(pool, |tx| D::insert(self, tx, futile, downloads, endpoint))??;

        // If no progress, return with an error.  We can do so here because
        // we have finally marked descriptors as futile.
        if progress.is_none() {
            Err(ExecError::NoRequestedDocumentsReturned)?;
        }

        Ok(())
    }

    /// Convenience wrapper around [`tor_dirclient::send_request()`].
    ///
    /// It opens a TCP connection, performs the request, and parses the result.
    ///
    /// Returns the raw response alongside the output of
    /// [`parse2::parse_netdoc_multiple_sophisticated()`].
    ///
    /// An important distinction towards [`tor_dirclient::send_request()`] is,
    /// that we do not consider an empty response or a 404 response as an error.
    /// Instead, we just return [`Ok`] with an empty [`String`] and an empty
    /// [`Vec`] instead.  The reason for this is, that the futile document
    /// strategy (i.e. determing which documents of the request are missing)
    /// should be the same for responses containing zero (requested) documents
    /// and responses containing at least one but less than the number of
    /// the originally requested documents.
    ///
    /// The output is required because we need the raw document alongside the
    /// offsets to have the actual data we will insert into the database later
    /// on.
    async fn send_request<R: Requestable, D: NetdocParseable>(
        &self,
        endpoint: &DownloadAuthority,
        requ: R,
    ) -> Result<(String, Vec<(Result<D, ParseError>, usize, usize)>), ExecError> {
        // The check is required to not let Tokio panic.
        if endpoint.is_empty() {
            Err(ExecError::Bug(internal!("empty endpoint?")))?;
        }

        // Open the TCP connection.
        let mut stream = TcpStream::connect(endpoint)
            .await
            .map_err(ExecError::TcpConnect)?
            .compat();

        // Perform the request and map the result nicely.
        let resp = tor_dirclient::send_request(&self.rt, &requ, &mut stream, None)
            .await
            .map(|resp| {
                resp.output_string()
                    .map(|resp| resp.to_owned())
                    // Allows us to flatten the result.
                    .map_err(tor_dirclient::Error::from)
            });

        // We can immediately drop the connection now, no need to occupy even
        // more resources from the authority.  Doing so is fine, it is HTTP/1.0
        // and there is no connection reuse anyways.
        drop(stream);

        // Non-trivial error handling strategy explained in the rustdoc comment
        // above.
        let resp = match resp.flatten() {
            Ok(resp) => Ok(resp),

            // This error might actually be Ok in certain cases.
            Err(DirClientError::RequestFailed(
                ref outer @ RequestFailedError {
                    error: ref inner, ..
                },
            )) => match inner {
                // If one of these errors occurs, do not fail but rather return
                // no documents.
                RequestError::EmptyRequest => {
                    warn!("we should not send an empty request");
                    return Ok(Default::default());
                }
                RequestError::EmptyResponse | RequestError::HttpStatus(404, _) => {
                    return Ok(Default::default());
                }

                // All other errors imply an underlying error with the
                // respective endpoint, suggesting a switch.
                _ => Err(ExecError::Request(Box::new(outer.clone()))),
            },

            // Should not happen because the other DirClientErrors are either
            // Bug or related to CircMgr, which we do not use.
            Err(e) => Err(ExecError::Bug(internal!("unhandled dirclient error: {e}"))),
        }?;

        // Parse the response.
        let parsed = parse2::parse_netdoc_multiple_sophisticated(&ParseInput::new(&resp, ""))?;

        Ok((resp, parsed))
    }

    /// Queries and validates the most recent consensus from the database.
    ///
    /// Effectively a wrapper around [`StaticEngine::verify_consensus()`] with
    /// the data obtained from the database.
    fn recent_consensus(
        &self,
        tx: &Transaction<'_>,
        now: Timestamp,
    ) -> Result<Option<ConsensusMeta<T>>, DatabaseError> {
        let meta = match ConsensusMeta::<T>::query(tx)?.as_slice() {
            &[front] | &[front, ..] => front,
            &[] => return Ok(None),
        };

        // We must not load a consensus if we are never going to serve it,
        // because that would get us stuck in a LoadConsensus -> Finished ->
        // LoadConsensus loop up until the consensus is not valid anymore.
        if now > meta.serve_until {
            return Ok(None);
        }

        let raw = meta.data(tx)?;

        let unverified = match parse2::parse_netdoc::<T>(&ParseInput::new(&raw, "<database>")) {
            Ok(unverified) => unverified,
            Err(e) => {
                // TODO DIRMIRROR: Perhaps we should remove it?
                debug!("unparseable consensus in database: {meta:?} {e}");
                return Ok(None);
            }
        };

        let certs_already = self.certs_already(tx, now)?;

        match self.verify_consensus(unverified, &certs_already, now) {
            Ok(_) => Ok(Some(meta)),
            Err(e) => {
                // TODO DIRMIRROR: Perhaps we should remove it?
                debug!("ignoring invalid consensus in database: {meta:?} {e}");
                Ok(None)
            }
        }
    }

    /// Parses and verifies a raw consensus in a database agnostic fashion.
    fn verify_consensus(
        &self,
        unverified: T,
        certs_already: &[AuthCert],
        now: Timestamp,
    ) -> Result<(T::Body, T::Signatures), VerifyFailed> {
        let sigs = unverified.sigs().clone();

        let verified = unverified.verify(self.authorities.v3idents(), certs_already)?;

        self.tolerance
            .extend_tolerance(verified)
            .if_valid_at(&now.into())
            .map(|body| (body, sigs))
            .map_err(|e| e.into())
    }

    /// Loads all authority certificates from the database into a [`Vec<AuthCert>`].
    ///
    /// Performance wise, it is quite inefficient as it parses and verifies all
    /// certificates over again.  However, this should be fine as the N for
    /// directory authorities is usually very small.
    fn certs_already(
        &self,
        tx: &Transaction<'_>,
        now: Timestamp,
    ) -> Result<Vec<AuthCert>, DatabaseError> {
        let raw_certs = AuthCertMeta::query(tx)?
            .into_iter()
            .map(|meta| Ok::<_, DatabaseError>((meta, meta.data(tx)?)))
            .collect::<Result<Vec<_>, _>>()?;

        let mut certs_already = Vec::new();
        for (meta, raw) in raw_certs {
            // Only used for debugging.
            // TODO DIRMIRROR: Put this into span with tracing.
            let key_ids = AuthCertKeyIds {
                id_fingerprint: meta.kp_auth_id_rsa_sha1.0.into(),
                sk_fingerprint: meta.kp_auth_sign_rsa_sha1.0.into(),
            };

            let unverified = match parse2::parse_netdoc::<AuthCertUnverified>(&ParseInput::new(
                &raw,
                "<database>",
            )) {
                Ok(c) => c,
                Err(e) => {
                    // TODO DIRMIRROR: Perhaps we should remove it?
                    debug!("unparseable auth cert ({key_ids:?}) in database: {e}");
                    continue;
                }
            };

            let verified = match unverified.verify(self.authorities.v3idents()) {
                Ok(c) => c,
                Err(e) => {
                    debug!("ignoring invalid auth cert ({key_ids:?}): {e}");
                    continue;
                }
            };

            let timely = match self
                .tolerance
                .extend_tolerance(verified)
                .if_valid_at(&now.into())
            {
                Ok(c) => c,
                Err(e) => {
                    debug!("ignoring non-timely auth cert ({key_ids:?}): {e}");
                    continue;
                }
            };
            certs_already.push(timely);
        }
        Ok(certs_already)
    }
}

/// Helper trait for reducing the copy and paste we have to do in the
/// [`StaticEngine::descriptors`] method, as parts of the logic overlap a lot
/// between router and micro descriptors.
trait DescriptorDownloader<T: FlavoredConsensusUnverified> {
    /// The document digest by which we query the respective descriptors.
    type DocDigest: Debug + Hash + Eq + Clone + Copy;

    /// The actual descriptor type we are working with.
    type Descriptor: FlavoredDescriptor;

    /// The [`tor_dirclient`] request data type we are emitting.
    type Request: Requestable;

    /// The response data type we expect from the dirserver we are contacting.
    type Response: NetdocParseable;

    /// Used in the default implementation [`DescriptorDownloader::insert`] to
    /// obtain the respective [`FutileDescriptorSet`] item out of
    /// [`FutileDescriptors`].
    const GET_FUTILE: fn(&mut FutileDescriptors) -> &mut FutileDescriptorSet<Self::DocDigest>;

    /// Queries the database for the missing descriptor document digests
    /// contained within a [`HashSet`].
    ///
    /// This is usually just a wrapper around [`ConsensusMeta::missing_routers()`]
    /// and similar methods.
    fn query(
        tx: &Transaction<'_>,
        meta: &ConsensusMeta<T>,
        futile: &FutileDescriptors,
        endpoint: &DownloadAuthority,
    ) -> Result<HashSet<Self::DocDigest>, DatabaseError>;

    /// Creates a [`Requestable`] from the missing descriptors returned through
    /// [`Self::query()`].
    fn make_request(digests: &HashSet<Self::DocDigest>) -> Self::Request;

    /// Processes the response after it has been received.
    ///
    /// It's inputs are a [`DescriptorDownloads`] that contains all the
    /// requested digests set to [`DescriptorDownloadResult::NotFound`].
    ///
    /// The purpose of this function is to populate this struct accordingly and
    /// return it in the end.  The function itself must not fail, hence why
    /// it does not return a Result.
    fn process_downloads(
        engine: &StaticEngine<T>,
        downloads: DescriptorDownloads<Self::DocDigest, Self::Descriptor>,
        docs: Vec<(Result<Self::Response, ParseError>, usize, usize)>,
        raw: String,
        now: Timestamp,
    ) -> DescriptorDownloads<Self::DocDigest, Self::Descriptor>;

    /// Finally, insert all descriptors either into the database or populate
    /// [`FutileDescriptors`] accordingly.  This function may still leave the
    /// [`FutileDescriptors`] in an inconsistent state, but only in the case
    /// of an irrecoverable [`DatabaseError`], which is ok.
    ///
    /// By default, this uses a generic implementation that you probably do
    /// not have to override.
    fn insert(
        engine: &StaticEngine<T>,
        tx: &Transaction<'_>,
        futile: &mut FutileDescriptors,
        downloads: DescriptorDownloads<Self::DocDigest, Self::Descriptor>,
        endpoint: &DownloadAuthority,
    ) -> Result<(), DatabaseError> {
        for (digest, res) in downloads.into_iter() {
            match res {
                DescriptorDownloadResult::NotFound => {
                    Self::GET_FUTILE(futile).set_not_found(digest, endpoint);
                }
                DescriptorDownloadResult::Refused => Self::GET_FUTILE(futile).set_refused(digest),
                DescriptorDownloadResult::Found(descriptor, raw) => {
                    DescriptorMeta::insert(
                        tx,
                        engine.encodings.iter().copied(),
                        &descriptor,
                        &raw,
                    )?;
                }
            }
        }
        Ok(())
    }
}

/// Unit type implementing [`DescriptorDownloader`] for router descriptors.
struct RdDownloader;

impl<T: FlavoredConsensusUnverified> DescriptorDownloader<T> for RdDownloader {
    type DocDigest = Sha1;
    type Descriptor = FlavoredDescriptorPlain;
    type Request = RouterDescRequest;
    type Response = RouterDescUnverified;

    const GET_FUTILE: fn(&mut FutileDescriptors) -> &mut FutileDescriptorSet<Self::DocDigest> =
        |futile| &mut futile.routers;

    fn query(
        tx: &Transaction<'_>,
        meta: &ConsensusMeta<T>,
        futile: &FutileDescriptors,
        endpoint: &DownloadAuthority,
    ) -> Result<HashSet<Self::DocDigest>, DatabaseError> {
        meta.missing_routers(tx, futile.routers.excluded(endpoint), DESCRIPTOR_LIMIT)
    }

    fn make_request(digests: &HashSet<Self::DocDigest>) -> Self::Request {
        RouterDescRequest::from_iter(digests.iter().map(|sha1| sha1.0))
    }

    fn process_downloads(
        engine: &StaticEngine<T>,
        mut downloads: DescriptorDownloads<Self::DocDigest, Self::Descriptor>,
        docs: Vec<(Result<Self::Response, ParseError>, usize, usize)>,
        raw: String,
        now: Timestamp,
    ) -> DescriptorDownloads<Self::DocDigest, Self::Descriptor> {
        for (unverified, start, end) in docs {
            // Defensive internal checks.
            let Some(raw) = raw.get(start..end) else {
                warn!("parse2 returned invalid string slice: {start}..{end}");
                continue;
            };
            let raw = raw.to_string();

            let unverified = match unverified {
                Ok(unverified) => unverified,
                Err(e) => {
                    // If the parser has failed, we try to parse the body part of
                    // the descriptor and compute the digest over the covered part
                    // of the input.  Depending on this, either mark the descriptor
                    // as refused or leave it untouched.
                    let refused = RdRefused::check(&raw, &downloads);
                    if let Some(RdRefused(sha1)) = refused {
                        downloads.insert(sha1, DescriptorDownloadResult::Refused);
                        warn!("potential parser bug for {sha1}: {e}");
                    }
                    continue;
                }
            };

            let Some(sha1) = unverified.sigs.hashes.sha1 else {
                warn!("accumulator contains no SHA-1?");
                continue;
            };
            let sha1 = Sha1(sha1);

            // Checks whether the response is weird, as in containing
            // unrequested or duplicate descriptors.
            match downloads.get(&sha1) {
                Some(DescriptorDownloadResult::NotFound) => {}
                Some(DescriptorDownloadResult::Found(_, _) | DescriptorDownloadResult::Refused) => {
                    debug!("{sha1:?} contained multiple times in response");
                    continue;
                }
                None => {
                    debug!("ignoring unrequested router descriptor: {sha1:?}");
                    continue;
                }
            };

            // Perform the relevant cryptographic checks.
            let sigs = unverified.sigs.clone();
            let verified = match unverified.verify() {
                Ok(verified) => verified,
                Err(e) => {
                    // Continuing here implicitly marks the descriptor as not
                    // found after the loop ends.
                    debug!("ignoring invalid router descriptor: {sha1:?}: {e}");
                    continue;
                }
            };
            let timely = match engine
                .tolerance
                .extend_tolerance(verified)
                .if_valid_at(&now.into())
            {
                Ok(timely) => timely,
                Err(e) => {
                    // Untimely is considered as refused for the lifespan of the
                    // current consensus.
                    debug!("ignoring untimely router descriptor: {sha1:?}: {e}");
                    let prev = downloads.insert(sha1, DescriptorDownloadResult::Refused);
                    debug_assert!(matches!(prev, Some(DescriptorDownloadResult::NotFound)));
                    continue;
                }
            };

            let prev = downloads.insert(sha1, DescriptorDownloadResult::Found((timely, sigs), raw));
            debug_assert!(matches!(prev, Some(DescriptorDownloadResult::NotFound)));
        }
        downloads
    }
}

/// Helper struct for [`RdDownloader`] obtaining and wrapping the SHA-1 of a
/// router descriptor if the parser has failed.
///
/// Invariant: the SHA1 is of a routerdesc that we cannot parse,
/// such that there is never any point us requesting that routerdesc.
#[derive(Debug, PartialEq, Eq)]
struct RdRefused(Sha1);

impl RdRefused {
    /// Checks whether the unparseable router descriptor should be marked as
    /// refused.
    ///
    /// A router descriptor should be marked as refused iff:
    /// 1. The digest from the intro item up until the signature was part of our
    ///    original request and we have so far not processed a descriptor with
    ///    the same digest.
    /// 2. Parsing from the intro item up until the router-signature keyword
    ///    fails as well.
    ///
    /// The first requirement guarantees us that we are at least interested in
    /// the descriptor and the second requirement guarantees us that the
    /// parsing error must be our fault, given that the authorities accept the
    /// descriptor.
    ///
    /// Especially the second requirement is very important because
    /// alternatively, an attacker may inject a parsing error outside of the
    /// part that is covered by the digest, e.g. below router-signature, which
    /// would lead the descriptor to not be tried again, even at different
    /// authorities that might not have such an attacker inbetween the
    /// connection for example.
    ///
    /// Unfortunately, the implementation of this is not very elegant, but it
    /// seems to be a chicken-egg situation as we cannot use the parser for
    /// this if the parser has failed on the input in the first place.
    fn check(
        raw: &str,
        downloads: &DescriptorDownloads<Sha1, FlavoredDescriptorPlain>,
    ) -> Option<RdRefused> {
        // Ugly hack but we don't really have a different choice
        // if the parser has failed.  We do this in a closure
        // returning an Option.  Any error in terms of unfound items
        // or out of bounds will lead to an early exit and the
        // descriptor not being marked as refused.
        const ROUTER_SIG_KW: &str = "router-signature";

        // Regular expression matching the first line starting with
        // "router-signature", optionally followed by arguments, terminated with
        // a \n.
        // TODO DIRMIRROR: Figure out what CTor really does and perhaps adjust
        // this slightly.
        // TODO DIRMIRROR: This could need more testing.
        // https://gitlab.torproject.org/tpo/core/arti/-/merge_requests/4746#note_3513586
        let re = Regex::new(&format!(r"(?m)^{ROUTER_SIG_KW}(?:[ \t][^\n]*)?\n"))
            .expect("regex is invalid?");

        let matched = re.find(raw)?;
        let router_sig = matched.start();
        let router_sig_lf = matched.end(); // this is already beyond \n.

        // raw_body != covered_body because the latter contains
        // the signature keyword line.
        let raw_body = raw.get(..router_sig)?;
        let covered_body = raw.get(..router_sig_lf)?;

        // The digest over the covered body should yield a value that matches
        // with one in our request.
        let sha1 = Sha1::digest(covered_body.as_bytes());
        matches!(
            downloads.get(&sha1),
            Some(DescriptorDownloadResult::NotFound)
        )
        .then_some(())?;

        // Parsing raw_body must fail.
        parse2::parse_netdoc::<RouterDescUnverifiedParsedBody>(&ParseInput::new(raw_body, ""))
            .err()?;

        Some(RdRefused(sha1))
    }
}

/// Unit type implementing [`DescriptorDownloader`] for micro descriptors.
struct MdDownloader;

impl<T: FlavoredConsensusUnverified> DescriptorDownloader<T> for MdDownloader {
    type DocDigest = Sha256;
    type Descriptor = FlavoredDescriptorMd;
    type Request = MicrodescRequest;
    type Response = Microdesc;

    const GET_FUTILE: fn(&mut FutileDescriptors) -> &mut FutileDescriptorSet<Self::DocDigest> =
        |futile| &mut futile.micros;

    fn query(
        tx: &Transaction<'_>,
        meta: &ConsensusMeta<T>,
        futile: &FutileDescriptors,
        endpoint: &DownloadAuthority,
    ) -> Result<HashSet<Self::DocDigest>, DatabaseError> {
        meta.missing_micros(tx, futile.micros.excluded(endpoint), DESCRIPTOR_LIMIT)
    }

    fn make_request(digests: &HashSet<Self::DocDigest>) -> Self::Request {
        MicrodescRequest::from_iter(digests.iter().map(|sha256| sha256.0))
    }

    fn process_downloads(
        _engine: &StaticEngine<T>,
        mut downloads: DescriptorDownloads<Self::DocDigest, Self::Descriptor>,
        docs: Vec<(Result<Self::Response, ParseError>, usize, usize)>,
        raw: String,
        _now: Timestamp,
    ) -> DescriptorDownloads<Self::DocDigest, Self::Descriptor> {
        for (md, start, end) in docs {
            // Defensive internal check.
            let Some(raw) = raw.get(start..end) else {
                warn!("parse2 returned invalid string slice: {start}..{end}");
                continue;
            };
            let raw = raw.to_string();

            // Calculate the SHA-256 over the entire document; we can do this
            // before accessing the parsed result.
            let sha256 = Sha256::digest(raw.as_bytes());
            match downloads.get(&sha256) {
                Some(DescriptorDownloadResult::NotFound) => {}
                Some(DescriptorDownloadResult::Found(_, _) | DescriptorDownloadResult::Refused) => {
                    debug!("{sha256:?} contained multiple times in response");
                    continue;
                }
                None => {
                    debug!("ignoring unrequested micro descriptor: {sha256:?}");
                    continue;
                }
            }

            // Check whether the parsing was successful in the first place.
            // If not, we mark the descriptor as refused, because we have
            // implicitly verified it's cryptographic integrity above through
            // the digest.
            let Ok(md) = md else {
                let prev = downloads.insert(sha256, DescriptorDownloadResult::Refused);
                debug_assert!(matches!(prev, Some(DescriptorDownloadResult::NotFound)));
                continue;
            };

            let sha1 = Sha1::digest(raw.as_bytes());
            let prev = downloads.insert(
                sha256,
                DescriptorDownloadResult::Found((md, sha1, sha256), raw),
            );
            debug_assert!(matches!(prev, Some(DescriptorDownloadResult::NotFound)));
        }
        downloads
    }
}

/// Records which allow us to avoid futile download attempts
///
/// One set of records of "futile" documents, for each kind of document.
#[derive(Debug, Clone, Default)]
struct FutileDescriptors {
    /// The futile router descriptors.
    routers: FutileDescriptorSet<Sha1>,

    /// The futile micro descriptors.
    micros: FutileDescriptorSet<Sha256>,
}

/// A generic struct storing which document are futile for which reason.
///
/// A document is "futile" if there is no point retrying its download.
/// More precisely,
///
///   * We note which authorities didn't have a document when we tried to download it.
///     This avoids us trying that same document again, uselessly.
// TODO DIRMIRROR but what if the authority acquires the document in the meantime?
//
///   * We note the hashes of documents we couldn't parse.
///     If the hash matched, but the parse failed, there is no point trying to get
///     this document at all because the same hash means the same document
///     and therefore the same parse error.
// TODO: Right now, we allow a value to be present in both: not_found and refused.
// Do we want to allow this or should we potentially change the representation
// similar to the way we are doing it in DescriptorDownloadResult?  Not blocking,
// as a hazard here is not the end of the world, but solving it may be more
// elegant.
#[derive(Educe)]
// bound(false) works around an infelicity in educe, https://github.com/magiclen/educe/issues/55
#[educe(Debug(bound(false)), Clone, Default)]
struct FutileDescriptorSet<T: Debug + Copy + Eq + Hash> {
    /// The descriptors that are not found on a given endpoint.
    not_found: HashSet<(T, Box<DownloadAuthority>)>,
    /// The descriptor that are outright refused.
    refused: HashSet<T>,
}

impl<T: Debug + Clone + Copy + Eq + Hash> FutileDescriptorSet<T> {
    /// Returns an iterator over the digest that are not found.
    fn not_found(&self, endpoint: &DownloadAuthority) -> impl Iterator<Item = T> {
        self.not_found
            .iter()
            .filter(|(_, this_endpoint)| **this_endpoint == *endpoint)
            .map(|(d, _)| *d)
    }

    /// Returns an iterator over the digest that are refused.
    fn refused(&self) -> impl Iterator<Item = T> {
        self.refused.iter().copied()
    }

    /// Chaining of `.not_found()` and `.refused()`.
    fn excluded(&self, endpoint: &DownloadAuthority) -> impl Iterator<Item = T> {
        self.not_found(endpoint).chain(self.refused())
    }

    /// Marks a digest in combination with an authority as not found.
    fn set_not_found(&mut self, digest: T, endpoint: &DownloadAuthority) {
        self.not_found.insert((digest, endpoint.into()));
    }

    /// Marks a digest as refused.
    fn set_refused(&mut self, digest: T) {
        self.refused.insert(digest);
    }
}

/// Intermediate data structure for storing the result of a downloaded
/// descriptor within a batch of downloads.
///
/// Populated before the insertion into [`FutileDescriptors`] takes place,
/// so that the actual population of [`FutileDescriptors`] remains atomic.
#[derive(Debug, Clone)]
enum DescriptorDownloadResult<D: FlavoredDescriptor> {
    /// The descriptor was found and verified.
    Found(D, String),
    /// The descriptor was not found; implicit default.
    NotFound,
    /// We do not accept this descriptor.
    Refused,
}

/// Collection of [`DescriptorDownloadResult`] values indexed by their digest.
///
/// Used during downloading a batch in order to atomically update
/// [`FutileDescriptors`].
#[derive(Debug, Clone, derive_more::Deref, derive_more::DerefMut, derive_more::IntoIterator)]
struct DescriptorDownloads<K, D: FlavoredDescriptor>(HashMap<K, DescriptorDownloadResult<D>>);

impl<K: Eq + Hash, D: FlavoredDescriptor> DescriptorDownloads<K, D> {
    /// Creates a [`DescriptorDownloads`] from a set of all missing descriptors.
    ///
    /// The idea is to call this right after the database call and before
    /// any downloads are actually being made, as it initializes the data
    /// structure with all the keys to [`DescriptorDownloadResult::NotFound`].
    fn from_missing(digests: impl Iterator<Item = K>) -> Self {
        Self(
            digests
                .map(|digest| (digest, DescriptorDownloadResult::NotFound))
                .collect(),
        )
    }
}

/// Top-level entry point for the directory mirror.
///
/// Intended to run inside an individual Tokio task forever, only returning in
/// the case of a fatal error.
///
/// Executed once per flavor.
// TODO DIRMIRROR: Raise log-level arti#2926
// TODO DIRMIRROR: Improve overall logging.
#[instrument(name = "fsm", level = "trace", skip_all, fields(flavor = T::flavor().name()))]
pub(crate) async fn operate<T: FlavoredConsensusUnverified, R: Rng>(
    pool: Pool<SqliteConnectionManager>,
    tolerance: DirTolerance,
    encodings: HashSet<ContentEncoding>,
    // TODO DIRMIRROR: Arc this.
    authorities: AuthorityContacts,
    rt: PreferredRuntime,
    mut rng: R,
) -> Result<Void, FatalError> {
    let mut endpoints = RetrySet::new(authorities.downloads().iter(), Instant::get(), &mut rng)
        .map_err(|ValuesAreEmpty| internal!("empty authorities"))?;

    let engine = StaticEngine::<T> {
        tolerance,
        rt,
        encodings,
        authorities: authorities.clone(),
        _phantom: Default::default(),
    };

    // Main operation loop for the directory mirror.
    loop {
        let mut data = ConsensusBoundData::new(SystemTime::get().into());
        loop {
            let mut report = Default::default();

            // Execute the actual iteration of the FSM.
            let res = endpoints
                .with(Instant::get(), &mut rng, |endpoint| {
                    async |rng| {
                        let res;
                        (res, report) = engine
                            .execute(&pool, &mut data, endpoint, SystemTime::get().into(), rng)
                            .await;
                        res
                    }
                })
                .await;

            debug!("fsm reported: {report:?}");

            match res {
                // Continue with the next invocation immediately.
                Ok(Ok(ExecSuccess::Continue)) => {}

                // Discard the ConsensusBoundData by leving the inner loop.
                // Potentially sleep inbetween.
                Ok(Ok(ExecSuccess::Finished { restart_time })) => {
                    let dur = restart_time - Timestamp::from(SystemTime::get());
                    debug!("fsm finished execution, sleeping for {}s", dur.as_secs());
                    tokio::time::sleep(dur).await;
                    break;
                }

                // Handle the error depending on the fatality.
                Ok(Err(e)) => {
                    match FatalError::new(e, report) {
                        Ok(fatal) => {
                            return Err(fatal);
                        }
                        Err((e, _)) => {
                            // TODO DIRMIRROR: Use tor-log-ratelim.
                            info!("trouble mirroring directory information: {e}");
                        }
                    }
                }

                // Sleep in the case we are not ready yet.
                Err(NotReadyYet { ready_at }) => {
                    let dur = ready_at.saturating_duration_since(Instant::get());
                    debug!("no endpoints ready yet, sleeping for {}ms", dur.as_millis());
                    tokio::time::sleep(dur).await;
                }
            }
        }
    }
}

/// Proof-of-concept demonstrating usage of this module.
mod poc {
    use rand::rngs::SmallRng;
    use strum::IntoEnumIterator;
    use tor_netdoc::doc::netstatus::{md, plain};

    use super::*;

    /// Proof-of-concept for [`operate()`].
    async fn poc() {
        let pool = db::open("dirmirror.db").expect("poc");
        let rt = PreferredRuntime::current().expect("no runtime");
        {
            let pool = pool.clone();
            let rt = rt.clone();
            tokio::spawn(operate::<plain::NetworkStatusUnverified, SmallRng>(
                pool,
                DirTolerance::default(),
                ContentEncoding::iter().collect(),
                AuthorityContacts::default(),
                rt,
                rand::make_rng(),
            ));
        }
        {
            let pool = pool.clone();
            let rt = rt.clone();
            tokio::spawn(operate::<md::NetworkStatusUnverified, SmallRng>(
                pool,
                DirTolerance::default(),
                ContentEncoding::iter().collect(),
                AuthorityContacts::default(),
                rt,
                rand::make_rng(),
            ));
        }

        // Run forever.
        std::future::pending::<()>().await;
        unreachable!()
    }
}

#[cfg(test)]
mod test {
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

    use std::{collections::HashSet, iter};

    use rusqlite::params;
    use strum::IntoEnumIterator;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };
    use tor_basic_utils::test_rng::testing_rng;

    use crate::{database::sql, testdata2};

    use super::*;

    type Plain = tor_netdoc::doc::netstatus::plain::NetworkStatusUnverified;
    type Md = tor_netdoc::doc::netstatus::md::NetworkStatusUnverified;

    /// Returns a [`StaticEngine`] for testing.
    fn static_engine<T>() -> StaticEngine<T> {
        StaticEngine {
            authorities: testdata2::current_auth_cert_contacts(),
            tolerance: DirTolerance::default(),
            rt: PreferredRuntime::current().unwrap(),
            encodings: ContentEncoding::iter().collect(),
            _phantom: Default::default(),
        }
    }

    /// Tests whether the load consensus state computes missing descriptors
    /// properly.
    ///
    /// For this, the test removes a present router descriptor from the storage
    /// to verify that it is detected as missing and added to the download
    /// queue.
    #[tokio::test]
    async fn state_load_consensus() {
        let pool = testdata2::test_db();
        let engine = static_engine();

        let time: Timestamp = testdata2::valid_system_time().into();
        let mut data = ConsensusBoundData::<Plain>::new(time);
        let fresh_until: Timestamp = testdata2::current_consensus_ns()
            .0
            .preamble
            .lifetime
            .fresh_until
            .0
            .into();
        let valid_after: Timestamp = testdata2::current_consensus_ns()
            .0
            .preamble
            .lifetime
            .valid_after
            .0
            .into();
        let fresh_until_half = fresh_until + (fresh_until - valid_after) / 2;

        // Remove a single router descriptor from our storage to see whether it
        // appears in the download queue as expected.
        let relay_to_remove = &testdata2::current_consensus_ns().0.routers[0];
        let relay_to_remove = db::Sha1::from(*relay_to_remove.doc_digest());
        pool.get()
            .unwrap()
            .execute(
                sql!("DELETE FROM descriptor WHERE sha1 = ?1"),
                params![relay_to_remove],
            )
            .unwrap();

        engine.load_consensus(&pool, &mut data, time).unwrap();

        // El-cheapo assert_eq due to lack of PartialEq for tor-netdoc poc.
        match data.consensus {
            ActiveConsensus::Verified { consensus, .. } => {
                // If everything worked properly, then the queue should only
                // contain the relay we removed, because that is missing now.
                db::read_tx(&pool, |tx| {
                    assert_eq!(
                        consensus.missing_routers(tx, iter::empty(), None).unwrap(),
                        HashSet::from([relay_to_remove])
                    );
                    assert!(
                        consensus
                            .missing_micros(tx, iter::empty(), None)
                            .unwrap()
                            .is_empty()
                    );
                })
                .unwrap();
                assert!(consensus.serve_until >= fresh_until);
                assert!(consensus.serve_until <= fresh_until_half);
            }
            _ => panic!("data is not verified"),
        }
    }

    /// Tests whether the fetch consensus state properly fetches a consensus
    /// and keeps it in memory as unverified.
    ///
    /// For this, we spawn a tokio task simulating a web server which responds
    /// with a consensus.
    #[tokio::test]
    async fn state_fetch_consensus() {
        let pool = testdata2::test_db();
        let engine = static_engine();
        let now = Timestamp::from(testdata2::invalid_system_time());
        let mut data = ConsensusBoundData::<Plain>::new(now);

        let state = db::read_tx(&pool, |tx| engine.determine_state(tx, &data, now))
            .unwrap()
            .unwrap();
        assert_eq!(state, State::FetchConsensus);

        let server = TcpListener::bind("[::1]:0").await.unwrap();
        let saddr = server.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = server.accept().await.unwrap();
            let mut buf = vec![0; 1024];
            let _ = stream.read(&mut buf).await.unwrap();

            let consensus = testdata2::current_consensus_ns().2;
            let resp = format!(
                "HTTP/1.0 200 OK\r\nContent-Encoding: identity\r\nContent-Length: {}\r\n\r\n{consensus}",
                consensus.len()
            );
            stream.write_all(resp.as_bytes()).await.unwrap();
        });

        engine.fetch_consensus(&mut data, &[saddr]).await.unwrap();
        assert_eq!(data.ttl(), now + UNVERIFIED_TTL);
        match data.consensus {
            ActiveConsensus::Unverified { raw, .. } => {
                assert_eq!(raw, testdata2::current_consensus_ns().2);
            }
            _ => panic!("data is not unverified"),
        }
    }

    /// Tests the download, verification, and insertion of authority certificates.
    ///
    /// For this, it starts by removing an existing one from the test database
    /// to see it getting re-downloaded, re-verified, and re-inserted again.
    #[tokio::test]
    async fn state_auth_certs() {
        let pool = testdata2::test_db();
        let mut data = ConsensusBoundData {
            consensus: ActiveConsensus::<Plain>::Unverified {
                consensus: parse2::parse_netdoc(&ParseInput::new(
                    testdata2::current_consensus_ns().2,
                    "",
                ))
                .unwrap(),
                raw: testdata2::current_consensus_ns().2.to_owned(),
            },
            futile: Default::default(),
            creation_time: testdata2::valid_system_time().into(),
        };
        let mut engine = static_engine();

        // We want to download authority certificates; for this, remove
        // one of them from the database.
        pool.get()
            .unwrap()
            .execute(
                sql!(
                    "
                    DELETE FROM authority_key_certificate
                    WHERE :kp_auth_id_rsa_sha1 = ?1
                    "
                ),
                params![db::Sha1::from(
                    testdata2::current_auth_cert_ids()[0].to_bytes()
                )],
            )
            .unwrap();

        assert_eq!(
            db::read_tx(&pool, |tx| engine.determine_state(
                tx,
                &data,
                testdata2::valid_system_time().into()
            ))
            .unwrap()
            .unwrap(),
            State::AuthCerts
        );

        let server = TcpListener::bind("[::1]:0").await.unwrap();
        let saddr = server.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0; 1024];
            let (mut stream, _) = server.accept().await.unwrap();
            let _ = stream.read(&mut buf).await.unwrap();

            let authcerts = testdata2::current_auth_certs()
                .into_iter()
                .map(|x| x.1)
                .collect::<String>();

            stream.write_all(format!(
                "HTTP/1.0 200 OK\r\nContent-Encoding: identity\r\nContent-Length: {}\r\n\r\n{authcerts}",
                authcerts.len()
            ).as_bytes()).await.unwrap();
        });

        // Fetch all authcerts.
        engine
            .auth_certs(
                &pool,
                &mut data,
                &[saddr],
                testdata2::valid_system_time().into(),
            )
            .await
            .unwrap();

        // Check whether we are done with all authcerts.
        assert_eq!(
            db::read_tx(&pool, |tx| engine.determine_state(
                tx,
                &data,
                testdata2::valid_system_time().into(),
            ))
            .unwrap()
            .unwrap(),
            State::StoreConsensus
        );
        // Check whether we now have all auth certs in the database.
        let certs = db::read_tx(&pool, |tx| {
            engine.certs_already(tx, testdata2::valid_system_time().into())
        })
        .unwrap()
        .unwrap();

        let got = certs
            .into_iter()
            .map(|c| c.dir_identity_key.to_rsa_identity())
            .collect::<HashSet<_>>();
        let expect = engine.authorities.v3idents().iter().copied().collect();
        assert_eq!(got, expect);

        // Check an edge case of not having enough trusted signers.
        engine.authorities = AuthorityContacts::builder().build().unwrap();
        let state = db::read_tx(&pool, |tx| {
            engine.determine_state(tx, &data, testdata2::valid_system_time().into())
        })
        .unwrap()
        .unwrap();
        assert_eq!(state, State::End);
    }

    /// Checks whether we can probably load and parse all certificates from
    /// the database.
    #[tokio::test]
    async fn certs_already() {
        let pool = testdata2::test_db();
        let engine = static_engine::<Plain>();

        db::read_tx(&pool, |tx| {
            // With a correct system time, this should align with all authority
            // fingerprints we have.
            let certs_already = engine
                .certs_already(tx, testdata2::valid_system_time().into())
                .unwrap();
            assert_eq!(certs_already.len(), engine.authorities.v3idents().len());
            assert!(certs_already.iter().all(|c| {
                engine
                    .authorities
                    .v3idents()
                    .contains(&c.dir_identity_key.to_rsa_identity())
            }));

            // With an invalid system time, it should be empty.
            let certs_already = engine
                .certs_already(tx, testdata2::invalid_system_time().into())
                .unwrap();
            assert!(certs_already.is_empty());
        })
        .unwrap();
    }

    /// Ensures that an unverified consensus gets properly inserted into the
    /// database.
    #[tokio::test]
    async fn state_store_consensus() {
        let pool = testdata2::test_db();
        let unverified: Plain =
            parse2::parse_netdoc(&ParseInput::new(testdata2::current_consensus_ns().2, ""))
                .unwrap();
        let engine = static_engine();
        let now = Timestamp::from(testdata2::valid_system_time());
        let mut data = ConsensusBoundData {
            consensus: ActiveConsensus::<Plain>::Unverified {
                consensus: unverified.clone(),
                raw: testdata2::current_consensus_ns().2.to_string(),
            },
            futile: Default::default(),
            creation_time: now,
        };

        // Clean all consensus related tables.
        pool.get()
            .unwrap()
            .execute_batch(sql!(
                "
                DELETE FROM consensus_descriptor_member;
                DELETE FROM consensus_authority_voter;
                DELETE FROM consensus;
                "
            ))
            .unwrap();

        // Execute the StoreConsensus state.
        let state = db::read_tx(&pool, |tx| engine.determine_state(tx, &data, now))
            .unwrap()
            .unwrap();
        assert_eq!(state, State::StoreConsensus);
        engine
            .store_consensus(&pool, &mut data, now, &mut testing_rng())
            .unwrap();
        assert!(matches!(&data.consensus, ActiveConsensus::None));

        // Verify that it got inserted.
        let state = db::read_tx(&pool, |tx| engine.determine_state(tx, &data, now))
            .unwrap()
            .unwrap();
        assert_eq!(state, State::LoadConsensus);
        engine.load_consensus(&pool, &mut data, now).unwrap();
        assert!(matches!(data.consensus, ActiveConsensus::Verified { .. }));
    }

    /// Agnostic test for the descriptor state.
    async fn state_descriptors_agnostic<
        T: FlavoredConsensusUnverified,
        D: DescriptorDownloader<T>,
    >(
        descriptors: Vec<String>,
        get_futile: fn(&FutileDescriptors) -> &FutileDescriptorSet<D::DocDigest>,
    ) {
        let pool = testdata2::test_db();
        let engine = static_engine::<T>();
        let now = Timestamp::from(testdata2::valid_system_time());
        let mut data = ConsensusBoundData::new(now);

        // Server task that can at most handle two requests.
        //
        // The first response contains all available descriptors
        // statically, whereas the second one only contains a single
        // descriptor.
        let listener = TcpListener::bind("[::1]:0").await.unwrap();
        let endpoint = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0; 1024];
            let full = descriptors.iter().cloned().collect::<String>();
            let single = descriptors.iter().take(1).cloned().collect::<String>();

            let (mut stream, _) = listener.accept().await.unwrap();
            let _ = stream.read(&mut buf).await.unwrap();
            stream
                .write_all(
                    format!(
                        "HTTP/1.0 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                        full.len(),
                        full
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            drop(stream);

            let (mut stream, _) = listener.accept().await.unwrap();
            let _ = stream.read(&mut buf).await.unwrap();
            stream
                .write_all(
                    format!(
                        "HTTP/1.0 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                        single.len(),
                        single
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
        });

        // Delete all descriptors from the database and then load
        // a consensus into ConsensusBoundData.
        db::rw_tx(&pool, |tx| tx.execute(sql!("DELETE FROM descriptor"), ()))
            .unwrap()
            .unwrap();
        engine.load_consensus(&pool, &mut data, now).unwrap();
        let state = db::read_tx(&pool, |tx| engine.determine_state(tx, &data, now))
            .unwrap()
            .unwrap();
        assert_eq!(state, State::Descriptors);

        // Successful bootstrap of all descriptors.
        engine
            .descriptors(&pool, &mut data, &[endpoint], now)
            .await
            .unwrap();

        // Afterwards, the queue for missing descriptors should be empty
        // as well as futile.
        let meta = match &data.consensus {
            ActiveConsensus::Verified { consensus: meta } => *meta,
            _ => panic!(),
        };
        let futile = data.futile.clone();
        let missing = db::read_tx(&pool, |tx| D::query(tx, &meta, &futile, &[endpoint]))
            .unwrap()
            .unwrap();
        assert!(missing.is_empty());
        assert!(get_futile(&futile).not_found.is_empty());
        assert!(get_futile(&futile).refused.is_empty());

        // Now, if we do this again, futile should be populated.
        db::rw_tx(&pool, |tx| tx.execute(sql!("DELETE FROM descriptor"), ()))
            .unwrap()
            .unwrap();

        // Because this time the server will only return a single descriptor,
        // it may either succeed or fail because it returned a descriptor that
        // we did not asked for.  Either way, it does not really matter because
        // we want to test whether the remaining ones get set as missing or not,
        // which is done in the next step.
        let res = engine.descriptors(&pool, &mut data, &[endpoint], now).await;
        assert!(matches!(
            res,
            Ok(()) | Err(ExecError::NoRequestedDocumentsReturned)
        ));

        // Now, the missing descriptors should equal the ones that were not
        // found on the authority, as in being in the futile set.
        let missing = db::read_tx(&pool, |tx| D::query(tx, &meta, &futile, &[endpoint]))
            .unwrap()
            .unwrap();
        let futile = &data.futile;
        assert!(!missing.is_empty());
        assert_eq!(
            missing,
            get_futile(futile)
                .not_found
                .iter()
                .filter_map(|(digest, this_endpoint)| if **this_endpoint == [endpoint] {
                    Some(*digest)
                } else {
                    None
                })
                .collect::<HashSet<_>>()
        );
        assert!(get_futile(futile).refused.is_empty());
    }

    /// Tests the descriptor bootstrapping for router descriptors.
    #[tokio::test]
    async fn state_descriptors_plain() {
        state_descriptors_agnostic::<Plain, RdDownloader>(
            testdata2::current_router_descs()
                .into_iter()
                .map(|(_, _, raw)| raw)
                .collect(),
            |futile| &futile.routers,
        )
        .await;
    }

    #[tokio::test]
    async fn state_descriptors_md() {
        state_descriptors_agnostic::<Md, MdDownloader>(
            testdata2::current_micro_descs()
                .into_iter()
                .map(|(_, raw)| raw)
                .collect(),
            |futile| &futile.micros,
        )
        .await;
    }

    /// Checks whether our ad-hoc parser can properly decide whether unparseable
    /// descriptors should be refused (our fault) or not.
    #[test]
    fn rd_refused() {
        fn assert_invalid_rd(s: &str) {
            parse2::parse_netdoc::<RouterDescUnverified>(&ParseInput::new(s, "")).unwrap_err();
        }

        let (_, original_sigs, original) = testdata2::current_router_descs().remove(0);
        let original_sha1 = Sha1(original_sigs.hashes.sha1.unwrap());

        let mut invalid_body = String::new();
        let mut invalid_body_sha1 = None;
        let mut invalid_body_sha1_pos = None;
        for line in original.split_inclusive("\n") {
            let pos = invalid_body.len();
            invalid_body.push_str(line);
            if line.starts_with("fingerprint ") {
                invalid_body.push_str("fingerprint this is invalid\n");
            }
            if line == "router-signature\n" {
                invalid_body_sha1 = Some(Sha1::digest(invalid_body.as_bytes()));
                invalid_body_sha1_pos = Some(pos);
            }
        }
        assert_invalid_rd(&invalid_body);
        let invalid_body_sha1 = invalid_body_sha1.unwrap();
        let invalid_body_sha1_pos = invalid_body_sha1_pos.unwrap();

        let invalid_sig = original.clone() + "router-signature invalid\n";
        assert_invalid_rd(&invalid_sig);

        // The parser will fail and if the digest matches, we should refuse.
        let downloads = DescriptorDownloads::from_missing(iter::once(invalid_body_sha1));
        assert_eq!(
            RdRefused::check(&invalid_body, &downloads),
            Some(RdRefused(invalid_body_sha1))
        );

        // If we add args to router-signature we should tolerate it.
        const ROUTER_SIG_ARG_LINE: &str = "router-signature arg1";
        let invalid_body_args = invalid_body
            .clone()
            .replace("router-signature", ROUTER_SIG_ARG_LINE);
        let invalid_body_args_sha1 = {
            // We also need to use a different SHA-1 as the covered digest
            // because the digest includes the entire line.
            let tmp =
                invalid_body[..invalid_body_sha1_pos].to_string() + ROUTER_SIG_ARG_LINE + "\n";
            Sha1::digest(tmp.as_bytes())
        };
        let downloads = DescriptorDownloads::from_missing(iter::once(invalid_body_args_sha1));
        assert_eq!(
            RdRefused::check(&invalid_body_args, &downloads),
            Some(RdRefused(invalid_body_args_sha1))
        );

        // If we don't have the digest, we will not refuse.
        let downloads = DescriptorDownloads::from_missing(iter::empty());
        assert_eq!(RdRefused::check(&invalid_body, &downloads), None);

        // If the digest matches but the body is valid, we will not refuse.
        let downloads = DescriptorDownloads::from_missing(iter::once(original_sha1));
        assert_eq!(RdRefused::check(&invalid_sig, &downloads), None);

        // If we don't have a router-signature line, we will not refuse.
        let no_router_sig = original
            .clone()
            .replace("router-signature", "router-signature-wrong");
        assert_eq!(RdRefused::check(&no_router_sig, &downloads), None);
    }
}
