//! The Tor directory mirror implementation.
//!
//! # Specifications
//!
//! * [Directory cache operation](https://spec.torproject.org/dir-spec/directory-cache-operation.html).
//!
//! # Rationale
//!
//! The network documents specified in the directory specification form a
//! fundamental part within the Tor protocol, namely the creation and distribution
//! of a canonical list, listing all relays present in the Tor network, thereby
//! giving all clients a unified view of the entire Tor network, a fact that
//! is very important for defending against partitioning attacks and other potential
//! attacks in the domain of distributed networks.
//!
//! These network documents are generated, signed, and served by so called
//! "directory authorities", a set of 10-ish highly trusted Tor relays more or
//! less governing the entirety of the Tor network.
//!
//! Now here comes the bottleneck: Tor has millions of active daily users but
//! only 10-ish relays responsible for these crucial documents.  Having all
//! clients download from those 10-ish relays would present an immense overload
//! to those, thereby potentially shutting the entire Tor network down, if the
//! amount of traffic to those relays is so high, that they are unable to
//! communicate and coordinate under themselves.
//!
//! Fortunately, all network documents are either directly or indirectly signed
//! by well-known keys of directory authorities, thereby making mirroring them
//! trivially possible, due the fact that authenticity can be established outside
//! the raw TLS connection thanks to cryptographic signatures.
//!
//! This is the place where directory mirrors come in hnady.  Directory mirrors
//! (previously known as "directory caches") are ordinary relays that mirror all
//! network documents from the authorities, by implementing the respective routes
//! for all HTTP GET endpoints from the relays.
//!
//! The network documents are usually served through ordinary Tor circuits,
//! by accepting incoming connections through `RELAY_BEGIN_DIR` cells.
//! In the past, this was done by some relays optionally enabling an additional
//! socket on the ordinary Internet through a dedicated SocketAddr, known as
//! "directory address".  Since about 2020, this is no longer done.  However,
//! the functionality continues to persist and this module is written fairly
//! agnostic on how it accepts such connections, as directory authorities continue
//! to advertise their directory address.

use std::{collections::HashSet, convert::Infallible, path::PathBuf};

use futures::Stream;
use rand::rngs::SmallRng;
use thiserror::Error;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    task::JoinSet,
};
use tor_dircommon::{
    authority::AuthorityContacts,
    config::{DirTolerance, DownloadScheduleConfig},
};

#[cfg(feature = "dir-plugin-backend")]
use tor_dircommon::dir_plugin_backend::DirBackendPlugin;

mod operation;

pub use operation::ExecError as OperationExecError;
use tor_error::{internal, void::Void};
use tor_rtcompat::PreferredRuntime;

use crate::{DatabaseError, database};

/// Core data type of a directory mirror.
///
/// # External Notes
///
/// This structure serves as the entrence point to the [`mirror`](crate::mirror)
/// API.  It represents an instance that is launchable using [`DirMirror::serve`].
/// Calling this method consumes the instance, as this is the common behavior
/// for objects representing server-like things, in order to not imply that this
/// instance serves as a mere configuration template only.
///
/// # Internal Notes
///
/// For now, this data structure only holds configuration options as an ad-hoc
/// replacement for a yet missing hypothetical `DirMirrorConfig` structure.
///
/// I assume that in the future, regardless of the configuration, this might also
/// hold other fields such as access to the database pool, etc.  The question
/// is whether this structure will be passed around with locking mechanisms
/// or will just be used as a way to extract configuration options initially
/// in the consuming function, which then applies further wrapping or not.
#[derive(Debug)]
#[non_exhaustive]
pub struct DirMirror {
    /// The [`PathBuf`] where the database is located.
    path: PathBuf,
    /// The [`AuthorityContacts`] data structure for contacting authorities.
    authorities: AuthorityContacts,
    /// The [`DownloadScheduleConfig`] used for properly retrying downloads.
    schedule: DownloadScheduleConfig,
    /// The [`DirTolerance`] to tolerate clock skews.
    tolerance: DirTolerance,
}

/// Insecure [`DirMirror`] abstraction providing a custom backend.
///
/// Intended for relay development as a medium-term abstraction.
#[cfg(feature = "dir-plugin-backend")]
#[non_exhaustive]
pub struct DirMirrorWithBackend<B> {
    /// The original [`DirMirror`].
    mirror: DirMirror,
    /// The backend to use for handling requests instead.
    backend: B,
}

/// A fatal error in a component that makes further execution impossible.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum FatalError {
    /// The initial open of the database failed.
    #[error("unable to open database: {path}: {err}")]
    DatabaseOpen {
        /// The path we tried to open the database at.
        path: PathBuf,
        /// The concrete error on why it failed.
        err: DatabaseError,
    },
    /// A fatal error originating from the operation module.
    #[error("fatal operation error: {0}")]
    Operation(#[from] OperationExecError),
    /// Internal error that should not happen.
    #[error("bug: {0}")]
    Bug(#[from] tor_error::Bug),
}

#[cfg(feature = "dir-plugin-backend")]
impl<B: DirBackendPlugin> DirMirrorWithBackend<B> {
    /// Creates a new [`DirMirrorWithBackend`] from a given [`DirMirror`] and
    /// a given [`DirBackendPlugin`].
    pub fn new(mirror: DirMirror, backend: B) -> Self {
        Self { mirror, backend }
    }

    /// Consumes this [`DirMirror`] by running endlessly in the current task.
    ///
    /// Be aware of the limitations and also see [`DirMirror::serve()`].
    pub async fn serve<S, T, E>(self, listener: S) -> Result<(), Infallible>
    where
        S: Stream<Item = Result<T, E>> + Unpin,
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        E: std::error::Error + 'static,
    {
        let res = crate::http::HttpServer::serve_backend(listener, self.backend).await;
        if let Err(e) = res {
            tracing::error!("HTTP backend failed unexpectedly: {e}");
        }
        Ok(())
    }
}

impl DirMirror {
    /// Creates a new [`DirMirror`] with a given set of configuration options.
    ///
    /// # Parameters
    ///
    /// * `path`: The [`PathBuf`] where the database is located.
    /// * `authorities`: The [`AuthorityContacts`] data structure for contacting authorities.
    /// * `schedule`: The [`DownloadScheduleConfig`] used for properly retrying downloads.
    /// * `tolerance`: The [`DirTolerance`] to tolerate clock skews.
    ///
    /// # Notes
    ///
    /// **Beware of [`DirTolerance::default()`]!**, as the default values are
    /// intended for clients, not directory mirrors.  Tolerances of several days
    /// are not recommended for directory mirrors.  Consider using something in
    /// the minute range instead, such as `60s`, which is what ctor uses.[^1]
    ///
    /// TODO DIRMIRROR: This is unacceptable for the actual release.  We **NEED**
    /// a proper way to configure this, such as with a `DirMirrorConfig` struct
    /// that can properly serialize from configuration files and such.  However,
    /// this task is not a trivial one and maybe one of the hardest parts of this
    /// entire development, as it would involve a radical change to many higher
    /// level crates.  The reason for this being, that we need a clean way to
    /// share "global" settings such as the list of authorities into various
    /// sub-configurations, such as the configuration for the directory mirror.
    /// We must not offer different configurations for the list of authorities
    /// for those different components, that would result in lots of boilerplate
    /// and potentially wrong execution given that those resources are affecting
    /// so many parts of the Tor protocol that a consistent view must be assumed
    /// in order to avoid surprising behavior.
    ///
    /// [^1]: <https://gitlab.torproject.org/tpo/core/tor/-/blob/0b20710/src/feature/nodelist/networkstatus.c#L1890>.
    pub fn new(
        path: PathBuf,
        authorities: AuthorityContacts,
        schedule: DownloadScheduleConfig,
        tolerance: DirTolerance,
    ) -> Self {
        Self {
            path,
            authorities,
            schedule,
            tolerance,
        }
    }

    /// Consumes the [`DirMirror`] by running endlessly in the current task.
    ///
    /// This method accepts a `listener`, which is a [`Stream`] yielding a
    /// [`Result`] in order to model a generic way of accepting incoming
    /// connections.  Think of `S` as the file descriptor you would call
    /// `accept(2)` upon if you were in C.  The idea behind this generic is,
    /// as outlined in the module documentation, that a [`DirMirror`] can
    /// handle incoming connections in multiple ways, such as by serving
    /// through an ordinary TCP socket or through a Tor circuit in combination
    /// with a `RELAY_BEGIN_DIR` cell.  How this is concretely done, is outside
    /// the scope of this crate; instead we provide the primitives making such
    /// flexibility possible.
    ///
    // TODO DIRMIRROR: can we change the listener to be a
    // Stream<Item = T> + Unpin instead of Stream<Item = Result<T, E>> + Unpin?
    // We expect the calling code to filter out any errors before handing
    // the stream over to DirMirror::serve().
    //
    // See https://gitlab.torproject.org/tpo/core/arti/-/merge_requests/4222#note_3437135
    pub async fn serve<S, T, E>(self, listener: S) -> Result<(), FatalError>
    where
        S: Stream<Item = Result<T, E>> + Unpin + Send + 'static,
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        E: std::error::Error + Send + 'static,
    {
        use tor_netdoc::doc::netstatus::md::NetworkStatusUnverified as Md;
        use tor_netdoc::doc::netstatus::plain::NetworkStatusUnverified as Plain;

        let pool = database::open(&self.path).map_err(|err| FatalError::DatabaseOpen {
            path: self.path,
            err,
        })?;

        let mut tasks = JoinSet::new();
        tasks.spawn(Self::dummy(listener));

        let rt = PreferredRuntime::current().map_err(|_| internal!("no runtime"))?;

        macro_rules! spawn_operate {
            ($flavor:ty) => {
                let pool = pool.clone();
                let tolerance = self.tolerance.clone();
                let authorities = self.authorities.clone();
                let rt = rt.clone();
                tasks.spawn(async {
                    operation::operate::<$flavor, SmallRng>(
                        pool,
                        tolerance,
                        HashSet::new(),
                        authorities,
                        rt,
                        rand::make_rng(),
                    )
                    .await
                    .map_err(|e| e.error.into())
                });
            };
        }
        spawn_operate!(Plain);
        spawn_operate!(Md);

        // Wait for the first task to fail fatally (hopefully not).
        // The use of a JoinSet automatically cancels the other tasks on drop.
        match tasks.join_next().await {
            Some(Ok(Ok(_))) => Err(internal!("task returned Ok(Void)?"))?,
            Some(Ok(Err(e))) => Err(e)?,
            // Handling the case of a panic'ed task as a Bug should be ok.
            Some(Err(_)) => Err(internal!("task panic'ed?"))?,
            None => Err(internal!("None despite spawning tasks?"))?,
        }
    }

    /// Dummy responder replying with status code 500.
    async fn dummy<S, T, E>(mut listener: S) -> Result<Void, FatalError>
    where
        S: Stream<Item = Result<T, E>> + Unpin + Send + 'static,
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        E: std::error::Error + Send + 'static,
    {
        use futures::StreamExt as _;
        use tokio::io::AsyncWriteExt as _;

        // TODO DIRMIRROR: Replace this with the real implementation
        while let Some(s) = listener.next().await {
            let mut s = match s {
                Ok(s) => s,
                Err(e) => {
                    tracing::debug!("{e:?}");
                    continue;
                }
            };

            let serve_dummy_response = async {
                s.write_all(b"HTTP/1.1 500 Internal Server Error\r\n\r\n")
                    .await?;
                s.flush().await?;

                Ok::<(), std::io::Error>(())
            };

            if let Err(e) = serve_dummy_response.await {
                tracing::debug!(e=?e, "failed to serve dirmirror connection");
            }
        }

        Err(internal!("listener closed?"))?
    }
}
