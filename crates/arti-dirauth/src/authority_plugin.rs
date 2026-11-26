//! Arti consensus method plugin for C Tor
//!
//! Implements `authority-plugin.md` pursuant to `doc/dev/notes/dirauth-sketch.md`.
//!
//! This is the actual implementation.

use std::collections::HashSet;
use std::time::SystemTime;

use anyhow::{Context as _, anyhow};
use derive_deftly::{Deftly, define_derive_deftly};
use digest::Digest as _;
use educe::Educe;
use itertools::Itertools as _;
use paste::paste;

use tor_checkable::TimeBound as _;
use tor_dirauth::consensus;
use tor_error::{Bug, ErrorReport as _, HasKind as _, internal};
use tor_llcrypto::d::Sha256;
use tor_netdoc::{
    derive_deftly_template_ItemValueParseable, derive_deftly_template_NetdocParseable,
    doc::netstatus::{self, ConsensusMethod},
    doc::routerdesc::{RouterDesc, RouterDescUnverified},
    encode::{NetdocEncodable, encode_netdoc_unsigned},
    parse2::{self, NetdocParseable, NetdocParseableUnverified as _},
    types::{Base64Fingerprint, Ed25519Public, Fingerprint, FixedB64, Iso8601TimeNoSp, Nickname},
};

#[macro_use]
mod utils;
mod compute_consensus;
mod compute_mds;

use utils::{CTorAnnotated, FilenameOrStdio, Writing};

/// Options and arguments to plugin invocation
#[derive(Debug, clap::Parser)]
#[command(after_help =
//
"For details of semantics, exit status, input/output formats, etc., see the spec:
   arti-authority-plugin dump-spec
Latest version:
   https://gitlab.torproject.org/tpo/core/arti/-/blob/main/crates/arti-dirauth/authority-plugin.md
"
)]
struct CliArgs {
    /// Log level, defaults to DEBUG
    #[arg(long, default_value = "debug")]
    log_level: tracing_subscriber::filter::LevelFilter,

    /// Operation verb and its arguments
    #[command(subcommand)]
    op: CliOperation,
}

/// Operation verb and its arguments
#[derive(Debug, Clone, clap::Subcommand)]
enum CliOperation {
    /// `list-methods`, "mode 1"
    ListMethods {
        /// Output file
        #[arg(short = 'o')]
        output: FilenameOrStdio,
    },

    /// `compute-mds`, "mode 2"
    ComputeMds {
        /// Nominal time (for routerdesc verification)
        #[arg(short = 't')]
        nominal_time: Iso8601TimeNoSp,

        /// Microdescriptors out
        #[arg(short = 'i')]
        input: Vec<FilenameOrStdio>,

        /// Microdescriptors out
        #[arg(long)]
        mds_out: FilenameOrStdio,

        /// Metadata out
        #[arg(long)]
        meta_out: FilenameOrStdio,
    },

    /// `compute-consensus`, "mode 3"
    ComputeConsensus {
        /// Trusted authority keys
        #[arg(long)]
        ids: FilenameOrStdio,

        /// Votes
        #[arg(long)]
        votes: Vec<FilenameOrStdio>,

        /// plain consensus out
        #[arg(long)]
        plain_out: FilenameOrStdio,

        /// md consensus out
        #[arg(long)]
        md_out: FilenameOrStdio,

        /// Nominal time (for verification), not passed by C Tor
        #[arg(short = 't')]
        nominal_time: Option<Iso8601TimeNoSp>,
    },

    /// Print the specification to stdout, in markdown format
    //
    // This is to save us from having to document everything again here.
    // Instead, this can be regarded as part of the program's help output.
    // Our help output has a link to the rendered version in gitlab
    // (`after_help` attribute on `CliArgs`)
    DumpSpec {},

    /// Test a log message at each log level
    //
    // There is no automatically run test for this.  Doing it in `#[test]` is complicated.
    // It would involve forking and re-invoking, because the tracing logging is a global.
    // We'd also need to somehow capture ourselves what *actually* goes to stderr,
    // bypassing #[test]'s stderr capturing arrangements.
    TestLogging {},
}

/// Top-level error - program exits with this, or `Ok(())`
#[derive(Debug, thiserror::Error)]
enum CliError {
    /// Invalid operation or usage
    #[error("invalid operation or usage")]
    InvalidInputs(#[source] anyhow::Error),

    /// Unsupported consensus method
    #[error("fall back to C Tor")]
    #[allow(dead_code)] // TODO DIRAUTH
    UnsupportedConsensusMethod(#[from] consensus::UnsupportedConsensusMethod),

    /// Operational error
    #[error("failed")]
    OperationalError(#[source] anyhow::Error),
}

//==================== implementations ====================

/// Actual implementation of the plugin's invocations
///
/// Split off for ease of testing.
fn plugin_impl(args: CliArgs) -> Result<(), CliError> {
    match args.op {
        CliOperation::ListMethods { output } => output.write(|w| {
            for m in consensus::SupportedConsensusMethod::iter_all() {
                writeln!(w, "{m}")?;
            }
            Ok(())
        }),
        CliOperation::ComputeMds {
            nominal_time,
            input,
            mds_out,
            meta_out,
        } => {
            let mut mds_out = mds_out.start_writing()?;
            let mut meta_out = meta_out.start_writing()?;
            let mut processor =
                compute_mds::Processor::new(*nominal_time, &mut mds_out, &mut meta_out);
            for i in input {
                processor.process_input(&i.read_entire()?.netdoc_parse2())?;
            }
            mds_out.finish()?;
            meta_out.finish()?;
            Ok(())
        }
        CliOperation::ComputeConsensus {
            ids,
            votes,
            plain_out,
            md_out,
            nominal_time,
        } => {
            let votes: Vec<_> = votes.iter().map(|v| v.read_entire()).try_collect()?;
            let votes: Vec<_> = votes.iter().map(|v| v.netdoc_parse2()).collect();
            let outputs = compute_consensus::read_compute(
                nominal_time.as_deref().copied().unwrap_or_else(|| {
                    #[allow(clippy::disallowed_methods)] // we don't care about wasm here
                    {
                        SystemTime::now()
                    }
                }),
                &ids.read_entire()?.netdoc_parse2(),
                &votes,
            )?;
            macro_rules! output { { $flav:ident } => { paste! {
                let mut out_file = [<$flav _out>].start_writing()?;
                out_file.write_netdocs([&outputs.$flav])?;
                out_file.finish()?;
            } } }
            output! { plain }
            output! { md }
            Ok(())
        }

        CliOperation::DumpSpec {} => {
            print!("{}", include_str!("../authority-plugin.md"));
            Ok(())
        }

        CliOperation::TestLogging {} => {
            macro_rules! l { { $level:ident } => {
                tracing::$level!("log message, level {}", stringify!($level));
            } }
            l!(trace);
            l!(debug);
            l!(info);
            l!(warn);
            l!(error);
            Ok(())
        }
    }
}

/// Entrypoint for the Arti-in-C-Tor consensus method plugin
pub fn plugin_main() {
    match (|| {
        // Ideally the language would provide a way to do this, but it's unstable and in flux.
        //  https://doc.rust-lang.org/nightly/unstable-book/compiler-flags/on-broken-pipe.html
        //  https://github.com/rust-lang/rust/issues/97889#issuecomment-3982126714
        //
        // Testing this would be very complicated, but it's pretty trivial.
        #[cfg(unix)]
        unsafe {
            libc::signal(libc::SIGPIPE, libc::SIG_DFL);
        }

        let args = <CliArgs as clap::Parser>::try_parse()
            .context("invalid arguments")
            .map_err(CliError::InvalidInputs)?;

        {
            use tracing_subscriber::{
                self as ts,
                layer::{Layer as _, SubscriberExt as _},
                util::SubscriberInitExt as _,
            };

            ts::registry()
                .with(
                    ts::fmt::layer()
                        .compact()
                        .with_ansi(false)
                        .with_target(false)
                        .with_writer(std::io::stderr)
                        .with_timer(ts::fmt::time::SystemTime)
                        .with_filter(args.log_level),
                )
                .try_init()
                .context("set up logging")
                .map_err(CliError::OperationalError)?;
        }

        plugin_impl(args)
    })() {
        Ok(()) => {}
        Err(e) => {
            eprintln!("arti-authority-plugin: error: {}", e.report());
            std::process::exit(i32::from(e.exit_status()));
        }
    }
}

impl CliError {
    /// Exit status corresponding to this error, as per `authority-plugin.md`
    ///
    /// Returns `u8` because that's what Unix processes can exit,
    /// `std::process:exit`'s `i32` argument notwithstanding.
    fn exit_status(&self) -> u8 {
        use CliError as E;
        match self {
            E::InvalidInputs { .. } => 8,
            E::UnsupportedConsensusMethod { .. } => 10,
            E::OperationalError { .. } => 32,
        }
    }
}

impl From<Bug> for CliError {
    fn from(bug: Bug) -> Self {
        CliError::OperationalError(bug.into())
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
    use super::*;
    use itertools::chain;

    pub(super) fn test_invocation<'i>(
        args: impl IntoIterator<Item = &'i str>,
    ) -> anyhow::Result<()> {
        let args = clap::Parser::try_parse_from(chain!(["authority-plugin"], args))
            .context("parse args")?;
        plugin_impl(args).context("execute")?;
        Ok(())
    }
}
