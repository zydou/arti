//! The `identity` subcommand.

use anyhow::Context;
use clap::Args;

use crate::cli;
use crate::relay::InertTorRelay;

/// Arguments for the identity subcommand.
#[derive(Clone, Debug, Args)]
pub(crate) struct IdentityArgs {
    /// Generate the identity keys.
    #[arg(long)]
    pub(crate) generate: bool,

    /// Replace existing identity keys.
    #[arg(long, requires = "generate")]
    pub(crate) overwrite: bool,

    /// Print the fingerprints in JSON format.
    #[arg(long)]
    pub(crate) json: bool,
}

/// Run the identity subcommand.
pub(crate) fn run(args: &IdentityArgs, global_args: &cli::GlobalArgs) -> anyhow::Result<()> {
    let config = crate::load_config(global_args)?;
    let relay = InertTorRelay::new(config, crate::config::base_resolver())
        .context("Failed to initialize the relay")?;

    // Attempt to generate the identity key.
    if args.generate {
        relay
            .generate_identity(args.overwrite)
            .context("Failed to generate identity (use --overwrite to replace existing keys)")?;
    }

    print_fingerprints(&relay, args.json)
}

/// Print the Ed25519 and RSA identity fingerprints.
#[allow(clippy::print_stdout)]
fn print_fingerprints(relay: &InertTorRelay, json: bool) -> anyhow::Result<()> {
    let fingerprints = relay.identity_fingerprints()?;

    if json {
        println!("{}", serde_json::to_string(&fingerprints)?);
        return Ok(());
    }

    match fingerprints.ed25519 {
        Some(fp) => println!("Ed25519: {fp}"),
        None => println!("No Ed25519 identity key found"),
    }
    match fingerprints.rsa {
        Some(fp) => println!("RSA: {fp}"),
        None => println!("No RSA identity key found"),
    }

    Ok(())
}
