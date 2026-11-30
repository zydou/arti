//! The `identity` subcommand.

use anyhow::Context;
use clap::Args;
use serde::Serialize;
use tor_keymgr::{KeyMgr, KeystoreSelector};
use tor_relay_crypto::pk::{RelayIdentityKeypair, RelayIdentityRsaKeypair};

use crate::cli;
use crate::keys::{RelayIdentityKeypairSpecifier, RelayIdentityRsaKeypairSpecifier};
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

/// The relay identity fingerprints.
#[derive(Serialize)]
struct Fingerprints {
    /// Ed25519 identity, in unpadded base64. None if not found.
    ed25519: Option<String>,
    /// RSA identity, in uppercase hex. None if not found.
    rsa: Option<String>,
}

/// Run the identity subcommand.
pub(crate) fn run(args: &IdentityArgs, global_args: &cli::GlobalArgs) -> anyhow::Result<()> {
    let config = crate::load_config(global_args)?;
    let state_path = config.storage.state_dir(&crate::config::base_resolver())?;
    let keymgr = InertTorRelay::create_keymgr(&state_path, config.storage.permissions())
        .context("Failed to create key manager")?;

    // Attempt to generate the identity key.
    if args.generate {
        generate_identity(&keymgr, args.overwrite)?;
    }

    print_fingerprints(&keymgr, args.json)
}

/// Generate the Ed25519 and RSA identity keys.
///
/// Existing keys are only replaced if `overwrite` is set.
fn generate_identity(keymgr: &KeyMgr, overwrite: bool) -> anyhow::Result<()> {
    let ed_spec = RelayIdentityKeypairSpecifier::new();
    let rsa_spec = RelayIdentityRsaKeypairSpecifier::new();

    let mut rng = tor_llcrypto::rng::CautiousRng;
    let selector = KeystoreSelector::default();
    keymgr
        .generate::<RelayIdentityKeypair>(&ed_spec, selector, &mut rng, overwrite)
        .context("Failed to generate the Ed25519 identity key (use --overwrite to replace it)")?;
    keymgr
        .generate::<RelayIdentityRsaKeypair>(&rsa_spec, selector, &mut rng, overwrite)
        .context("Failed to generate the RSA identity key (use --overwrite to replace it)")?;

    Ok(())
}

/// Print the Ed25519 and RSA identity fingerprints.
#[allow(clippy::print_stdout)]
fn print_fingerprints(keymgr: &KeyMgr, json: bool) -> anyhow::Result<()> {
    let fingerprints = get_fingerprints(keymgr)?;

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

/// Get the fingerprint of each identity key that exists.
fn get_fingerprints(keymgr: &KeyMgr) -> anyhow::Result<Fingerprints> {
    let ed_kp = keymgr.get::<RelayIdentityKeypair>(&RelayIdentityKeypairSpecifier::new())?;
    let rsa_kp = keymgr.get::<RelayIdentityRsaKeypair>(&RelayIdentityRsaKeypairSpecifier::new())?;

    Ok(Fingerprints {
        ed25519: ed_kp.map(|kp| kp.to_ed25519_id().to_string()),
        rsa: rsa_kp.map(|kp| {
            kp.to_rsa_identity()
                .as_bytes()
                .iter()
                .map(|b| format!("{b:02X}"))
                .collect()
        }),
    })
}
