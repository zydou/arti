//! Helpers for converting ssh_key's RSA types to those in the RSA crate.
//!
//! Possibly, these belong in ssh_key, but that's a fork that we are hoping
//! will eventually be unnecessary.
//!
//! The functions here all run in variable time, depending on the key length.

use rsa::traits::{PrivateKeyParts as _, PublicKeyParts as _};
use ssh_key::Mpint;
use zeroize::Zeroizing;

/// Convert a bigint from the `mpint` format used by `ssh_key` into the boxed `crypto_bigint`
/// expected by `rsa`.
///
/// This is a variable-time function: do not use it outside of this module!
/// See comment about why it is not too bad.
fn mp_to_crypto(v: &Mpint) -> Result<rsa::BoxedUint, rsa::Error> {
    // This is a variable-time conversion; it potentially leaks the length of the input.
    //
    // This should be relatively safe, though,
    // since we aren't doing this conversion in a tight loop
    // or in response to a quickly-answered request:
    // We're doing this when we load keys, which we do at startup, and asynchronously.
    //
    // (Also, the ssh_key code didn't load the key in constant time anyway.)
    Ok(rsa::BoxedUint::from_be_slice_vartime(
        v.as_positive_bytes().ok_or(rsa::Error::InvalidArguments)?,
    ))
}

/// Convert a bigint from the `crypto_bigint` format to the `mpint` format used by `ssh_key`.
fn crypto_to_mp(v: &rsa::BoxedUint) -> Result<Mpint, ssh_key::Error> {
    let bytes = Zeroizing::new(v.to_be_bytes());
    Mpint::from_positive_bytes(&bytes)
}

/// Convert an [`rsa::PublicKey`] into an [`ssh_key::public::RsaPublicKey`].
pub(crate) fn pubkey_to_ssh(
    key: &rsa::PublicKey,
) -> Result<ssh_key::public::RsaPublicKey, ssh_key::Error> {
    Ok(ssh_key::public::RsaPublicKey {
        e: crypto_to_mp(key.e())?,
        n: crypto_to_mp(key.n())?,
    })
}

/// Convert an [`ssh_key::public::RsaPublicKey`] into an [`rsa::PublicKey`].
pub(crate) fn pubkey_to_rsa(
    key: &ssh_key::public::RsaPublicKey,
) -> Result<rsa::PublicKey, rsa::Error> {
    // We'll allow an RSA key between 1024 and 4096 bits here.
    rsa::PublicKey::new_with_size_limits(mp_to_crypto(&key.n)?, mp_to_crypto(&key.e)?, 1024..=4096)
}

/// Convert an [`rsa::PrivateKey`] into an [`ssh_key::private::RsaKeypair`].
pub(crate) fn keypair_to_ssh(
    key: &rsa::PrivateKey,
) -> Result<ssh_key::private::RsaKeypair, ssh_key::Error> {
    // "iqmp" is "inverse of q modulo p" which is the same as qinv.
    // We use "retrieve" to convert it back from montgomery form.
    let iqmp = key.qinv().ok_or(ssh_key::Error::Crypto)?.retrieve();

    // p and q are stored as montgomery parameter sets; they are the "modulus" of the set.
    let p = key.p().ok_or(ssh_key::Error::Crypto)?.modulus();
    let q = key.q().ok_or(ssh_key::Error::Crypto)?.modulus();

    let private = ssh_key::private::RsaPrivateKey {
        d: crypto_to_mp(key.d())?,
        iqmp: crypto_to_mp(&iqmp)?,
        p: crypto_to_mp(p)?,
        q: crypto_to_mp(q)?,
    };
    let public = pubkey_to_ssh(key.as_public_key())?;

    Ok(ssh_key::private::RsaKeypair { public, private })
}

/// Convert an [`ssh_key::private::RsaKeypair`] into an [`rsa::PrivateKey`].
pub(crate) fn keypair_to_rsa(
    key: &ssh_key::private::RsaKeypair,
) -> Result<rsa::PrivateKey, rsa::Error> {
    // Note: using `from_components` here enforces the requirements that:
    // - len(p) == len(q) == len(n)/2
    // - 2 ≤ e ≤ 0x1_ffff_ffff
    //
    // Those are reasonable,
    // but if we need to import anything that doesn't obey those restrictions,
    // we need to revisit our choice of methods.
    //
    // The rsa crate knows enough to ensure that `d`, `p`, and `q` are all extended to the right length,
    // so that if we _did_ load shorter integers, they'll get extended here,
    // and all the remaining RSA operations will be in constant time.
    rsa::PrivateKey::from_components(
        mp_to_crypto(&key.public.n)?,
        mp_to_crypto(&key.public.e)?,
        mp_to_crypto(&key.private.d)?,
        vec![mp_to_crypto(&key.private.p)?, mp_to_crypto(&key.private.q)?],
    )
}
