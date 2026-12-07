//! Adjust the number of allowed open files (see `RLIMIT_NOFILE` on Linux).

/// Attempt to raise the open file limit.
///
/// The limit is raised to the given `limit`,
/// but this limit is bounded by the hard maximum allowed for this process.
///
/// Does nothing if running on a non-unix platform,
/// or if `num` is lower than the current soft max.
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
pub fn raise_max(num: u64) -> std::io::Result<u64> {
    rlimit::increase_nofile_limit(num)
}
