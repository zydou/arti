//! Functionality related to retrying on errors in the context of tor-dirserver.
//!
//! Please checkout [`RetrySet`] and [`RetrySet::with()`] for more motivation
//! and examples of this module.

use std::{collections::BTreeMap, time::Instant};

use rand::{Rng, seq::SliceRandom};
use saturating_time::SaturatingTime;
use tor_basic_utils::retry::RetryDelay;

/// Priority-queue like wrapper around [`RetryDelay`].
///
/// Internally, it is implemented using a [`BTreeMap`] that is indexed by an
/// [`Instant`] (alongside a unique irrelevant randomized integer allowing for
/// duplicate Instant keys).
///
/// This is useful if you have an immutable set of keys and you want to
/// perform operations with them where a success leads to an improvement of their
/// reliability and an error to a decrease in their reliability.  A prime
/// example of this is the set of directory authority download endpoints, where
/// we want to maintain a separate [`RetryDelay`] for every endpoint.
///
/// Right now, the keys of this set are immutable once created.  This is not
/// necessarily a requirement of this concept but the status quo of this
/// implementation.
///
/// Interfacing applications utilize this data structure as follows:
/// 1. Initialize the [`RetrySet`] using [`RetrySet::new()`].
/// 2. Use [`RetrySet::with()`] alongside a function that returns a [`Result`].
#[derive(Debug, Clone)]
pub struct RetrySet<T>(BTreeMap<(Instant, usize), (T, RetryDelay)>);

/// Returned by [`RetrySet::new()`] if no values are provided.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ValuesAreEmpty;

/// Returned by [`RetrySet::with()`] to indicate the caller that no values will
/// be ready until `ready_at` has been reached.
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct NotReadyYet {
    /// The point in time when values will be ready again.
    pub ready_at: Instant,
}

impl<T: Eq> RetrySet<T> {
    /// Creates a new [`RetrySet`] from an iterator.
    ///
    /// The items in the provided iterator get randomized, meaning each item
    /// has a 1/n probability of being chosen in the first call of
    /// [`RetrySet::with()`].
    ///
    /// Duplicates are permitted.
    pub fn new<R: Rng>(
        values: impl Iterator<Item = T>,
        now: Instant,
        rng: &mut R,
    ) -> Result<Self, ValuesAreEmpty> {
        let mut values = values.into_iter().collect::<Vec<_>>();
        values.shuffle(rng);
        if values.is_empty() {
            Err(ValuesAreEmpty)?;
        }

        Ok(Self(
            values
                .into_iter()
                .enumerate()
                // Storing the key as (Instant, usize) allows to have the list
                // always sorted by the smallest Instant while allowing for
                // Instants to be duplicate, which is important.
                .map(|(idx, value)| ((now, idx), (value, RetryDelay::default())))
                .collect(),
        ))
    }

    /// Executes a function `f()`, with the earliest ready key.
    ///
    /// (When we say `f()` below, we mean the asynchronous closure returned by
    /// f; more on that limitation and why it is necessary is explained below)
    ///
    /// The inner async closure has access to the random number generator `rng`,
    /// in order to utilize the same rng for [`RetrySet::with()`] and the inner
    /// closure without running into issues of borrowing it twice as mutable.
    ///
    /// This is useful for executing an arbitrary function that uses the key as
    /// a parameter while always picking the key that has been the most reliable
    /// in terms of Ok results of previous invocations while maintaing proper
    /// timeouts for each key in the case of a failure and automatically
    /// switching on the next invocation, if possible.
    ///
    /// In more practical terms, this is a good error handling strategy when
    /// interacting with multiple directory endpoints, where we want to obtain
    /// the endpoint that has failed the least recently, alongside updating this
    /// value in the case of a failure, leading to an automatic switch to a
    /// different endpoint on the next invocation, as well as supporting proper
    /// timeouts if all endpoints failed in a recent timeframe, e.g. due to the
    /// system being offline.
    ///
    /// Each value has internally associated [`Instant`] and [`RetryDelay`]
    /// instances.  The [`Instant`] value defines when the value is ready to
    /// be used.  The best value is defined as the value with smallest
    /// [`Instant`] value.  If `now` is smaller than the [`Instant`] of the
    /// best value, `f()` is not executed and a [`NotReadyYet`] will be returned
    /// with the the [`Instant`] specifying when the next value will be ready.
    /// If the smallest [`Instant`] is shared by multiple values, the best
    /// value is determined in a random but stable fashion.
    ///
    /// At start, all values share the same [`Instant`] value.  Whenever `f()`
    /// returns an error, the value's ready value will be bumped to
    /// `now + delay`, with delay being determined by advancing the value's
    /// associated [`RetryDelay`].
    ///
    /// Whenever `f()` returns an [`Ok`], the [`RetryDelay`] of the best possible
    /// value gets reset.  It is debatable whether our strategy of fully
    /// resetting it is appropriate, but it is what the current API offers.
    ///
    /// It may seem a bit confusing why the interface accepts a synchronous
    /// closure returning an asynchronous closure.  Unfortunately, this is
    /// required due to a bug in the Rust compiler that leads to incorrectly
    /// assume the wrong lifetime bounds for asynchronous closure, despite the
    /// code being logically memory safe.
    /// <https://github.com/rust-lang/rust/issues/110338>
    ///
    /// Likewise, it may seem confusing on why we provide one parameter in the
    /// outer and one parameter in the inner closure.  However, I have tried
    /// **a lot** and this was the only way on how I could make this work from
    /// inside the `operation.rs` module.
    ///
    /// # Example
    ///
    /// ```
    /// use std::net::{SocketAddrV4, Ipv4Addr};
    /// use std::time::Instant;
    /// use rand::rngs::ThreadRng;
    /// use tor_dirserver::retry::{RetrySet, NotReadyYet};
    ///
    /// # tokio_test::block_on(async {
    ///
    /// async fn download(_endpoint: &SocketAddrV4) -> Result<(), ()> {
    ///   // We could now download something here ...
    ///   // A failure would lead the caller to immediately retry all the
    ///   // remaining endpoints.  If they also fail, the caller will wait until
    ///   // the smallest ready time has been reached again.
    ///   Ok(())
    /// }
    ///
    /// let endpoints = [
    ///   SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8080),
    ///   SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8081),
    /// ];
    /// let rng = &mut ThreadRng::default();
    /// let mut set = RetrySet::new(endpoints.iter(), Instant::now(), rng).unwrap();
    ///
    /// for _ in 0..16 {
    ///   match set.with(Instant::now(), rng, |endpoint| async |_rng| { download(endpoint).await }).await {
    ///     Ok(Ok(())) => {}, // Download succeeded,
    ///     Ok(Err(())) => {}, // Download failed,
    ///     Err(NotReadyYet { ready_at, .. }) => {
    ///       tokio::time::sleep(Instant::now().duration_since(ready_at)).await;
    ///     }
    ///   }
    /// }
    ///
    /// # })
    /// ```
    // TODO if we promote RetrySet, consider overhauling its API so it works with sync
    // too, or maybe use a guard, or something.
    // https://gitlab.torproject.org/tpo/core/arti/-/merge_requests/4737#note_3509827
    pub async fn with<R, F, F2, U, E>(
        &mut self,
        now: Instant,
        rng: &mut R,
        f: F,
    ) -> Result<Result<U, E>, NotReadyYet>
    where
        R: Rng,
        F: FnOnce(&T) -> F2,
        F2: AsyncFnOnce(&mut R) -> Result<U, E>,
    {
        let ((mut ready_at, idx), (value, mut retry_delay)) =
            self.0.pop_first().expect("RetrySet must not be empty"); // Ensured by new().

        let res = if now < ready_at {
            Err(NotReadyYet { ready_at })
        } else {
            match f(&value)(rng).await {
                Ok(x) => {
                    retry_delay.reset();
                    Ok(Ok(x))
                }
                Err(e) => {
                    ready_at = now.saturating_add(retry_delay.next_delay(rng));
                    Ok(Err(e))
                }
            }
        };

        self.0.insert((ready_at, idx), (value, retry_delay));
        res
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
    use std::time::Duration;
    use tor_basic_utils::test_rng::testing_rng;
    use web_time_compat::InstantExt;

    macro_rules! get_with {
        ($set:ident, $rng:ident) => {
            async |now, f: &dyn Fn(i32) -> Result<i32, i32>| {
                $set.with(now, $rng, |i| async |_rng| f(**i)).await
            }
        };
    }

    /// Tests whether RetrySet picks the proper value, i.e. the one with the
    /// smallest ready_at iff now >= ready_at.
    #[tokio::test]
    async fn retry_set_correct_pick() {
        let now = Instant::get();
        let prev_now = now - Duration::from_secs(30);
        let rng = &mut testing_rng();
        let mut set = RetrySet::new([1, 2].iter(), now, rng).unwrap();

        let mut with = get_with!(set, rng);

        // Executing this at now should yield the best result.
        let cur = with(now, &|i| Ok(i)).await.unwrap().unwrap();

        // We should not get anything if we are in the past, for whatever reason.
        assert_eq!(
            with(prev_now, &|_| unreachable!()).await.unwrap_err(),
            NotReadyYet { ready_at: now }
        );

        // Because the previous inner run succeeded, calling with() again should
        // return the same.
        let cur1 = with(now, &|i| Ok(i)).await.unwrap().unwrap();
        assert_eq!(cur, cur1);

        // Now, if the inner fails, we should get a new value in the subsequent
        // run.
        with(now, &|i| Err(i)).await.unwrap().unwrap_err();

        // We let it fail again because then, both values should no longer be
        // reachable afterwards, as we have never advanced now.
        let cur1 = with(now, &|i| Err(i)).await.unwrap().unwrap_err();
        assert_ne!(cur, cur1);

        // Now, we should get a NotReady in any case for now.
        let err = match with(now, &|_| unreachable!()).await {
            Err(NotReadyYet { ready_at }) => ready_at,
            x => panic!("want NotReadyYet, got {x:?}"),
        };

        // If we set now to the next possible ready_at, it should work again.
        let now = err;
        with(now, &|i| Ok(i)).await.unwrap().unwrap();
    }

    /// Tests whether RetrySet properly resets RetryDelay in the success case.
    #[tokio::test]
    async fn retry_set_reset() {
        let original_now = Instant::get();
        let mut now = original_now;
        let rng = &mut testing_rng();
        let mut set = RetrySet::new([1].iter(), now, rng).unwrap();

        let mut with = get_with!(set, rng);

        for _ in 0..1000 {
            with(now, &|i| Err(i)).await.unwrap().unwrap_err();
            let ready_at = match with(now, &|i| Err(i)).await {
                Err(NotReadyYet { ready_at }) => ready_at,
                x => panic!("want NotReadyYet, got {x:?}"),
            };
            now = ready_at;
        }

        // After 1000 runs, now() should be very far off from original_now.
        let hours_off = now.duration_since(original_now).as_secs() / 60 / 60;
        assert!(hours_off > 1000); // This is a big under-estimation actually.

        // Now, if we succeed once and fail again ...
        let original_now = now;
        with(now, &|i| Ok(i)).await.unwrap().unwrap();
        with(now, &|i| Err(i)).await.unwrap().unwrap_err();
        let ready_at = match with(now, &|i| Err(i)).await {
            Err(NotReadyYet { ready_at }) => ready_at,
            x => panic!("want NotReadyYet, got {x:?}"),
        };
        now = ready_at;

        let seconds_off = now.duration_since(original_now).as_secs();
        assert!(seconds_off < 10); // This is a big over-estimation actually.
    }
}
