# tor-relay-stats

`tor-relay-stats`: Statistics and history that a relay keeps.

## Overview

This crate is part of [Arti](https://gitlab.torproject.org/tpo/core/arti/), a
project to implement [Tor](https://www.torproject.org/) in Rust.

A relay records some statistics and metrics about itself so that it can include
non-sensitive information in the documents it publishes, report performance
indicators to the relay operator, and implement security features such as DoS
protections. This crate holds those records:

  * `bwhist`: The bandwidth history, from which the "observed" bandwidth of
    the relay descriptor is computed.

This crate only stores and computes. It is updated by other crates using it
to generate those stats.

License: MIT OR Apache-2.0
