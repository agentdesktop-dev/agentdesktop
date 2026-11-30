//! The channel between the helper of a launch in a WSL distro and the
//! Windows daemon: one byte stream over the helper's pipes carries many
//! streams (box connections to the relay, ssh agent connections) and the
//! launch's reports. This module has no I/O of its own beyond the two
//! halves it is given.

mod codec;
mod mux;

pub(crate) use codec::*;
pub(crate) use mux::*;

#[cfg(test)]
pub(crate) mod wire;

#[cfg(test)]
mod codec_tests;
#[cfg(test)]
mod model_tests;
#[cfg(test)]
mod mux_tests;
