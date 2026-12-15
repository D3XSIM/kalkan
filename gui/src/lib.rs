//! # kalkan-gui
//!
//! The window system and the apps of the Kalkan desktop, as a library of pure,
//! safe Rust that runs the same on the host (where it is tested) and in the
//! desktop process.
//!
//! The desktop process itself (`user/desktop`) only moves data between the
//! kernel and this crate: it feeds input events in, asks for rectangles to be
//! drawn into a buffer of ordinary memory, and copies the buffer to the screen.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(test)]
extern crate std;

pub mod apps;
pub mod canvas;
pub mod desktop;
pub mod dirty;
pub mod font;
#[rustfmt::skip]
mod fontdata;
pub mod geom;
pub mod icons;
pub mod input;
pub mod sdf;
pub mod system;
pub mod text;
pub mod theme;
pub mod wallpaper;

pub use canvas::Canvas;
pub use desktop::Desktop;
pub use geom::{Point, Rect};
