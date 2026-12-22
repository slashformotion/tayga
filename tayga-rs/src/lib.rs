/*
 *  lib.rs -- Rust port of TAYGA
 *
 *  A port of TAYGA <https://github.com/apalrd/tayga> to Rust.
 *  The C sources are the specification; module comments cite the
 *  C file and function each item mirrors.
 */

pub mod addrmap;
pub mod config;
pub mod dynamic;
pub mod log;
pub mod nat64;
pub mod netlink;
pub mod server;
pub mod sys;
pub mod tun;
pub mod types;
