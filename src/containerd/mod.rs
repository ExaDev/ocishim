//! The containerd side of `containerd-shim-fabric-v2`: the ttrpc transport, the task service, its events, and the command line containerd starts the shim with.
//!
//! Written against containerd v2.4.4 (<https://github.com/containerd/containerd/tree/v2.4.4>) and ttrpc v1.2.10 (<https://github.com/containerd/ttrpc/tree/v1.2.10>).

pub mod events;
pub mod launch;
pub mod log;
pub mod proto;
pub mod rootfs;
pub mod share;
pub mod spec;
pub mod stand_in;
pub mod stdio;
pub mod task;
pub mod ttrpc;
