// SPDX-License-Identifier: MIT

//! HTTP/3 wire protocol: constants, varints, frames, SETTINGS, and fields.

pub mod capsule;
pub mod code;
pub mod frame;
pub mod headers;
pub mod settings;
pub use netune_quic::wire::varint;

pub use capsule::{Capsule, CapsuleError, MAX_CAPSULE_VALUE};
pub use frame::{Frame, FrameError};
pub use headers::{ExtendedConnectProtocol, HeaderError, RequestHeaderOrder};
pub use settings::{Settings, SettingsError};
