// SPDX-License-Identifier: MIT

//! Client-side QUIC session metadata for 0-RTT.
//!
//! TLS tickets are owned by rustls' resumption store. This cache holds the
//! adjacent QUIC transport parameters a client needs before the handshake:
//! stream limits, receive windows and datagram capability. It is keyed by the
//! server name that produced the authenticated session.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use crate::wire::transport_parameters::TransportParameters;

const MAX_SESSION_CACHE_ENTRIES: usize = 256;

#[derive(Default)]
struct CacheState {
    entries: HashMap<String, TransportParameters>,
    order: VecDeque<String>,
}

/// Bounded in-memory cache of peer QUIC transport parameters keyed by server name for 0-RTT resumption.
#[derive(Clone, Default)]
pub struct SessionCache {
    state: Arc<Mutex<CacheState>>,
}

impl std::fmt::Debug for SessionCache {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SessionCache")
            .field(
                "entries",
                &self
                    .state
                    .lock()
                    .map(|state| state.entries.len())
                    .unwrap_or(0),
            )
            .finish()
    }
}

impl SessionCache {
    /// Create an empty session cache.
    pub fn new() -> Self {
        Self::default()
    }

    /// Look up cached peer transport parameters for `server_name`.
    pub fn get(&self, server_name: &str) -> Option<TransportParameters> {
        self.state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .entries
            .get(server_name)
            .cloned()
    }

    pub(crate) fn insert(&self, server_name: &str, parameters: TransportParameters) {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        let key = server_name.to_string();
        if let Some(slot) = state.entries.get_mut(&key) {
            *slot = parameters;
            return;
        }
        while state.entries.len() >= MAX_SESSION_CACHE_ENTRIES {
            let Some(oldest) = state.order.pop_front() else {
                state.entries.clear();
                break;
            };
            state.entries.remove(&oldest);
        }
        state.order.push_back(key.clone());
        state.entries.insert(key, parameters);
    }
}
