//! Listener-wide resources and task shutdown shared by TCP and QUIC.
use std::net::SocketAddr;
use std::sync::Arc;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::ServerConfig;
use crate::config::{ListenerEvent, emit_listener};

/// Runtime state exists only for a serving listener. Cloning configuration
/// cannot accidentally share permits with another listener.
#[derive(Debug)]
pub(crate) struct Listener {
    config: ServerConfig,
    connections: Arc<Semaphore>,
    slots: Arc<Semaphore>,
    pub(crate) buffered: Arc<Semaphore>,
}

impl std::ops::Deref for Listener {
    type Target = ServerConfig;
    fn deref(&self) -> &ServerConfig {
        &self.config
    }
}

impl ServerConfig {
    pub(crate) fn listening(self) -> Arc<Listener> {
        Arc::new(Listener {
            connections: Arc::new(Semaphore::new(self.max_connections)),
            slots: Arc::new(Semaphore::new(self.max_active_exchanges)),
            buffered: Arc::new(Semaphore::new(self.max_buffered_body_bytes)),
            config: self,
        })
    }
}

impl Listener {
    pub(crate) fn try_exchange(&self) -> Option<OwnedSemaphorePermit> {
        self.slots.clone().try_acquire_owned().ok()
    }

    fn active_connections(&self) -> usize {
        self.max_connections - self.connections.available_permits()
    }

    pub(crate) fn try_connection(&self, peer: SocketAddr) -> Option<OwnedSemaphorePermit> {
        match self.connections.clone().try_acquire_owned() {
            Ok(permit) => Some(permit),
            Err(_) => {
                emit_listener(
                    &self.listener_sink,
                    ListenerEvent::Shed {
                        peer,
                        active: self.active_connections(),
                        max: self.max_connections,
                    },
                );
                None
            }
        }
    }

    pub(crate) fn reaped(&self, result: Result<(), tokio::task::JoinError>) {
        if let Err(error) = result {
            emit_listener(
                &self.listener_sink,
                ListenerEvent::TaskFailed {
                    error: error.to_string(),
                },
            );
        }
    }

    pub(crate) async fn drain(
        &self,
        signal: tokio::sync::watch::Sender<bool>,
        mut tasks: tokio::task::JoinSet<()>,
    ) {
        let deadline = tokio::time::sleep(self.drain_timeout);
        tokio::pin!(deadline);
        signal.send_replace(true);
        emit_listener(
            &self.listener_sink,
            ListenerEvent::DrainStarted {
                inflight: self.active_connections(),
            },
        );
        while !tasks.is_empty() {
            tokio::select! {
                biased;
                Some(done) = tasks.join_next() => self.reaped(done),
                () = &mut deadline => {
                    emit_listener(&self.listener_sink, ListenerEvent::DrainExpired { aborted: tasks.len() });
                    tasks.shutdown().await;
                    break;
                }
            }
        }
    }
}

/// Resolve when the listener starts draining.
///
/// A watch channel rather than a shared flag: a flag would have to be polled, and a connection that
/// is idle in a read would never poll it — which is exactly the connection a drain most needs to
/// reach.
pub(crate) async fn wait_for_drain(mut drain: tokio::sync::watch::Receiver<bool>) {
    // The sender is dropped when the listener ends; either fact means "stop accepting".
    if *drain.borrow() {
        return;
    }
    while drain.changed().await.is_ok() {
        if *drain.borrow() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn drain_expires_once_and_releases_the_connection() {
        let observer = Arc::new(crate::CollectingListenerObserver::new(8));
        let listener = ServerConfig::for_tests()
            .with_listener_sink(observer.clone())
            .listening();
        let peer = SocketAddr::from(([127, 0, 0, 1], 80));
        let permit = listener.try_connection(peer).expect("available");
        let (signal, rx) = tokio::sync::watch::channel(false);
        let mut tasks = tokio::task::JoinSet::new();
        tasks.spawn(async move {
            let _permit = permit;
            wait_for_drain(rx).await;
            std::future::pending::<()>().await;
        });
        listener.drain(signal, tasks).await;
        assert_eq!(listener.active_connections(), 0);
        assert!(matches!(
            observer.take().as_slice(),
            [
                ListenerEvent::DrainStarted { inflight: 1 },
                ListenerEvent::DrainExpired { aborted: 1 }
            ]
        ));
    }
}
