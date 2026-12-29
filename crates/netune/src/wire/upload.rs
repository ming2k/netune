//! One cancellable request writer. Its successful output is the only proof
//! that a split HTTP/1 write half may be reunited with its reader.
use crate::error::NetError;
use netune_trace::DiagnosticPhase;
use std::time::Duration;
use tokio::sync::oneshot;

pub(super) struct Upload<T> {
    running: Option<(
        tokio::task::AbortHandle,
        oneshot::Receiver<Result<T, NetError>>,
    )>,
    output: Option<T>,
}

impl<T> Drop for Upload<T> {
    fn drop(&mut self) {
        if let Some((handle, _)) = self.running.take() {
            handle.abort();
        }
    }
}

impl<T: Send + 'static> Upload<T> {
    pub(super) fn spawn(
        future: impl Future<Output = Result<T, NetError>> + Send + 'static,
    ) -> Self {
        let (tx, rx) = oneshot::channel();
        let task = tokio::spawn(async move {
            let _ = tx.send(future.await);
        });
        Self {
            running: Some((task.abort_handle(), rx)),
            output: None,
        }
    }

    #[cfg(feature = "http2")]
    pub(super) fn complete(output: T) -> Self {
        Self {
            running: None,
            output: Some(output),
        }
    }

    pub(super) fn release(&mut self) {
        if let Some((handle, _)) = self.running.take() {
            handle.abort();
        }
        self.output = None;
    }

    pub(super) fn succeeded(&self) -> bool {
        self.output.is_some()
    }

    fn aborted() -> NetError {
        NetError::Protocol("request upload task aborted".into())
    }

    pub(super) fn check(&mut self) -> Result<(), NetError> {
        let Some((_, rx)) = self.running.as_mut() else {
            return Ok(());
        };
        let result = match rx.try_recv() {
            Ok(result) => result,
            Err(oneshot::error::TryRecvError::Closed) => Err(Self::aborted()),
            Err(oneshot::error::TryRecvError::Empty) => return Ok(()),
        };
        self.running = None;
        self.output = Some(result?);
        Ok(())
    }

    pub(super) async fn head<F: Future>(
        &mut self,
        limit: Option<Duration>,
        future: F,
    ) -> Result<F::Output, NetError> {
        let mut future = std::pin::pin!(future);
        // While a streaming upload is still sending request body chunks, allow
        // an early server response head without prematurely firing
        // `response_head_timeout` (the outer `request_timeout` deadline bounds
        // the upload itself). Once the upload finishes, apply `limit` to the
        // wait for the response head.
        if let Some((_, rx)) = self.running.as_mut() {
            tokio::select! {
                biased;
                result = rx => {
                    self.running = None;
                    self.output = Some(result.map_err(|_| Self::aborted())??);
                }
                output = &mut future => return Ok(output),
            }
        }
        bounded(limit, future).await
    }
}

/// Run `future` under the response-head bound.
pub(super) async fn bounded<F: Future>(
    limit: Option<Duration>,
    future: F,
) -> Result<F::Output, NetError> {
    match limit {
        Some(limit) => tokio::time::timeout(limit, future)
            .await
            .map_err(|_| NetError::Timeout {
                phase: DiagnosticPhase::Response,
                waiting_for: "response head",
                limit,
            }),
        None => Ok(future.await),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_failed_task_after_the_head_never_reports_success() {
        let (mut tx, rx) = oneshot::channel::<()>();
        let mut upload = Upload::<()>::spawn(async move {
            let _ = rx.await;
            std::future::pending().await
        });
        upload.head(None, async {}).await.expect("early head");
        let (abort, _) = upload.running.as_ref().expect("running");
        abort.abort();
        tx.closed().await;
        tokio::task::yield_now().await;
        assert!(matches!(upload.check(), Err(NetError::Protocol(_))));
        assert!(!upload.succeeded());
    }
}
