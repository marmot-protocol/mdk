use crate::{Status, block_on_handle, memory::CFree, set_last_error};
use std::sync::Mutex;
use std::time::Duration;
use tokio::{runtime::Handle, task::JoinHandle};

/// Shared body of every subscription handle: the runtime that drives it
/// and the slot holding an installed callback task.
pub struct Subscription<S: Status> {
    pub runtime: Handle,
    status: std::marker::PhantomData<S>,
    callback_task: Mutex<Option<JoinHandle<()>>>,
}

impl<S: Status> Subscription<S> {
    pub fn new(runtime: Handle) -> Self {
        Self {
            runtime,
            status: std::marker::PhantomData,
            callback_task: Mutex::new(None),
        }
    }

    /// Block on `fut` with the subscription timeout convention:
    /// `Ok(Some(item))` on data, `Err(Timeout)` on elapse, `Ok(None)` on
    /// closed stream.
    pub fn block_next<T>(
        &self,
        timeout_ms: u32,
        fut: impl Future<Output = Option<T>>,
    ) -> Result<Option<T>, S> {
        self.wait(timeout_ms, fut)
    }

    pub fn block_fallible<T>(
        &self,
        timeout_ms: u32,
        fut: impl Future<Output = Result<Option<T>, S::Error>>,
    ) -> Result<Option<T>, S> {
        self.wait(timeout_ms, fut)?.map_err(|e| S::from_error(&e))
    }

    fn wait<T>(&self, timeout_ms: u32, fut: impl Future<Output = T>) -> Result<T, S> {
        if timeout_ms == 0 {
            return Ok(block_on_handle(&self.runtime, fut));
        }
        let duration = Duration::from_millis(u64::from(timeout_ms));
        match block_on_handle(&self.runtime, async {
            tokio::time::timeout(duration, fut).await
        }) {
            Ok(item) => Ok(item),
            Err(_elapsed) => Err(S::TIMEOUT),
        }
    }

    /// Reserve the callback slot, then spawn the pump under the lock, so
    /// a rejected second install never starts a pump that races the
    /// receiver.
    pub fn install(&self, spawn: impl FnOnce(&Handle) -> JoinHandle<()>) -> S {
        let mut slot = self
            .callback_task
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if slot.as_ref().is_some_and(|t| !t.is_finished()) {
            set_last_error("a callback is already installed on this subscription");
            return S::CALLBACK_BUSY;
        }
        *slot = Some(spawn(&self.runtime));
        S::OK
    }

    /// Cancel the callback task, if any, at its next await point.
    /// Request cancellation. A running callback may return after this call.
    pub fn clear(&self) {
        let task = self
            .callback_task
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(task) = task {
            task.abort();
        }
    }
}

impl<S: Status> Drop for Subscription<S> {
    fn drop(&mut self) {
        self.clear();
    }
}

/// Borrow each mirror for one callback, then free it on the same worker.
/// Natural closure and errors send a final NULL. Aborting a pending read does not.
///
/// # Safety
/// `TMirror::from` must produce a value that can be deep-freed with `CFree`.
/// The callback must not change, retain or free the mirror or its fields.
pub unsafe fn spawn_stream<S: Status, TFfi, TMirror, F, Fut>(
    runtime: &Handle,
    callback: impl Fn(*const TMirror, S) + Send + 'static,
    mut next: F,
) -> JoinHandle<()>
where
    TFfi: Send + 'static,
    TMirror: From<TFfi> + CFree + 'static,
    F: FnMut() -> Fut + Send + 'static,
    Fut: Future<Output = Result<Option<TFfi>, S::Error>> + Send,
{
    runtime.spawn(async move {
        loop {
            match next().await {
                Ok(Some(item)) => {
                    let mut mirror = TMirror::from(item);
                    callback(&raw const mirror, S::OK);
                    unsafe { mirror.free_in_place() };
                }
                terminal => {
                    let status = match terminal {
                        Err(error) => S::from_error(&error),
                        _ => S::CLOSED,
                    };
                    callback(std::ptr::null(), status);
                    break;
                }
            }
        }
    })
}
