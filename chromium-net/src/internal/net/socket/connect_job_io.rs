// Rust host cancellation for net/socket/connect_job.cc in NaiveProxy v154.0.8037.49-5
// (counterpart of naiveproxy-go e610e492 internal/net/socket/connect_job_io.go).
// The network sequence owns the timeout.
//
// The Go file maps the job's timer to the deadline and cancellation of a
// context.Context, which a blocking resolver or dialer observes. There is no
// context here: a host operation is a future, and dropping it cancels it.
// So a stage owns its pending operation instead of a context. start_timer
// arms the timer and cancel_stage drops the operation. Go also inherits the
// caller's earlier deadline and its cancellation; in this port a caller
// cancels by dropping the job, or the handle it was given for the job.

use std::any::Any;
use std::future::Future;
use std::rc::Rc;

use super::*;
use crate::internal::base::TimeDelta;

impl<S: ConnectJobSocket + 'static> ConnectJob<S> {
    pub(super) fn start_timer(&self, delay: TimeDelta) {
        let job = self.weak_self.clone();
        self.timer.start(
            &self.runner,
            delay,
            Box::new(move || {
                if let Some(job) = job.upgrade() {
                    job.on_timeout();
                }
            }),
        );
    }

    /// Cancels the operation of the current stage. An operation may cancel
    /// itself: its own completion usually starts the next stage.
    pub(super) fn cancel_stage(&self) {
        let operation = self.stage.borrow_mut().take();
        drop(operation);
    }

    /// Registers what the current stage is waiting for: a HostTask, or the
    /// handle of a nested job. The job drops it when the stage ends, which is
    /// at reset_timer, at completion or timeout of the job, or when another
    /// operation takes its place.
    pub fn set_stage_operation(&self, operation: Rc<dyn Any>) {
        let previous = self.stage.borrow_mut().replace(operation);
        drop(previous);
    }

    /// Runs a host operation as the current stage. The future must find its
    /// job through a Weak.
    pub fn spawn_host(&self, future: impl Future<Output = ()> + 'static) {
        self.set_stage_operation(Rc::new(self.runner.spawn_host(future)));
    }
}

/// Go: `func(S, error)`, the completion of a connection attempt.
pub type ConnectDone<S> = Box<dyn FnOnce(Option<S>, i32)>;
