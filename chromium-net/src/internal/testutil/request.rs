// Rust counterpart of the sequence helpers in naiveproxy-go
// internal/testutil/request.go (NewTaskRunner, Await).
//
// Go runs the network sequence on its own goroutine and blocks the test
// goroutine on a channel. Here the test body and the sequence share one
// thread: the sequence is a local task, and the test awaits completions,
// which lets the sequence run.

use std::cell::Cell;
use std::future::Future;
use std::rc::Rc;

use crate::internal::base::{SingleThreadTaskExecutor, SingleThreadTaskRunner};

const ERR_IO_PENDING: i32 = -1;

/// Runs `f` with a live network sequence (Go: testutil.NewTaskRunner plus
/// the deferred shutdown). Use from `#[tokio::test]`.
pub async fn on_sequence<F, Fut>(f: F)
where
    F: FnOnce(Rc<SingleThreadTaskRunner>) -> Fut,
    Fut: Future<Output = ()>,
{
    tokio::task::LocalSet::new()
        .run_until(async {
            let executor = SingleThreadTaskExecutor::new();
            let runner = executor.task_runner();
            let join = tokio::task::spawn_local(async move { executor.run().await });
            f(runner.clone()).await;
            runner.stop();
            join.await.unwrap();
        })
        .await;
}

/// Go: testutil.Await. Starts one operation and returns its final result,
/// waiting for the completion callback when the start returns
/// ERR_IO_PENDING.
pub async fn await_rv(start: impl FnOnce(Box<dyn FnOnce(i32)>) -> i32) -> i32 {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let rv = start(Box::new(move |rv| {
        let _ = tx.send(rv);
    }));
    if rv != ERR_IO_PENDING {
        return rv;
    }
    rx.await.expect("the completion callback was dropped without being run")
}

/// A completion callback that records its result in the returned cell.
pub fn result_cell() -> (Rc<Cell<Option<i32>>>, Box<dyn FnOnce(i32)>) {
    let cell = Rc::new(Cell::new(None));
    let c = cell.clone();
    (cell, Box::new(move |rv| c.set(Some(rv))))
}

/// Lets the sequence and the in-memory pipes run until they are quiet.
pub async fn settle() {
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
}
