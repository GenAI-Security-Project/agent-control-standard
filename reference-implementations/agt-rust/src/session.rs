use chrono::Utc;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, VecDeque},
    io::{self, Write},
    sync::{Arc, Condvar, Mutex},
    time::{Duration, Instant},
};

#[derive(Clone)]
struct Session {
    seq: u64,
    hash: String,
    labels: Vec<String>,
}

impl Default for Session {
    fn default() -> Self {
        Self {
            seq: 0,
            hash: "0".repeat(64),
            labels: vec!["public".into()],
        }
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct ChainEntry {
    session_id: String,
    seq: u64,
    prev_hash: String,
    hash: String,
    recorded_at: String,
    method: String,
    request_id: String,
    tool_name: String,
}

#[derive(Default)]
struct Inner {
    sessions: HashMap<String, Session>,
    recent: VecDeque<String>,
}

const MAX_SESSIONS: usize = 1024;

#[derive(Default)]
pub(crate) struct SessionStore(Mutex<Inner>);

fn ensure_session<'a>(inner: &'a mut Inner, session_id: &str) -> &'a mut Session {
    inner.recent.retain(|id| id != session_id);
    inner.recent.push_back(session_id.to_owned());

    while inner.recent.len() > MAX_SESSIONS {
        let Some(evicted) = inner.recent.pop_front() else {
            break;
        };
        inner.sessions.remove(&evicted);
        warn_evicted_session(&evicted);
    }

    inner.sessions.entry(session_id.to_owned()).or_default()
}

fn warn_evicted_session(session_id: &str) {
    let mut stderr = io::stderr().lock();
    let _ = writeln!(
        stderr,
        "evicted session {session_id} from the session-context store: the retained-session cap was reached. \
A further step on this session starts a new chain at seq 1, which the Inspector renders as a chain break."
    );
}

impl SessionStore {
    pub(crate) fn append(
        &self,
        session_id: &str,
        method: &str,
        request_id: &str,
        tool_name: &str,
    ) -> Result<(ChainEntry, Vec<String>), String> {
        let mut inner = self.0.lock().map_err(|error| error.to_string())?;
        let state = ensure_session(&mut inner, session_id);
        let seq = state.seq + 1;
        let recorded_at = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let canonical = serde_json::to_vec(&(
            &state.hash,
            session_id,
            seq,
            &recorded_at,
            method,
            request_id,
            tool_name,
        ))
        .map_err(|error| error.to_string())?;
        let hash = format!("{:x}", Sha256::digest(canonical));
        let entry = ChainEntry {
            session_id: session_id.to_owned(),
            seq,
            prev_hash: std::mem::replace(&mut state.hash, hash.clone()),
            hash,
            recorded_at,
            method: method.to_owned(),
            request_id: request_id.to_owned(),
            tool_name: tool_name.to_owned(),
        };
        state.seq = seq;
        Ok((entry, state.labels.clone()))
    }

    pub(crate) fn replace_labels(&self, session_id: &str, labels: &[String]) -> Result<(), String> {
        let mut inner = self.0.lock().map_err(|error| error.to_string())?;
        ensure_session(&mut inner, session_id).labels = labels.to_vec();
        Ok(())
    }
}

#[derive(Default)]
struct SessionTurn {
    busy: Mutex<bool>,
    ready: Condvar,
}

/// One lock per active session, so the steps of a session run one at a time.
///
/// A step reads the session's labels, evaluates policy, then replaces the
/// labels. Without this lock two concurrent steps could both read the old
/// labels, and the second write would drop the first step's propagated taint.
/// Steps of different sessions still run in parallel. An entry is removed when
/// its last holder finishes, so the map holds only sessions with a step in flight.
#[derive(Default)]
pub(crate) struct SessionLocks(Mutex<HashMap<String, Arc<SessionTurn>>>);

struct TurnGuard<'a> {
    locks: &'a SessionLocks,
    session_id: &'a str,
    turn: Arc<SessionTurn>,
}

impl Drop for TurnGuard<'_> {
    fn drop(&mut self) {
        let Ok(mut locks) = self.locks.0.lock() else {
            if let Ok(mut busy) = self.turn.busy.lock() {
                *busy = false;
                self.turn.ready.notify_one();
            }
            return;
        };
        if let Ok(mut busy) = self.turn.busy.lock() {
            *busy = false;
            self.turn.ready.notify_one();
        }
        // Two references remain when no other step holds or awaits this lock:
        // the map's and this guard's. Others clone it only under the map lock.
        if locks
            .get(self.session_id)
            .is_some_and(|entry| Arc::strong_count(entry) == 2)
        {
            locks.remove(self.session_id);
        }
    }
}

impl SessionLocks {
    fn cleanup_if_idle(&self, session_id: &str, turn: &Arc<SessionTurn>) {
        if let Ok(mut locks) = self.0.lock() {
            let idle = turn.busy.lock().is_ok_and(|busy| !*busy);
            if idle
                && locks
                    .get(session_id)
                    .is_some_and(|entry| Arc::strong_count(entry) == 2)
            {
                locks.remove(session_id);
            }
        }
    }

    /// Run `step` once the session lock is free, waiting at most `timeout`.
    /// Returns `Ok(None)` when the session stays busy past `timeout`.
    pub(crate) fn run_with_timeout<T>(
        &self,
        session_id: &str,
        timeout: Duration,
        step: impl FnOnce() -> T,
    ) -> Result<Option<T>, String> {
        let turn = {
            let mut locks = self.0.lock().map_err(|error| error.to_string())?;
            Arc::clone(locks.entry(session_id.to_owned()).or_default())
        };
        let deadline = Instant::now() + timeout;
        let mut busy = turn.busy.lock().map_err(|error| error.to_string())?;
        while *busy {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                drop(busy);
                self.cleanup_if_idle(session_id, &turn);
                return Ok(None);
            };
            let (guard, waited) = turn
                .ready
                .wait_timeout(busy, remaining)
                .map_err(|error| error.to_string())?;
            busy = guard;
            if *busy && waited.timed_out() {
                drop(busy);
                self.cleanup_if_idle(session_id, &turn);
                return Ok(None);
            }
        }
        *busy = true;
        drop(busy);
        let _guard = TurnGuard {
            locks: self,
            session_id,
            turn,
        };
        Ok(Some(step()))
    }
}

#[cfg(test)]
mod tests {
    use super::{SessionLocks, SessionStore, MAX_SESSIONS};
    use sha2::{Digest, Sha256};
    use std::{sync::Arc, time::Duration};

    #[test]
    fn replace_labels_recreates_an_evicted_session_and_keeps_it_bounded() {
        let store = SessionStore::default();
        store
            .append("evicted", "steps/toolCallRequest", "initial", "Bash")
            .expect("initial append");

        for index in 0..1024 {
            store
                .append(
                    &format!("other-{index}"),
                    "steps/toolCallRequest",
                    &index.to_string(),
                    "Bash",
                )
                .expect("fill session store");
        }

        {
            let inner = store.0.lock().expect("session store lock");
            assert!(!inner.sessions.contains_key("evicted"));
            assert_eq!(inner.sessions.len(), MAX_SESSIONS);
            assert_eq!(inner.recent.len(), MAX_SESSIONS);
        }

        let propagated = vec!["confidential".to_owned()];
        store
            .replace_labels("evicted", &propagated)
            .expect("replace labels");

        let (entry, labels) = store
            .append("evicted", "steps/toolCallResult", "after-eviction", "Bash")
            .expect("append recreated session");

        assert_eq!(entry.seq, 1);
        assert_eq!(labels, propagated);

        let inner = store.0.lock().expect("session store lock");
        assert_eq!(inner.sessions.len(), MAX_SESSIONS);
        assert_eq!(inner.recent.len(), MAX_SESSIONS);
        assert!(inner.sessions.contains_key("evicted"));
    }

    #[test]
    fn appends_a_valid_chain_when_one_session_is_used_concurrently() {
        let store = Arc::new(SessionStore::default());
        let entries = std::thread::scope(|scope| {
            let jobs = (0..16)
                .map(|index| {
                    let store = Arc::clone(&store);
                    scope.spawn(move || {
                        store
                            .append(
                                "session",
                                "steps/toolCallRequest",
                                &index.to_string(),
                                "Bash",
                            )
                            .expect("append")
                            .0
                    })
                })
                .collect::<Vec<_>>();
            jobs.into_iter()
                .map(|job| job.join().expect("thread"))
                .collect::<Vec<_>>()
        });
        let mut entries = entries;
        entries.sort_by_key(|entry| entry.seq);
        let mut previous = "0".repeat(64);
        for (index, entry) in entries.iter().enumerate() {
            assert_eq!(entry.seq, index as u64 + 1);
            assert_eq!(entry.prev_hash, previous);
            let canonical = serde_json::to_vec(&(
                &entry.prev_hash,
                &entry.session_id,
                entry.seq,
                &entry.recorded_at,
                &entry.method,
                &entry.request_id,
                &entry.tool_name,
            ))
            .expect("canonical entry");
            assert_eq!(entry.hash, format!("{:x}", Sha256::digest(canonical)));
            previous.clone_from(&entry.hash);
        }
    }

    #[test]
    fn steps_of_one_session_never_interleave_and_the_lock_is_released() {
        let locks = SessionLocks::default();
        let labels = std::sync::Mutex::new(Vec::<usize>::new());
        std::thread::scope(|scope| {
            for index in 0..8 {
                let (locks, labels) = (&locks, &labels);
                scope.spawn(move || {
                    let outcome = locks
                        .run_with_timeout("session", Duration::from_secs(5), || {
                            // Read, evaluate, then replace: the lost-update shape.
                            let mut copy = labels.lock().unwrap().clone();
                            std::thread::sleep(Duration::from_millis(5));
                            copy.push(index);
                            *labels.lock().unwrap() = copy;
                        })
                        .unwrap();
                    assert!(outcome.is_some(), "5 s budget covers 8 x 5 ms steps");
                });
            }
        });
        assert_eq!(labels.lock().unwrap().len(), 8, "no update was lost");
        assert!(locks.0.lock().unwrap().is_empty());
    }

    #[test]
    fn session_lock_times_out_when_an_earlier_step_holds_the_session() {
        let locks = SessionLocks::default();
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let locks_ref = &locks;
        std::thread::scope(|scope| {
            let holder = scope.spawn(move || {
                locks_ref
                    .run_with_timeout("busy-session", Duration::from_secs(1), move || {
                        entered_tx.send(()).unwrap();
                        release_rx.recv().unwrap();
                    })
                    .unwrap()
            });
            entered_rx.recv().unwrap();
            let waiter = locks
                .run_with_timeout("busy-session", Duration::from_millis(20), || 42)
                .unwrap();
            assert_eq!(waiter, None, "waiter exceeding budget must time out");
            let other = locks
                .run_with_timeout("other-session", Duration::from_millis(20), || 7)
                .unwrap();
            assert_eq!(other, Some(7), "another session still runs immediately");
            release_tx.send(()).unwrap();
            assert_eq!(holder.join().unwrap(), Some(()));
        });
        assert!(locks.0.lock().unwrap().is_empty());
    }
}
