//! `header_command` auth: run a helper, validate the headers it prints, cache them in memory.
//! No message built here carries a header value or the helper's output.

use crate::config::{parse, string};
use crate::errors::{Error, Result};
use ccs_pytext::json::Value;
use std::io::Read;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

pub(crate) const TIMEOUT: Duration = Duration::from_secs(10);
const OUTPUT_LIMIT: u64 = 64 * 1024;
const FAILURE_HOLD: Duration = Duration::from_secs(1);
const RESERVED: [&str; 8] = [
    "host",
    "content-length",
    "content-type",
    "content-encoding",
    "transfer-encoding",
    "connection",
    "user-agent",
    "accept",
];

/// Lower-case names, one entry per name.
pub(crate) type Headers = Vec<(String, String)>;

fn refused(what: impl std::fmt::Display) -> Error {
    Error::Unavailable(format!("header_command{what}; nothing sent"))
}

fn timed_out() -> Error {
    refused(format_args!(" timed out after {}s", TIMEOUT.as_secs()))
}

fn stop(child: &mut Child) {
    let _ = child.kill();
    // Bounded: a child in uninterruptible sleep must not hold the run for ever.
    let deadline = Instant::now() + Duration::from_secs(1);
    while matches!(child.try_wait(), Ok(None)) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn wait(child: &mut Child, deadline: Instant) -> Result<ExitStatus> {
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(5)),
            Ok(None) => {
                stop(child);
                return Err(timed_out());
            }
            Err(_) => {
                stop(child);
                return Err(refused(" could not be waited for"));
            }
        }
    }
}

fn run(argv: &[String], limit: Duration) -> Result<Headers> {
    use std::os::unix::process::ExitStatusExt;
    let (program, args) = argv
        .split_first()
        .ok_or_else(|| refused(" is not configured"))?;
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| {
            let kind = match error.kind() {
                std::io::ErrorKind::NotFound => "FileNotFoundError",
                std::io::ErrorKind::PermissionDenied => "PermissionError",
                _ => "OSError",
            };
            refused(format_args!(" could not start ({kind})"))
        })?;
    let deadline = Instant::now() + limit;
    let Some(pipe) = child.stdout.take() else {
        stop(&mut child);
        return Err(refused(" output could not be read"));
    };
    // Never joined: a background process the helper leaves behind may hold the
    // pipe open for ever, and the deadline has to hold all the same.
    let (sender, receiver) = std::sync::mpsc::sync_channel(1);
    let reader = std::thread::Builder::new().spawn(move || {
        let mut bytes = Vec::new();
        let read = pipe.take(OUTPUT_LIMIT + 1).read_to_end(&mut bytes);
        let _ = sender.send(read.map(|_| bytes));
    });
    if reader.is_err() {
        stop(&mut child);
        return Err(refused(" output could not be read"));
    }
    let output = match receiver.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        Ok(Ok(output)) => output,
        Ok(Err(_)) => {
            stop(&mut child);
            return Err(refused(" output could not be read"));
        }
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            stop(&mut child);
            return Err(refused(" output could not be read"));
        }
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            stop(&mut child);
            return Err(timed_out());
        }
    };
    // Before the exit status: closing the pipe early kills the helper by SIGPIPE.
    if output.len() as u64 > OUTPUT_LIMIT {
        stop(&mut child);
        return Err(refused(" printed too much output"));
    }
    let status = wait(&mut child, deadline)?;
    if !status.success() {
        let code = status
            .code()
            .unwrap_or_else(|| -status.signal().unwrap_or(1));
        return Err(refused(format_args!(" exited {code}")));
    }
    validate(&output)
}

fn token_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+.^_`|~-".contains(&byte)
}

fn validate(output: &[u8]) -> Result<Headers> {
    let data = parse(output).ok_or_else(|| refused(" did not print a JSON object"))?;
    let items = match data {
        Value::Object(items) if !items.is_empty() => items,
        _ => return Err(refused(" did not print a non-empty JSON object")),
    };
    let mut headers: Headers = Vec::new();
    for (key, value) in items {
        let name: String = key
            .iter()
            .map(|&point| char::from_u32(point).unwrap_or('\0'))
            .collect();
        if name.is_empty() || name.len() > 64 || !name.bytes().all(token_char) {
            return Err(refused(" printed an invalid header name"));
        }
        let lower = name.to_ascii_lowercase();
        if RESERVED.contains(&lower.as_str()) {
            return Err(refused(format_args!(" may not set {name}")));
        }
        let value = string(&value)
            .filter(|v| {
                !v.is_empty() && v.bytes().all(|c| c == b'\t' || (b' '..=b'~').contains(&c))
            })
            .ok_or_else(|| {
                refused(format_args!(
                    ": the value for {name} is not a one-line string"
                ))
            })?;
        headers.retain(|(old, _)| old != &lower);
        headers.push((lower, value));
    }
    Ok(headers)
}

#[derive(Default)]
struct State {
    generation: u64,
    headers: Option<Arc<Headers>>,
    running: bool,
    failure: Option<(Instant, String)>,
}

/// One helper run at a time, shared by every waiter. A waiter may give up at its
/// deadline; the run continues and its result is cached for the next caller.
#[derive(Default)]
pub(crate) struct Flight {
    state: Mutex<State>,
    changed: Condvar,
}

impl Flight {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// `stale` is the generation a server rejected; only that one is replaced.
    pub(crate) fn acquire(
        self: &Arc<Self>,
        argv: &[String],
        deadline: Instant,
        stale: Option<u64>,
    ) -> Result<(u64, Arc<Headers>)> {
        let mut state = self.lock();
        loop {
            if stale == Some(state.generation) {
                state.headers = None;
            }
            if let Some(headers) = &state.headers {
                return Ok((state.generation, Arc::clone(headers)));
            }
            let now = Instant::now();
            if let Some((until, message)) = &state.failure {
                if now < *until {
                    return Err(Error::Unavailable(message.clone()));
                }
            }
            if now >= deadline {
                return Err(crate::api::token_wait_timeout());
            }
            if !state.running {
                state.running = true;
                state.failure = None;
                let this = Arc::clone(self);
                let argv = argv.to_vec();
                let spawned = std::thread::Builder::new().spawn(move || {
                    let result = std::panic::catch_unwind(|| run(&argv, TIMEOUT))
                        .unwrap_or_else(|_| Err(refused(" failed")));
                    let mut state = this.lock();
                    state.running = false;
                    match result {
                        Ok(headers) => {
                            state.generation += 1;
                            state.headers = Some(Arc::new(headers));
                        }
                        Err(error) => {
                            let message = match error {
                                Error::Unavailable(message) => message,
                                _ => "header_command failed; nothing sent".into(),
                            };
                            state.failure = Some((Instant::now() + FAILURE_HOLD, message));
                        }
                    }
                    drop(state);
                    this.changed.notify_all();
                });
                if spawned.is_err() {
                    state.running = false;
                    return Err(refused(" could not start (OSError)"));
                }
            }
            state = self
                .changed
                .wait_timeout(state, deadline.saturating_duration_since(now))
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sh(script: &str) -> Vec<String> {
        ["/bin/sh", "-c", script].map(String::from).to_vec()
    }

    #[test]
    fn a_left_behind_process_cannot_outlast_the_deadline() {
        let started = Instant::now();
        let error = run(
            &sh("sleep 5 & printf '{\"a\":\"b\"}'"),
            Duration::from_millis(300),
        )
        .unwrap_err();
        assert!(matches!(error, Error::Unavailable(m) if m.contains("timed out")));
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    #[test]
    fn one_entry_per_name_last_wins() {
        let headers = validate(br#"{"X-A":"1","x-a":"2"}"#).unwrap();
        assert_eq!(headers, [("x-a".to_owned(), "2".to_owned())]);
    }

    fn counted(tail: &str) -> (std::path::PathBuf, Vec<String>) {
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "ccs-header-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let _ = std::fs::remove_file(&path);
        let argv = sh(&format!("echo >> '{}'; {tail}", path.display()));
        (path, argv)
    }

    fn runs(path: &std::path::Path) -> usize {
        std::fs::read_to_string(path).unwrap().lines().count()
    }

    #[test]
    fn a_waiter_that_gives_up_leaves_the_result_for_the_next() {
        let flight = Arc::new(Flight::default());
        let (path, argv) = counted("sleep 0.3; printf '{\"a\":\"b\"}'");
        let soon = || Instant::now() + Duration::from_millis(20);
        let error = flight.acquire(&argv, soon(), None).unwrap_err();
        assert!(crate::api::is_token_wait_timeout(&error));
        std::thread::sleep(Duration::from_millis(900));
        // Too short for a new run: this can only be the first run's result.
        assert_eq!(flight.acquire(&argv, soon(), None).unwrap().0, 1);
        assert_eq!(runs(&path), 1);
        let late = Instant::now() + Duration::from_secs(5);
        // An older generation's rejection does not discard the current one.
        assert_eq!(flight.acquire(&argv, late, Some(0)).unwrap().0, 1);
        assert_eq!(flight.acquire(&argv, late, Some(1)).unwrap().0, 2);
        assert_eq!(runs(&path), 2);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn a_failure_is_held_instead_of_rerunning() {
        let flight = Arc::new(Flight::default());
        let (path, argv) = counted("exit 3");
        let late = Instant::now() + Duration::from_secs(5);
        for _ in 0..2 {
            assert!(flight.acquire(&argv, late, None).is_err());
        }
        assert_eq!(runs(&path), 1);
        std::fs::remove_file(path).unwrap();
    }
}
