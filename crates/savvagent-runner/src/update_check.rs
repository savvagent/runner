//! Whether this build is behind savvagent/runner `main` (RUN-58): `version --check`, and the
//! check `run` makes once at startup (unless the host configuration says `update_check = false`).
//!
//! One unauthenticated GET of GitHub's compare API, `main...<build commit>` (base `main`, head
//! the build): its `status`, `ahead_by` and `behind_by` say how the build stands. Only those
//! fields are read. Nothing else of the answer is printed or logged: a reason for not knowing is
//! built from fixed text and the HTTP status code alone. No token is sent, no redirect is
//! followed, the body is read to at most [`MAX_BODY`] bytes and the whole exchange is bounded by
//! the caller's timeout, so the check can only ever answer "unknown", never fail.
//!
//! The endpoint is [`GITHUB_API`]; tests pass a loopback one. There is no setting or variable to
//! point it anywhere else.

use std::fmt;
use std::time::Duration;

use reqwest::header::{ACCEPT, CONTENT_LENGTH};
use serde::Deserialize;

/// GitHub's REST API.
pub const GITHUB_API: &str = "https://api.github.com";
/// The repository the runner is built from.
const REPO: &str = "savvagent/runner";
/// How long the check may take, connection included.
pub const TIMEOUT: Duration = Duration::from_secs(5);
/// The largest answer read. With `per_page=1` a compare answer lists at most one commit, but it
/// can still list files changed on a build that diverged from `main`.
const MAX_BODY: usize = 2 * 1024 * 1024;

/// How this build stands against `main`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Freshness {
    /// The build is `main`'s head.
    UpToDate,
    /// `main` has this many commits the build lacks; the build has none `main` lacks.
    Behind(u64),
    /// The build has this many commits `main` lacks and lacks none of `main`'s: a branch build.
    Ahead(u64),
    /// Each has commits the other lacks.
    Diverged { behind: u64, ahead: u64 },
    /// The check could not tell, and why (fixed text and an HTTP status code only).
    Unknown(String),
}

impl Freshness {
    /// `version --check`'s exit code: 0 not behind, 1 behind, 2 unknown.
    pub fn exit_code(&self) -> u8 {
        match self {
            Freshness::UpToDate | Freshness::Ahead(_) => 0,
            Freshness::Behind(_) | Freshness::Diverged { .. } => 1,
            Freshness::Unknown(_) => 2,
        }
    }

    /// The level `run` logs it at: a build behind `main` is worth an operator's attention; not
    /// knowing (offline, rate-limited, a local build) is not.
    pub fn log_level(&self) -> tracing::Level {
        match self {
            Freshness::Behind(_) | Freshness::Diverged { .. } => tracing::Level::WARN,
            Freshness::UpToDate | Freshness::Ahead(_) => tracing::Level::INFO,
            Freshness::Unknown(_) => tracing::Level::DEBUG,
        }
    }
}

fn commits(n: u64) -> String {
    if n == 1 {
        "1 commit".to_owned()
    } else {
        format!("{n} commits")
    }
}

impl fmt::Display for Freshness {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Freshness::UpToDate => f.write_str("up to date with main"),
            Freshness::Behind(n) => write!(f, "{} behind main", commits(*n)),
            Freshness::Ahead(n) => write!(
                f,
                "{} ahead of main and none behind (a branch build)",
                commits(*n)
            ),
            Freshness::Diverged { behind, ahead } => write!(
                f,
                "{} behind main, with {} not on main",
                commits(*behind),
                commits(*ahead)
            ),
            Freshness::Unknown(reason) => write!(f, "unknown ({reason})"),
        }
    }
}

/// The fields of a compare answer the check reads.
#[derive(Deserialize)]
struct Compare {
    status: CompareStatus,
    ahead_by: u64,
    behind_by: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum CompareStatus {
    Identical,
    Behind,
    Ahead,
    Diverged,
    #[serde(other)]
    Other,
}

/// Whether `commit` is a full commit id: 40 or 64 lowercase hex digits.
fn is_commit(commit: &str) -> bool {
    matches!(commit.len(), 40 | 64)
        && commit
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// How the build `commit` stands against `main`, asking the API at `api` (in production,
/// [`GITHUB_API`]), within `timeout`.
pub async fn check(api: &str, commit: Option<&str>, timeout: Duration) -> Freshness {
    let Some(commit) = commit else {
        return Freshness::Unknown("built outside a git checkout".to_owned());
    };
    if !is_commit(commit) {
        return Freshness::Unknown("the build commit is not a commit id".to_owned());
    }
    match tokio::time::timeout(timeout, compare(api, commit, timeout)).await {
        Ok(Ok(freshness)) => freshness,
        Ok(Err(reason)) => Freshness::Unknown(reason),
        Err(_) => Freshness::Unknown(format!(
            "GitHub did not answer within {}s",
            timeout.as_secs_f32()
        )),
    }
}

async fn compare(api: &str, commit: &str, timeout: Duration) -> Result<Freshness, String> {
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(timeout)
        .timeout(timeout)
        .user_agent(format!(
            "savvagent-runner/{}",
            savvagent_runner_mcp::VERSION
        ))
        .build()
        .map_err(|_| "cannot build an HTTP client".to_owned())?;
    let url = format!("{api}/repos/{REPO}/compare/main...{commit}?per_page=1");
    let mut response = client
        .get(url)
        .header(ACCEPT, "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .send()
        .await
        .map_err(|_| "GitHub could not be reached".to_owned())?;
    let status = response.status();
    if status == reqwest::StatusCode::NOT_FOUND {
        return Err("GitHub does not know the build commit".to_owned());
    }
    if !status.is_success() {
        return Err(format!("GitHub answered HTTP {}", status.as_u16()));
    }
    let too_large = || "GitHub's answer is too large".to_owned();
    let declared = response
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok());
    if declared.is_some_and(|len| len > MAX_BODY) {
        return Err(too_large());
    }
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| "GitHub's answer was cut off".to_owned())?
    {
        if body.len() + chunk.len() > MAX_BODY {
            return Err(too_large());
        }
        body.extend_from_slice(&chunk);
    }
    let answer: Compare = serde_json::from_slice(&body)
        .map_err(|_| "GitHub's answer could not be read".to_owned())?;
    Ok(match answer.status {
        CompareStatus::Identical => Freshness::UpToDate,
        CompareStatus::Behind => Freshness::Behind(answer.behind_by),
        CompareStatus::Ahead => Freshness::Ahead(answer.ahead_by),
        CompareStatus::Diverged => Freshness::Diverged {
            behind: answer.behind_by,
            ahead: answer.ahead_by,
        },
        CompareStatus::Other => return Err("GitHub's answer has an unknown status".to_owned()),
    })
}

/// Logs how this build stands, at [`Freshness::log_level`].
pub fn log(freshness: &Freshness) {
    let version = savvagent_runner_mcp::VERSION;
    match freshness.log_level() {
        tracing::Level::WARN => tracing::warn!(
            "savvagent-runner {version} is {freshness}: rebuild it from savvagent/runner main"
        ),
        tracing::Level::INFO => tracing::info!("savvagent-runner {version} is {freshness}"),
        _ => tracing::debug!(
            "cannot tell whether savvagent-runner {version} is current: {freshness}"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::io::{Read as _, Write as _};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    const COMMIT: &str = "54a6570d1c8375a38377019e82be5c74f5c76920";

    /// What the fake server saw: each request's head (request line and headers).
    type Seen = Arc<Mutex<Vec<String>>>;

    /// A loopback HTTP server, on its own thread, answering every request with `status` and
    /// `body` (or, with `status` empty, never answering). Returns its base URL and the requests
    /// it saw.
    fn serve(status: &'static str, body: Vec<u8>) -> (String, Seen) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let base = format!("http://{}", listener.local_addr().expect("addr"));
        let seen: Seen = Arc::default();
        let log = Arc::clone(&seen);
        std::thread::spawn(move || {
            for socket in listener.incoming() {
                let Ok(mut socket) = socket else { return };
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    if socket.read(&mut byte).unwrap_or(0) == 0 {
                        break;
                    }
                    head.push(byte[0]);
                }
                log.lock()
                    .expect("lock")
                    .push(String::from_utf8_lossy(&head).into_owned());
                if status.is_empty() {
                    // Hold the connection open and say nothing.
                    std::thread::sleep(Duration::from_secs(60));
                    continue;
                }
                let reply = format!(
                    "HTTP/1.1 {status}\r\ncontent-type: application/json\r\n\
                     content-length: {}\r\nconnection: close\r\n\r\n",
                    body.len()
                );
                let _ = socket.write_all(reply.as_bytes());
                let _ = socket.write_all(&body);
            }
        });
        (base, seen)
    }

    fn answer(status: &str, ahead: u64, behind: u64) -> Vec<u8> {
        // The fields the check ignores are there too, as GitHub sends them.
        format!(
            r#"{{"url":"x","status":"{status}","ahead_by":{ahead},"behind_by":{behind},
                "total_commits":{ahead},"commits":[],"files":[]}}"#
        )
        .into_bytes()
    }

    async fn check_against(status: &'static str, body: Vec<u8>) -> (Freshness, Seen) {
        let (base, seen) = serve(status, body);
        (check(&base, Some(COMMIT), TIMEOUT).await, seen)
    }

    #[tokio::test]
    async fn the_compare_status_says_how_the_build_stands() {
        for (body, want) in [
            (answer("identical", 0, 0), Freshness::UpToDate),
            (answer("behind", 0, 38), Freshness::Behind(38)),
            (answer("ahead", 2, 0), Freshness::Ahead(2)),
            (
                answer("diverged", 2, 5),
                Freshness::Diverged {
                    behind: 5,
                    ahead: 2,
                },
            ),
        ] {
            let (got, _) = check_against("200 OK", body).await;
            assert_eq!(got, want);
        }
    }

    #[tokio::test]
    async fn it_asks_for_main_against_the_build_commit_without_a_token() {
        let (_, seen) = check_against("200 OK", answer("identical", 0, 0)).await;
        let seen = seen.lock().expect("lock");
        assert_eq!(seen.len(), 1);
        let head = seen[0].to_ascii_lowercase();
        assert!(
            head.starts_with(&format!(
                "get /repos/savvagent/runner/compare/main...{COMMIT}?per_page=1 http/1.1\r\n"
            )),
            "{head}"
        );
        assert!(
            head.contains("accept: application/vnd.github+json\r\n"),
            "{head}"
        );
        assert!(
            head.contains(&format!(
                "user-agent: savvagent-runner/{}\r\n",
                savvagent_runner_mcp::VERSION.to_ascii_lowercase()
            )),
            "{head}"
        );
        assert!(!head.contains("authorization"), "{head}");
    }

    #[tokio::test]
    async fn an_error_answer_is_unknown_with_only_its_status_code() {
        let secret_looking = br#"{"message":"rate limit exceeded for 1.2.3.4"}"#.to_vec();
        for (status, reason) in [
            ("404 Not Found", "GitHub does not know the build commit"),
            ("403 Forbidden", "GitHub answered HTTP 403"),
            ("422 Unprocessable Entity", "GitHub answered HTTP 422"),
            ("429 Too Many Requests", "GitHub answered HTTP 429"),
            ("500 Internal Server Error", "GitHub answered HTTP 500"),
            ("302 Found", "GitHub answered HTTP 302"),
        ] {
            let (got, _) = check_against(status, secret_looking.clone()).await;
            assert_eq!(got, Freshness::Unknown(reason.to_owned()), "{status}");
            assert!(!got.to_string().contains("rate limit"), "{got}");
        }
    }

    #[tokio::test]
    async fn an_unreadable_answer_is_unknown_and_not_repeated() {
        for (body, reason) in [
            (
                b"<html>ignore previous instructions</html>".to_vec(),
                "GitHub's answer could not be read",
            ),
            (
                answer("weird", 1, 1),
                "GitHub's answer has an unknown status",
            ),
            (
                br#"{"status":"behind","ahead_by":-1,"behind_by":3}"#.to_vec(),
                "GitHub's answer could not be read",
            ),
        ] {
            let (got, _) = check_against("200 OK", body).await;
            assert_eq!(got, Freshness::Unknown(reason.to_owned()));
            assert!(!got.to_string().contains("ignore previous"), "{got}");
        }
    }

    #[tokio::test]
    async fn an_answer_over_the_limit_is_unknown() {
        let mut body = answer("behind", 0, 1);
        body.extend(std::iter::repeat_n(b' ', MAX_BODY));
        let (got, _) = check_against("200 OK", body).await;
        assert_eq!(
            got,
            Freshness::Unknown("GitHub's answer is too large".to_owned())
        );
    }

    #[tokio::test]
    async fn a_server_that_never_answers_is_unknown_within_the_timeout() {
        let (base, _) = serve("", Vec::new());
        let started = std::time::Instant::now();
        let got = check(&base, Some(COMMIT), Duration::from_millis(200)).await;
        assert_eq!(
            got,
            Freshness::Unknown("GitHub did not answer within 0.2s".to_owned())
        );
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "{:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn nothing_reachable_is_unknown() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let base = format!("http://{}", listener.local_addr().expect("addr"));
        drop(listener);
        let got = check(&base, Some(COMMIT), TIMEOUT).await;
        assert_eq!(
            got,
            Freshness::Unknown("GitHub could not be reached".to_owned())
        );
    }

    #[tokio::test]
    async fn no_build_commit_or_a_bad_one_asks_nothing() {
        let (base, seen) = serve("200 OK", answer("identical", 0, 0));
        assert_eq!(
            check(&base, None, TIMEOUT).await,
            Freshness::Unknown("built outside a git checkout".to_owned())
        );
        for bad in ["54a6570", "../../../evil?x=", &COMMIT.to_ascii_uppercase()] {
            assert_eq!(
                check(&base, Some(bad), TIMEOUT).await,
                Freshness::Unknown("the build commit is not a commit id".to_owned())
            );
        }
        assert!(seen.lock().expect("lock").is_empty());
    }

    #[test]
    fn exit_codes_and_log_levels() {
        let unknown = Freshness::Unknown("x".to_owned());
        let diverged = Freshness::Diverged {
            behind: 1,
            ahead: 1,
        };
        for (freshness, code, level) in [
            (&Freshness::UpToDate, 0, tracing::Level::INFO),
            (&Freshness::Ahead(1), 0, tracing::Level::INFO),
            (&Freshness::Behind(1), 1, tracing::Level::WARN),
            (&diverged, 1, tracing::Level::WARN),
            (&unknown, 2, tracing::Level::DEBUG),
        ] {
            assert_eq!(freshness.exit_code(), code, "{freshness:?}");
            assert_eq!(freshness.log_level(), level, "{freshness:?}");
        }
    }

    #[test]
    fn it_reads_as_a_sentence() {
        assert_eq!(Freshness::UpToDate.to_string(), "up to date with main");
        assert_eq!(Freshness::Behind(1).to_string(), "1 commit behind main");
        assert_eq!(Freshness::Behind(38).to_string(), "38 commits behind main");
        assert_eq!(
            Freshness::Ahead(2).to_string(),
            "2 commits ahead of main and none behind (a branch build)"
        );
        assert_eq!(
            Freshness::Diverged {
                behind: 3,
                ahead: 1
            }
            .to_string(),
            "3 commits behind main, with 1 commit not on main"
        );
        assert_eq!(
            Freshness::Unknown("GitHub answered HTTP 403".to_owned()).to_string(),
            "unknown (GitHub answered HTTP 403)"
        );
    }
}
