//! Shared setup: a dispatcher over the fake's in-process transport, with private temp state.

#![allow(dead_code)] // Each test binary uses a different part of this module.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use savvagent_run_store::RunStore;
use savvagent_runner_mcp::state::StateDir;
use savvagent_runner_mcp::testkit::{Call, FakeTower};
use savvagent_runner_mcp::{DispatchConfig, Dispatcher, McpClient, TowerApi};

pub const REPO: &str = "runner";
pub const HOST: &str = "host-a";

pub async fn dispatcher(
    fake: &Arc<FakeTower>,
    state: &Path,
    store: &Path,
    slots: u32,
) -> Dispatcher {
    let api = Arc::new(TowerApi::new(McpClient::new(fake.transport())));
    let config = DispatchConfig {
        repos: vec![REPO.into()],
        slots,
        host: HOST.into(),
        name_prefix: "runner".into(),
    };
    Dispatcher::start(
        api,
        config,
        StateDir::open(state).expect("state dir"),
        RunStore::open(store),
    )
    .await
    .expect("dispatcher starts")
}

/// Whole seconds between consecutive calls.
pub fn gaps(calls: &[Call]) -> Vec<u64> {
    calls
        .windows(2)
        .map(|w| w[1].at.duration_since(w[0].at).as_secs())
        .collect()
}

pub fn minutes(n: u64) -> Duration {
    Duration::from_secs(n * 60)
}
