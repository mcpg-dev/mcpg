//! A reload while the gateway stops, a reload whose caller goes away, a
//! reload during a call, a reload that fails after it has built plugins, and a
//! file that stays wrong.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use super::{AppState, GatewayStopping, reload_config_from_yaml};
use crate::config::AppConfig;

const QUIET: &str = "observability: { logs: { enabled: false } }";
const LIMIT: Duration = Duration::from_secs(20);

/// A running gateway whose plugin set came from a reload, so the probe has a
/// sink in it.
async fn running() -> AppState {
    let config = AppConfig::load_from_yaml_str(QUIET).expect("the config loads");
    let state = super::build_from_config(config, Vec::new())
        .await
        .expect("the gateway boots");
    state.reloads().probe.watching.store(true, Ordering::SeqCst);
    reload_config_from_yaml(&state, QUIET)
        .await
        .expect("a reload of a running gateway");
    assert_eq!(state.reloads().probe.sinks().len(), 1);
    state
}

fn is_refusal(outcome: &anyhow::Result<()>) -> bool {
    outcome
        .as_ref()
        .is_err_and(|e| e.downcast_ref::<GatewayStopping>().is_some())
}

#[tokio::test]
async fn a_reload_after_the_stop_signal_is_refused_and_starts_nothing() {
    let state = running().await;
    let before = state.runtime.load_full();

    state.reloads().close();
    before.stop_cluster_listeners().await;
    let outcome = reload_config_from_yaml(&state, QUIET).await;

    assert!(
        !state.runtime.load().hears_the_fleet(),
        "the reload started the cluster listeners again"
    );
    assert!(is_refusal(&outcome), "not refused: {outcome:?}");
    assert!(Arc::ptr_eq(&before, &state.runtime.load_full()));
    assert_eq!(
        state.reloads().probe.sinks().len(),
        1,
        "the refused reload built a plugin set"
    );
}

#[tokio::test]
async fn a_reload_that_has_not_swapped_when_the_stop_comes_is_refused_and_cleans_up() {
    let state = running().await;
    let before = state.runtime.load_full();
    let probe = &state.reloads().probe;

    probe.before_swap.arm();
    let reload = tokio::spawn({
        let state = state.clone();
        async move { reload_config_from_yaml(&state, QUIET).await }
    });
    tokio::time::timeout(LIMIT, probe.before_swap.reached())
        .await
        .expect("the reload builds its runtime");
    state.reloads().close();
    probe.before_swap.release();
    let outcome = tokio::time::timeout(LIMIT, reload)
        .await
        .expect("the reload ends")
        .expect("the reload does not panic");

    assert!(is_refusal(&outcome), "not refused: {outcome:?}");
    assert!(Arc::ptr_eq(&before, &state.runtime.load_full()));
    let sinks = probe.sinks();
    assert_eq!(sinks.len(), 2);
    assert!(
        sinks[1].is_shut_down(),
        "the plugins the refused reload built keep running"
    );
    assert!(!sinks[0].is_shut_down(), "the serving plugins were stopped");
}

#[tokio::test]
async fn a_reload_past_the_swap_ends_when_its_caller_is_gone_and_the_stop_waits_for_it() {
    let state = running().await;
    let probe = &state.reloads().probe;
    let event = mcpg_plugin_host::audit_events::lifecycle_event(
        "test.before_the_reload",
        mcpg_plugin_protocol::audit::AuditOutcome::Success,
        serde_json::Value::Null,
    );
    let _ = state
        .runtime
        .load()
        .plugin_registry_arc()
        .emit_audit_event(&event)
        .await;

    probe.after_swap.arm();
    let caller = tokio::spawn({
        let state = state.clone();
        async move { reload_config_from_yaml(&state, QUIET).await }
    });
    tokio::time::timeout(LIMIT, probe.after_swap.reached())
        .await
        .expect("the reload swaps");
    caller.abort();
    assert!(caller.await.is_err_and(|e| e.is_cancelled()));

    state.reloads().close();
    assert!(
        tokio::time::timeout(Duration::from_millis(100), state.reloads().idle())
            .await
            .is_err(),
        "the stop does not wait for the reload"
    );
    probe.after_swap.release();
    tokio::time::timeout(LIMIT, state.reloads().idle())
        .await
        .expect("the reload ends");

    let sinks = probe.sinks();
    assert_eq!(
        sinks[0].written(),
        [event.event_id],
        "the replaced audit sink lost its buffer"
    );
    assert!(!sinks[1].is_shut_down(), "the serving plugins were stopped");
}

/// Let `time` pass on the clock of the runtime, and then give a shutdown that
/// became due the real time that it needs.
async fn later(time: Duration) {
    tokio::time::pause();
    tokio::time::sleep(time).await;
    tokio::time::resume();
    tokio::time::sleep(Duration::from_millis(100)).await;
}

/// Reload while something of the running gateway is held, and check that the
/// replaced plugins run until it is dropped. A call holds its plugins too, so
/// the check comes after the wait for the last audit records.
async fn plugins_run_while_held<H>(hold: impl FnOnce(&AppState) -> H) {
    let state = running().await;
    let held = hold(&state);
    reload_config_from_yaml(&state, QUIET)
        .await
        .expect("the reload does not wait for the old calls");
    reload_config_from_yaml(&state, QUIET)
        .await
        .expect("the next reload does not wait for them either");

    later(Duration::from_secs(10)).await;
    let sinks = state.reloads().probe.sinks();
    assert!(!sinks[0].is_shut_down(), "the call lost its plugins");
    assert!(sinks[1].is_shut_down(), "unused plugins keep running");

    drop(held);
    tokio::time::timeout(LIMIT, async {
        while !sinks[0].is_shut_down() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the plugins stop after the last call");
    assert!(!sinks[2].is_shut_down(), "the serving plugins were stopped");
}

#[tokio::test]
async fn a_call_keeps_the_plugins_it_started_with_across_reloads() {
    plugins_run_while_held(|state| state.runtime.load_full()).await;
}

#[tokio::test]
async fn a_background_task_keeps_the_plugins_it_started_with_across_reloads() {
    plugins_run_while_held(|state| state.runtime.load().hold_plugins()).await;
}

/// A call hands its last records to tasks that hold only the plugins.
#[tokio::test]
async fn an_audit_record_written_after_its_call_reaches_the_old_sink() {
    let state = running().await;
    let plugins = state.runtime.load().plugin_registry_arc();
    reload_config_from_yaml(&state, QUIET)
        .await
        .expect("the reload");
    tokio::time::sleep(Duration::from_millis(100)).await;
    let sinks = state.reloads().probe.sinks();
    assert!(!sinks[0].is_shut_down());

    let event = mcpg_plugin_host::audit_events::lifecycle_event(
        "test.after_the_call",
        mcpg_plugin_protocol::audit::AuditOutcome::Success,
        serde_json::Value::Null,
    );
    let _ = plugins.emit_audit_event(&event).await;
    drop(plugins);
    tokio::time::timeout(LIMIT, state.reloads().idle())
        .await
        .expect("the old plugins stop");
    assert_eq!(sinks[0].written(), [event.event_id], "the record is lost");
}

#[tokio::test]
async fn a_call_that_does_not_end_keeps_the_old_plugins_up_to_the_shutdown_timeout() {
    let state = running().await;
    let call = state.runtime.load_full();
    let config = format!("{QUIET}\ngateway: {{ server: {{ shutdown_timeout_ms: 20000 }} }}");
    reload_config_from_yaml(&state, &config)
        .await
        .expect("the reload");

    let sinks = state.reloads().probe.sinks();
    later(Duration::from_secs(10)).await;
    assert!(!sinks[0].is_shut_down(), "stopped before the limit");
    later(Duration::from_secs(15)).await;
    tokio::time::timeout(Duration::from_secs(5), async {
        while !sinks[0].is_shut_down() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the plugins stop at the limit");
    drop(call);
}

#[tokio::test]
async fn a_gateway_that_stops_does_not_wait_for_a_call_that_does_not_end() {
    let state = running().await;
    let call = state.runtime.load_full();
    reload_config_from_yaml(&state, QUIET)
        .await
        .expect("the reload");
    let sinks = state.reloads().probe.sinks();
    assert!(!sinks[0].is_shut_down());

    state.reloads().close();
    tokio::time::timeout(Duration::from_secs(5), state.reloads().idle())
        .await
        .expect("the stop waits for the call");
    assert!(sinks[0].is_shut_down(), "the old plugins keep running");
    drop(call);
}

/// `config` fails with `error`, and nothing of it stays: its plugins are shut
/// down, and the runtime, its plugins and its feature flags are as before.
async fn fails_and_cleans_up(config: &str, error: &str) {
    let state = running().await;
    let before = state.runtime.load_full();

    let config = format!("{config}\nfeature_flags: {{ allow_header_passthrough: true }}");
    let outcome = reload_config_from_yaml(&state, &config).await;

    let failure = format!("{:#}", outcome.expect_err("the config is not valid"));
    assert!(failure.contains(error), "another error: {failure}");
    assert!(Arc::ptr_eq(&before, &state.runtime.load_full()));
    assert!(!crate::runtime::feature_flags::allow_header_passthrough());
    let sinks = state.reloads().probe.sinks();
    assert_eq!(sinks.len(), 2, "the reload failed before it built plugins");
    assert!(
        sinks[1].is_shut_down(),
        "the plugins the failed reload built keep running"
    );
    assert!(!sinks[0].is_shut_down(), "the serving plugins were stopped");
}

#[tokio::test]
async fn a_reload_that_fails_while_it_loads_plugins_cleans_up() {
    fails_and_cleans_up(
        "storage: { providers: [{ id: files, kind: absent }] }",
        "unknown kind 'absent'",
    )
    .await;
}

#[tokio::test]
async fn a_reload_that_fails_before_its_runtime_is_built_cleans_up() {
    fails_and_cleans_up(
        "cluster: { state_encryption_key_env: MCPG_TEST_NO_SUCH_KEY }",
        "MCPG_TEST_NO_SUCH_KEY",
    )
    .await;
}

#[tokio::test]
async fn a_reload_whose_policy_does_not_compile_cleans_up() {
    fails_and_cleans_up(
        "governance: { policy: { tool_access: { cel_allow_if: \"((\" } } }",
        "cel_allow_if",
    )
    .await;
}

#[tokio::test]
async fn a_reload_that_fails_after_its_runtime_is_built_cleans_up() {
    fails_and_cleans_up(
        "mcp: { skills: { sources: [{ path: /no/such/skills }] } }",
        "/no/such/skills",
    )
    .await;
}

/// Without an audit file: its writer is a thread, and the paused clock does
/// not wait for a thread.
const WATCHED: &str = "
observability: { logs: { enabled: false } }
governance: { audit: { enabled: false } }
gateway: { config_watch: { enabled: true, poll_interval_ms: 1000 } }
";
const WRONG: &str = "gateway: { server: { mcp_path: no-slash } }";

/// A watched config file and its gateway, on a clock that runs only while
/// nothing works.
async fn watched() -> (tempfile::TempDir, std::path::PathBuf, AppState) {
    let dir = tempfile::tempdir().expect("a folder");
    let file = dir.path().join("mcpg.yaml");
    std::fs::write(&file, WATCHED).expect("write the config");
    let config = AppConfig::load_from_yaml_str(WATCHED).expect("the config loads");
    let state = super::build_from_config(config, vec![file.clone()])
        .await
        .expect("the gateway boots");
    super::config_watch::spawn(state.clone()).expect("the watcher runs");
    tokio::time::pause();
    // Between two polls from here on.
    tokio::time::sleep(Duration::from_millis(500)).await;
    (dir, file, state)
}

async fn polls(count: u64) {
    tokio::time::sleep(Duration::from_secs(count)).await;
}

#[tokio::test]
async fn a_wrong_file_is_tried_at_growing_distances_and_a_repair_at_the_next_poll() {
    let (_dir, file, state) = watched().await;
    let before = state.runtime.load_full();

    std::fs::write(&file, WRONG).expect("write the config");
    let mut failures = Vec::new();
    for _ in 0..16 {
        polls(1).await;
        failures.push(state.reloads().failures());
    }
    assert_eq!(failures, [1, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 4, 4, 4, 4, 5]);
    assert!(Arc::ptr_eq(&before, &state.runtime.load_full()));

    std::fs::write(&file, format!("{WATCHED}mcp: {{ list_page_size: 7 }}\n"))
        .expect("write the config");
    polls(1).await;
    assert_eq!(state.runtime.load().list_page_size(), 7);
    assert_eq!(state.reloads().failures(), 0);
}

#[tokio::test]
async fn the_old_content_put_back_ends_the_failure() {
    let (_dir, file, state) = watched().await;

    std::fs::write(&file, WRONG).expect("write the config");
    polls(3).await;
    assert_eq!(state.reloads().failures(), 2);

    std::fs::write(&file, WATCHED).expect("write the config");
    polls(1).await;
    assert_eq!(state.reloads().failures(), 0);
    let after = state.runtime.load_full();
    polls(20).await;
    assert!(
        Arc::ptr_eq(&after, &state.runtime.load_full()),
        "an unchanged file was reloaded"
    );
}

#[tokio::test]
async fn the_admin_api_answers_503_to_a_reload_while_the_gateway_stops() {
    use tower::ServiceExt;

    let state = running().await;
    let router = crate::admin::admin_router(crate::admin::AdminService::new(
        state.session_store.clone(),
        state.runtime.clone(),
        crate::config::AdminConfig {
            enabled: true,
            bind_address: "127.0.0.1:0".to_owned(),
            base_path: "/admin/v1".to_owned(),
            auth: crate::config::AdminAuthConfig::Disabled,
            disclosure: crate::config::DisclosureLevel::Summary,
        },
        crate::config::AuditOnFailure::FailOpen,
        state.clone(),
    ));
    state.reloads().close();

    let response = router
        .oneshot(
            axum::http::Request::post("/admin/v1/config:reload")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(
        response.status(),
        axum::http::StatusCode::SERVICE_UNAVAILABLE
    );
    let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(body["ok"], false);
    assert_eq!(body["error"], GatewayStopping.to_string());
}
