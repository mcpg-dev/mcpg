# MCPG Hot-Reload Coverage

What SIGHUP picks up vs what requires a restart. Keep this honest — operators rely on it to plan rolling upgrades vs in-place config rolls.

> Source of truth: `apps/gateway/src/app/reload.rs` — the `reload_config` function. Anything it rebuilds is reload-safe; anything it reads-but-discards or doesn't read at all needs a restart. The triggers live in `app/serve.rs` (SIGHUP), `admin/` (HTTP), `app/config_watch.rs`, and `app/secrets_watch.rs`.

## How reload works

Four triggers, identical semantics:

```
# Operator shell:
$ kill -HUP $(pidof mcpg)

# Helm / Kustomize / CI / curl from any pod with admin creds:
$ curl -X POST http://gw:9090/admin/v1/config:reload

# Background file-watcher (operator-opt-in; default off):
#   gateway:
#     config_watch:
#       enabled: true
#       poll_interval_ms: 5000
# Save the YAML on disk; the next poll tick picks it up.
$ vim /etc/mcpg/mcpg.yaml

# Background secrets-watcher (on whenever gateway.secrets.dir is set):
#   gateway:
#     secrets:
#       dir: /var/run/mcpg/secrets
#       watch: true              # default true
#       poll_interval_ms: 5000   # default 5000; floor 1000
# Rotate a file in the directory; the next poll tick re-resolves ${secret.*}.
$ printf 'new-value' > /var/run/mcpg/secrets/API_TOKEN
```

The admin endpoint and both watchers run the same `reload_config` function as the SIGHUP handler — full `GatewayRuntime` rebuild, ArcSwap atomic swap, session store preserved, credential cache rebuilt fresh. Each replica reloads independently; there is no cluster broadcast (Kustomize / CI loops over pods explicitly when they want fleet-wide propagation; the watchers react on each replica because every pod sees its own ConfigMap / Secret mount).

The admin endpoint is auth-gated by the existing `admin.auth` block (`disabled` / `static_bearer` / `trusted_header`). It returns `200 OK` on success, `500` on failure (the response body's `error` carries the cause + the previous config remains live). The audit event is tagged `source: "admin_api"` for HTTP triggers, `source: "sighup"` for signal triggers, `source: "file_watch"` for config file-watcher triggers, and `source: "secrets_watch"` for secrets-directory triggers — auditors can distinguish the four. Every trigger increments `mcpg_admin_reload_triggers_total{trigger="<source>"}` AND the pre-existing `mcpg_config_reloads_total` so dashboards tracking aggregate reloads (across all triggers) keep working.

1. Re-loads the same `MCPG_CONFIG` source set (single file or layered via `:` / `;` separator).
2. Re-applies the same `MCPG_*` env-var overlay.
3. Re-resolves every config-load reference: `${env.X}`, secret-provider URIs, and `${secret.NAME}` from `gateway.secrets.dir`.
4. Builds a fresh `GatewayRuntime` with the new config.
5. Atomically swaps the runtime via `ArcSwap`. In-flight requests on the old runtime complete safely — they hold an `Arc` to the previous runtime until they finish.
6. Emits an audit event tagged `source: "sighup"` / `source: "admin_api"` / `source: "file_watch"` / `source: "secrets_watch"` (one of four) so the rotation is on record.

The session store is held outside the runtime in `AppState` and is **not rebuilt**. Active session rows and their session-keyed quotas survive the reload. An open `subscriptions/listen` stream goes on, with two exceptions; see [Open listen streams](#caveats).

---

## Reload-safe (SIGHUP picks up automatically)

| Block | What changes | Notes |
|---|---|---|
| `mcp.capabilities.{tools,prompts,resources,resource_templates}[]` | Tools / prompts / resources / resource templates appear, disappear, or change shape. | Triggers `notifications/{tools,prompts,resources}/list_changed` on every `subscriptions/listen` stream that asked for it. |
| `mcp.capabilities.*[].governance` | Trust floor + CEL `allow_if`. | Next dispatch sees the new policy. |
| `mcp.capabilities.*[].retry` | Retry attempts / backoff / status codes. | New rules apply on next call. |
| `mcp.capabilities.*[].watch` | Resource subscription strategy. | A stream that listens for changes of a resource ends, and the client opens it again under the new config. |
| `governance.access.jwks`, `governance.access.oidc_oauth` | JWT verifier rebuilds — new audience / issuer / JWKS URL takes effect. | In-flight requests still validate against the old verifier; new requests use the new one. |
| `governance.access.resource_metadata` | RFC 9728 metadata served at `/.well-known/oauth-protected-resource`. | |
| `governance.policy.tool_access` | Default minimum trust + per-tool overrides + CEL gates. | Next dispatch evaluates the new policy. |
| `governance.policy.cache.{enabled, ttl_ms, max_entries}` | L1 decision cache. | Cache is cleared on reload. |
| `governance.audit.sinks[]`, `governance.audit.on_failure`, `governance.audit.required` | Audit channel config. | Active sinks are flushed + closed; new sinks open before any new event is emitted. |
| `governance.audit.emit_tool_call_{allowed,completed}` | Per-event emission toggles. | |
| `plugins[]` | Plugin set — adds, removes, config changes. Each entry is self-contained: `class:` selects its chain/slot (tool_gate / store / cache / secret_provider / config_provider / transport / policy_engine / …), and per-entry `config`, `granted_capabilities`, and `signature` ride on the same row. | Each plugin's `init()` runs; `shutdown()` runs on the old set after its in-flight requests end, at most `gateway.server.shutdown_timeout_ms` later. The new set re-populates every per-class registry, so role/namespace bindings apply to subsequent lookups. |
| `plugins[].signature` | Per-entry integrity hash + verification policy + trusted Ed25519 keys. | Next plugin load consults the new keys. |
| `plugins[].granted_capabilities` | Per-entry typed host capability grants. | Re-evaluated on the new plugin set. |
| `gateway.plugin_registry` | OCI plugin-registry defaults (where to fetch artifacts, default signature policy). | |
| `storage.response_cache` | Gateway-managed LLM response cache. | |
| `observability.plugin_health_probe` | Plugin liveness prober tuning. | |
| `gateway.config_overlay[]` | `config_provider` URI list snapshotted at boot + deep-merged into the overlay. | |
| `${secret.NAME}` values under `gateway.secrets.dir` | Every reference is re-read from `<dir>/<NAME>` on reload; the runtime's `secrets_digest` (reported to the control plane) is recomputed. | The secrets-watcher triggers this reload automatically; SIGHUP / admin / file-watch pick up rotated values too. |
| `cluster` (kind unchanged) | Coordinator config (URL, key prefix, pool size). | The cluster plugin re-initialises with new params. |
| `mcp.capabilities.tasks.store`, `mcp.configurations.{sessions,pipelines,subscriptions}.store`, `mcp.configurations.{delivery,cancellation}.bus` | Capability-state overrides. Default `kind: cluster` (inherits from the backend); override to `kind: memory` / `file` to pin in-process. | Switching from in-process to a clustered backend mid-flight loses local-only state — see "Caveats" below. |
| `mcp.capabilities.tasks.{default_ttl_ms, max_tasks_per_session, reaper_interval_ms}` | Task retention policy. | Applied to existing + new task entries. |
| `mcp.configurations.subscriptions.max_per_session` | Per-session subscription quota. | New subscriptions fail if the new (lower) cap is exceeded. |
| `feature_flags.debug_tools_enabled`, `debug.tools.*` | Debug capability surface — master switch (moved to `feature_flags` in Layout #6) + command/network probe profiles. | Tools appear / disappear from `tools/list`. |
| `observability.logs.level`, `observability.logs.sinks[]` | Log severity floor + sink fan-out. | Old log sinks flush + close; new sinks open. |
| `observability.{enabled,is_*_on}` master switches | Observability triad master toggle. | |
| `schema_registry` | Operator-named JSON Schema entries (used by `mcp.capabilities.*[].input_schema.$schema_ref`). | Re-fetched (file / URL / inline) at reload time. |
| `guardrails.{pre,post}_execution[]` | External HTTP guardrail hooks. | New CEL `trigger_cel` compiles on reload. |
| `governance.approvals.{signing_key_env, callback_base_url, callback_grace_ms}` | Human-approval signing key + callback. | Tokens issued by the old key still verify until they expire. |
| `webhook.{enabled, endpoints[], retry, circuit_breaker}` | Outbound webhook delivery. | |
| `nats.*`, `redis.*`, `kafka.*` | Connection-side config for binding-side clients. | Reconnects pick up the new params. |
| `storage.providers[]`, `storage.default` | Content-store provider registry. | Existing content URIs keep resolving against the previous provider until next dispatch. |
| `mcp.capabilities.*[].mcp_app_url` | Resource UI link (CEL-templatable). | Rendered per-request, so picked up immediately. |
| `mcp.list_page_size` | Entries one page of `tools/list`, `prompts/list`, `resources/list` and `resources/templates/list` holds. | The next list request pages at the new size; a cursor issued before the reload resumes at its offset. |

---

## Restart-only (SIGHUP does NOT pick up)

| Field | Why it's restart-only | Workaround |
|---|---|---|
| `gateway.server.bind_address` | The TCP listener is bound at process start. | Drain the gateway behind the LB, restart, re-add. |
| `gateway.server.tls.*` | Same — TLS materials are loaded into the listener at boot. | Same. Plus most cert managers handle this with a sidecar that signals SIGTERM on rotate. |
| `gateway.server.transport` (http ↔ stdio) | Transport mode picks the entire serve path; can't swap mid-process. | Restart. |
| `gateway.server.mcp_path`, `gateway.server.health_path` | Routes are bound at boot; changing them mid-flight would break in-flight handles. | Restart. |
| `gateway.server.allowed_origins` | CORS layer is set up at boot. | Restart. |
| `gateway.server.session_idle_timeout_ms`, `gateway.server.max_sessions_per_tenant` | Read on reload but discarded — the session store is preserved across reloads, so its config is sticky. | Restart to apply. |
| `gateway.server.allow_private_backends` | Read at command-tool / network-probe build time, baked into the runtime config. | Restart. |
| `gateway.server.{request_timeout_ms, shutdown_timeout_ms, completion_rate_limit_per_sec, max_request_body_mb, extra_resource_uri_schemes}` | Wired into HTTP-layer middleware at boot. | Restart. |
| `cluster.kind` | Switching backends (e.g. `redis` → `nats`) mid-flight is unsafe — in-flight cluster state would diverge. The `kind` field is read on reload but switching it produces undefined behavior. | Drain via the LB, restart. |
| `observability.metrics.sinks[]` | Metrics recorder bridge is attached once at boot via `attach_metrics_bridge` and not re-attached on reload. | Restart. |
| `observability.traces.{enabled, service_name, propagate_context, sinks[]}` | Telemetry bridge is attached once at boot via `attach_telemetry_bridge`. | Restart. |
| `gateway.admin.*` | The admin listener is started at boot. | Restart. |
| `gateway.control_plane.*` | CP attach handshake runs once at boot. | Restart. |

---

## Trigger: file-watch (Tier 5)

Background polling task. Disabled by default; flip on in YAML:

```yaml
gateway:
  config_watch:
    enabled: true                # default false
    poll_interval_ms: 5000       # default 5000; floor 1000 (clamped at spawn time)
```

The watcher is the third reload trigger and is most useful for:

- **Bare-metal systemd deployments** where SIGHUP works but operators want a no-signal flow (`vim /etc/mcpg/mcpg.yaml; :wq` and walk away).
- **K8s without the MCPG operator.** A plain `Deployment` + `ConfigMap` mount sees the new YAML appear under the symlink-swapped mount path within ~60s of `kubectl apply -f cm.yaml`; the file-watcher then picks it up on the next poll tick. The MCPG operator already does cluster-level propagation via `mcpg.dev/config-hash` annotation forcing rolling restart, so operator-managed clusters should leave file-watch off and use the operator's path.
- **Local dev iteration** — drop the interval to `1000`, hit save, see the audit-event log line within a second.

How it picks up changes:

- SHA-256 fingerprints each path in `state.config_paths` independently every `poll_interval_ms`. If any digest differs from the previous tick, the watcher calls `reload_config` (same path the SIGHUP handler + admin endpoint take).
- Polling reads the file's *contents* — it doesn't watch the inode — so vim/emacs's "write to temp + rename over original" is invisible to the watcher (it just sees new bytes). Same for K8s ConfigMap atomic-symlink-swaps: the watcher reads through the symlink chain and sees the new bytes whenever the swap lands.
- A reload that fails is tried again: at the next poll, then after 2, 4, 8, … poll intervals, and at most 5 minutes apart. A file whose content changes is tried at the next poll — fix the typo and save again, or put the old content back — and the waits start again from the beginning.
- The audit event payload carries `paths_changed: [<list>]` + `duration_ms`. File-watch is the only trigger that can attribute the reload to specific files in the layered config set; auditors see exactly which file the watcher saw change.

Cost:

- One `read()` per `config_paths[]` entry per `poll_interval_ms`. At the default 5s + a typical 1–3-file layered set, that's <1 ms of disk I/O every 5s — invisible in profiles. Sub-second polling burns I/O for no operator-visible benefit; values below 1000 ms clamp to 1000 ms at spawn time and log a warning at config-validate time.
- No `inotify` / `notify` dep — the codebase deliberately uses polling for all in-process file watchers (OPA / Cedar / Casbin / workload-identity bundles). Polling handles editor-rename writes + K8s atomic swaps transparently; inode-watching APIs miss them unless re-watched on every event.

Not a SIGHUP replacement. Operators still want SIGHUP for "reload right now" — file-watch is bounded by `poll_interval_ms`, so worst-case latency is one full interval. The two coexist; flipping `config_watch.enabled` doesn't disable SIGHUP.

---

## Trigger: secrets-watch

Background polling task over `gateway.secrets.dir`, the directory behind `${secret.NAME}`. On by default whenever `dir` is set; independent of `config_watch.enabled`:

```yaml
gateway:
  secrets:
    dir: /var/run/mcpg/secrets   # one file per key: ${secret.API_TOKEN} reads <dir>/API_TOKEN
    watch: true                  # default true; false = rotate values by SIGHUP / admin reload instead
    poll_interval_ms: 5000       # default 5000; floor 1000 (clamped at spawn time)
```

What it is for:

- **Managed (mcpg.cloud) gateways.** The platform mounts the tenant's Secret at `/var/run/mcpg/secrets` and sets this block. `mcpg cloud secret set KEY` updates the Secret; the kubelet projects the new value into the volume; the watcher re-resolves every `${secret.*}` reference on the next tick. No restart, no config publish.
- **Self-hosted gateways.** Point `dir` at any directory — a Kubernetes Secret volume, a Vault Agent sink, a directory your rotation job writes into. Same behaviour.

How it picks up changes:

- SHA-256 fingerprints every regular file in `dir` (symlinks followed — a Kubernetes Secret volume is `NAME -> ..data/NAME`, and the kubelet rotates by swapping the `..data` link) every `poll_interval_ms`. Any added, removed, or rewritten file triggers `reload_config`, the same path every other trigger takes; `${secret.*}` references are re-read from the directory during that reload.
- A reload that fails is tried again with the same growing wait as in the config file-watcher. A change of any file in `dir` is tried at the next tick.
- The audit event carries `keys_changed: [<names>]` + `duration_ms`. Names only, never values; the values never appear in logs, audit events, or error messages either (an unresolvable reference is reported as `${secret.NAME}`).
- A change to a file the config does not reference still triggers a reload (the watcher does not know the reference set); the reload is a no-op for the served surface, and the `secrets_digest` — which covers every key in the directory, referenced or not, so the control plane can compare it with the set it registered — moves to the new value.

Cost is one `read()` per file in the directory per interval — the same profile as the config file-watcher.

---

## Caveats

**Capability storage backend swaps.** Changing `mcp.capabilities.tasks.store` (or `mcp.configurations.{pipelines,subscriptions,sessions}.store` / etc.) from `kind: memory` to `kind: cluster` on a running gateway means in-flight tasks held in the in-process map are lost — they never make it to the cluster-backed primitive. For lossless backend swaps, drain the gateway, switch the YAML, then restart.

**MCPG_* env vars.** Env vars are resolved at config-load time and applied last in the merge order (after every YAML file). SIGHUP re-reads the env block, so a `kill -HUP` after `export MCPG_REDIS_URL=...` picks up the new value. But CEL `${env.X}` expressions inside YAML resolve once at load — they're then cached on the config struct. The next reload re-resolves them, so an env-var rotation reaches the gateway on SIGHUP.

**`${secret.NAME}` values.** Resolved at config load like `${env.X}`, from the file `<gateway.secrets.dir>/<NAME>`. Every reload re-reads them; with `watch: true` (the default) the secrets-watcher triggers that reload itself within one poll interval of the file changing. A `${secret.*}` reference in a config with no `gateway.secrets.dir` fails validation (so `mcpg config check` catches it); a missing file, a non-UTF-8 file, or a NAME outside `^[A-Za-z_][A-Za-z0-9_]{0,63}$` fails the boot or reload with the key named. The substituted value is final: it is never re-read as an `env://` / `file://` provider URI or an `${env.X}` reference.

**OIDC discovery cache.** The OIDC plugin runs its own JWKS refresh + introspection cache. SIGHUP rebuilds the resolver, which clears those caches. Operators rotating an IdP signing key can SIGHUP to force the next request to fetch the new JWKS instead of waiting for the per-provider `refresh_interval_secs`.

**A reload while the gateway stops.** From the stop signal on, the gateway refuses a reload from every trigger with `the gateway is stopping; the reload is refused`; the admin endpoint answers `503`. This says nothing about the new config: the next process reads it at its start. A reload that already swaps its runtime at that moment runs to its end, and the stop waits for it up to `gateway.server.shutdown_timeout_ms`.

**A reload that fails.** The gateway keeps the running config, its plugins, its secret watchers and its feature flags. It shuts down the plugins, the watchers and the content stores that it built for the new config, and then reports the error. The file watchers try again with a growing wait, up to 5 minutes; each try writes one log line and one audit event. With the `nats` cluster coordinator, a failed reload can tell the other gateways that this one leaves; they add it again at its next heartbeat (`node.heartbeat_interval_sec`, 10 seconds by default). Until a reload succeeds, the gateway serves an older config than the one it was given. Set an alert on the gauge `mcpg_config_reload_consecutive_failures`: it counts the failed reloads since the last good one, from every trigger, and a good reload sets it to 0. The log line of a watcher has the same information for its own tries in `failed_tries`, with `next_try_ms`.

**In-flight requests during reload.** The old runtime stays alive (held by `Arc`) until in-flight requests complete. If a request is mid-pipeline when SIGHUP fires, it finishes against the OLD config, and the old plugins and content stores run until it ends. The same holds for a tool call that runs as a background task. New requests arriving after the swap see the new config, and neither they nor the next reload wait for the old ones. The old plugins get at most `gateway.server.shutdown_timeout_ms` (30 seconds by default): after that the gateway shuts them down and logs a warning, and a call that still runs can fail with an error of its plugin. Set the value higher when your calls run longer. A call that waits for an approval is a running call too, so an approval that comes after the limit can be too late for it. An open `events/stream` stream moves to the new config, so it does not keep the old plugins; for `subscriptions/listen` see the next paragraph. Several reloads during one slow call keep one plugin set each until their calls end or the limit comes, so ten quick reloads can need the memory of ten sets for that time. With a cluster coordinator, the old set tells the other gateways that this one leaves only when it stops; they add it again at its next heartbeat, and the new set keeps its leases. A gateway that stops shuts the old plugins down as soon as its own requests have ended.

**Open listen streams.** A `subscriptions/listen` stream that asks only for list changes stays open and hears the changes of every later config. The gateway ends a stream in two cases, one second after the reload, with the result of the listen request:

- The stream has `resourceSubscriptions`. It gets the list changes of this reload before it ends.
- The reload changes the `cluster` block, the entry of its coordinator plugin, or `mcp.configurations.delivery.bus`; or the config has a delivery bus of its own. The stream does not get the list changes of this reload, so the client reads the lists again.

The client opens the stream again and reads the resources that it follows. The new config decides then which resources it may follow. A reload that fails ends no stream. With `cluster.kind: redis` or `nats`, a stream that goes on keeps the coordinator connection that it was opened with until it closes; it keeps no other plugin.

**Memory after a reload.** When the last in-flight request of the old config ends, the gateway frees the old plugins and content stores, with the content of an in-process store. With `observability.plugin_health_probe` on, this can take one more probe interval (`interval_ms`, 30 seconds by default). On Linux with glibc, which includes the container image, the gateway then gives the free memory of the plugins back to the system. The library file of a native plugin stays loaded until the gateway stops, because a thread of the plugin can still run in it. So a plugin that was updated ten times without a restart has its ten library files in the process.

---

## Verifying a reload landed

After any of the four triggers, watch for:

- An audit event with `source: "sighup"` / `"admin_api"` / `"file_watch"` / `"secrets_watch"` (the audit channel emits a config-rotated event automatically). The `file_watch` variant additionally carries `paths_changed: [...]` so auditors see which file in a layered set actually changed; the `secrets_watch` variant carries `keys_changed: [...]` — key names only.
- A `tools/list_changed` notification on every listen stream that asked for it, if `mcp.capabilities.*[]` shape changed.
- Health endpoint stays at 200 throughout — no listener bounce.
- `mcpg config check` against the new file set should already have been green before the trigger.

```bash
# SIGHUP path:
$ mcpg config check config.yaml override.yaml \
    && kill -HUP $(pidof mcpg)

# Admin-API path (Helm / Kustomize / CI):
$ mcpg config check config.yaml override.yaml \
    && curl -fsS -X POST http://gw:9090/admin/v1/config:reload

# File-watch path (operator opted in via gateway.config_watch.enabled):
$ mcpg config check config.yaml override.yaml \
    && cp -f config.yaml /etc/mcpg/config.yaml
# wait one poll_interval_ms; watch the audit log for source: "file_watch"

# Secrets-watch path (gateway.secrets.dir set; managed gateways: `mcpg cloud secret set`):
$ printf '%s' "$NEW_TOKEN" > /var/run/mcpg/secrets/API_TOKEN
# wait one poll_interval_ms; watch the audit log for source: "secrets_watch", keys_changed: ["API_TOKEN"]
```
