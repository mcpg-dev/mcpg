# MCPG Configuration

> **Generated from `apps/gateway/src/config/` via `mcpg config doc`.**  
> The audience-facing sections below are curated inside the generator; the per-block reference at the bottom is sourced from `///` rustdoc + `#[serde(...)]` annotations on the live `AppConfig` tree.  
> Re-generate with: `mcpg config doc > apps/gateway/docs/configuration.md`.

## Overview

Top-level gateway configuration. Loaded from YAML file and/or `MCPG_` environment variables via figment. Bindings live under `mcp.capabilities.{tools,prompts,resources,resource_templates}[]`. Each binding carries an explicit nested `backend:` block that picks the implementation, discriminated by `kind:` (`kind: http`, `kind: sql`, `kind: openai_chat`, …). Env-var expansion (`${env.X}`) happens at startup time via CEL.

`deny_unknown_fields` is set so a typo at the root (or a stale renamed block left in an operator's YAML) fails parsing instead of silently parsing to defaults. The same strictness applies to every typed sub-config; this flag closes the gap at the root.

Two YAML conveniences are resolved before that check: merge keys (`<<: *anchor`) are applied, and a top-level key that starts with `x-` is set aside, so a file can keep shared anchors in an `x-` block (as in Compose files). Below the top level an `x-` key is an ordinary field name.

## Operator workflow

The four config-tooling binaries cover the operator's full loop — pick a starting point, drill into a field, validate, boot:

```bash
$ mcpg config init                                    # pick a deployment template, write config.yaml
$ mcpg config explain governance.audit.on_failure    # describe a field by dotted path
$ mcpg config check config.yaml                       # pre-flight validate (multi-file too)
$ MCPG_CONFIG=config.yaml mcpg                        # boot
```

Multi-file layering is supported — files later on the command line override earlier ones, and `MCPG_*` env vars apply last:

```bash
$ MCPG_CONFIG=base.yaml:production-overrides.yaml mcpg
```

For in-place config rotation (`kill -HUP`) vs restart-required fields, see the [config sources & hot-reload guide](https://mcpg.dev/docs/gateway/config-sources).

For IDE autocomplete, point your YAML language server at the committed schema:

```yaml
# yaml-language-server: $schema=examples/deployments/config.schema.json
gateway:
  server:
    bind_address: "127.0.0.1:8787"
    # ↑ IDE autocompletes here, with `///` doc-comment as hover.
```

---

## Top-level keys (Layout D'')

Layout D'' collapsed the pre-D'' flat root into seven typed top-level keys. The migration map for any pre-D'' YAML or env-var examples you might still be reading:

| Pre-D'' key | Layout D'' key |
|---|---|
| `auth:` | `governance.access:` |
| `policy:` | `governance.policy:` |
| `audit:` | `governance.audit:` |
| `approvals:` | `governance.approvals:` |
| `server:` | `gateway.server:` |
| `admin:` | `gateway.admin:` |
| `control_plane:` | `gateway.control_plane:` |
| `content_storage:` | `storage:` |
| `mcp.tools[]` (etc.) | `mcp.capabilities.tools[]` (etc.) |
| `plugins.entries[]` | `plugins[]` (flat array, no wrapper) |
| `plugins.kv` / `caches` / `secrets` / `configs` / `transports` / `policy` / `capability_grants` / `trust` / `credentials` | DELETED — point-of-use slots + per-entry configuration replace these |
| `plugins.health_probe` | `observability.plugin_health_probe` |
| `plugins.registry` | `gateway.plugin_registry` |
| `plugins.config_overlay` | `gateway.config_overlay` |
| `plugins.response_cache` | `storage.response_cache` |
| `plugins.enabled` / `plugins.plugin_dir` | DELETED |
| `BackendImpl.type:` (in a binding's `backend:` block) | `BackendImpl.kind:` |

The ten D'' top-level keys are: `mcp:`, `governance:`, `gateway:`, `observability:`, `feature_flags:`, `debug:`, `schema_registry:`, `storage:`, `cluster:`, `plugins:` (plus `MCPG_CONFIG`-only `config_source:`). `governance:` and `gateway:` are umbrellas — their children correspond one-to-one to former root peers.

`MCPG_*` env vars track the new shape with `__` as the dotted-path separator. The corresponding env-var prefix migrations:

| Pre-D'' env var | Layout D'' env var |
|---|---|
| `MCPG_AUTH__*` | `MCPG_GOVERNANCE__ACCESS__*` |
| `MCPG_POLICY__*` | `MCPG_GOVERNANCE__POLICY__*` |
| `MCPG_AUDIT__*` | `MCPG_GOVERNANCE__AUDIT__*` |
| `MCPG_APPROVALS__*` | `MCPG_GOVERNANCE__APPROVALS__*` |
| `MCPG_SERVER__*` | `MCPG_GATEWAY__SERVER__*` |
| `MCPG_ADMIN__*` | `MCPG_GATEWAY__ADMIN__*` |
| `MCPG_CONTROL_PLANE__*` | `MCPG_GATEWAY__CONTROL_PLANE__*` |
| `MCPG_CONTENT_STORAGE__*` | `MCPG_STORAGE__*` |
| `MCPG_MCP__TOOLS__*` (etc.) | `MCPG_MCP__CAPABILITIES__TOOLS__*` (etc.) |
| `MCPG_PLUGINS__HEALTH_PROBE__*` | `MCPG_OBSERVABILITY__PLUGIN_HEALTH_PROBE__*` |
| `MCPG_PLUGINS__REGISTRY__*` | `MCPG_GATEWAY__PLUGIN_REGISTRY__*` |
| `MCPG_PLUGINS__CONFIG_OVERLAY__*` | `MCPG_GATEWAY__CONFIG_OVERLAY__*` |
| `MCPG_PLUGINS__RESPONSE_CACHE__*` | `MCPG_STORAGE__RESPONSE_CACHE__*` |

---

## Quick start (minimal viable)

Goal: gateway answers `/health`, `tools/list`, and one `tools/call` against your binding. No auth, no cluster, no compliance plumbing.

**Template:** `dev-single-node` (`mcpg config init --template dev-single-node`). Six fields are load-bearing — everything else takes a sensible default.

| Field | Why it matters | Default | Reference |
|---|---|---|---|
| `gateway.server.bind_address` | The TCP listener. `127.0.0.1:8787` for dev; `0.0.0.0:8787` once you trust auth. | `"127.0.0.1:8787"` | [`ServerConfig`](#serverconfig) |
| `gateway.server.allowed_origins` | CORS allowlist for browser clients. Empty disables browser-cross-origin. | `[]` | [`ServerConfig`](#serverconfig) |
| `mcp.capabilities.tools[]` (and `prompts[]`, `resources[]`, `resource_templates[]`) | The tools / prompts / resources this gateway exposes. At least one entry to be useful. | `[]` | [`McpConfig`](#mcpconfig), [`BackendConfig`](#backendconfig) |
| `governance.access` | Inbound identity. Empty = anonymous (loopback only). | `{}` | [`AccessConfig`](#accessconfig) |
| `observability.logs.sinks` | Where logs go. Default stderr-JSON is fine for dev. | one stderr JSON sink | [`LogsConfig`](#logsconfig) |
| `governance.audit` | Compliance audit. On by default with the built-in local-file sink — drop directory into a tmpfs / scratch mount if your dev disk is read-only. | enabled, file sink | [`AuditConfig`](#auditconfig) |

**Boot it:**

```bash
$ mcpg config init --template dev-single-node --output config.yaml
$ mcpg config check config.yaml
$ MCPG_CONFIG=config.yaml mcpg
```

---

## Production hardening

Goal: external traffic, OIDC, audit you can ship to compliance, multi-replica behind an LB. Pick this once dev clicks.

**Templates:** `production-single-redis` (single instance), `production-redis-cluster` (multi-replica), `production-nats-cluster` (NATS variant) — all available via `mcpg config init --template <name>`.

| Block | What it gates | Reference |
|---|---|---|
| `gateway.server.tls` | Listener TLS — drop if your LB terminates TLS instead. | [`TlsConfig`](#tlsconfig) |
| `gateway.server.allowed_origins` | Browser CORS allowlist. Wildcards are rejected. | [`ServerConfig`](#serverconfig) |
| `gateway.server.max_sessions_per_tenant` | Per-principal cap on the session rows that hold listen streams, tasks and paused calls. 0 = unlimited; tighten for SaaS deploys. | [`ServerConfig`](#serverconfig) |
| `cluster` | Coordinator (KV + pub/sub). `single_node` for single-replica, `redis` / `nats` for multi-replica. | [`ClusterConfig`](#clusterconfig) |
| `governance.access.oidc_oauth` | Inbound OIDC — verifies Bearer tokens against your IdP's JWKS. | [`OidcOAuthConfig`](#oidcoauthconfig) |
| `governance.access.jwks` | Static JWKS variant for air-gapped deploys (no IdP discovery call). | [`JwksConfig`](#jwksconfig) |
| `governance.policy` | Pre-dispatch tool gate. `default_minimum_trust` + per-tool overrides + CEL `allow_if`. | [`PolicyConfig`](#policyconfig) |
| `governance.audit` | Compliance audit fan-out. `required: true` refuses to boot without a serving sink. | [`AuditConfig`](#auditconfig) |
| `governance.approvals` | Human-in-the-loop approvals — signing key + callback URL + grace window. | [`ApprovalsConfig`](#approvalsconfig) |
| `plugins[]` | Tool-gate / transform / identity / cluster / catalog plugins. Rate limiting, IP allowlist, circuit breakers all live here. Each entry carries its own `signature.trusted_keys:` + `granted_capabilities:` (per-entry, not a wiring block). | [`PluginEntryConfig`](#pluginentryconfig) |
| `observability.metrics` / `traces` | Prometheus scrape endpoint + OTLP traces to your collector. | [`MetricsConfig`](#metricsconfig), [`TracesConfig`](#tracesconfig) |

**Cluster pub/sub inheritance.** Capability `store:`/`bus:` overrides default to `kind: cluster` (the cluster backend's primitive) when omitted, so when `cluster.kind` is `redis` or `nats`, `mcp.configurations.delivery.bus` and `mcp.configurations.cancellation.bus` automatically use the cluster's pub/sub. Server-initiated messages (cancellations, sampling responses, elicitations) reach the right replica without operator config. Override these only when you explicitly want single-replica behaviour despite a cluster (e.g. `bus: { kind: memory }`).

---

## Advanced / experimental

Goal: pipeline tools, server-initiated suspensions, per-plugin observability carve-outs, control-plane attachment. Ignore until production basics are solid.

| Feature | Block | Reference |
|---|---|---|
| Pipeline bindings — multi-step tools that chain HTTP / SQL / Command / Transform / CEL gate steps. | `mcp.capabilities.tools[].backend: { kind: pipeline, steps: [...] }` | [`PipelineBackendConfig`](#pipelinebackendconfig), [`PipelineStepConfig`](#pipelinestepconfig) |
| Suspending pipeline steps — `elicitation`, `sampling`, `roots_list`. The pipeline pauses, the gateway sends a server-initiated request, the step resumes when the client responds. | `mcp.capabilities.tools[].backend.steps[].kind: elicitation \| sampling \| roots_list` | [`PipelineElicitationStepConfig`](#pipelineelicitationstepconfig), [`PipelineSamplingStepConfig`](#pipelinesamplingstepconfig), [`PipelineRootsListStepConfig`](#pipelinerootsliststepconfig) |
| Approval gates — block a tool call until a human approves it via callback URL. | `governance.approvals` + plugin entry for the approvals provider | [`ApprovalsConfig`](#approvalsconfig) |
| MCP App URL — link a resource to a rich UI for client-side rendering. | `mcp.capabilities.resources[].mcp_app_url` / `mcp.capabilities.resource_templates[].mcp_app_url` (CEL-templatable) | [`BackendConfig`](#backendconfig) |
| Resource subscription with custom watch strategy — push-based change notification with `notifications/resources/updated`. | `mcp.capabilities.resources[].watch` / `mcp.capabilities.resource_templates[].watch` | [`ResourceWatchConfig`](#resourcewatchconfig) |
| Per-plugin observability override — silence a noisy plugin or boost its verbosity in isolation, optionally redirect its events to a separate sink set. | `plugins[].observability` | [`PluginObservabilityToggle`](#pluginobservabilitytoggle), [`SignalToggle`](#signaltoggle), [`SinkMode`](#sinkmode) |
| Control-plane attachment — gateway registers with a CP at boot, opens an agent Channel, ships per-tool-call samples. | `gateway.control_plane` + `cp-attached` Cargo feature | [`ControlPlaneAttachConfig`](#controlplaneattachconfig) |
| Notification filter — server-side filtering of `tools/list_changed` etc. before broadcast. | `mcp.capabilities.resources[].watch.notification_filter` / `mcp.capabilities.resource_templates[].watch.notification_filter` | [`NotificationFilterConfig`](#notificationfilterconfig) |
| Plugin config overlay — operator-staged dynamic config delivered via config-provider plugins (consul / k8s ConfigMap / etc.). | `gateway.config_overlay` | [`ConfigOverlayConfig`](#configoverlayconfig) |

---

## Multi-tenant deployments

MCPG has no top-level `tenants:` block by design. Per-tenant differentiation composes from three orthogonal primitives that already exist:

1. **Tenant identity.** Comes off the verified principal — `identity.subject_id`, `identity.attributes.<claim>`, `identity.roles[]`, `identity.groups[]`. Whichever OIDC claim represents your tenant (commonly `tid`, `org_id`, or a custom claim) ends up under `identity.attributes.<claim>` once the inbound JWT verifier resolves it. No config knob is needed for the tenant ID itself.

2. **Per-tenant binding allowlist.** A CEL predicate references the principal's tenant claim. A `governance.policy.tool_access.rules[]` entry names one exact tool, never a pattern, so a whole name prefix is matched in the global `cel_allow_if`, which runs for every call and every list entry (a single binding can instead carry its own `governance.allow_if`):

   ```yaml
   governance:
     policy:
       tool_access:
         default_minimum_trust: verified
         cel_allow_if: >-
           (!tool_name.startsWith("acme.")
             || ("tenant" in identity.attributes && identity.attributes["tenant"] == "acme")
             || "platform" in identity.groups)
           && (!tool_name.startsWith("partner.")
             || ("tenant" in identity.attributes && identity.attributes["tenant"] == "partner"))
         # shared.* passes both clauses: any verified caller may use it.
   ```

   The CEL predicate runs pre-dispatch alongside trust-floor checks, so a deny is observable through the same audit shape (`mcpg.policy.tool_call.denied`) as any other policy denial.

3. **Per-tenant rate limit + quota.** Lives in the rate-limit plugin (rate limiting is plugin-only). The plugin's config is keyed by tenant identity from the same `identity` surface. Example shape (rate-limit plugin's config; the actual fields depend on the plugin you load):

   ```yaml
   plugins:
     - id: dev.mcpg.builtin.rate_limit
       config:
         default:
           tools_per_minute: 1000
         by_tenant:
           acme: { tools_per_minute: 10000, burst: 200 }
           partner: { tools_per_minute: 100, burst: 10 }
         tenant_key: 'identity.attributes.tenant'
   ```

   Per-binding rate-limit references go through the backend's own per-use slot (point-of-use wiring) — same shape as any other plugin reference.

The `gateway.server.max_sessions_per_tenant` knob is the one *gateway-resident* tenant-aware quota; it's enforced inside the session store (a per-principal cap on concurrent session rows; derived and anonymous rows count across the fleet, a row only one replica uses counts on that replica) and works regardless of which CEL gate let the request through.

A first-class `tenants:` block that desugars into the above is a possible future addition. Until the recipes turn out painful in operator hands, the existing primitives stay the source of truth — adding a parallel mechanism would split tenant config across two places.

---

## Templating and secret resolution

MCPG uses a single CEL-based expression syntax everywhere — `${...}` outer markers wrap a CEL expression. There's exactly one form for environment variables, identity, arguments, OAuth tokens, and credential lookups; no parallel layers.

```yaml
mcp:
  capabilities:
    tools:
      - name: github.user.repos.list
        description: Fetch a user's repositories from GitHub.
        backend:
          kind: http
          url: "https://api.github.com/users/${arguments.username}/repos"
          method: get
          headers:
            Authorization: "Bearer ${env.GITHUB_TOKEN}"
            X-Trace-Id: "${context.principal_id}-${arguments.username}"

gateway:
  plugin_registry:
    auth:
      username: "${env.GHCR_USERNAME}"
      password: "${env.GHCR_TOKEN}"

plugins:
  # Outbound OAuth 2.0 (RFC 6749 client_credentials) lives behind
  # the `dev.mcpg.credential.oauth-client-credentials` plugin.
  # Bindings reference issued tokens via the standard `cred://`
  # URI scheme — see the table below.
  - id: dev.mcpg.credential.oauth-client-credentials
    config:
      providers:
        analytics:
          token_url: "https://auth.example.com/oauth/token"
          client_id: "mcpg-prod"
          client_secret: "${env.ANALYTICS_CLIENT_SECRET}"
          scopes: ["read:events"]
```

**Available roots:**

| Root | Resolved at | Notes |
|---|---|---|
| `env.<NAME>` | Config-load (once) | Process environment. Errors if unset. |
| `secret.<NAME>` | Config-load, re-read on every reload | File `<gateway.secrets.dir>/<NAME>`, the secrets directory mounted into the gateway. Errors if the directory is unset or the file is unreadable. The secrets watcher reloads the gateway when a file changes. |
| `arguments.<key>` | Per request | Tool-call arguments. |
| `identity.<field>` | Per request | `subject_id`, `attributes.<key>`, `roles[N]`, `groups[N]`, … |
| `cred://<plugin_id>/<target>[#part]` | Per request | Credential plugin lookup. Covers outbound OAuth tokens (`cred://dev.mcpg.credential.oauth-client-credentials/<provider>`), Vault dynamic DB creds (`cred://vault-dynamic-db/orders#username`), and any other registered `credential_issuer` plugin. |
| `context.<field>` | Per request | Transport, principal, trust level, etc. |
| `tool_name` | Per request | Current tool's MCP name. |
| `steps.<id>.output` | Pipeline only | Previous step's result. |

`env.X` is resolved once at config-load — restarts pick up new values. `secret.X` is resolved at config-load too, but the gateway watches the directory and reloads itself when a file changes, so a rotated file reaches new calls within one poll interval. Everything else is per-request, so a token rotation reaches in-flight calls on the next dispatch without a reload.

---

## Reference

What follows is the full alphabetical reference of every type reachable from `AppConfig`, generated from `///` rustdoc + `#[serde(...)]` annotations. Use `mcpg config explain <field>` to drill into a single field on the command line.

## Top-level structure (`AppConfig`)

Every field on the root `AppConfig`, alphabetised. Click a type to jump to its per-block reference below.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `cloud` | [`CloudConfig`](#cloudconfig) | (see type) | `cloud:` — managed-fleet (mcpg.cloud) identity + placement. Absent for self-host; inert when present-but-empty, so the gateway binary is byte-identical whether or not it runs in the cloud. Server-managed fields (`instance_id`, `subdomain`, `provenance.*`) are stamped by the provisioner/operator and ignored if hand-written. |
| `cluster` | [`ClusterConfig`](#clusterconfig) | (see type) | Cluster coordinator. Singleton: the operator picks one coordinator and configures it inline. Default is the built-in single-node coordinator — safe for single-instance deployments. Other kinds map to `mcpg-plugin-cluster-*` cdylib plugins; the cdylib must still be declared under `plugins[]` for the gateway to load it. The inline `cluster` block is the single source of truth for the coordinator's runtime config — it overrides any `config:` block on the matching `plugins[]` row. |
| `credentials` | [`CredentialsConfig`](#credentialsconfig) | (see type) | `credentials:` — the gateway-side L1 credential cache for `cred://` URI substitution (sizing, per-entry TTL cap, the `key_attributes` cache-key dimension) plus the optional cluster pub/sub wrapper. Defaults are safe for single-node; a multi-instance deploy issuing per-caller dynamic credentials configures `credentials.cluster` to keep peer caches consistent. |
| `debug` | [`DebugConfig`](#debugconfig) | (see type) | Operator-defined diagnostic tools (`mcpg.command.*` / `mcpg.network.*`) plus their probe profiles. The block is fully ignored unless `feature_flags.debug_tools_enabled` is `true`; production deploys keep that flag off and treat this block as scaffolding for CI / dev rollouts. |
| `feature_flags` | [`FeatureFlagsConfig`](#featureflagsconfig) | (see type) | Operator-controlled strictness / compatibility flags. Every flag defaults off; flipping one is an explicit acknowledgement that the operator is taking on the risk the default protects against. Collapsing them into this block lets them show up in the curated reference + JSON Schema and audit-emit when active. |
| `gateway` | [`GatewayConfig`](#gatewayconfig) | (see type) | `gateway:` umbrella — the binary's network face: listener (`server`), admin surface (`admin`), Control Plane attachment (`control_plane`). |
| `governance` | [`GovernanceConfig`](#governanceconfig) | (see type) | `governance:` umbrella — tool-call lifecycle: identity (`access`) → authorization (`policy`) → human gate (`approvals`) → evidence (`audit`). Co-located under one umbrella so the governance story reads as a coherent block. |
| `license` | [`LicenseConfig`](#licenseconfig) | (see type) | `license:` — offline license token (or the non-production declaration). The license gate refuses entitlement-gated plugins and feature-gated config blocks (interactive sign-in, DPoP, rich authorization requests) the resolved envelope does not admit. On a gateway mcpg.cloud delivers a license to (a delivery its proof shows mcpg.cloud made) this block is ignored, and the envelope is the org license it delivers; under a customer's own control plane the block counts. Every license verifies against the MCPG issuer keys compiled into the binary. |
| `mcp` | [`McpConfig`](#mcpconfig) | (see type) | `mcp:` namespace — the MCP protocol surface. Two children: `capabilities:` (tools / prompts / resources / resource_templates / tasks — what the server advertises in `server/discover`) and `configurations:` (sessions / pipelines / subscriptions / delivery / cancellation — runtime-emergent state). Capability persistence (`store:` / `bus:`) defaults to `kind: cluster` — the cluster coordinator's primitive — and can be overridden per capability with `kind: memory` / `file`. |
| `observability` | [`ObservabilityConfig`](#observabilityconfig) | (see type) | All observability concerns — log/metric/trace emission, the binding-backend health prober, and the sink fan-out routing for telemetry / log events. Sub-fields all default to safe single-node values so the block is fully optional. |
| `plugins` | array&lt;[`PluginEntryConfig`](#pluginentryconfig)&gt; | `[]` | Loaded plugin entries — flat array, no wrapper. Each entry is self-contained (id / class / source / signature / config / limits / enforce / granted_capabilities / observability / http_route / disabled). Identity / policy / credential / catalog / cluster plugins all dispatch via the `class:` field. An empty array is the kill switch — no plugins are loaded. |
| `schema_registry` | map&lt;string, [`SchemaEntry`](#schemaentry)&gt; | `{}` | Named JSON Schemas operator-declared once, referenced by `{"$schema_ref": "<name>"}` in any binding's `input_schema:` / `output_schema:`. Named `schema_registry:` (rather than `schemas:`) to disambiguate from the per-binding schema fields (`input_schema:`, `output_schema:`). Each entry (`SchemaEntry`) is inline / file / url. |
| `storage` | [`StorageConfig`](#storageconfig) | (see type) | `storage:` block. Holds operator-declared content-store providers AND the gateway-managed LLM response cache. Each provider entry produces a named `ContentStore` in the gateway's registry; bindings reference providers by id via their own `content_storage:` field. When `providers` is empty AND no binding declares a `content_storage:` route, the gateway auto-creates a single in-process provider with id `default` and the standard 256 MiB cap. |
| `usage_reporting` | [`UsageReportingConfig`](#usagereportingconfig) | (see type) | `usage_reporting:` — anonymous adoption ping. A minimal, vendor-facing, opt-out signal (product version + first-party plugin set) so we can see how the community grows. Wholly distinct from `observability:` (the operator's own OTel/metrics/log sinks). Fail-open, schema-pinned, and self-suppressing when air-gapped / licensed / CP-attached / CI; also disabled by `DO_NOT_TRACK` / `MCPG_TELEMETRY=off`. |


## Per-block reference

Every type reachable from `AppConfig`, alphabetised. Field tables show type, default, and the field's `///` doc-comment summary.

### `AauthResourceMetadataConfig`

AAuth resource metadata (`/.well-known/aauth-resource.json`, draft-hardt-oauth-aauth-protocol "Resource Metadata"). Field names follow the spec so an operator can paste a spec-shaped document; unrecognized spec fields ride through `extra` verbatim.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `accept_signature_algs` | array&lt;string&gt; | (see type) | Exactly the fully-specified JWS algorithms the verifier accepts. Defaults to what `dev.mcpg.identity.aauth` implements. |
| `access_mode` | string | `"agent-token"` | The credential flow agents should expect. Defaults to `agent-token` (identity-based access — what `dev.mcpg.identity.aauth` verifies); set `person-token` when the plugin's person-token mode is the primary credential. |
| `additional_signature_components` | array&lt;string&gt; |  | Covered components agents MUST include beyond the profile's base set. Mirror the identity plugin's `additional_covered_components`. |
| `insecure_dev_mode` | boolean |  | Development escape hatch for the revocation endpoint's outbound person-server key fetch: admit `http://` and private addresses. NEVER set in production. |
| `issuer` | string |  | The gateway's AAuth server identifier — HTTPS scheme+host only, no port/path/trailing slash, lowercase (e.g. `https://gw.example`). MUST match the origin the document is fetched from. |
| `resource_token_ttl_secs` | integer | `300` | Resource-token lifetime, seconds (protocol ceiling 300). |
| `scope_descriptions` | map&lt;string, string&gt; |  | Scope values this resource grants, each with a Markdown description the person server shows at consent. A resource token may only request scopes declared here (plus the standard OpenID identity scopes); tool `required_scopes` should name values from this map. |
| `signature_window` | integer (optional) |  | Signature validity window advertised to agents, seconds. Mirror the identity plugin's `signature_window_secs` when overriding the 60 s default. |
| `signing_key` | [`AauthSigningKeyConfig`](#aauthsigningkeyconfig) (optional) |  | The Ed25519 key that signs resource tokens (`aa-resource+jwt`); its public half is published at `jwks_uri`. Required for `access_mode: auth-token`, unused otherwise. |

### `AauthSigningKeyConfig`

Where the AAuth resource signing key comes from — exactly one source.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `ephemeral` | boolean |  | Generate a fresh key at every start. Development only: tokens minted before a restart cannot be verified after it. |
| `seed` | string (optional) |  | The seed inline as unpadded base64url (typically `${env.X}`). |
| `seed_file` | string (optional) |  | File holding the 32-byte Ed25519 seed — raw bytes or base64url text. |

### `AccessConfig`

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `authorization_server` | [`AuthorizationServerConfig`](#authorizationserverconfig) (optional) |  | Embedded Enterprise-Managed Authorization server (MCP `io.modelcontextprotocol/enterprise-managed-authorization`). When set, the gateway acts as the OAuth Resource Authorization Server for ID-JAG grants: it serves RFC 8414 metadata at `GET /.well-known/oauth-authorization-server` advertising the `urn:ietf:params:oauth:grant-profile:id-jag` grant profile, and redeems Identity Assertion JWT Authorization Grants issued by the configured trusted enterprise IdPs at `POST /oauth/token` (`urn:ietf:params:oauth:grant-type:jwt-bearer`), minting audience-restricted access tokens the gateway itself accepts. With a `trusted_idps[].login` block it also signs users in interactively: an authorization endpoint (`authorization_code` with PKCE) that sends the user to that IdP, rotating refresh tokens, and optional dynamic client registration (see `interactive`). Without one there is no authorization endpoint, no refresh token and no registration endpoint. Requires `resource_metadata`, which is how clients discover this server. |
| `dpop` | [`DpopConfig`](#dpopconfig) (optional) |  | DPoP (RFC 9449) for the access tokens that `oidc_oauth` or `jwks` verifies, such as a Personal Agent Protocol Company's Session Tokens. With `enabled: true`, a token presented with `Authorization: DPoP` is verified like a Bearer token and must carry `cnf.jkt` (in the JWT, or in the introspection response); its one `DPoP` proof must pass every check of RFC 9449 §4.3 (`typ`, an allowed asymmetric `alg`, a public key only, the signature, `htm` and `htu` against the request under a `resource_metadata` resource, `iat` within `proof_max_age_secs`, and `ath`), be of that key, and be unspent; it is then recorded in the replay ledger every replica shares. A token with `cnf` presented with `Bearer` is refused, and a Bearer token without `cnf` keeps working unless `required` is set. The caller carries the key's thumbprint as the `dpop_jkt` attribute, and the protected resource metadata publishes `dpop_signing_alg_values_supported`. `nonce` must stay `off`: no key is there to derive nonces from. Tokens of `authorization_server` follow `authorization_server.dpop` instead. Requires `oidc_oauth` or `jwks`, and `resource_metadata`; `enabled: true` requires a licence with the `oauth.dpop` feature. |
| `jwks` | [`JwksConfig`](#jwksconfig) (optional) |  |  |
| `oidc_oauth` | [`OidcOAuthConfig`](#oidcoauthconfig) (optional) |  | Inbound OIDC: verifies Bearer tokens against each provider. A provider's `claim_mappings.attribute_claim_mappings` may not map to an attribute that only a credential of this gateway sets (`token_issuer`, `grant_type`, `grant_id`, `dpop_jkt`, `authorization_details`, `authorization_details_types`) or to a name starting with `subject_token`: such a configuration is refused at load, whether DPoP and authorization details are on or not. An identity plugin's attributes of those six names are dropped. |
| `personal_agent` | [`PersonalAgentConfig`](#personalagentconfig) (optional) |  | Serve as a Personal Agent Protocol Company's MCP server: read the Session Token's PAP values from identity attributes, answer a signed-out Personal Agent a tool's scopes refuse with `sign_in_required` (403) instead of `insufficient_scope`, read the extensions a Personal Agent lists, refuse one without `require_extensions`, serve `poppy.json`, and turn chosen tools into operations the Personal Agent confirms. Requires `oidc_oauth` or `jwks`; only `oidc_oauth` maps claims to identity attributes, so with `jwks` alone every caller is a plain MCP client. |
| `require_authentication` | boolean | `false` | Refuse every MCP request (`POST`, `GET` and `DELETE` on the MCP path, every JSON-RPC method including `server/discover` and `*/list`) from a caller below `verified` with HTTP 401 and the `WWW-Authenticate: Bearer resource_metadata="…"` challenge; without `resource_metadata` the challenge names no pointer, and an OAuth verifier draws a warning at config load. An OAuth or EMA client that authenticates only after a 401 starts its flow from that challenge; with this off, an anonymous `server/discover` succeeds and such a client never authenticates. A request whose `Origin` is not allowed is still refused with 403 first. Only the MCP path is covered: the well-known metadata, the embedded authorization server's `/oauth/*` endpoints (`token`, `jwks`, `revoke`, `register`, `authorize`, `consent`, `callback`, `connect`), the AAuth resource endpoints, health, readiness, metrics, `/runtime`, `/v0.1/servers`, the `/webhooks/*` callbacks and the plugin HTTP routes (`/plugins/{id}/{entity}` and override paths) stay open to anonymous callers, each gated as it is without this key. Needs at least one verifier: `jwks`, `oidc_oauth`, `authorization_server`, an `identity_provider` plugin, or a transport plugin in `gateway.server.transports` that attests callers (such as `dev.mcpg.transport.tailscale`). |
| `resource_metadata` | [`OAuthResourceMetadataConfig`](#oauthresourcemetadataconfig) (optional) |  | OAuth 2.1 Protected Resource Metadata (RFC 9728), served at `GET /.well-known/oauth-protected-resource` and its path-aware form. Without it that endpoint answers 404: the gateway never guesses its public `resource` from the bind address. Required with `authorization_server`. |

### `AdminAuthConfig`

**Variants:**

- **`static_bearer`**
  - `bearer_token_env`: string
  - `read_bearer_token_env`: string (optional)

- **`trusted_header`** — Security: trusted-header mode requires a value match via `trusted_value_env`. Header-presence-only is insecure and generates warnings on every request.
  - `header_name`: string
  - `trusted_value_env`: string (optional)

- **`disabled`**

### `AdminConfig`

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `auth` | [`AdminAuthConfig`](#adminauthconfig) | (see type) |  |
| `base_path` | string | `"/admin/v1"` |  |
| `bind_address` | string | `"127.0.0.1:9090"` |  |
| `disclosure` | [`DisclosureLevel`](#disclosurelevel) | `"summary"` |  |
| `enabled` | boolean | `false` |  |

### `AdmissionOnError`

The decision when the admission tool gives none.

**Allowed values:**

- `deny`
- `allow`

### `AgentExtensionsConfig`

Where a Personal Agent's extensions are read.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `allow_private_network` | boolean | `false` | Fetch client metadata documents from private addresses too. For a test network only. |
| `allowed_hosts` | array&lt;string&gt; | `[]` | Hosts a client metadata document may be fetched from; empty allows any public host. |
| `attribute` | string | `"agent_extensions"` | The identity attribute read with `source: attribute`. |
| `cache_secs` | integer | `3600` | How long a fetched document is used, in seconds (60–86400); its `Cache-Control: max-age` shortens it. |
| `source` | [`AgentExtensionsSource`](#agentextensionssource) | `"client_metadata"` | `client_metadata`: from `extensions` of the client metadata document at the agent's `client_id` URL, fetched over https without redirects, private addresses refused, and cached. `attribute`: from the identity attribute `attribute`, a JSON object of name to `{ "version": … }` or a space-separated list of names. `none`: no agent lists any. |

### `AgentExtensionsSource`

See [`AgentExtensionsConfig::source`].

**Allowed values:**

- `client_metadata`
- `attribute`
- `none`

### `Align`

Horizontal cell alignment.

**Allowed values:**

- `start`
- `center`
- `end`

### `AppColumn`

A table column bound to a JSON-path over each row.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `align` | [`Align`](#align) (optional) |  |  |
| `field` | string |  | JSON-path into the row object. |
| `format` | [`ColumnFormat`](#columnformat) | `"text"` |  |
| `header` | string (optional) |  |  |
| `visible_if` | string (optional) |  | Client-evaluated visibility expression over the row. |
| `width` | string (optional) |  |  |

### `AppCspDecl`

Per-app author CSP declaration. Each axis is still intersected by the egress `csp_policy`; declaring an axis can only narrow, never widen.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `connect_domains` | array&lt;string&gt; |  |  |
| `frame_domains` | array&lt;string&gt; |  |  |
| `redirect_domains` | array&lt;string&gt; |  |  |
| `resource_domains` | array&lt;string&gt; |  |  |

### `AppDensity`

Layout density.

**Allowed values:**

- `comfortable`
- `compact`

### `AppField`

A detail/form field bound to a JSON-path.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `field` | string |  |  |
| `format` | [`ColumnFormat`](#columnformat) (optional) |  |  |
| `label` | string (optional) |  |  |

### `AppProvidedTool`

A read-only App-Provided Tool: surfaces client state to the agent.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `description` | string (optional) |  |  |
| `name` | string |  | Advertised name; the host sees it auto-prefixed `app.<id>.<name>`. |
| `source` | [`AppToolSource`](#apptoolsource) |  | Which whitelisted client reader backs this tool. |

### `AppRowAction`

A per-row action: a `tools/call` with arguments mapped from the row.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `arg_map` | map&lt;string, string&gt; |  | argName → JSON-path over the row. |
| `confirm` | string (optional) |  | Optional confirmation prompt before firing. |
| `id` | string |  |  |
| `label` | string |  |  |
| `tool` | string |  | The tool this action invokes (re-enters the full pipeline). |

### `AppTheme`

Accent + density theming hints for the shell.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `accent` | string (optional) |  |  |
| `density` | [`AppDensity`](#appdensity) (optional) |  |  |

### `AppToolSource`

The whitelisted read-only client state sources for App-Provided Tools.

**Allowed values:**

- `selection`
- `visible_rows`
- `form_draft`
- `map_viewport`

### `ApprovalsConfig`

Tool-gate human approval configuration.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `callback_base_url` | string (optional) |  | Public base url the gateway hands to notifiers as the callback URL prefix (e.g. `"https://gw.example.com"`). The runtime appends `/webhooks/approvals/<id>?expires=...&sig=...`. |
| `callback_grace_ms` | integer | `60000` | Seconds beyond `deadline_at` during which late callbacks still authenticate. Defence-in-depth — the registry's own deadline timer already rejects late resolutions; this just keeps the URL valid for short retries. Default 60s. |
| `signing_key_env` | string (optional) |  | Env var name from which the gateway reads the HMAC signing key for approval callback URLs. The key MUST be at least 32 bytes (256 bits) — the gateway hard-fails boot if shorter. When unset, the gateway falls back to a random per-process key (callbacks won't survive a restart). |

### `AppsConfig`

`apps:` config — SEP-1865 MCP Apps support.

MCP Apps lets a server attach an interactive HTML UI to a tool. The `ui/*` postMessage protocol runs host↔iframe and never reaches the gateway; MCPG's role is passthrough of `_meta.ui`, capability advertisement (both downstream to clients and upstream to federated servers), federation `resourceUri` rewriting, and a tighten-only CSP/permission policy layer.

Off by default. When `enabled: false`, MCPG omits the `io.modelcontextprotocol/ui` extension from its capability advertisement and applies no policy — but `_meta.ui` still round-trips on tool/resource descriptors (passthrough is wire-shape, not capability-gated, so a client with a cached template keeps working). When `enabled: true`, advertisement lights up and the `csp_policy` / `allowed_permissions` / `allowed_domains` clamps below are enforced on egress.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `allowed_domains` | array&lt;string&gt; (optional) |  | If set, a `_meta.ui.domain` outside this list is dropped (the host falls back to its default sandbox origin); in `strict` mode the whole response is rejected instead. `None` ⇒ any domain allowed. |
| `allowed_permissions` | array&lt;[`AppsPermission`](#appspermission)&gt; | (see type) | iframe permissions MCPG will let through; any `_meta.ui.permissions` key outside this list is stripped on egress. Default: all four standard permissions. |
| `csp_policy` | [`AppsCspPolicy`](#appscsppolicy) | (see type) | CSP upper bound. Each axis is **intersected** (never unioned) with the upstream's declared `_meta.ui.csp`. `["*"]` on an axis imposes no bound on that axis (upstream passes through). An *omitted* axis on the upstream is left omitted (the host applies its restrictive default — `frame-src 'none'` / `base-uri 'self'`); policy never materializes an absent axis. |
| `enabled` | boolean | `false` | Master switch for DOWNSTREAM advertisement + egress policy. Default `false` (opt-in). |
| `federate_upstream` | boolean (optional) |  | Advertise the Apps capability in the client capabilities of MCPG's OUTGOING (client→upstream) requests so federated servers emit their UI-enabled tools. A spec-compliant upstream checks the client's `io.modelcontextprotocol/ui` capability before registering UI tools — omit this and such an upstream withholds every UI tool. `None` ⇒ inherit `enabled`. Set `true` explicitly to pull UI tools from upstreams while still withholding the capability from your own clients. |
| `registry` | array&lt;[`GatewayAppConfig`](#gatewayappconfig)&gt; |  | Gateway-authored templated apps. Each entry mints a `ui://mcpg/<id>` resource whose behavior is driven by this config; the gateway ships the HTML, the operator supplies only the binding. Empty ⇒ no authored apps (pure proxy posture). Non-empty requires `enabled: true`. |
| `strict` | boolean | `false` | Reject (vs sanitize) an upstream response whose `_meta.ui` escaped the policy below — a domain/permission/CSP entry outside the operator allow-list. Default `false` (permissive: narrow + log, never reject). |

### `AppsCspPolicy`

The CSP-axis allow-lists. Defaults mirror a sensible middlebox posture: no bound on what the app may fetch/connect/redirect to (`["*"]`), but frame embedding and `<base>` pinned to `self`.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `base_uri_domains` | array&lt;string&gt; | (see type) |  |
| `connect_domains` | array&lt;string&gt; | (see type) |  |
| `frame_domains` | array&lt;string&gt; | (see type) |  |
| `redirect_domains` | array&lt;string&gt; | (see type) | Allow-list for `openExternal` redirect targets. Clamps only the OpenAI `openai/widgetCSP.redirect_domains` alias (there is no `_meta.ui.csp` axis for it). Default `["*"]` ⇒ no bound. |
| `resource_domains` | array&lt;string&gt; | (see type) |  |

### `AppsPermission`

A standard iframe permission. Serialized snake_case in config; maps to the camelCase `_meta.ui.permissions` key on the wire.

**Allowed values:**

- `camera`
- `microphone`
- `geolocation`
- `clipboard_write`

### `AuditArguments`

See [`EventTypeAuditConfig::arguments`].

**Allowed values:**

- `hash`
- `raw`
- `none`

### `AuditConfig`

`governance.audit:` block. Kept apart from `observability:`, with an inner schema aligned to the OTel signal-triad sinks-list pattern (`logs` / `metrics` / `traces`). Spec §9.12 defines the semantics; the fields here are the Rust projection.

Audit sinks fan out via `sinks: [{kind, config, level?}]`. The built-in `dev.mcpg.builtin.audit.local-file` activates only when its plugin id appears in `sinks[].kind` (there is no `disable_builtins` toggle — just omit the sink to disable it).

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `emit_tool_call_allowed` | boolean | `true` | Emit `mcpg.tool.call.allowed` after every successful pre-dispatch tool_gate chain. Default `true` for the compliance posture most operators want — every tool call on record. High-volume / low-compliance deploys can set `false`; deny + challenge paths still emit regardless. |
| `emit_tool_call_completed` | boolean | `true` | Emit `mcpg.tool.call.completed` after every successful post-dispatch tool_gate chain. Default `true`. Records `execution_duration_ms` for auditors flagging long-running calls. |
| `enabled` | boolean | `true` | Master toggle for the audit channel. When `false`, no audit sinks are registered (built-in or plugin), no audit events are emitted, and `required` is ignored. Default `true`. Set `false` only for dev/test runs where compliance is out of scope. |
| `on_failure` | [`AuditOnFailure`](#auditonfailure) | `"fail_closed"` | Policy for per-event emit failures. Today the fan-out is always best-effort at the registry level (failures are metricsed but don't block the request). This field is captured + validated so the operator's intent is durable; the runtime behavior hookup lands in a future improvement (the emit site needs to translate this into "return error from the tool-gate chain" on `fail_closed`). |
| `required` | boolean | `true` | When `true` (default), the gateway REFUSES TO START unless at least one audit sink is serving traffic after plugin registration completes. Ignored when `enabled: false`. Operators explicitly set `false` only for dev / CI runs where compliance is not in scope. |
| `sinks` | array&lt;[`AuditSinkConfig`](#auditsinkconfig)&gt; | (see type) | Audit-sink fan-out. Each entry's `kind:` is a plugin id resolved against the registered audit sinks at boot. The built-in `dev.mcpg.builtin.audit.local-file` is the canonical default — listed in [`AuditConfig::default`]. |

### `AuditOnFailure`

Operator policy when an audit-sink `emit` fails.

**Variants:**

- **`fail_closed`** — (default) On emit failure, refuse to serve the triggering request. Compliance-safe: no action happens without a durable audit trail. Subtle: this can wedge the gateway if every registered sink is broken — operators should always configure at least one sink whose availability they actually monitor.

- **`fail_open`** — On emit failure, log + continue. The triggering request completes even if the audit event does not persist. Dev / CI use only — a compliance auditor will not accept this as SOC2-clean.

### `AuditSinkConfig`

One entry of `governance.audit.sinks`.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `config` | any |  | Sink-specific config object. Schema depends on `kind:`. |
| `gating` | boolean | `true` | A gating sink (the default) is awaited: under `on_failure: fail_closed` a record it loses refuses the operation, and it satisfies `required`. `false` makes the sink best-effort: it gets each record in the background, never delays or refuses a request, and drops (and counts in `mcpg_audit_sink_dropped_total`) what it cannot keep up with. |
| `kind` | string |  | Plugin id (or `plugins[]` alias) of the audit sink. |
| `level` | string (optional) |  | Per-sink severity floor; parsed, not enforced. |
| `routing` | [`AuditSinkRouting`](#auditsinkrouting) |  | Which records this sink receives. |

### `AuditSinkRouting`

Action filters of one audit sink. Patterns are globs over the record's `action` (`*` matches any run), e.g. `mcpg.resource.*`.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `allow_actions` | array&lt;string&gt; |  | Only these actions; empty takes every action. |
| `deny_actions` | array&lt;string&gt; |  | Never these actions; wins over `allow_actions`. |

### `AuthConfig`

How MCPG authenticates to the upstream.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `credential` | string (optional) |  | Credential-issuer reference for `oauth_client_credentials`: a standard `cred://<plugin_id>/<target>` URI, e.g. `cred://dev.mcpg.credential.oauth-client-credentials/notion`. The referenced issuer plugin mints + refreshes the upstream bearer; no client secret lives in the federation config. |
| `credential_config` | any |  | Per-issuance config object forwarded verbatim to the credential issuer on the OAuth modes (a template issuer's `audience` / `resource` / `redeem_token_url` overrides). Registry OAuth discovery populates this on synthesized federations; hand-written federations may set it to steer a template provider without a per-target issuer entry. |
| `import` | [`AuthConfig`](#authconfig) (optional) |  | Credential for the upstream sessions that run without a caller: the catalogue import, its `list_changed` and TTL refreshes, and the notification listener. `mode` must be `service_token` or `oauth_client_credentials`. Tool calls, resource reads and prompt fetches never use it; they keep the outer `mode`. Unset, those sessions authenticate with the outer `mode` when it needs no caller, and connect anonymously for `pass_through` and `oauth_impersonation`. The imported catalogue is what this credential can list, so per-user tool visibility upstream is not reflected in it. |
| `mode` | [`AuthMode`](#authmode) | `"none"` |  |
| `subject_token` | [`SubjectToken`](#subjecttoken) |  | `oauth_impersonation` only: the subject token the credential issuer exchanges. `caller_bearer` (the default) is the caller's own bearer token; a token this gateway minted is never sent upstream, so a caller who signed in here, or redeemed an ID-JAG here, is refused with it. `idp_refresh_token` and `idp_id_token` are the caller's enterprise IdP sign-in the gateway keeps (the refresh token, or an ID token kept fresh with it), for an Okta Cross App Access upstream through `dev.mcpg.credential.oauth-id-jag`; they need a `governance.access.authorization_server.trusted_idps[].login` block, `credential` must name `dev.mcpg.credential.oauth-id-jag` or `dev.mcpg.credential.oauth-token-exchange` (the issuers that send the stored token only to the IdP that issued it), and that issuer's IdP token URL and client must be the login's. A caller with no stored sign-in gets an error naming `/oauth/connect`, where they sign in once. Refused inside `import`, whose sessions have no caller. |
| `token` | string (optional) |  | Static bearer token for `service_token` (supports `${env.X}`). |

### `AuthMode`

Identity-propagation mode: what the gateway presents to the upstream.

**Variants:**

- **`none`** — No auth sent.

- **`service_token`** — Static bearer token.

- **`pass_through`** — Forward the inbound `Authorization` header verbatim.

- **`oauth_client_credentials`** — Machine-identity token via an OAuth provider.

- **`oauth_impersonation`** — Per-caller token-exchange (RFC 8693).

### `AuthorizationDetailLocations`

What the `locations` of an authorization details object may name.

**Variants:**

- **`resource`** — A resource identifier of this server.

- **`any`** — Any string.

### `AuthorizationDetailsConfig`

Rich Authorization Requests (RFC 9396) at the embedded authorization server (`governance.access.authorization_server.authorization_details`). Off while `types` is empty: an ID-JAG that carries `authorization_details` is then refused (`invalid_grant`), and the `authorization_details` request parameter is ignored. Turn it on only after every replica runs a build that knows this block: a replica without it drops the details of a sign-in's grant when it rotates the grant's refresh token, and the grant's next tokens carry none. Turning it on (a non-empty `types`) requires a license with the `oauth.rich_authorization` feature; a block without a type needs none.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `max_entries` | integer | `16` | Most objects one `authorization_details` array may hold (1–64). The array is also limited to 8 KiB of JSON. |
| `types` | array&lt;[`AuthorizationDetailsTypeConfig`](#authorizationdetailstypeconfig)&gt; | `[]` | The authorization details types this server accepts. Non-empty turns RFC 9396 on: the `authorization_details` parameter of the authorization endpoint (shown on the consent page, which is then always shown unless the client's `consent` is `skip`, and never remembered) and of the token endpoint (which may only narrow what was granted); the `authorization_details` claim of an ID-JAG (every object must be valid, or the assertion is refused with `invalid_grant`); the granted details in the token response and in the access token's `authorization_details` claim; the identity attributes `authorization_details` (compact JSON, which audit records carry only as `keyed-blake3:` and its digest under a key derived from the first signing key, so the value cannot be guessed back from it) and `authorization_details_types` (the distinct types, space-separated), and the policy binding `identity.authorization_details`, a list of maps (for example `identity.authorization_details.exists(d, d.type == "mcp_tool" && "tools/call" in d.actions)`); and `authorization_details_types_supported` in the authorization server metadata and the protected resource metadata. A parameter that fails a rule is refused with `invalid_authorization_details`. An authorization request with details and no `scope` is granted no scope. Non-empty requires a license with the `oauth.rich_authorization` feature. |

### `AuthorizationDetailsTypeConfig`

One authorization details type the server accepts.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `actions` | array&lt;string&gt; (optional) |  | The values `actions` may hold. Unset: any. |
| `datatypes` | array&lt;string&gt; (optional) |  | The values `datatypes` may hold. Unset: any. |
| `description` | string (optional) |  | What the consent page shows for an object of this type (1–120 characters). Defaults to the type. |
| `locations` | [`AuthorizationDetailLocations`](#authorizationdetaillocations) | `"resource"` | What `locations` may name: `resource` (the default), one of this server's resource identifiers (`resource_metadata.resource` and its `additional_resources`, a trailing `/` ignored); or `any` value. |
| `privileges` | array&lt;string&gt; (optional) |  | The values `privileges` may hold. Unset: any. |
| `schema` | any |  | A JSON Schema every object of this type must satisfy, inline. Local `$ref`s only; its depth and size are bounded. Without it, an object may carry only `type`, `locations`, `actions`, `datatypes`, `identifier` and `privileges` (RFC 9396 §2.2); with it, any member the schema admits. `locations`, `actions`, `datatypes` and `privileges` are arrays of at most 64 non-empty strings and `identifier` is a string either way. |
| `type` | string |  | The RFC 9396 `type`, compared exactly: 1–256 characters, no whitespace or control characters, each type listed once. |

### `AuthorizationServerClientConfig`

One OAuth client registered with the embedded authorization server.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `accept_token_endpoint_audience` | boolean | `false` | `private_key_jwt`: also accept an assertion whose `aud` is the token endpoint URL (`{issuer}/oauth/token`), as clients written for Okta send it. Otherwise `aud` must be the issuer exactly, its only value. |
| `allow_private_network` | boolean | `false` | Local-development escape hatch for `jwks_uri`: permit `http://` and private/loopback addresses. Production deployments leave this `false`. |
| `client_id` | string |  | The client identifier the enterprise IdP binds into ID-JAGs (`client_id` claim). For an MCP client that identifies with a Client ID Metadata Document, the document URL: this entry then stands in for the document, which is never fetched. |
| `client_name` | string (optional) |  | The client's name on the consent page (1–80 characters). Defaults to the `client_id`. |
| `client_secret` | string (optional) |  | Shared secret for `client_secret_basic` / `client_secret_post`. Supply via `${env.X}` or `${secret.NAME}`. |
| `consent` | [`ClientConsent`](#clientconsent) | `"auto"` | When the consent page is shown before sign-in: `auto` (the default) skips it when every redirect URI is `https://` and asks otherwise; `always` asks every time; `skip` never asks and is refused with a loopback redirect URI. A request with `prompt=consent` always asks. |
| `dpop_bound_access_tokens` | boolean | `false` | RFC 9449 §5.2: every token request of this client must carry a DPoP proof, and every token it receives is bound to the proof's key. A request without one is refused. Requires `dpop.enabled`. |
| `grant_types` | array&lt;[`ClientGrantType`](#clientgranttype)&gt; (optional) |  | The grants this client may use: `urn:ietf:params:oauth:grant-type:jwt-bearer` (ID-JAG redemption), `authorization_code` (interactive sign-in, which needs `redirect_uris` and a `trusted_idps[].login` block) and `refresh_token` (which needs `authorization_code`). Defaults to jwt-bearer alone without `redirect_uris`, and to `[authorization_code, refresh_token]` with them. |
| `jwks` | any |  | `private_key_jwt`: the client's public keys inline, as an object with a `keys` array or the same document as a JSON string (for example `${env.CLIENT_JWKS}`). |
| `jwks_uri` | string (optional) |  | `private_key_jwt`: URL of the client's JSON Web Key Set. Fetched keys are reused for 5 minutes and refetched on an unknown `kid` at most every 30 seconds; `https://` only, no redirects, at most 1 MiB. Mutually exclusive with `jwks`. |
| `redirect_uris` | array&lt;string&gt; | `[]` | Interactive sign-in: where authorization responses may be sent (at most 10, each once). `https://` URIs match byte for byte (case, port, trailing `/` and percent-encoding included). `http://` only on `127.0.0.1`, `[::1]` or `localhost`, written so, where any port matches (RFC 8252 §7.3): a native client picks its port at run time, so register it without one. A loopback URI's path and query are compared as written, so they may not hold dot segments or characters a browser rewrites. ASCII only, with no fragment, userinfo, wildcard, backslash or private-use scheme. A client with one URI that is not loopback may omit `redirect_uri` in its request. |
| `token_endpoint_auth_method` | [`ClientAuthMethod`](#clientauthmethod) (optional) |  | How the client authenticates at the token endpoint: `client_secret_basic` (HTTP Basic), `client_secret_post` (`client_id` and `client_secret` form fields), `private_key_jwt` (a signed `client_assertion`, RFC 7523) or `none` (a public client). Defaults to both secret methods when `client_secret` is set, to `private_key_jwt` when `jwks` or `jwks_uri` is set, else to `none`. A request that authenticates any other way is refused (`invalid_client`). A `private_key_jwt` assertion carries `iss` and `sub` equal to the `client_id`, `aud` equal to the issuer, an `exp` at most 5 minutes ahead and a `jti` that is accepted once; it is signed with `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ES256`, `ES384` or `EdDSA`. |

### `AuthorizationServerConfig`

Embedded EMA authorization server (`governance.access.authorization_server`).

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `access_token_ttl_secs` | integer | `3600` | Lifetime of minted access tokens, in seconds (1–86400). The IdP cannot revoke a minted token, and without interactive sign-in (which adds `POST /oauth/revoke`) neither can its client, so it stays valid for up to this long after the IdP revokes the user; values above 3600 draw a warning. A longer lifetime means fewer ID-JAG exchanges, which matters where the IdP meters them (Okta: 250 ID-JAGs per user, per resource app, per month). |
| `allowed_scopes` | array&lt;string&gt; (optional) |  | When set, the scopes granted on minted tokens are the intersection of the ID-JAG's `scope` claim with this list (the resource server may narrow, never widen, IdP-granted scopes). When omitted, IdP-granted scopes pass through unchanged. A `scope` parameter on the token request narrows the grant further to the requested scopes. Requested scopes this server does not know — listed neither here, in `resource_metadata.scopes_supported`, nor in the ID-JAG — are ignored, and a request that names no known scope counts as one without `scope`. A request whose known scopes the grant holds none of is refused with `invalid_scope`. |
| `authorization_details` | [`AuthorizationDetailsConfig`](#authorizationdetailsconfig) | (see type) | Rich Authorization Requests (RFC 9396): grants and access tokens limited to fine-grained `authorization_details` of the types listed here. Off while `types` is empty. A non-empty `types` requires a license with the `oauth.rich_authorization` feature; a block without a type needs none. |
| `client_id_metadata_documents` | [`ClientIdMetadataDocumentsConfig`](#clientidmetadatadocumentsconfig) | (see type) | OAuth Client ID Metadata Documents (`draft-ietf-oauth-client-id-metadata-document`): an MCP client identifies itself with the `https://` URL of a JSON document that describes it, instead of a registration. |
| `client_roles` | map&lt;string, array&lt;string&gt;&gt; | `{}` | Roles added to `identity.roles` of every caller whose access token was minted for a client, keyed by `client_id`: a `clients[].client_id`, or a metadata document URL that `client_id_metadata_documents.allowed_hosts` admits. They apply to every user of the client, so they describe the client (for example `ai-agent`) rather than grant any one user something. Read on each request, so a change also applies to tokens already issued. |
| `clients` | array&lt;[`AuthorizationServerClientConfig`](#authorizationserverclientconfig)&gt; | `[]` | OAuth clients registered here: clients that redeem ID-JAGs at the token endpoint and clients that sign users in (`redirect_uris`, `grant_types`), each authenticating with its `token_endpoint_auth_method`. An ID-JAG's `client_id` claim must name the authenticated client. A request that uses more than one client authentication method is refused (`invalid_request`). A failed client authentication answers `invalid_client` with 401 and a `Basic` challenge after HTTP Basic, else with 400 (RFC 6749 §5.2). May be empty when `client_id_metadata_documents.allowed_hosts` admits clients by their metadata document instead. |
| `clock_skew_secs` | integer | `60` | Clock-skew leeway applied to ID-JAG `exp`/`iat`/`nbf` validation and to the expiry of minted tokens, in seconds (at most 300). |
| `dpop` | [`DpopConfig`](#dpopconfig) | (see type) | DPoP (RFC 9449): access tokens bound to a key the client proves it holds. Off by default. `enabled: true` requires a license with the `oauth.dpop` feature; a block that leaves it off needs none. |
| `enforce_single_use` | boolean | `true` | Enforce single-use ID-JAG redemption: an assertion (`iss` and `jti`) redeemed once is refused until it expires. Redemptions are recorded in the cluster coordinator's key-value store, so a replay is refused on every instance of a clustered deployment and across configuration reloads. When that store cannot be reached, redemption answers `temporarily_unavailable` rather than admit an unrecorded assertion. |
| `interactive` | [`InteractiveLoginConfig`](#interactiveloginconfig) (optional) |  | Settings of interactive sign-in, which a `trusted_idps[].login` block turns on; every key has a default. Refused without such a block. Requires a license with the `sso.interactive_login` feature. |
| `issuer` | string |  | This authorization server's issuer identifier (RFC 8414): the external origin the gateway is reached at, `scheme://host[:port]`, with no path. The metadata and token endpoints are served at the root of that origin. Enterprise IdPs bind every ID-JAG to it as the `aud` claim, compared exactly, so it must be exactly the value entered as the authorization server's issuer in the IdP (Okta: the resource app's Issuer URL, which cannot change without resetting the connection), a trailing `/` included: an issuer that ends in `/` is published and compared with it. Also the `iss` of every access token this server mints. One issuer serves every resource identifier in `resource_metadata`, including `additional_resources`: keep it on the canonical origin. Use `https://`; `http://` draws a warning outside loopback, since clients send assertions and client secrets to the token endpoint. |
| `max_assertion_lifetime_secs` | integer | `600` | Longest ID-JAG lifetime (`exp` − `iat`) accepted, in seconds (1–3600). Together with `clock_skew_secs` it also bounds how old an accepted assertion's `iat` can be. Okta issues ID-JAGs for 300 seconds. |
| `rate_limit_per_min` | integer | `120` | Refused token requests allowed per minute from one client IP address at `POST /oauth/token`, which `POST /oauth/revoke` and `POST /oauth/register` share. Every request takes from the budget and a successful redemption gives it back, so only refused requests (a bad assertion or client credential, an unknown client) spend it; the budget refills continuously and a full minute's worth may arrive at once. While it is spent, requests from that address are answered `429` with `Retry-After` and the OAuth error `temporarily_unavailable`. The client IP is the first `X-Forwarded-For` hop when `gateway.server.trust_proxy_ip` is set, else the connection's peer, so behind a proxy without `trust_proxy_ip` every client shares one budget. Clients behind one egress address — a NAT, or a hosted MCP client calling from its own servers — also share it. `0` disables the limit. Each replica counts its own requests, as for `gateway.server.anonymous_rate_limit_per_min`. |
| `require_scope` | boolean | `false` | Refuse a redemption whose granted scope set is empty with `invalid_scope`, instead of minting a token without scopes. |
| `resource` | string (optional) |  | Resource identifier (RFC 8707) minted access tokens are audience-restricted to when neither the token request nor the ID-JAG names a `resource`. Defaults to `governance.access.resource_metadata.resource`; keep it one of the resource identifiers `resource_metadata` advertises. A `resource` named by the token request or the ID-JAG must be this value, `resource_metadata.resource` or one of its `additional_resources` (a trailing `/` is ignored); a request's `resource` must also be among the ID-JAG's when it carries any. The token is minted for the one named, and the token response returns it as `resource`. Any other value fails with `invalid_target`. |
| `signing_keys` | array&lt;[`SigningKeyConfig`](#signingkeyconfig)&gt; | `[]` | Keys that sign and verify minted access tokens. The first entry signs every new token; every entry verifies the tokens that carry its `kid`, so a key rotation lists the new key first and keeps the old one until the tokens it signed have expired (`access_token_ttl_secs`). A token whose `kid` is not listed is refused. The public keys of the asymmetric entries (`ES256`, `EdDSA`, `RS256`) are published at `GET /oauth/jwks`, advertised as `jwks_uri` in the authorization server metadata, so other resource servers can verify the tokens; an HS256 secret is never published. Every gateway instance in a cluster must carry the same keys. |
| `signing_secret` | string (optional) |  | HS256 signing secret for minted access tokens (≥ 32 bytes), a shorthand for one `signing_keys` entry `{alg: HS256, secret: …}`. Supply via `${env.X}` or `${secret.NAME}`. Set this or `signing_keys`, not both. To rotate to other keys without invalidating the tokens this secret minted, move it into `signing_keys` as an HS256 entry without a `kid`, after the new signing key. |
| `trusted_idps` | array&lt;[`TrustedIdpConfig`](#trustedidpconfig)&gt; | `[]` | Enterprise IdPs trusted to issue ID-JAGs, and, for the one entry with a `login` block, to sign users in; at least one is required. An assertion whose `iss` is not listed here is refused (`invalid_grant`). The access tokens minted for an IdP's users are refused as soon as the IdP is removed, or its `allowed_clients` or `required_tenant` no longer admit them, and those minted for a client as soon as it can no longer authenticate here. |

### `BackendAnnotationsConfig`

Tool annotation hints configurable per binding. Maps to MCP `ToolAnnotations`.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `destructive` | boolean (optional) |  |  |
| `idempotent` | boolean (optional) |  |  |
| `open_world` | boolean (optional) |  |  |
| `read_only` | boolean (optional) |  |  |

### `BackendConfig`

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `annotations` | [`BackendAnnotationsConfig`](#backendannotationsconfig) (optional) |  |  |
| `backend` | [`BackendImpl`](#backendimpl) |  | Implementation backend — discriminated by `kind:`. The backend is an explicit nested object (`backend: { kind: http, url: ... }`) rather than fields hoisted onto the binding itself. |
| `cache` | [`KindRef`](#kindref) (optional) |  | Per-binding LLM response-cache override. Resolves via `resolve_kind(SlotClass::Cache, ...)` at boot: |
| `content_storage` | string (optional) |  | Content-store provider this binding routes through. Must match one of the `storage.providers: [{id, ...}]` entries declared at the top level. When unset, the binding falls back to the provider id named in `content_storage.default` (or the conventional `default` id when neither is set). |
| `description` | string |  |  |
| `descriptor_meta` | any |  |  |
| `governance` | [`BackendGovernanceConfig`](#backendgovernanceconfig) | (see type) |  |
| `icons` | array&lt;[`BackendIconConfig`](#backendiconconfig)&gt; (optional) |  | MCP descriptor extensions — icons and free-form `_meta`. Populated directly on the tool/prompt/resource/template descriptor that this binding produces. |
| `input_schema` | any |  |  |
| `mcp_app_url` | string (optional) |  | MCP App URL — a link to a rich UI for this resource. Populated on `_meta.mcpAppUrl` in resources/list descriptors and resources/read results. Supports CEL interpolation for dynamic segments (e.g., `https://app.example.com/docs/${arguments.id}`). Only meaningful on `kind: resource` or `kind: resource_template`. |
| `mime_type` | string (optional) |  |  |
| `name` | string |  |  |
| `output_schema` | any |  |  |
| `prompt_arguments` | array&lt;[`PromptArgumentConfig`](#promptargumentconfig)&gt; (optional) |  |  |
| `quotas` | [`BackendQuotasRef`](#backendquotasref) (optional) |  | Per-binding quota policy reference. Names at most one of each kind by id; each id must resolve to a registered policy in `governance.quotas.{rate_limits,budgets,concurrency}[]`. `None` (default) means this binding is exempt from quota enforcement. The runtime gate that consults this field is behind the `governance-quotas` cargo feature — until that feature is on, the field is parsed + validated but inert. |
| `resource_annotations` | [`BackendResourceAnnotations`](#backendresourceannotations) (optional) |  | Optional resource annotations (`audience`, `priority`, `lastModified`) surfaced on `resources/list` entries. Meaningful only on `kind: resource` or `kind: resource_template` bindings. |
| `resource_size` | integer (optional) |  | Optional per-resource size hint (bytes) surfaced on `resources/list` entries. Meaningful only on `kind: resource` bindings; ignored elsewhere. |
| `retry` | [`RetryConfig`](#retryconfig) (optional) |  |  |
| `task_support` | string (optional) |  |  |
| `title` | string (optional) |  |  |
| `uri` | string (optional) |  |  |
| `uri_template` | string (optional) |  |  |
| `variable_completions` | map&lt;string, [`VariableCompletionSource`](#variablecompletionsource)&gt; (optional) |  | Optional completion sources per template variable. The `completion/complete` handler returns the filtered subset matching the caller's prefix when the MCP client opens auto-complete on a resource template variable. Keys MUST match a `{variable}` declared in `uri_template`; mismatched keys are dropped at registration with a warning. |
| `watch` | [`ResourceWatchConfig`](#resourcewatchconfig) (optional) |  |  |

### `BackendGovernanceConfig`

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `allow_if` | string (optional) |  |  |
| `minimum_trust` | [`TrustLevelConfig`](#trustlevelconfig) (optional) |  | The lowest caller trust level the capability accepts. When unset, a binding takes `governance.policy.tool_access.default_minimum_trust`, and a federation, a registry's `defaults` or an openapi source's auto-exposed capabilities take `header_asserted`. |
| `required_scopes` | array&lt;string&gt; |  | Scopes the caller's credential MUST carry to invoke this binding (OAuth `scope`, or an AAuth auth token's `scope`). A caller short of them is answered with the step-up challenge naming the missing scopes (`WWW-Authenticate … error="insufficient_scope"`; for an AAuth person or auth-token caller, `AAuth-Requirement: requirement=auth-token` carrying a resource token). Empty (the default) means no scope requirement. |

### `BackendIconConfig`

Configurable descriptor icon shape, mirrored onto MCP's `Icon` type.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `mime_type` | string (optional) |  |  |
| `sizes` | array&lt;string&gt; (optional) |  |  |
| `src` | string |  |  |
| `theme` | string (optional) |  |  |

### `BackendImpl`

Implementation backend, identified by `kind:` with an opaque flattened `spec`. The gateway enumerates NO plugin kinds: a binding names a `kind` (a loaded `BackendPlugin::kind()` string) and every other key flattens into `spec`, forwarded verbatim to the plugin's `register_profile` / `execute`. The plugin owns and validates the schema; the gateway resolves `kind` against the registry at boot and fails closed on unknown / non-backend kinds. Mirrors `WatchStrategyConfig::Plugin`.

`spec` is an open object (no `deny_unknown_fields`); unknown keys are forwarded verbatim, so a spec-key typo is caught only by the owning plugin's `register_profile` (`InvalidSpec` at boot), not at config-load.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `kind` | string |  | Target `BackendPlugin::kind()` string, resolved against the registry at boot. |

### `BackendQuotasRef`

Per-binding quota reference — operator names at most one of each policy kind by id. The runtime gate that consults these refs is gated behind the `governance-quotas` cargo feature.

All three fields are independent options; an absent field means "no policy of that kind for this binding". A binding may name more than one kind at once (e.g. both a rate limit AND a concurrency cap), but at most one policy of each kind.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `budget` | string (optional) |  | Id from `governance.quotas.budgets[].id`. Optional. |
| `concurrency` | string (optional) |  | Id from `governance.quotas.concurrency[].id`. Optional. |
| `rate_limit` | string (optional) |  | Id from `governance.quotas.rate_limits[].id`. Optional. |

### `BackendResourceAnnotations`

Operator-configurable MCP `ContentAnnotations` for a resource binding.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `audience` | array&lt;string&gt; (optional) |  |  |
| `last_modified` | string (optional) |  |  |
| `priority` | number (optional) |  |  |

### `BudgetPolicy`

One named budget policy (cost cap / call count / token count).

A budget is counted in the quota store with atomic counters per window, so it is one budget for every replica that shares the store. A call counts itself before it runs: `cap_calls` is exact. Tokens and cost are charged after the call from the usage its backend reports (the LLM chat and embedding backends report it; the cost comes from their rate card), so a call runs while the spend is under the cap and the call that crosses it can go over by its own spend.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `acknowledge_unenforced` | boolean |  | Acknowledge that a `cost` / `token_count` budget charges nothing on some of its bindings. A budget's tokens and cost are charged from the usage a backend reports with each result (the LLM backends report it). A `cost`/`token_count` budget referenced by a binding whose backend reports no usage loads only with this set, so the no-op is an explicit operator choice rather than a silent fail-open. No effect for `call_count`. |
| `cap_calls` | integer (optional) |  | Call cap when `kind: call_count`. Required for that kind. |
| `cap_token_count` | integer (optional) |  | Token cap when `kind: token_count`. Required for that kind. |
| `cap_usd` | number (optional) |  | Cost cap in USD when `kind: cost`. Required for that kind. |
| `id` | string |  |  |
| `identity_claim` | string (optional) |  | JWT claim path for `per_identity` scope. |
| `kind` | string | `"cost"` | Budget kind: `cost` (USD), `call_count`, or `token_count`. |
| `on_exceeded` | string | `"deny"` | Action when the cap is hit (same vocabulary as RateLimitPolicy). |
| `scope` | string | `"per_identity"` | Scope discriminator (same vocabulary as RateLimitPolicy). |
| `warn_at_pct` | integer (optional) |  | Emit `governance.quota.warn` when drawdown crosses this percentage of the cap: once per window and measure, on the call or the charge that crosses it. Defaults to no warning. `0..=100`. |
| `window` | string |  | Window over which the cap applies, from the first call of the window; the next call after it ends opens a new window at zero. Suffixes `s`/`m`/`h`/`d`. Maximum `30d`. |

### `BuiltinEventSource`

An event the gateway raises itself.

**Variants:**

- **`mcp.task.updated`** — A task of the subscriber changed status. Delivered only to the principal whose session owns the task.

- **`approval.requested`** — A tool gate asked a person to approve a call.

- **`approval.resolved`** — An approval was granted, denied or ran out of time.

### `BusOverrideConfig`

`<capability>.bus: { kind, … }` — produces an `Arc<dyn mcpg_cluster_api::PubSub>` at boot.

Recognised `kind` values: `cluster`, `memory`. (`redis` and `nats` are not accepted here — set `cluster.kind: redis | nats` and use `kind: cluster` here, or omit the override entirely.)

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `kind` | string |  |  |

### `CancellationConfig`

`cancellation:` config — cluster-wide cancellation fan-out (`notifications/cancelled` and `tasks/cancel`) plus a per-capability `bus:` override. Same shape as `DeliveryConfig`.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `bus` | [`BusOverrideConfig`](#busoverrideconfig) (optional) |  |  |
| `partition_by_principal` | boolean | `false` | When true, cancellations publish to `mcpg.cancel.<principal>` and the subscriber listens on the `mcpg.cancel.*` wildcard, so broker-native subject ACLs can fence per-principal cancel traffic. Defaults to `false` (a single flat `mcpg.cancel` topic). **Requires a wildcard-capable pub/sub backend (redis/nats)** — `AppConfig::validate` rejects it on the in-process single-node / memory bus, which is exact-match only and would silently drop every cancellation under a wildcard subscribe. |

### `ChildInvokeConfig`

Governance for the agentic child-dispatch surface (`invoke_tool`).

Direct `tools/call` always runs the full pre-dispatch stack; the child path an LLM binding drives did not. When `enforce_gates` is on, child invocations are routed through the same external policy_engine chain and tool_gate plugin chain as a direct call before reaching the backend, so tool-level access controls are not silently absent on the LLM-driven surface.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `enforce_gates` | boolean | `false` | Run the policy_engine chain + tool_gate plugin chain on every child `invoke_tool`. Default false (the agentic surface is ungated, matching prior behaviour) — enable to require the same authorization a direct `tools/call` gets. A child whose identity is unresolved (the LLM path carries no per-call principal today) evaluates against the inherited parent identity. |

### `ClaimMappingConfig`

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `attribute_claim_mappings` | map&lt;string, string&gt; | `{}` | Claim path (dotted, as `realm_access.roles`) to the identity attribute it fills. A string claim maps as it is, a number or boolean as its JSON text, an object or array as compact JSON. |
| `group_claim_paths` | array&lt;string&gt; | `[]` |  |
| `role_claim_paths` | array&lt;string&gt; | `[]` |  |
| `scope_claim_paths` | array&lt;string&gt; | (see type) |  |
| `subject_claim` | string | `"sub"` |  |

### `ClientAuthMethod`

A token endpoint client authentication method (RFC 7591 §2).

**Allowed values:**

- `client_secret_basic`
- `client_secret_post`
- `private_key_jwt`
- `none`

### `ClientCertMode`

Operator-facing client-cert acceptance mode.

**Allowed values:**

- `none`
- `optional`
- `mandatory`

### `ClientConsent`

When a registered client's user sees the consent page.

**Variants:**

- **`auto`** — Skip it when every redirect URI is `https://`, else ask.

- **`always`** — Always ask.

- **`skip`** — Never ask; refused for a client with a loopback redirect URI, which any local program can receive.

### `ClientGrantType`

A grant type a registered client may use.

**Variants:**

- **`urn:ietf:params:oauth:grant-type:jwt-bearer`** — Redeem an ID-JAG (`urn:ietf:params:oauth:grant-type:jwt-bearer`).

- **`authorization_code`** — Interactive sign-in with PKCE.

- **`refresh_token`** — Refresh an interactive grant.

### `ClientIdMetadataDocumentsConfig`

Client ID Metadata Documents at the embedded authorization server (`governance.access.authorization_server.client_id_metadata_documents`).

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `allow_private_network` | boolean | `false` | Local-development escape hatch: permit `http://` document and key URLs and private/loopback addresses. Production deployments leave this `false`. |
| `allowed_hosts` | array&lt;string&gt; | `[]` | Hosts whose `https://` `client_id` URLs are accepted without a `clients[]` entry (an exact host, or a parent domain of it). The gateway fetches such a document with no redirects and at most 5 KiB, needs `200 OK`, requires its `client_id` to equal the URL exactly, and reads `token_endpoint_auth_methods_supported` (else `token_endpoint_auth_method`, which must then be in the list when both are set) from it: `private_key_jwt` when listed, with the document's `jwks` or `jwks_uri`, whose host must also be listed here; else `none`. Without either member the client is `none`. A shared-secret method, or no method the gateway supports, is refused. Of `grant_types` and `response_types` only the values the gateway supports count, and a document that lists none of them is refused; a listed `grant_types` without `urn:ietf:params:oauth:grant-type:jwt-bearer` redeems no ID-JAG. While `dpop.enabled`, a document's `dpop_bound_access_tokens` (RFC 9449 §5.2) is read: any value but `false` requires a DPoP proof on every token request of the client. The `client_id` URL must be in canonical form (lower-case host, no default port, no dot segments). A document is reused for its `Cache-Control: max-age`, kept between 60 seconds and 24 hours (5 minutes without one). A `clients[]` entry with the same `client_id` takes precedence, and its document is never fetched. Empty = registered clients only. |
| `enabled` | boolean (optional) |  | Advertise `client_id_metadata_document_supported: true` in the authorization server metadata, and resolve unregistered URL `client_id`s on `allowed_hosts`. An MCP client such as Claude identifies with its metadata document URL only when the metadata advertises this and `none` among the token endpoint authentication methods. Defaults to `true` when a `clients[].client_id` is an `https://` URL or `allowed_hosts` is set, else `false`. |
| `redirect_uri_policy` | [`RedirectUriPolicy`](#redirecturipolicy) | `"same_host"` | Interactive sign-in: which `https://` redirect URIs a document may list. `same_host` (the default): only on exactly the host of its `client_id` URL. `allowed_hosts`: on any host `allowed_hosts` admits. Loopback redirect URIs (`http://127.0.0.1`, `http://[::1]`, `http://localhost`, any port) are always allowed; the consent page is then shown on every sign-in. A listed URI that breaks the rule is never matched. A document signs users in only when it carries `client_name` and `redirect_uris`, `response_types` is absent or `["code"]`, and `grant_types` (`[authorization_code]` when absent) holds `authorization_code`; the client gets refresh tokens only when `grant_types` also holds `refresh_token`. Sign-in reads a document only while it is fresh, and fetches it again (at most every 30 seconds) when a requested redirect URI is missing from it. |

### `ClientMetadataDocumentConfig`

The gateway's own OAuth Client ID Metadata Document (`interactive.client_metadata_document`, `draft-ietf-oauth-client-id-metadata-document`), served at `GET /oauth/client-metadata.json` on the issuer's origin. Its URL is the gateway's client id at a login IdP that has no `login.client_id`: the IdP fetches the document and reads the client's name, redirect URI and authentication method from it. The document lists the one redirect URI the gateway sends, `{issuer}/oauth/callback`; `token_endpoint_auth_method` is `private_key_jwt` with the public key of `login.private_key` inline as `jwks`, else `none`. It is served only while it is the client id in use (else 404). A pre-registered `login.client_id` always wins, so enabling this changes no configuration that has one.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `client_name` | string (optional) |  | `client_name`, shown by the IdP on its sign-in and consent pages (1–80 characters). Defaults to `mcp.server_info.title`, else `mcp.server_info.name`, else `MCPG gateway`. |
| `client_uri` | string (optional) |  | `client_uri`, an `https://` page about the gateway. Defaults to `mcp.server_info.website_url` when that is `https://`. |
| `enabled` | boolean | `true` | Serve the document and sign in with its URL as the client id when `login.client_id` is unset. Off, `login.client_id` is required. |
| `logo_uri` | string (optional) |  | `logo_uri`, an `https://` image the IdP may show. |

### `CloudConfig`

`cloud:` — present only on managed-fleet (mcpg.cloud) instances. Absent for self-host; every field defaults so a bare `cloud: {}` is inert.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `allow_anonymous` | boolean | `false` | Publish-time acknowledgement that this managed instance intentionally serves `/mcp` WITHOUT a configured token verifier (an anonymous / public MCP server). The CP publish guard requires EITHER a verifier (`governance.access.jwks` / `governance.access.oidc_oauth` / `governance.access.authorization_server`) OR this opt-out, so a tenant can't expose an unauthenticated gateway on the public edge by omission. The gateway runtime does not read this field — it is a declaration the publish guard checks. |
| `custom_domains` | array&lt;string&gt; |  | Additional customer-owned hostnames that resolve to this instance (CNAME → the instance edge). Developer-owned; each must be a valid DNS hostname. Empty for the default-domain-only case. |
| `environment` | string (optional) |  | Environment slug (dev / staging / prod …). |
| `instance_id` | [`InstanceId`](#instanceid) (optional) |  | Server-assigned stable id. None for self-host. Read-only — set by the CP. |
| `isolation` | [`CloudIsolation`](#cloudisolation) | `"shared"` | Isolation tier for placement. |
| `name` | string (optional) |  | Human-friendly display name for the instance. |
| `provenance` | [`CloudProvenance`](#cloudprovenance) | `{}` | Server-managed placement provenance. Stamped by the provisioner/operator; ignored / overwritten if hand-written. |
| `region` | string (optional) |  | Placement region hint (free-form; matched against fleet capacity). |
| `subdomain` | string (optional) |  | Globally-unique DNS label that addresses this instance: `https://{subdomain}.mcpg.cloud/mcp`. Read-only — assigned/reserved by the CP. Defaults conceptually to `instance_id` when unset. |
| `tenant` | string (optional) |  | Tenant / org slug — billing + console grouping. Developer-owned. |
| `tier` | [`CloudTier`](#cloudtier) | `"unspecified"` | Billing tier the instance runs under. |
| `workspace` | string (optional) |  | Workspace slug within the tenant. |

### `CloudIsolation`

Default isolation tier for the instance's placement.

**Variants:**

- **`shared`** — Shares a namespace pool with other tenants (default).

- **`dedicated`** — Dedicated nodes / namespace for the tenant.

### `CloudProvenance`

Server-managed placement facts. Never trusted from a published config — the operator overwrites these at render time.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `cluster_id` | string (optional) |  |  |
| `external_url` | string (optional) |  | Canonical external URL (`https://{subdomain}.mcpg.cloud/mcp`). Operator-injected into `governance.access.resource_metadata.resource`; OVERWRITTEN at render — never trust a published value. |
| `managed_by` | string (optional) |  |  |
| `namespace` | string (optional) |  |  |
| `provisioned_at` | string (optional) |  |  |

### `CloudTier`

Billing tier the instance was provisioned under.

The variants mirror the licensing vocabulary (`community` | `pro` | `team` | `enterprise`) so this block and a license claim can be compared without a translation table. `free` is accepted as an alias for `community`, which is what this variant used to be called.

**Variants:**

- **`community`**

- **`unspecified`** — No tier asserted (self-host / unmanaged).

### `ClusterConfig`

Top-level cluster config. The cluster plugin is the unified backbone for MCPG multi-instance state + coordination — it internally instantiates the four primitive impls (`KeyValueStore`, `PubSub`, `Lease`, `Watch`) and exposes them via accessor methods. `kind` is the discriminator; everything else is kind-specific config that flows straight to the plugin's factory as JSON.

```yaml cluster: kind: redis              # single_node | nats | redis url: ${env.REDIS_URL}   # rest of the fields are kind-specific key_prefix: "mcpg:cluster:" ```

`kind: single_node` (the default when `cluster:` is omitted) installs the in-process built-in coordinator and ignores the rest of the block. Other kinds map to `mcpg-plugin-cluster-<kind>`; the cdylib must still be declared under `plugins[]` (the inline `cluster.*` fields override any `config:` block on the matching entry).

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `allow_degraded_boot` | boolean | `false` | Tolerate a coordinator that advertises `kv`/`bus` roles but fails the boot reachability probe (a live round-trip against the advertised primitives). Default `false`: for a clustered (non-`single_node`) coordinator the gateway probes each advertised primitive at boot and **refuses to start** if the round-trip fails or the accessor is absent, rather than silently de-clustering to per-replica in-process state. Set `true` ONLY when an operator knowingly wants the gateway to boot and run degraded (per-replica state) despite an unreachable coordinator — it logs a loud error and continues. Gateway-only named field — kept out of the flattened plugin `config`. |
| `allow_insecure_transport` | boolean | `false` | Permit a plaintext (non-TLS) coordinator transport for a non-`single_node` coordinator. Defaults to `false`: `validate()` refuses a plaintext redis/nats coordinator at boot, because the coordinator carries all shared state (sessions, credentials, delivery) in clear. Set `true` ONLY for local/dev/CI. Gateway-only — NOT forwarded to the plugin (it is a named field, so serde keeps it out of `config`). |
| `allow_plaintext_state` | boolean | `false` | Permit a clustered (non-`single_node`) coordinator WITHOUT `state_encryption_key_env`. Defaults to `false`: `validate()` refuses to boot clustered without a state key, because the coordinator would hold session/pipeline/credential-adjacent state in plaintext and cross-replica session continuity and resume (whose keys derive from the same material) stay off. Set `true` ONLY as a migration escape hatch — boot then logs a loud warning naming the degraded surfaces. Inert for `single_node`. Gateway-only named field — kept out of the flattened plugin `config`. |
| `kind` | string | `"single_node"` |  |
| `readiness_gate` | [`ClusterReadinessGate`](#clusterreadinessgate) (optional) |  | Whether coordinator health gates `/ready`. Unset means a kind-dependent default: `off` for `kind: single_node`, `degrade` for every other kind; an explicitly configured value always wins. `off` is fail-open: a coordinator outage is surfaced only via the `mcpg_cluster_backend_up` gauge + its alert, never on readiness. `degrade` adds an informational not-ready *check* to the readiness body but keeps `/ready` green (no LB flapping). `fail` makes `/ready` return not-ready while the coordinator is unreachable (fail-closed). Gateway-only named field — kept out of the flattened plugin `config`. |
| `state_encryption_allow_plaintext_reads` | boolean | `false` | Tolerate plaintext (non-envelope) reads while `state_encryption_key_env` is set — a bounded migration window for rolling a key in across replicas. Default `false`: once a key is configured a plaintext value on the coordinator KV/bus is rejected (fail closed), so an unkeyed peer or attacker cannot inject unauthenticated capability state. Set `true` only transiently during a rollout; turn it off once every replica writes envelopes. Inert without `state_encryption_key_env`. Gateway-only named field — kept out of the flattened plugin `config`. |
| `state_encryption_key_env` | string (optional) |  | Application-layer AEAD (XChaCha20-Poly1305) of ALL coordinator-backed *capability* state — sessions, delivery, cancellation, tasks, pipelines, idempotency, request-state, subscriptions, quota, and the approvals backstop — and the derivation source for the cross-replica session and resume keys. Names the **env var** holding a URL-safe-base64 32-byte key (the key itself never sits in the config artifact); generate one with `openssl rand -base64 32 \| tr '+/' '-_'`. Required for every non-`single_node` kind: `validate()` refuses a clustered coordinator without it unless `allow_plaintext_state: true`. Unset (single_node, or via the escape hatch) = plaintext serde on the wire/at-rest; confidentiality then rests on the transport guard. Values are sealed per-key/per-topic (swap-resistant); keys/topics stay cleartext for routing. Does NOT cover the credential cache — it has its own `encryption_key` under the credentials config. Gateway-only named field — kept out of the flattened plugin `config`. |
| `state_encryption_key_id` | string (optional) |  | Key id (kid) stamped on state envelopes for rotation visibility. Defaults to `mcpg-cluster-state` when a key is configured. Inert without `state_encryption_key_env`. Gateway-only named field. |
| `tenant_segment` | string (optional) |  | Optional per-deployment tenant segment. When set, EVERY coordinator-backed capability KV key and bus topic is prefixed with `t.<segment>/` (keys) / `t.<segment>.` (topics) so a single coordinator namespace can be fenced per-tenant by broker-native ACLs — NATS subject perms `t.<segment>.>`, redis key-pattern ACLs (`~…t.<segment>/*`). Unset = today's flat, un-prefixed keys/topics (one coordinator namespace == one trust domain). This is a **deployment-level** label, not a per-request tenant — the gateway process serves one tenant segment; the runtime carries no per-request tenant at key/topic-formation time, so per-request multi-tenancy remains future work. Turning it on is a key-namespace cutover (existing flat-keyed state goes invisible). Must be a single token (no `. * > / : ` or whitespace). Gateway-only named field — kept out of the flattened plugin `config`. |

### `ClusterReadinessGate`

How coordinator health affects `/ready`. When `cluster.readiness_gate` is unset the effective value is kind-dependent — `off` for `single_node`, `degrade` for every other kind ([`ClusterConfig::effective_readiness_gate`]).

**Variants:**

- **`off`** — Coordinator health never affects `/ready` (fail-open). The default for `kind: single_node`.

- **`degrade`** — Surface a not-ready *check* in the readiness body when the coordinator is down, but keep the overall `/ready` status green. The default for every clustered (non-`single_node`) kind.

- **`fail`** — `/ready` returns not-ready while the coordinator is unreachable.

### `ColumnFormat`

How a cell value is rendered client-side.

**Allowed values:**

- `text`
- `number`
- `currency`
- `date`
- `badge`
- `link`

### `ConcurrencyPolicy`

One named concurrency cap.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `id` | string |  |  |
| `identity_claim` | string (optional) |  |  |
| `max_concurrent` | integer |  | Maximum simultaneous in-flight calls. In a fleet whose replicas share the quota store (`cluster.kind` other than `single_node`, store not `memory` or `file`) it counts the calls of every replica: each acquire costs one counter write and one listing of the scope's counters, and the permits of a replica that dies come back within 30 s. On a single node it is an in-process count. |
| `on_exceeded` | string | `"deny"` | Action when the cap is hit. `deny` returns immediately; `queue` waits up to `queue_timeout_ms`. |
| `queue_timeout_ms` | integer | `30000` | Timeout for queued callers when `on_exceeded: queue`. Default 30s. |
| `scope` | string | `"per_identity"` | Scope (typically `per_tool`, `global`, or `per_identity`). |

### `ConfigWatchConfig`

`gateway.config_watch:` — operator-tunable file-watch reload trigger. Same semantics as SIGHUP and the admin endpoint: full `GatewayRuntime` rebuild via `ArcSwap`; session store preserved; credential cache rebuilt fresh; `list_changed` emitted per category to the open `subscriptions/listen` streams on inventory delta.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `enabled` | boolean | `false` | When true, the gateway watches its config files on disk and triggers a hot-reload when contents change. Polling- based — handles editor-write-via-rename (vim/emacs) and K8s ConfigMap atomic-symlink-swap transparently because the watcher reads through the symlink chain regardless of how the write landed. Defaults to disabled — operators must opt in. |
| `poll_interval_ms` | integer | `5000` | Poll interval in milliseconds. Lower = faster reload after edit; higher = lower disk I/O. Default 5000 (5s) is imperceptible for config changes and trivial in I/O cost. Values below 1000 (1s) are clamped to 1000 at validate time with a warning — sub-second polling burns I/O for no human-perceivable benefit. |

### `ConflictPolicy`

Conflict policy on a body-hash mismatch with a stored record. Today only `Reject` is implemented; `permissive_replay` is not offered.

**Variants:**

- **`reject`** — Same key + different body hash → JSON-RPC error `-33010 IdempotencyConflict` (HTTP 422).

### `ConsentConfig`

The consent page (`interactive.consent`). It is shown to every dynamically registered client, to every metadata-document client and to a registered client whose redirect URIs are not all https (see `clients[].consent`), before the user is sent to the IdP.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `remember_days` | integer | `30` | How long an approval is remembered in the approving browser, in days (0–365; `0` never remembers). The browser keeps it in a cookie sealed with the state key (`__Host-mcpg_consent`), so it cannot be read or forged, and a replaced state key forgets it. Only approvals for an `https://` redirect URI of a registered (`clients[]`) or metadata-document client are remembered, for that exact client, redirect URI and set of scopes; a loopback redirect URI or a dynamically registered client asks every time. `prompt=consent` always asks. |
| `scope_descriptions` | map&lt;string, string&gt; | `{}` | A description shown next to each scope, keyed by scope. Every key must be a scope this server grants (`allowed_scopes`, else `resource_metadata.scopes_supported`); each description is at most 200 characters. |
| `service_name` | string (optional) |  | The heading of the consent and connect pages (1–80 characters). Defaults to the issuer's host. |

### `ControlEnvelopeKind`

A webhook control envelope the gateway may send.

**Variants:**

- **`gap`** — Events were skipped; carries the cursor to persist.

- **`terminated`** — The subscription ended on the gateway's side.

### `ControlPlaneAttachConfig`

Control Plane attachment config. See `apps/gateway/src/runtime/cp/attach.rs` for the wiring logic.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `bootstrap_ca_pem` | string (optional) |  | PEM-encoded CA bundle to trust on the very first connect (Register), before the agent has its own creds. Once Register completes, the CP-issued cert/key/ca_chain trio supplants this. Optional; only required when the CP gRPC listener is TLS and the operator hasn't pre-populated a previous run's `agent-creds.json`. |
| `capture_payloads` | boolean | `false` | **Enterprise opt-in.** When `true`, the gateway captures the JSON-serialized request arguments + response of each tool call and ships them in the `MetricsReport` (Channel-encrypted; the CP further encrypts at-rest with a per-tenant KMS-derived key). The captured bytes can contain PII / secrets, so this is off by default; the CP also gates ingest on the active license carrying the `payload_capture` feature flag, so flipping this `true` without a matching license is a no-op (samples ship but CP drops the payload bytes). |
| `enrollment_url` | string (optional) |  | One-time enrollment URL minted by the CP UI. Required on first boot; subsequent boots reuse the cached creds in `state_dir`. |
| `heartbeat_interval_ms` | integer (optional) |  | Milliseconds between heartbeats. Default 30000 (30 s); held to 5000–60000, since each heartbeat reply carries the CP's quota status. A platform-provisioned gateway always runs the default. |
| `instance_uid` | string (optional) |  | Stable per-instance id. Defaults to `${HOSTNAME}-${uuid7-prefix}` when unset. |
| `state_dir` | string | `"./mcpg-cp-state"` | Where to persist agent creds (`agent-creds.json`) and the LKG cache. Defaults to `./mcpg-cp-state`. |
| `url` | string |  | gRPC URL of the Control Plane (e.g. `"https://cp.example.com:7844"`). |

### `CorsConfig`

`gateway.server.cors` — who may call this gateway from a browser page.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `allow_credentials` | boolean | `false` | Allow cookies and TLS client certificates on cross-origin calls. MCP authenticates with a bearer token, which needs no credential mode, so this stays false unless a deployment front-ends the gateway with a cookie session. |
| `allowed_headers` | array&lt;string&gt; | (see type) | Request headers a page may send. Defaults to the set MCP needs — content negotiation, the protocol version, method and name headers (`Mcp-Protocol-Version`, `Mcp-Method`, `Mcp-Name`), bearer auth, the DPoP proof, idempotency and trace context. Add to it for a header a plugin reads, and for each `Mcp-Param-{Name}` header a client sends for a tool parameter: a preflight cannot match those by pattern. |
| `allowed_origins` | array&lt;string&gt; |  | Exact origins (`scheme://host[:port]`) a page may call from. No wildcard: `*` with credentials is refused by every browser, and without credentials it would publish a gateway to every page on the web. Compared case-insensitively, like the rebinding guard. |
| `expose_headers` | array&lt;string&gt; | (see type) | Response headers a page may READ. A browser hides every other header from script, so the protocol version, the request id, the auth challenge and the DPoP nonce have to be named here to be usable. |
| `max_age_secs` | integer | `600` | How long a browser may cache the preflight answer, in seconds. |

### `CredentialsClusterConfig`

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `allow_plaintext` | boolean | `false` | Explicit, INSECURE opt-in to publish credential events in plaintext (no `encryption_key_env`). Required to enable cluster credential pub/sub without a key — otherwise the gateway refuses to boot rather than silently broadcasting plaintext credentials. On this path `published_by` is forgeable, so plaintext mode also REQUIRES a non-empty `allowed_publishers`; that allowlist plus broker write-ACLs are the integrity boundary. AEAD via `encryption_key_env` is the only integrity-providing mode. |
| `allowed_publishers` | array&lt;string&gt; (optional) |  | Optional allowlist of peer node ids whose credential-cache events this instance will apply. When `Some`, an `Issued` / `Revoked` event whose `published_by` is not in the list is dropped. This is a genuine control on the **AEAD** path (`published_by` is inside the sealed payload, so it is authenticated) — it bounds the blast radius of a compromised-but-keyed peer. On the plaintext path (`allow_plaintext: true`) it is best-effort only: `published_by` is attacker-forgeable there, so the allowlist raises the bar but is NOT a substitute for `encryption_key_env`. MANDATORY (non-empty) when `allow_plaintext` is set. Unset = accept events from any peer (only valid on the AEAD path). |
| `enabled` | boolean | `false` |  |
| `encryption_key_env` | string (optional) |  | Env var holding a base64-encoded 32-byte key for application-layer AEAD (XChaCha20-Poly1305) of the credential events published on the cluster topic. STRONGLY recommended: without it, per-caller credentials are published as plaintext JSON and confidentiality rests entirely on transport TLS . All peers sharing the topic must use the same key. |
| `encryption_key_id` | string (optional) |  | Key id (kid) stamped on encrypted envelopes so operators can rotate keys. Defaults to `mcpg-cred-cache` when a key is set. |
| `topic` | string (optional) |  | Override the default cluster topic (`mcpg.credentials.events`). Operators with multiple independent MCPG deployments sharing one `cluster_backend` MUST namespace per-deployment so peer caches don't pollute each other. |

### `CredentialsConfig`

Defaults are safe for single-node deploys; multi-instance deploys with per-caller dynamic credentials (e.g. Vault dynamic DB) MUST configure `cluster.enabled: true` to avoid cache divergence.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `cluster` | [`CredentialsClusterConfig`](#credentialsclusterconfig) | (see type) | Optional cluster pub/sub wrapper. When `enabled: true` AND a `cluster_backend` is bound, the gateway wraps the L1 cache with `ClusteredCredentialCache` so every peer instance sees Issued / Revoked events. Drops to local-only behaviour with a warning when `enabled: true` but no coordinator is bound. |
| `key_attributes` | array&lt;string&gt; |  | Identity attribute (token-claim) names folded into the credential-cache key so callers differing only by these claims (commonly the tenant claim) get separate cached credentials. The caller's `subject_token` (stamped by `oauth_impersonation`) is ALWAYS folded when present — impersonated credentials never share across bearers, with or without this setting. A subject token from the caller's stored IdP sign-in (`subject_token: idp_refresh_token` or `idp_id_token`) is folded as the sign-in it belongs to instead, so a token the IdP rotates keeps the cached credential. Empty (default) excludes other attributes from the key — set this to your tenant claim name(s) when a `credential_issuer` derives its principal from an attribute claim, otherwise those callers share one credential. In a clustered cache every peer MUST set the same `key_attributes` (the published event hash is computed with it) — divergence silently produces per-node cache misses, the same all-peers-agree constraint that already governs the hash algorithm. |
| `max_cache_ttl_ms` | integer | `3600000` | Operator-side cap on per-entry TTL. Even if a plugin returns a 24-hour TTL, the cache evicts at this cap to limit blast radius from leaked / compromised credentials. Default 3600 (1 hour). |
| `max_entries` | integer | `10000` | Maximum number of `(identity, plugin, target, per-call config)` entries kept in the L1 cache. LRU eviction past this. Default 10000 — at ~500 bytes per entry that's ~5MB worst case. |

### `DebugCommandToolConfig`

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `args` | array&lt;string&gt; | (see type) |  |
| `command` | string | `"printf"` |  |
| `max_output_bytes` | integer | `4096` |  |
| `timeout_ms` | integer | `2000` |  |

### `DebugConfig`

Top-level `debug:` block — diagnostic tools surface only. The master switch lives at `feature_flags.debug_tools_enabled`. When that flag is `false`, every field below is ignored AND the `mcpg.debug.*` tools are stripped from the capability registry regardless of `tools.exposure`.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `tools` | [`DebugToolsConfig`](#debugtoolsconfig) | (see type) | Operator-defined diagnostic tools surfaced as MCP tools when `feature_flags.debug_tools_enabled: true`. See [`DebugToolsConfig`] for the surface. |

### `DebugNetworkToolConfig`

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `expected_status_codes` | array&lt;integer&gt; | (see type) |  |
| `headers` | map&lt;string, string&gt; | `{}` |  |
| `max_response_bytes` | integer | `4096` |  |
| `require_json_response` | boolean | `false` |  |
| `timeout_ms` | integer | `2000` |  |
| `url` | string | `"http://127.0.0.1:8787/health"` |  |

### `DebugToolBackendsConfig`

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `command_probe_profile` | string | `"default_command_probe"` |  |
| `network_json_call_profile` | string | `"default_network_probe"` |  |
| `network_probe_profile` | string | `"default_network_probe"` |  |

### `DebugToolExposureConfig`

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `command_probe` | boolean | `true` |  |
| `network_json_call` | boolean | `false` |  |
| `network_probe` | boolean | `true` |  |
| `operational_overview_prompt` | boolean | `true` |  |
| `runtime_overview_resource` | boolean | `true` |  |

### `DebugToolsConfig`

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `bindings` | [`DebugToolBackendsConfig`](#debugtoolbackendsconfig) | (see type) |  |
| `command_profiles` | map&lt;string, [`DebugCommandToolConfig`](#debugcommandtoolconfig)&gt; | `{}` |  |
| `exposure` | [`DebugToolExposureConfig`](#debugtoolexposureconfig) | (see type) |  |
| `network_profiles` | map&lt;string, [`DebugNetworkToolConfig`](#debugnetworktoolconfig)&gt; | `{}` |  |

### `DeliveryAuditMode`

Granularity of delivery audit records.

**Variants:**

- **`summary`** — Counts per subscription per window.

- **`every`** — One record per delivery request.

### `DeliveryConfig`

`delivery:` config — delivery bus (the internal pub/sub that fans notifications out to the `subscriptions/listen` streams and in-flight responses of each session row, on whichever replica holds them) + per-capability `bus:` override. When `bus` is unset, the gateway inherits the cluster's `pub_sub()` primitive.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `bus` | [`BusOverrideConfig`](#busoverrideconfig) (optional) |  |  |

### `DisclosureLevel`

**Allowed values:**

- `summary`
- `redacted`
- `full`

### `DpopConfig`

DPoP (RFC 9449) at the embedded authorization server (`governance.access.authorization_server.dpop`). Off by default: the token endpoint then ignores `DPoP` headers and the `dpop_jkt` parameter, and an ID-JAG bound to a key (`cnf`) is refused. Turn it on only after every replica runs a build that knows this block: a replica without it drops the key binding of a sign-in's grant when it rotates the grant's refresh token. Turning it on (`enabled: true`) requires a license with the `oauth.dpop` feature; a block that leaves it off needs none.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `allowed_algs` | array&lt;string&gt; | (see type) | JWS algorithms a proof may be signed with, published as `dpop_signing_alg_values_supported`: `ES256`, `ES384`, `EdDSA`, `PS256`, `PS384`, `PS512`, `RS256`, `RS384` and `RS512`, each at most once. HMAC algorithms are refused: a proof is verified with the public key it carries. An RSA proof key must have at least 2048 bits. |
| `enabled` | boolean | `false` | Bind tokens to the client's key. The token endpoint reads one `DPoP` proof header per request: a token issued with a valid proof carries `cnf.jkt` and `token_type: DPoP`, and one issued without a proof stays a Bearer token. An ID-JAG with `cnf.jkt` is redeemed only with a proof of that key (`invalid_grant` otherwise). The authorization endpoint reads `dpop_jkt` (RFC 9449 §10), and the code is then redeemed only with a proof of that key. A public client's refresh token is bound to its proof key; a confidential client's is not. The resource (`/mcp` and every endpoint that takes this server's tokens) accepts a bound token with `Authorization: DPoP` and a `DPoP` proof of its key for that request (method, URL, `ath`, single use); a Bearer token keeps working with the `Bearer` scheme. The caller then carries the key's thumbprint as the `dpop_jkt` identity attribute, which a policy can require. The authorization server metadata and the protected resource metadata publish `dpop_signing_alg_values_supported`. A token bound to a key is never accepted with the `Bearer` scheme, even after DPoP is turned off. Requires a license with the `oauth.dpop` feature. |
| `nonce` | [`DpopNonceMode`](#dpopnoncemode) | `"off"` | Server-provided nonces (RFC 9449 §8 and §9): `off`; `token_endpoint`, where a proof at `POST /oauth/token` must carry a current nonce or the request answers 400 `use_dpop_nonce` with a fresh `DPoP-Nonce` header, and every token response carries the current one; or `always`, which also covers the resource: a proof there without a current nonce is answered 401 `WWW-Authenticate: DPoP error="use_dpop_nonce"` with a fresh `DPoP-Nonce`. Nonces need no store: they are derived from the access-token signing keys, so every replica accepts every other replica's, and they follow a rotation of `signing_keys`. |
| `nonce_lifetime_secs` | integer | `300` | How long one nonce window lasts, in seconds (30–3600). A nonce is accepted in the window it was issued in and in the next one, both widened by `clock_skew_secs`, so replicas whose clocks differ by up to that accept each other's nonces. |
| `proof_max_age_secs` | integer | `60` | How old a proof may be, in seconds (1–300): it is accepted while its `iat` lies between `proof_max_age_secs` plus `clock_skew_secs` in the past and `clock_skew_secs` in the future. Each proof is accepted once: its `jti` is recorded in the replay ledger every replica shares for `proof_max_age_secs` plus twice `clock_skew_secs`. |
| `required` | boolean | `false` | Issue and accept only DPoP-bound tokens of this authorization server: a token request without a proof is refused, with `invalid_grant` for an ID-JAG (ID-JAG §9.8.1.2) and `invalid_dpop_proof` for an authorization code or a refresh token; the resource refuses a token of this server bound to no key, one issued before this was set included; and a 401 to a caller without a credential carries a second `WWW-Authenticate: DPoP` challenge. Credentials that another verifier accepts (an `oidc_oauth` provider, `jwks` or an identity plugin) are not affected, so the protected resource metadata publishes `dpop_bound_access_tokens_required: true` only while this server is the one verifier of access tokens and the only authorization server listed, and `false` otherwise. Requires `enabled`. |

### `DpopNonceMode`

Where a DPoP proof must carry a server-provided nonce.

**Variants:**

- **`off`** — No nonce is required.

- **`token_endpoint`** — At the token endpoint.

- **`always`** — At the token endpoint and at the resource.

### `DynamicClientRegistrationConfig`

Dynamic client registration (`interactive.dynamic_client_registration`, RFC 7591) at `POST /oauth/register`, for MCP clients that have neither a `clients[]` entry nor a Client ID Metadata Document. A registered client is public (`token_endpoint_auth_method: none`, PKCE), may use only `authorization_code` and, when it registers it, `refresh_token`, never redeems ID-JAGs, always sees the consent page (an approval is never remembered), and never satisfies a non-empty `trusted_idps[].allowed_clients`. What a client registers is its own claim (RFC 7591 §5): the gateway keeps its redirect URIs, grant types, `client_name` (shown on the consent page as unverified), `application_type` and, while `dpop.enabled`, `dpop_bound_access_tokens` (RFC 9449 §5.2), and ignores every other member, logos and URLs included. A registration is kept sealed like every sign-in record and removed after `client_ttl_secs` without use; the client is then unknown, and a grant of it is revoked when the client next presents one of that grant's tokens at the token or revocation endpoint. MCP `2026-07-28` deprecates Dynamic Client Registration in favour of Client ID Metadata Documents: when enabled, the gateway warns at config load, and counts each registration in `mcpg_deprecated_feature_used_total{feature="dynamic_client_registration"}`.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `allow_open` | boolean | `false` | Accept registrations without an initial access token, from anyone who can reach the gateway. |
| `allowed_redirect_hosts` | array&lt;string&gt; | `[]` | Hosts an `https://` redirect URI of a registration may use: an exact host, or a parent domain of it. Empty = loopback redirect URIs only (`http://127.0.0.1`, `http://[::1]`, `http://localhost`, any port). An `https://` URI on another host is left out of the registration, whose answer lists the URIs kept (RFC 7591 §3.2.1); a registration with none left, or one that lists a malformed URI, a private-use scheme or `http://` off loopback, is refused (`invalid_redirect_uri`). A URI whose host is later removed from this list stops matching. |
| `client_ttl_secs` | integer | `2592000` | A registration unused for this long is removed, in seconds (86400–7776000). Only a successful use restarts it: a code issued to the client, a code or refresh token it redeemed, or a token of its own it revoked. |
| `enabled` | boolean | `false` | Serve `POST /oauth/register` and advertise it as the `registration_endpoint`. Needs `initial_access_tokens` or `allow_open`. |
| `initial_access_tokens` | array&lt;string&gt; | `[]` | Bearer tokens that authorize a registration (RFC 7591 §3, `Authorization: Bearer <token>`), each at least 32 bytes. Supply via `${secret.NAME}`; the server keeps only their SHA-256 digests. A request that presents a token not listed is refused, with `allow_open` too. |
| `max_clients` | integer | `1000` | Most registrations kept at once, across replicas (1–100000). A registration beyond it is answered `503` until older ones are removed. |
| `registrations_per_hour_per_ip` | integer | `20` | Registrations accepted from one client IP address per clock hour, counted across replicas; the IP is found as for `authorization_server.rate_limit_per_min`. A registration beyond it is answered `429` with `Retry-After`. `0` = unlimited. |

### `EnumSource`

A dynamic-enum source: a sibling tool whose result supplies options.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `args` | map&lt;string, string&gt; (optional) |  |  |
| `label_field` | string |  |  |
| `tool` | string |  |  |
| `value_field` | string |  |  |

### `EventAudience`

Whose credential reads an event source.

**Variants:**

- **`shared`** — The gateway's own identity; one source serves every subscriber.

- **`per_principal`** — Each subscriber's own credential. No source kind of this build reads with a subscriber's credential, so this is refused.

### `EventDeliveryMode`

A delivery mode of an event type.

**Variants:**

- **`poll`** — `events/poll`.

- **`push`** — `events/stream`.

- **`webhook`** — `events/subscribe` with a callback URL.

### `EventErrorCodes`

The numbering of the MCP Events error codes on the wire.

**Variants:**

- **`spec`** — The specification's codes, `-32023` to `-32027`.

- **`draft`** — `-32011` to `-32015`, for a client that still expects them.

### `EventLogConfig`

`events.log:` — the inbox that `inbound` routes write before an event reaches the log.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `inbox_max_rows` | integer | `10000` | Most rows one source's inbox holds; past it an inbound route answers `503` with `Retry-After`. Default 10 000. |
| `inbox_ttl_ms` | integer | `86400000` | How long an inbox row waits for the log writer, in milliseconds. An inbound route answers `503` with `Retry-After` once the inbox has not been drained for this long, so the sender keeps the event and retries. Default 86 400 000 (24 hours). |

### `EventReplay`

Whether a type's log serves replay.

**Variants:**

- **`log`** — Cursors resume from the log within retention.

- **`none`** — No cursor is issued; every subscription starts from now.

### `EventRetentionConfig`

`retention:` — the bounds of one type's log. The oldest occurrences are evicted first; an append is never refused. On a gateway a control plane manages, the plan's retention caps are the most each bound can be.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `max_age_ms` | integer | `86400000` | Oldest occurrence kept, in milliseconds. Default 86 400 000 (24 hours). |
| `max_bytes` | integer (optional) |  | Most bytes kept. Default 8 388 608 (8 MiB). The sum over every type, imported types included, must fit the event-log store: half of the NATS coordinator's events bucket (`jetstream.named_bucket_max_bytes`, 256 MiB by default), or 64 MiB for an in-process memory store. Redis, a `file` store and a store plugin set no limit on the sum. |
| `max_events` | integer | `10000` | Most occurrences kept. Default 10 000. |

### `EventSourceConfig`

The source of an event type: exactly one of `watch`, `inbound`, `resource` or `builtin`.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `builtin` | [`BuiltinEventSource`](#builtineventsource) (optional) |  | An event the gateway itself raises. |
| `inbound` | [`InboundSourceConfig`](#inboundsourceconfig) (optional) |  | Signed webhooks that third parties POST to `/webhooks/events/{source_id}`. |
| `resource` | string (optional) |  | The `uri` of the `resources[]` binding whose `watch:` block feeds the type. Every change is one occurrence with `data: {uri, observedAt}`. |
| `watch` | [`EventWatchSourceConfig`](#eventwatchsourceconfig) (optional) |  | A plugin watch strategy. Every change it reports is one occurrence: with the plugin's payload when `event_type` names one of the event types the plugin declares, else `data: {observedAt}`. |

### `EventSourcesConfig`

`events.sources:` — when event sources run.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `linger_ms` | integer | `300000` | How long a source keeps running after its last subscription ends, in milliseconds. Default 300 000 (5 minutes). |

### `EventTransformConfig`

An operator transform of occurrence data.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `expression` | string |  | The expression handed to the plugin. |
| `plugin` | string |  | Id of a loaded transform plugin, for example `dev.mcpg.transform.jsonata`. |

### `EventTypeAuditConfig`

`mcp.capabilities.events[].audit`.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `arguments` | [`AuditArguments`](#auditarguments) | `"hash"` | How a subscription's `arguments` appear in its audit records: `hash` (default, `details.arguments_hash`), `raw` (`details.arguments`; only for a type whose arguments are not sensitive) or `none`. |
| `poll_heartbeat_secs` | integer | `0` | Write a poll record at least this often (seconds) per poller, even for a poll that returns no events, so a poller's presence is visible. 0 (default): an empty poll from a cursor writes nothing. |

### `EventTypeConfig`

One event type the gateway offers (`mcp.capabilities.events[]`).

A type binds exactly one `source`. Subscription `arguments` are a filter applied by `match`, never a parameter of the source.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `always_on` | boolean | `false` | Keep the source running with no subscriber, so the log covers periods without one. Default `false`: a source starts with the first subscription and stops `sources.linger_ms` after the last. |
| `audience` | [`EventAudience`](#eventaudience) | `"shared"` | Whose credential reads the source. `shared` (default) reads with the gateway's own identity; per-subscriber visibility is then expressed in `match`. |
| `audit` | [`EventTypeAuditConfig`](#eventtypeauditconfig) | (see type) | What this type's `mcpg.events.poll` and `mcpg.events.stream_opened` audit records carry. |
| `delivery` | array&lt;[`EventDeliveryMode`](#eventdeliverymode)&gt; | (see type) | Delivery modes offered, intersected with the modes `mcp.configurations.events` enables. Default every mode. The intersection must not be empty. |
| `description` | string (optional) |  | What an occurrence means, for the client. |
| `input_schema` | any |  | JSON Schema of the subscription `arguments`. Omitted, a subscription carries no arguments. |
| `match` | string (optional) |  | CEL expression over `arguments`, `event` (`event.data`, `event.name`, `event.eventId`, `event.timestamp`) and `subscriber` that selects the occurrences a subscription receives. An error or a non-boolean result delivers nothing. |
| `name` | string |  | The type's name, unique, at most 128 characters of `[A-Za-z0-9._-]`. Publish a new name instead of changing a schema in a way that is not additive. |
| `payload_schema` | any |  | JSON Schema of each occurrence's `data`. An occurrence that does not match it is dropped and counted. Omitted, any object is accepted. A `watch` or `resource` source sends `{observedAt}` (and `uri` for `resource`), which the schema must accept. |
| `replay` | [`EventReplay`](#eventreplay) | `"log"` | `log` (default) lets a client resume from a cursor within retention; `none` always answers `cursor: null`. |
| `retention` | [`EventRetentionConfig`](#eventretentionconfig) | (see type) | How long and how much of this type's log is kept. |
| `source` | [`EventSourceConfig`](#eventsourceconfig) |  | Where occurrences come from: exactly one of `watch`, `inbound`, `resource` or `builtin`. |
| `transform` | [`EventTransformConfig`](#eventtransformconfig) (optional) |  | Operator transform applied to each occurrence's `data` before the payload schema check. |

### `EventWatchSourceConfig`

`source.watch:` — a plugin watch strategy.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `event_type` | string (optional) |  | One of the event types the strategy declares in its plugin's `plugin.yaml` (`watch_strategies[].event_types`). The type then carries the plugin's payload, its schemas unless this type declares its own, and resumes where it stopped when the strategy can. A strategy that declares no types is refused at boot. Omitted, every change is a payload-free `{observedAt}` occurrence. Either way the source runs where the strategy places it. |
| `strategy` | [`WatchStrategyConfig`](#watchstrategyconfig) |  | A plugin-backed strategy: `nats_topic`, `kafka_topic` (it reads with its own `mcpg-events-{name}` group unless `group_id` names one), `sql_polling`, `postgres_listen_notify` or `plugin`. `poll` and `webhook` are refused: `poll` reads a resource the event type does not have, and the `webhook` token route is not an event source (use `inbound`). |

### `EventsAdvertiseLocation`

A place in the `server/discover` capabilities where MCP Events is advertised.

**Variants:**

- **`capability`** — A top-level `capabilities.events` object, beside the extensions entry.

- **`extension`** — The `capabilities.extensions["io.modelcontextprotocol/events"]` entry.

### `EventsAuditConfig`

`events.audit:` — how delivery is audited.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `deliveries` | [`DeliveryAuditMode`](#deliveryauditmode) | `"summary"` | `summary` (default) writes one record per subscription per window with delivery counts; `every` writes one record per delivery request. |

### `EventsConfig`

`events:` config — the experimental MCP Events extension.

Off by default. With `enabled: false` the `events/*` methods answer `-32601` and `server/discover` does not mention events. The `events/stream` delivery mode is served over HTTP; the stdio transport answers it with `-32601`. Event types are declared under `mcp.capabilities.events`.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `advertise` | array&lt;[`EventsAdvertiseLocation`](#eventsadvertiselocation)&gt; | (see type) | Where `server/discover` advertises the extension. `extension` (default, and always required) is the `capabilities.extensions["io.modelcontextprotocol/events"]` entry the specification defines. `capability` adds a top-level `capabilities.events` object with the same settings, for a client that reads only that location (the ChatGPT profile). |
| `allow_ephemeral_subscriptions` | boolean | `false` | Accept webhook subscriptions on a store that loses them on a restart. Every grant is then capped at `webhook.ttl.min_ms`, so a client refreshes before a restart can matter for long. Default `false`. |
| `audit` | [`EventsAuditConfig`](#eventsauditconfig) | (see type) | Audit of event delivery. |
| `delivery_paused` | boolean | `false` | Hold every delivery, in every mode, while keeping every subscription and every event within retention: webhook deliveries wait, a poll answers no events and the cursor it was given, and a stream sends heartbeats only. Subscribe and refresh still answer, with `deliveryStatus.active: false` and `lastError: "paused"`. Delivery resumes from each position when this is cleared. Default `false`. |
| `enabled` | boolean | `false` | Serve the `events/*` methods of every delivery mode enabled below, and advertise the extension. Default `false`. |
| `error_codes` | [`EventErrorCodes`](#eventerrorcodes) | `"spec"` | How the extension's error codes are numbered. `spec` (default) answers the specification's codes: `-32023` NotFound, `-32024` Forbidden, `-32025` ResourceExhausted, `-32026` Unsupported and `-32027` CallbackEndpointError. `draft` answers `-32011` to `-32015` in the same order, the codes the ChatGPT profile documents. `HeaderMismatch` is `-32020` under both. |
| `inbound_profiles` | array&lt;[`InboundProfileConfig`](#inboundprofileconfig)&gt; |  | Signing profiles of inbound senders beyond the built-in ones (`standard_webhooks`, `github`, `stripe`, `slack`). A route names one in `source.inbound.verify.profile`. |
| `log` | [`EventLogConfig`](#eventlogconfig) | (see type) | Event log limits. |
| `log_store` | [`StoreOverrideConfig`](#storeoverrideconfig) (optional) |  | Store of the event log (store role `event-log`). Omitted, the cluster coordinator's store is used. The retention byte budgets of every event type must fit this store (see `mcp.capabilities.events[].retention.max_bytes`). |
| `poll` | [`EventsPollConfig`](#eventspollconfig) | (see type) | Poll delivery (`events/poll`). |
| `push` | [`EventsPushConfig`](#eventspushconfig) | (see type) | Push delivery (`events/stream`). |
| `reauthorize_interval_ms` | integer | `300000` | How often the authorization of a long-lived grant is checked again from its stored identity: each webhook subscription and each open stream. In milliseconds; default 300 000 (5 minutes). |
| `sources` | [`EventSourcesConfig`](#eventsourcesconfig) | (see type) | Lifecycle of event sources. |
| `store` | [`StoreOverrideConfig`](#storeoverrideconfig) (optional) |  | Store of the webhook subscription records (store role `event-subscription`). Omitted, the cluster coordinator's store is used, which is in memory on a single node. Webhook delivery refuses a store that does not survive a restart unless `allow_ephemeral_subscriptions` is set; a single node keeps subscriptions with `{kind: file, dir: …}`. |
| `unsubscribe_unknown` | [`UnsubscribeUnknown`](#unsubscribeunknown) | `"ok"` | The answer to `events/unsubscribe` for a subscription that does not exist. `ok` (default) answers `{}`, as an idempotent unsubscribe; `not_found` answers `NotFound` (`-32023`) with `data.kind: "subscription"`. |
| `webhook` | [`EventsWebhookConfig`](#eventswebhookconfig) | (see type) | Webhook delivery (`events/subscribe`). |

### `EventsPollConfig`

`events.poll:` — `events/poll`: a client reads a type's log itself, on any replica, with the cursor of its previous poll. Off by default.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `enabled` | boolean | `false` | Serve `events/poll`, and offer `poll` on every type whose `delivery` lists it. Default `false`. |
| `lease_multiplier` | integer | `3` | A poll lease lasts this many `next_poll_ms` after the last poll. While a type has a lease, its source runs. Default 3. |
| `max_events` | integer | `100` | Events per poll when the client sets no `maxEvents`. Default 100. |
| `max_events_cap` | integer | `1000` | Most events per poll. Default 1 000. |
| `max_leases_per_principal` | integer | `100` | Poll leases one principal may hold: one per event type and arguments it polls. Default 100. |
| `min_next_poll_ms` | integer | `1000` | Shortest wait the gateway asks for, in milliseconds. Default 1 000. |
| `next_poll_ms` | integer | `5000` | Suggested wait before the next poll, in milliseconds. Default 5 000. |
| `require_trust` | [`SubscriberTrust`](#subscribertrust) | `"verified"` | The lowest caller trust that may poll. `verified` (default) requires a cryptographically verified principal; `header_asserted` also admits a principal named by a request header. |

### `EventsPushConfig`

`events.push:` — `events/stream`: one long-lived response per subscription, on the replica the client reaches. Off by default.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `enabled` | boolean | `false` | Serve `events/stream`, and offer `push` on every type whose `delivery` lists it. Default `false`. |
| `heartbeat_interval_ms` | integer | `30000` | The heartbeat interval granted to a stream whose client suggests none, in milliseconds. Default 30 000. Every `notifications/events/active` carries the grant as `heartbeatMs`, and a heartbeat goes out whenever that long passes with no other message on the stream. |
| `max_heartbeat_interval_ms` | integer | `50000` | The longest heartbeat interval granted, in milliseconds; a longer suggestion is lowered to it. Default 50 000, under the 60 s idle timeout common to load balancers. Keep it below the idle timeout of every proxy in front of the gateway. |
| `max_streams_per_principal` | integer | `16` | Streams one principal may hold open across the cluster. Default 16. These do not count against the server-push stream cap of a session. |
| `min_heartbeat_interval_ms` | integer | `1000` | The shortest heartbeat interval granted, in milliseconds; a shorter suggestion is raised to it. Default 1 000. |
| `require_trust` | [`SubscriberTrust`](#subscribertrust) | `"verified"` | The lowest caller trust that may open a stream. `verified` (default) requires a cryptographically verified principal; `header_asserted` also admits a principal named by a request header. |

### `EventsWebhookConfig`

`events.webhook:` — the webhook delivery profile.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `control_envelopes` | array&lt;[`ControlEnvelopeKind`](#controlenvelopekind)&gt; | (see type) | The control envelopes sent besides events. Default both `gap` and `terminated`; a `verification` envelope is always sent. |
| `egress` | [`WebhookEgressConfig`](#webhookegressconfig) | (see type) | The outbound client that reaches callback URLs. |
| `egress_ip_ranges` | array&lt;string&gt; |  | The address ranges deliveries leave from, as CIDR strings, published on the Server Card for receivers that allowlist source addresses. Empty (default): none is published. |
| `enabled` | boolean | `true` | Accept `events/subscribe` and deliver to callback URLs. Default `true`. Requires a store that survives a restart (or `allow_ephemeral_subscriptions`) and a key that every replica shares: `cluster.state_encryption_key_env` or `mcp.configurations.sessions.synthetic_session_key`. |
| `limits` | [`WebhookLimitsConfig`](#webhooklimitsconfig) | (see type) | Subscription and delivery limits. |
| `max_payload_bytes` | integer | `245760` | Largest serialized occurrence, in bytes; a larger occurrence is not delivered. At most 245 760 (the default), so the whole request body stays within 262 144 bytes. |
| `require_trust` | [`SubscriberTrust`](#subscribertrust) | `"verified"` | The lowest caller trust that may subscribe. `verified` (default) requires a cryptographically verified principal; `header_asserted` also admits a principal named by a request header and is for self-hosted deployments that trust their front proxy. |
| `retry` | [`WebhookRetryConfig`](#webhookretryconfig) | (see type) | Retries of one delivery. |
| `secret_rotation_grace_ms` | integer | `600000` | How long the previous secret keeps signing after a subscribe replaces it, in milliseconds. Default 600 000 (10 minutes). |
| `signing_keys` | array&lt;[`WebhookSigningKeyConfig`](#webhooksigningkeyconfig)&gt; |  | Ed25519 keys that give each delivery and challenge a second signature beside its HMAC (Standard Webhooks `v1a,`), so a receiver can tell which server sent it. The first key signs; every key is published on the Server Card, so a rotation lists the new key first and keeps the old one until receivers have the new one. Empty (default): deliveries carry the HMAC signature only. |
| `suspension` | [`WebhookSuspensionConfig`](#webhooksuspensionconfig) | (see type) | When failing deliveries suspend a subscription. |
| `ttl` | [`WebhookTtlConfig`](#webhookttlconfig) | (see type) | Lifetime of a subscription grant. |
| `verification` | [`WebhookVerificationConfig`](#webhookverificationconfig) | (see type) | Proof that a callback endpoint wants the deliveries. |

### `FailureRate`

A share between 0 and 1.

Type: number

### `FeatureFlagsConfig`

Operator-controlled strictness / compat flags.

Every field defaults to the safe / standards-compliant value; flipping a flag is an explicit acknowledgement that the operator is taking on the risk the default protects against.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `allow_header_passthrough` | boolean | `false` | Forward credential-shaped inbound HTTP headers (`Authorization`, `Cookie`, `X-API-Key`, …) through to outbound bindings. The gateway strips these by default to avoid leaking client tokens to upstreams. Flip to `true` only for deployments that intentionally proxy bearer tokens to the binding (e.g., a pure-router deployment in a trusted network). |
| `debug_tools_enabled` | boolean | `false` | Master switch for the operator-defined diagnostic tools (`mcpg.command.*` / `mcpg.network.*`). When `false`, every field under the top-level `debug:` block is ignored AND the debug tools are stripped from the capability registry regardless of `debug.tools.exposure`. Production deploys keep this off; flip on for CI / dev only. |
| `sep2260_panic_on_orphan` | boolean | `false` | Upgrade SEP-2260 violations (server-initiated request emitted without an originating client request id) from a warning + metric counter to a process panic. Useful in CI / dev where the violation indicates a bug; should stay `false` in production so a single misrouted code path does not take the gateway down. |

### `FederationCacheConfig`

Capability-cache behaviour.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `capability_ttl_secs` | integer | `300` | Re-list the upstream's capabilities every N seconds even without a `list_changed` notification. |

### `FederationConfig`

One federated upstream MCP server.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `cache` | [`FederationCacheConfig`](#federationcacheconfig) | (see type) | Capability-cache behaviour (TTL refresh). |
| `events` | [`FederationEventsConfig`](#federationeventsconfig) | (see type) | How imported event types are read from the upstream. |
| `filter` | [`FilterConfig`](#filterconfig) | (see type) | Allow/deny filtering of imported tool and event type names. |
| `governance` | [`BackendGovernanceConfig`](#backendgovernanceconfig) | (see type) | Governance inherited by every capability imported from this upstream — identical block to a native binding's, so the gate chain treats a federated call exactly like a native one. |
| `import` | [`ImportConfig`](#importconfig) | (see type) | Which capability surfaces to import. |
| `name` | string |  | Source id. Also the default capability-prefix namespace and the `federated_from` label on synthetic capabilities. |
| `naming` | [`NamingConfig`](#namingconfig) | `{}` | Prefixes applied to imported capability names / URIs. |
| `response` | [`ResponseConfig`](#responseconfig) | (see type) | Per-call response limits enforced gateway-side. |
| `retry` | [`RetryConfig`](#retryconfig) (optional) |  | Per-call retry policy for upstream dispatch. |
| `session` | [`SessionConfig`](#sessionconfig) | (see type) | Upstream-session behaviour. |
| `synthesize` | [`SynthesizeConfig`](#synthesizeconfig) | (see type) | Change-notification synthesis for upstreams that cannot push. |
| `upstream` | [`UpstreamConfig`](#upstreamconfig) |  | Upstream connection (url, transport, auth, safety). |

### `FederationEventsConfig`

How imported MCP Events types are read from the upstream.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `delivery` | [`UpstreamEventDelivery`](#upstreameventdelivery) | `"auto"` | The upstream delivery mode each upstream subscription uses. |
| `retention` | [`EventRetentionConfig`](#eventretentionconfig) | (see type) | What the gateway keeps of each imported type's events, as `retention` does for a configured type. Imported types count against the event-log store's byte budget after the configured ones; a type that does not fit is not served. |
| `sharing` | [`UpstreamEventSharing`](#upstreameventsharing) | `"fan_in"` | Whose upstream subscriptions serve the subscribers. |

### `FilterConfig`

Allow/deny filtering of imported tool and event type names (glob `*` suffix).

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `exclude_events` | array&lt;string&gt; | `[]` |  |
| `exclude_tools` | array&lt;string&gt; | `[]` |  |
| `include_events` | array&lt;string&gt; | (see type) |  |
| `include_tools` | array&lt;string&gt; | (see type) |  |

### `GatewayAppConfig`

One gateway-authored templated app. Minted as `ui://mcpg/<id>`.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `allow_credential_values` | boolean | `false` | Gate that must be set for `cred://` to appear in `public_values`. |
| `app_tools` | array&lt;[`AppProvidedTool`](#appprovidedtool)&gt; |  | Read-only App-Provided Tools the app exposes to the agent. |
| `columns` | array&lt;[`AppColumn`](#appcolumn)&gt; (optional) |  | Explicit columns. `None` ⇒ derived from `data_tool.outputSchema`. |
| `csp` | [`AppCspDecl`](#appcspdecl) (optional) |  | Per-app author CSP declaration (still intersected by the egress `csp_policy` — declaring an axis never widens it). |
| `data_args` | map&lt;string, string&gt; (optional) |  | Static argument template passed to `data_tool` on the initial load (named string args; richer typing is a later phase). |
| `data_tool` | string (optional) |  | Data-source tool. Required for `form`; optional for static kinds (e.g. a `signature_pad`). Its `outputSchema`/`inputSchema` seeds the columns/fields when those are omitted. |
| `description` | string (optional) |  |  |
| `fields` | array&lt;[`AppField`](#appfield)&gt; (optional) |  | Explicit detail/form fields. `None` ⇒ derived from the schema. |
| `id` | string |  | Unique id; becomes the `ui://mcpg/<id>` authority path segment. `[a-z0-9]` then `[a-z0-9-]*`. |
| `id_field` | string (optional) |  | JSON-path to a row's stable id. Default `$.id`. |
| `kind` | [`GatewayAppKind`](#gatewayappkind) |  | Which shipped shell renders this app. |
| `map` | [`MapAppConfig`](#mapappconfig) (optional) |  | Map binding; present iff `kind == map`. |
| `page_size` | integer (optional) |  |  |
| `permissions` | array&lt;[`AppsPermission`](#appspermission)&gt; |  | iframe permissions the app requests (clamped by `allowed_permissions`). |
| `prefers_border` | boolean (optional) |  |  |
| `primary_action` | string (optional) |  | `row_actions[].id` fired on a row click / primary interaction. |
| `public_values` | map&lt;string, string&gt; |  | Opt-in non-secret config values injected into the data island. `cred://` here requires `allow_credential_values`. |
| `row_actions` | array&lt;[`AppRowAction`](#approwaction)&gt; |  | Per-row actions, each re-entering the gateway via `tools/call`. |
| `rows_path` | string (optional) |  | JSON-path to the row array inside the tool's structuredContent. Default introspected from the output schema. |
| `theme` | [`AppTheme`](#apptheme) (optional) |  |  |
| `title` | string |  | Human title shown in the resource descriptor. |
| `ui_schema` | [`UiSchema`](#uischema) (optional) |  | Widget/layout overlay (highest precedence over columns/fields). |

### `GatewayAppKind`

The shipped shells a templated app can select.

**Variants:**

- **`table`**

- **`key_value`** — Dense label/value spec sheet (a compact `detail`).

- **`code_viewer`** — Read-only syntax-highlight-free code/text viewer.

- **`chart`** — Numeric series chart (bar/line) over the result columns.

- **`signature_pad`** — Canvas to draw a signature/sketch; submits a PNG data URL.

- **`audio_recorder`** — Record audio (microphone) and submit the clip.

- **`camera_capture`** — Capture a still photo (camera) and submit it.

- **`media_player`** — Play an audio/video asset referenced by the result.

- **`image_gallery`** — Browse a set of images from the result.

- **`file_upload`** — Select/drag files and submit their contents.

### `GatewayConfig`

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `admin` | [`AdminConfig`](#adminconfig) | (see type) | Admin HTTP surface — `/admin/*` routes, mutual-TLS or bearer-token auth, the operator-facing `disclosure_level` gate that controls how much detail diagnostic endpoints expose. Defaults to disabled; production deploys mount it behind an internal-only listener. |
| `config_overlay` | array&lt;string&gt; |  | Ordered list of `config_provider` URIs to snapshot at gateway boot + deep-merge into an overlay value (spec §9.16). Lives here (rather than per-plugin) because it's gateway-process bootstrap config. Each URI must use a scheme bound by a registered config-provider plugin. |
| `config_watch` | [`ConfigWatchConfig`](#configwatchconfig) | (see type) | File-watch config-reload trigger (third trigger, alongside SIGHUP and `POST /admin/v1/config:reload`). Background task polls the `MCPG_CONFIG` source set on disk and triggers a hot-reload when contents change. Default disabled. See [`ConfigWatchConfig`] for tuning. Useful for bare-metal systemd deployments and K8s deployments without the MCPG operator (which already does cluster-level config propagation via `mcpg.dev/config-hash` annotation forcing rolling restart). |
| `control_plane` | [`ControlPlaneAttachConfig`](#controlplaneattachconfig) (optional) |  | Optional Control Plane attachment. When set AND the `cp-attached` Cargo feature is built in, the gateway registers with the CP at boot, opens an agent Channel, and ships per-tool-call samples for centralized observability. When the feature isn't built in, this block is silently ignored. |
| `inspector` | [`InspectorSidecarConfig`](#inspectorsidecarconfig) | (see type) | Supervised inspector sidecar (`mcpg --inspector`, or `enabled: true` here): the gateway spawns a sibling `mcpg-inspector serve` pre-wired against this gateway with a per-boot loopback credential. |
| `plugin_registry` | [`PluginRegistryConfig`](#pluginregistryconfig) | (see type) | OCI plugin-registry configuration. Lives here (rather than per-plugin) because it's gateway-process tuning — where to fetch plugin artifacts from — not per-plugin config. Per-plugin source auth/tls live inline in each plugin entry's `source.{auth,tls}:`. Only consulted when at least one plugin entry uses `source: { oci: ... }`. |
| `secrets` | [`SecretsConfig`](#secretsconfig) | (see type) | Directory-backed `${secret.NAME}` values, hot-reloaded on change. `${secret.NAME}` resolves to the bytes of `<dir>/<NAME>` in the same config-load pass as `${env.X}`; a background poller reloads the gateway when any file in `dir` changes. See [`SecretsConfig`]. Managed gateways get this block from the platform (a mounted Secret volume); self-hosted gateways point it at any directory. |
| `server` | [`ServerConfig`](#serverconfig) | (see type) | Listener configuration — bind address, transport mode (HTTP / stdio), TLS, allowed origins, and per-request timeouts. The block is mandatory in practice (the listener won't bind without `bind_address`) but defaults to a localhost dev-mode shape so out-of-the-box `mcpg` boots without any config. |

### `GovernanceConfig`

Tool-call governance lifecycle: who → allowed? → extra gate → recorded → within limits.

Every child defaults to its own zero-value: an empty `governance:` block is valid YAML and produces a fully-default configuration (anonymous identity, untrusted-by-default policy, no human-gate signing key, audit channel disabled, no quotas declared).

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `access` | [`AccessConfig`](#accessconfig) | (see type) | Inbound identity establishment — JWKS-backed JWT verification or OIDC discovery + introspection. When unset the gateway accepts unauthenticated callers and stamps every request with `identity_kind: anonymous` so the policy gate can deny them. `jwks` and `oidc_oauth` are mutually exclusive. |
| `approvals` | [`ApprovalsConfig`](#approvalsconfig) | (see type) | Tool-gate human approval — signing key + callback base url + grace window. When unset, the runtime defaults to a random per-process signing key + empty callback base url (suitable for tests + dev only — production deploys must supply a stable signing key). |
| `audit` | [`AuditConfig`](#auditconfig) | (see type) | Compliance-grade event sink fan-out (spec §9.12). Lives under `governance:` (rather than `observability:`) so the audit-as-evidence-of-governance story reads alongside access / policy / approvals. |
| `child_invoke` | [`ChildInvokeConfig`](#childinvokeconfig) | (see type) | Authorization for agentic child tool calls — the backend-to-backend `invoke_tool` path an LLM Generator drives when it emits `tool_calls`. Off by default. |
| `policy` | [`PolicyConfig`](#policyconfig) | (see type) | Tool-access policy — default minimum trust level + per-tool override rules. Operators can also point at a Cedar / Casbin / OPA bundle plugin under `plugins[]` to delegate the actual decision; this block stays useful for the gateway-internal default-trust gate every tool flows through before any plugin policy fires. |
| `quotas` | [`QuotasConfig`](#quotasconfig) | (see type) | Registry of named rate-limit / budget / concurrency policies. Bindings opt into specific policies by id via their per-binding `quotas:` block. Storage backend is a `kind:` slot under `governance.quotas.store:`. |

### `HealthCheckConfig`

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `degraded_latency_threshold_ms` | integer | `1000` |  |
| `enabled` | boolean | `true` |  |
| `interval_ms` | integer | `30000` | Milliseconds between probe cycles. Default: 30000 (30 s). |
| `timeout_ms` | integer | `2000` |  |
| `unhealthy_threshold` | integer | `3` |  |

### `HealthProbeConfig`

Periodic health-probe configuration. The probe is the only writer of `PluginState::Degraded`; without it plugins stay perpetually `Active` regardless of whether they're actually responding.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `enabled` | boolean | `true` | Probe plugins periodically. Default: `true`. Set `false` to turn off the prober entirely (the `Degraded` state then never flips — test-only or historical deployments). |
| `failure_threshold` | integer | `3` | Consecutive failures before flipping `Active` → `Degraded`. Default: 3. |
| `interval_ms` | integer | `30000` | Milliseconds between probe cycles. Default: 30000 (30s). |
| `probe_timeout_ms` | integer | `5000` | Per-probe deadline in milliseconds. A plugin whose FFI call exceeds this is counted as a failure. Default: 5000 (5s). |

### `HmacAlgorithm`

The hash of an HMAC signature.

**Variants:**

- **`sha1`** — HMAC-SHA1, 20-byte digests.

- **`sha256`** — HMAC-SHA256, 32-byte digests.

- **`sha512`** — HMAC-SHA512, 64-byte digests.

### `IdempotencyConfig`

`idempotency:` config — opt-in dedupe for `tools/call`, with task-augmented calls in a namespace of their own (`tasks/create`). When `enabled: false` (the default), the gateway omits the `dev.mcpg/idempotency` extension from its `server/discover` capability advertisement and silently ignores any `_meta["dev.mcpg/idempotency-key"]` the caller sets.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `conflict_policy` | [`ConflictPolicy`](#conflictpolicy) | `"reject"` | Conflict policy — only `reject` for v1. |
| `default_ttl_ms` | integer | `86400000` | Default TTL applied to any reservation. Default 86_400_000 (24 hours) — matches Stripe's window. |
| `enabled` | boolean | `false` | Master switch. Default `false` (opt-in, like `governance.quotas` was before it became cargo-feature-gated). |
| `max_ttl_ms` | integer | `604800000` | Hard upper bound on per-record TTL. Default 604_800_000 (7 days). Future per-binding `idempotency.ttl_ms` overrides saturate at this cap. |
| `replay_revalidation` | boolean | `false` | When true, a completed-replay hit re-runs the full pre-dispatch authz stack (external policy chain + tool_gate plugins) before serving the cached envelope, so authorization revoked since the original call is honored within the record TTL. Default false: only the built-in trust-floor + CEL allow_if is re-checked on replay (the cheap, side-effect-free layer). |
| `scope` | [`IdempotencyScopeKind`](#idempotencyscopekind) | `"per_identity"` | Scope strategy — `per_identity` (default) or `per_tenant`. |
| `store` | [`StoreOverrideConfig`](#storeoverrideconfig) (optional) |  | Per-capability `store:` override. Same shape as `tasks.store` / `sessions.store`. When unset, the idempotency KV inherits from the cluster coordinator's `key_value_store()` primitive. |
| `supported_methods` | array&lt;string&gt; | (see type) | JSON-RPC methods this extension applies to. Default `["tools/call", "tasks/create"]`, where `tasks/create` names a task-augmented `tools/call` — read-only methods (`resources/read`, `prompts/get`, `completion/complete`) are intentionally excluded as they're idempotent by nature. |

### `IdempotencyScopeKind`

Default scope strategy for idempotency records. Operator can widen to `per_tenant` (service-account dedupe).

Note: `global` is intentionally NOT a variant — cross-tenant replay is a known anti-pattern, so we don't expose the footgun.

**Variants:**

- **`per_identity`** — All requests sharing one resolved identity (OIDC subject + auth provider) share the namespace. The default — matches Stripe / Square idempotency semantics.

- **`per_tenant`** — All requests sharing one tenant id share the namespace. Useful for service-to-service workloads where multiple service accounts retry the same operation.

### `IdpSessionsConfig`

The stored IdP sign-in (`interactive.idp_sessions`): one per user, shared by every MCP client of that user, used only toward the IdP token endpoint that issued it (to check the sign-in, and as the RFC 8693 subject token of an `idp_refresh_token` or `idp_id_token` federation). It is never given to an MCP client.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `connect_page` | boolean | `true` | Serve `/oauth/connect`, where a user who reaches the gateway with an ID-JAG signs in once so federations can use their IdP sign-in. It also lets a federated tool call of a caller with no stored sign-in answer with a link to it (MCP URL-mode elicitation), when the client declares `elicitation.url`: the link is for that caller only, and a sign-in as anyone else through it stores nothing. |
| `max_age_secs` | integer (optional) |  | Longest a stored sign-in is kept, in seconds (3600–31536000); each successful refresh at the IdP restarts it. Defaults to `refresh_tokens.absolute_ttl_secs`. |
| `revoke_superseded` | boolean | `true` | Revoke at the IdP (RFC 7009) a replaced IdP refresh token of another IdP subject the claim mappings name the same user, when the IdP has a revocation endpoint. A replaced token of the same subject is never revoked: some IdPs (Keycloak, PingFederate) revoke per user and client, which would end the new sign-in too. |

### `ImportConfig`

Which capability surfaces to import.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `events` | boolean | `false` | Import the upstream's MCP Events types. Each serves downstream from the gateway's own log, in every delivery mode the gateway enables, and is fed by one upstream subscription per distinct set of arguments in demand, held with this federation's catalogue credential. Needs a `streamable_http` upstream that advertises events; any other imports none. |
| `prompts` | boolean | `false` |  |
| `resource_templates` | boolean | `false` |  |
| `resources` | boolean | `false` |  |
| `tools` | boolean | `true` |  |

### `InboundHandshakeConfig`

An entry of `handshakes:` — a request the route answers itself.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `reply` | map&lt;string, string&gt; |  | The JSON object of a `200` reply: each key takes the string at a JSON pointer into the body, as a URL challenge is echoed. Omitted, the route acknowledges with `202`. |
| `when` | [`InboundWhenConfig`](#inboundwhenconfig) |  | The requests it answers. Every listed header and body field must match. |

### `InboundProfileConfig`

An entry of `inbound_profiles:` — how one kind of sender signs its webhooks: an HMAC of a message built from the raw body, a signed timestamp and headers. Routes name it in `verify.profile`.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `algorithm` | [`HmacAlgorithm`](#hmacalgorithm) | `"sha256"` | The HMAC hash. Default `sha256`. |
| `event_id` | [`InboundValueConfig`](#inboundvalueconfig) (optional) |  | Where the sender puts its event id. A route's own `event_id` takes its place. |
| `event_time` | string (optional) |  | JSON pointer to the event time in the body, RFC 3339 or Unix seconds. A route's own `timestamp` takes its place. |
| `handshakes` | array&lt;[`InboundHandshakeConfig`](#inboundhandshakeconfig)&gt; |  | Requests the route answers itself, never as events: a sender's ping or URL challenge. The first match applies. |
| `name` | string |  | The name routes give in `verify.profile`. At most 64 characters of `[a-z0-9_-]`; a built-in name cannot be declared again. |
| `secret` | [`SecretFormatConfig`](#secretformatconfig) | (see type) | How a configured secret becomes the HMAC key. |
| `signature` | [`SignatureFormatConfig`](#signatureformatconfig) |  | Where the request carries its signatures. |
| `signed_payload` | string | `"{body}"` | The signed message. `{body}` is the raw body and must appear once; `{timestamp}` is the signed timestamp; `{header:NAME}` is the value of request header `NAME`. Default `{body}`. |
| `signed_timestamp` | [`SignedTimestampConfig`](#signedtimestampconfig) (optional) |  | The signed Unix-seconds timestamp, for a sender that signs one. A request outside the tolerance is refused as stale. |

### `InboundRateLimitConfig`

Request rate of one inbound source on each replica.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `burst` | integer | `100` | Requests accepted in a burst. Default 100. |
| `per_sec` | integer | `50` | Sustained requests per second. Default 50. |

### `InboundSourceConfig`

`source.inbound:` — a signed inbound webhook route.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `allow_unsigned` | boolean | `false` | Accept requests nobody signed. Anyone who can reach the route can then inject events. Default `false`. |
| `event_id` | string (optional) |  | JSON pointer to the sender's event id in the body (for example `/id`). Omitted, the scheme's id is used: the `webhook-id` header of Standard Webhooks, `X-GitHub-Delivery` of GitHub, `/id` of Stripe, `/event_id` of Slack; with none, the gateway mints an id. A repeated id is accepted once. |
| `rate_limit` | [`InboundRateLimitConfig`](#inboundratelimitconfig) | (see type) | Requests accepted per second on each replica; past it the route answers `429` with `Retry-After`. |
| `source_id` | string |  | The route segment: senders POST to `/webhooks/events/{source_id}`. At most 64 characters of `[A-Za-z0-9_-]`. Types that share a route each take the requests their `when` keeps, and declare the same `verify`, `allow_unsigned` and `rate_limit`. |
| `timestamp` | string (optional) |  | JSON pointer to the event time in the body, RFC 3339 or Unix seconds. Omitted, the scheme's time (`/created` of Stripe, `/event_time` of Slack), else the time the request arrived. |
| `verify` | [`InboundVerifyConfig`](#inboundverifyconfig) (optional) |  | How a request proves its sender. Required unless `allow_unsigned` is set. |
| `when` | [`InboundWhenConfig`](#inboundwhenconfig) (optional) |  | Requests to keep; any other request is acknowledged and dropped. |

### `InboundValueConfig`

A value of the request. Name exactly one of `header` and `pointer`.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `header` | string (optional) |  | A request header. |
| `pointer` | string (optional) |  | A JSON pointer into the body. |

### `InboundVerifyConfig`

`verify:` — how an inbound request proves its sender: a signing profile and this route's secrets.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `profile` | string |  | The signing profile: a built-in one (`standard_webhooks`, `github`, `stripe`, `slack`) or the `name` of an entry of `mcp.configurations.events.inbound_profiles`. |
| `secrets` | array&lt;string&gt; |  | Shared secrets, usually `${secret.NAME}`. Several are accepted at once during a rotation. |
| `tolerance_secs` | integer (optional) |  | Largest age or skew of the signed timestamp, in seconds, in place of the profile's. Only for a profile that signs a timestamp. |

### `InboundWhenConfig`

`when:` — the requests an inbound source keeps. Every listed header and every listed body field must match.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `body` | map&lt;string, any&gt; | `{}` | JSON pointer into the body to the exact JSON value it must hold. |
| `header` | map&lt;string, string&gt; | `{}` | Header name to the exact value it must carry. |

### `InspectorSidecarConfig`

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `bind` | string (optional) |  | host:port of the inspector's web UI + API (single origin). Defaults to the inspector's own `127.0.0.1:7846`. |
| `enabled` | boolean | `false` | Supervise an `mcpg-inspector` sidecar. `--inspector` flips this on for a single run. |

### `InstanceId`

Server-assigned stable instance id. Carried as an opaque string so the gateway never needs to parse it; the CP mints it (UUIDv7 today).

Type: string

### `InteractiveLoginConfig`

Settings of interactive sign-in (`governance.access.authorization_server.interactive`). Every key has a default, so the block is needed only to change one; it is refused without a `trusted_idps[].login` entry. Requires a license with the `sso.interactive_login` feature.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `access_token_ttl_secs` | integer | `900` | Lifetime of the access tokens issued through sign-in, in seconds (60–3600, and at most `refresh_tokens.idle_ttl_secs`). ID-JAG redemptions keep `authorization_server.access_token_ttl_secs`. A revoked grant's access tokens are refused within `revocation_check_interval_secs`; a short lifetime also bounds how long a stolen one works. |
| `authorization_code_ttl_secs` | integer | `60` | Lifetime of an authorization code, in seconds (10–600). A code is redeemed once; a second redemption revokes the grant it issued. |
| `client_metadata_document` | [`ClientMetadataDocumentConfig`](#clientmetadatadocumentconfig) | (see type) | The gateway's own Client ID Metadata Document, which identifies it as an OAuth client at a login IdP that has no pre-registered `trusted_idps[].login.client_id`. |
| `consent` | [`ConsentConfig`](#consentconfig) | (see type) | The consent page shown before the user is sent to the IdP. |
| `dynamic_client_registration` | [`DynamicClientRegistrationConfig`](#dynamicclientregistrationconfig) | (see type) | RFC 7591 dynamic client registration at `POST /oauth/register`. |
| `idp_sessions` | [`IdpSessionsConfig`](#idpsessionsconfig) | (see type) | The stored IdP sign-in of each user. |
| `rate_limit_per_min` | integer | `120` | Requests allowed per minute from one client IP address across the browser endpoints (`/oauth/authorize`, `/oauth/consent`, `/oauth/callback`, `/oauth/connect`); the IP is found as for `authorization_server.rate_limit_per_min`, and each replica counts its own requests. `0` disables the limit. |
| `refresh_tokens` | [`RefreshTokensConfig`](#refreshtokensconfig) | (see type) | Refresh tokens issued to MCP clients that signed in. |
| `revocation_check_interval_secs` | integer | `10` | How often each replica reads the revoked grants other replicas wrote, in seconds (2–60): a revoked grant's access tokens are refused everywhere within this long. |
| `state_keys` | array&lt;[`StateKeyConfig`](#statekeyconfig)&gt; | `[]` | Keys that seal every stored record (XChaCha20-Poly1305), newest first: the first seals, every entry opens, so a rotation prepends the new key and keeps the old one for `refresh_tokens.absolute_ttl_secs`. Unset, the key derives from `cluster.state_encryption_key_env` when that is set. Otherwise a file store generates a key on first start and keeps it at `state.key` inside the store directory, readable by the gateway's user only (mode 0600) and never logged: back it up with the store, since the stored sign-ins cannot be opened without it. To move that key here, list it with kid `generated` and the file's contents as its `secret`. A memory store uses a key that lives as long as the process. The cluster store refuses to start without a key from here or the cluster. |
| `store` | [`InteractiveStoreConfig`](#interactivestoreconfig) (optional) |  | Where grants, refresh tokens and stored IdP sign-ins live. Unset: the cluster coordinator's key-value store when `cluster.kind` is not `single_node`; on a single node, a file store in the default `store.dir`, so users stay signed in across restarts. Every record is sealed with the state key (`state_keys`). |
| `transaction_ttl_secs` | integer | `600` | Time a user has to approve consent and sign in at the IdP, in seconds (60–1800). Also the lifetime of the sign-in `state`. |

### `InteractiveStoreConfig`

Where interactive sign-in state lives (`interactive.store`).

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `dir` | string (optional) |  | `file` only: the directory. Defaults to `$MCPG_STATE_DIR/oauth`; else `/var/lib/mcpg/oauth` where `/var/lib/mcpg` exists (the container image; the operator's runtime volume, which lasts as long as the pod; the Helm chart's volume with `persistence.enabled`); else `~/.mcpg/oauth`. A gateway that cannot open it refuses to start. It is created readable by the gateway's user only, and one gateway process at a time opens it (a second one refuses to start). Every write is flushed to disk before it counts, expired records are removed every minute, and at most 200000 records (256 MiB) are kept: sign-ins beyond that answer 503. |
| `kind` | [`InteractiveStoreKind`](#interactivestorekind) |  | `cluster` (the cluster coordinator's key-value store; on `single_node` that is process memory), `memory` (process memory: every restart signs every user out) or `file` (a directory on local disk). A `memory` or `file` store holds one replica's state only, so it is refused when `cluster.kind` is not `single_node`. |

### `InteractiveStoreKind`

Kind of `interactive.store`.

**Allowed values:**

- `cluster`
- `memory`
- `file`

### `JwksConfig`

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `allow_missing_audience` | boolean | `false` | Dev escape-hatch: allow tokens without audience binding. Production MUST set an audience. |
| `audience` | string (optional) |  |  |
| `audiences` | array&lt;string&gt; | `[]` | Further accepted audiences, alongside `audience` — one per extra resource identifier the gateway is reached at, so a token bound to any bound hostname verifies. A token passes when its `aud` names at least one accepted audience. |
| `header_name` | string | `"authorization"` |  |
| `header_prefix` | string | `"Bearer "` |  |
| `issuer` | string (optional) |  |  |
| `keys_json` | string (optional) |  |  |
| `url` | string | `""` |  |

### `KindRef`

Discriminator + config payload at every consumer slot. Operators write `{ kind: <value>, ...config }` in YAML; the gateway parses it as this type and resolves via [`resolve_kind`].

The `config:` field is a free-form JSON object passed to the resolved handle (built-in or plugin). The slot's resolver validates `kind`; the implementation validates `config`.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `config` | any |  | Inline config forwarded to the resolved handle. Empty by default. |
| `kind` | string |  | Discriminator. One of: built-in keyword, full plugin id, short alias, or `cluster`. |

### `LicenseConfig`

The licence of a gateway that mcpg.cloud does not license. A gateway mcpg.cloud delivers a licence to — the delivery carries a proof, signed with an MCPG key, that mcpg.cloud made it on that very connection — ignores the whole block (token, `token_file` and `non_production_use`) and runs on that licence, so a config never chooses its own licence there. Under a customer's own control plane, and until a delivery arrives, the block counts, and takes precedence over a self-host licence that control plane relays.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `non_production_use` | boolean | `false` | Declares this deployment non-production. Entitlement-gated plugins and feature-gated config blocks (interactive sign-in, DPoP and rich authorization requests at the embedded authorization server) then load without a token under their license's free non-production grant (development, testing, evaluation, staging). The declaration is visible: a boot warning repeated daily, the admin health endpoint's `license.non_production`, and the `non_production` label of the `mcpg_license_info` metric. Production use still requires an entitling token. A gateway mcpg.cloud delivers a licence to ignores it. |
| `pubkey_pem` | string (optional) |  | Deprecated and ignored. A license verifies only against the MCPG issuer keys compiled into the binary, never a key from configuration; setting this logs a warning. |
| `token` | string (optional) |  | The MCPG-issued self-host license JWT, inline. Supply via `${env.X}` (commonly `${env.MCPG_LICENSE}`) or `${secret.NAME}`. A secret-provider reference (`cred://`, or a `vault://` path) is not resolved here: the licence is read before any plugin loads, because it decides which plugins may load, and the Vault provider is itself a licensed plugin. Exactly one of `token` / `token_file` may be set. It verifies against the MCPG issuer keys compiled into the binary. A token that does not verify refuses boot when the config has an entitlement-gated plugin or a licensed authorization-server block, rather than silently degrading them to community; with neither, the gateway logs a warning and runs the community tier. An expired token keeps its plan for a 14-day grace period, with warnings from 30 days before expiry. |
| `token_file` | string (optional) |  | Path to a file holding the MCPG-issued self-host license JWT (e.g. a mounted secret), read verbatim. Exactly one of `token` / `token_file` may be set. |

### `LoginAssertionAudience`

The `aud` of the client assertion.

**Variants:**

- **`token_endpoint`** — The URL of the IdP endpoint the assertion is posted to: the token endpoint, or the revocation endpoint when revoking.

- **`issuer`** — The IdP's issuer identifier.

### `LoginClientAuth`

How the gateway authenticates at the IdP token endpoint.

**Allowed values:**

- `client_secret_basic`
- `client_secret_post`
- `private_key_jwt`

### `LoginSigningAlg`

JWS algorithm of the client assertion the gateway signs.

**Allowed values:**

- `RS256`
- `PS256`
- `ES256`
- `EdDSA`

### `LogsConfig`

`observability.logs:` — the logs signal.

Gateway internals (every `tracing::info!()` / `warn!()` / `error!()` call) AND plugin-emitted log events both flow through the configured sink list. Default sinks ship one `stderr` JSON emitter — production deployments add `file`, `otlp`, or plugin sinks (Loki, Splunk, …) by appending entries to `sinks:`.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `enabled` | boolean | `true` | Master enable for the logs signal. When `false`, no log events are emitted regardless of `sinks:` content. |
| `level` | string | `"info"` | Signal-level severity floor (`trace` / `debug` / `info` / `warn` / `error`). Per-sink `level:` can raise it further but can't lower it below this floor. Default: `info`. |
| `sinks` | array&lt;[`SinkConfig`](#sinkconfig)&gt; | (see type) | Sink fan-out. Each entry's `kind:` resolves to a built-in factory (`stderr` / `stdout` / `file` / `otlp`) or plugin id. Default: one `stderr` sink with JSON format. |

### `MapAppConfig`

Map binding for `kind == map`.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `geojson_path` | string (optional) |  | JSON-path to a GeoJSON FeatureCollection (alternative to lat/lng). |
| `label_field` | string (optional) |  |  |
| `lat_field` | string (optional) |  |  |
| `lng_field` | string (optional) |  |  |
| `mode` | [`MapRenderMode`](#maprendermode) | `"plot"` | Render mode. `plot` (default) needs no network; `raster_tiles` fetches from `tile_url` and requires a CSP allowance. |
| `popup_field` | string (optional) |  |  |
| `select_action` | string (optional) |  | Tool a region-draw selection invokes (geometry passed as args). |
| `tile_url` | string (optional) |  | Raster tile template URL (raster mode only). |

### `MapRenderMode`

Map rendering mode.

**Variants:**

- **`plot`** — Coordinate plot on a canvas — zero network, no CSP delta.

- **`raster_tiles`** — Raster basemap tiles — needs `tile_url` + a CSP allowance.

### `McpCapabilitiesConfig`

`mcp.capabilities:` — the MCP protocol-advertised surface.

Matches the `capabilities` vocabulary of `server/discover`: tools / prompts / resources / resource_templates / events, plus the task configuration that governs task-augmented tool calls.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `events` | array&lt;[`EventTypeConfig`](#eventtypeconfig)&gt; |  | MCP Events (experimental) event types — what `events/list` offers and the delivery modes deliver. Each type binds one source: a plugin watch strategy, a signed inbound webhook route, a resource binding's watch, or an event the gateway raises itself. Served only while `mcp.configurations.events.enabled` is `true`. |
| `prompts` | array&lt;[`BackendConfig`](#backendconfig)&gt; | `[]` | Operator-declared prompts — the bindings that surface via `prompts/list` and `prompts/get`. Carry `prompt_arguments`. |
| `resource_templates` | array&lt;[`BackendConfig`](#backendconfig)&gt; | `[]` | Operator-declared resource templates — the bindings that surface via `resources/templates/list` and match `resources/read` URIs by template. Carry `uri_template` instead of `uri`. |
| `resources` | array&lt;[`BackendConfig`](#backendconfig)&gt; | `[]` | Operator-declared resources — the bindings that surface via `resources/list` and `resources/read`. Carry `uri`, `mime_type`, `mcp_app_url`, watch config. |
| `tasks` | [`TasksConfig`](#tasksconfig) | (see type) | MCP Tasks — task-augmented tool-call semantics. Carries the task store override, TTL/reaper tuning, and the task-supported tools list. |
| `tools` | array&lt;[`BackendConfig`](#backendconfig)&gt; | `[]` | Operator-declared tools — the bindings that surface via `tools/list` and `tools/call`. Each entry has its own implementation `backend:` (HTTP / SQL / NATS / LLM / pipeline / …) plus tool-specific MCP fields (`annotations`, `task_support`). |

### `McpConfig`

Top-level `mcp:` block — the MCP protocol surface.

Two children that mirror MCP's own vocabulary: - `capabilities:` — what the server advertises in `server/discover` (tools, prompts, resources, resource_templates, events, tasks). - `configurations:` — runtime-emergent state handling (sessions, pipelines, subscriptions, delivery, cancellation). Operator only tunes persistence + constraints; the items themselves are created by clients at runtime.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `capabilities` | [`McpCapabilitiesConfig`](#mcpcapabilitiesconfig) | (see type) | What this MCP server advertises in `server/discover`. Mirrors the protocol spec's `capabilities` vocabulary one-to-one. |
| `configurations` | [`McpConfigurationsConfig`](#mcpconfigurationsconfig) | (see type) | Runtime-emergent state handling. Operator only tunes persistence + constraints; the items themselves are created by clients at runtime. |
| `federations` | array&lt;[`FederationConfig`](#federationconfig)&gt; | `[]` | Upstream MCP servers federated through this gateway. Each entry is a *capability source* (1:N): MCPG connects to the upstream, imports its capabilities, and re-serves them under a prefix. Default empty — existing configs are unaffected. |
| `instructions` | string (optional) |  | The `instructions` a client receives in `server/discover`, typically shown to the model: what this server is for and how to use its tools. At most 64 KiB. Unset keeps MCPG's own text. |
| `list_page_size` | integer (optional) |  | How many entries one page of `tools/list`, `prompts/list`, `resources/list` and `resources/templates/list` holds; a client follows `nextCursor` for the rest. 1 to 1 000; unset is 100. A client that reads only the first page sees only this many. |
| `realtime` | [`RealtimeConfig`](#realtimeconfig) |  | Realtime delivery (MCP Events streams, polls and webhook subscriptions; resource subscriptions): an admission tool the gateway asks before, during and after a caller holds it. Unset admits every caller the policy allows. |
| `registries` | array&lt;[`McpRegistryConfig`](#mcpregistryconfig)&gt; | `[]` | MCP registries whose listed servers MCPG auto-federates: a background syncer crawls each registry's `/v0.1` API and materializes one federation per usable server, kept in sync as the registry changes. Default empty. |
| `registry` | [`ServedRegistryConfig`](#servedregistryconfig) | (see type) | The registry MCPG *serves* (contrast `registries`, the registries MCPG *consumes*): a v0.1 MCP-Registry view of this gateway — one entry describing the governed catalog — so registry-driven clients (e.g. Copilot's allowed-registry policy) can discover MCPG as their approved server. Off by default. |
| `server_info` | [`McpServerInfoConfig`](#mcpserverinfoconfig) | `{}` | How the server presents itself to clients: `serverInfo` in `server/discover`. Every field is optional; an unset field keeps MCPG's own value. `version` is always the gateway's. The Server Card takes `title`, and `description` when `mcp.registry.description` is unset, if they are 1 to 100 characters. |
| `skills` | [`SkillsConfig`](#skillsconfig) |  | Agent Skills served over the MCP Skills extension (`io.modelcontextprotocol/skills`): folders with a `SKILL.md`, listed with `skills/list` and read with `resources/read`. Unset serves none. |

### `McpConfigurationsConfig`

`mcp.configurations:` — runtime-emergent state handling.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `apps` | [`AppsConfig`](#appsconfig) | (see type) | `io.modelcontextprotocol/ui` (SEP-1865 MCP Apps) extension config. Off by default; `enabled: true` lights up the capability advertisement (downstream + upstream) and the tighten-only CSP/permission egress policy. |
| `cancellation` | [`CancellationConfig`](#cancellationconfig) | (see type) |  |
| `delivery` | [`DeliveryConfig`](#deliveryconfig) | `{}` |  |
| `events` | [`EventsConfig`](#eventsconfig) | (see type) | `io.modelcontextprotocol/events` (MCP Events, experimental) extension config. Off by default; `enabled: true` serves the `events/*` methods and advertises them in `server/discover`. |
| `idempotency` | [`IdempotencyConfig`](#idempotencyconfig) | (see type) | `dev.mcpg/idempotency` extension config. Off by default; flipping `enabled: true` lights up the SEP-2133 capability advertisement and the dispatcher dedupe path. |
| `pipelines` | [`PipelinesConfig`](#pipelinesconfig) | `{}` |  |
| `request_state` | [`RequestStateConfig`](#requeststateconfig) | (see type) | MRTR `requestState` codec configuration: how the gateway seals the state of a request that waits for input. Absent `encryption_key`, the codec uses an ephemeral key at boot. |
| `sessions` | [`SessionsConfig`](#sessionsconfig) | (see type) |  |
| `subscriptions` | [`SubscriptionsConfig`](#subscriptionsconfig) | (see type) |  |

### `McpRegistryConfig`

One MCP registry to auto-federate.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `auth` | [`RegistryAuthConfig`](#registryauthconfig) | (see type) | How MCPG authenticates to the registry (consumer side). |
| `defaults` | [`RegistryDefaultsConfig`](#registrydefaultsconfig) | (see type) | Applied to every synthesized federation. |
| `filter` | [`RegistryFilterConfig`](#registryfilterconfig) | (see type) | Which registry servers are eligible for federation. |
| `name` | string |  | Registry id. Prefixes every synthesized federation name (`<registry>--<server>`), so it must be stable and unique. Lowercase alphanumeric + `-`. |
| `on_deprecated` | [`OnDeprecated`](#ondeprecated) | `"serve_and_warn"` | What happens to servers the registry marks `deprecated`. (`deleted` servers are always removed.) |
| `registry_safety` | [`RegistrySafetyConfig`](#registrysafetyconfig) | (see type) | Network posture for the REGISTRY endpoint itself. Distinct from the per-server `defaults.upstream_safety`: a private registry URL is normal for enterprises, but stays an explicit opt-in. |
| `servers` | map&lt;string, [`RegistryServerOverride`](#registryserveroverride)&gt; | `{}` | Per-server overrides, keyed by the server's registry name (e.g. `com.acme/crm`). |
| `sync` | [`RegistrySyncConfig`](#registrysyncconfig) | (see type) | Sync cadence + size bounds. |
| `url` | string |  | Registry base URL; the syncer appends the standard API paths (`/v0.1/servers`, …). |

### `McpServerInfoConfig`

`mcp.server_info:` — the operator's `serverInfo` fields.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `description` | string (optional) |  | One-paragraph description shown next to the title. |
| `icons` | array&lt;[`BackendIconConfig`](#backendiconconfig)&gt; (optional) |  | Branding icons (`src`, `mime_type`, `sizes`, `theme`). |
| `name` | string (optional) |  | Machine-readable server name, e.g. `com.example.docs`. Default `mcpg`. |
| `title` | string (optional) |  | Human-readable display name. |
| `website_url` | string (optional) |  | The server's website. |

### `MetricsConfig`

`observability.metrics:` — the metrics signal.

Gateway internals (every `metrics::counter!()` / `gauge!()` / `histogram!()`) flow through the configured sink list. The canonical Prometheus exporter is a plugin: operators wire `kind: dev.mcpg.observability.prometheus`. The `sinks: []` list otherwise carries plugin ids (`dev.acme.observability.datadog`, etc.) — there are no built-in factory kinds for metrics.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `enabled` | boolean | `true` | Master enable for the metrics signal. When `false`, no metric recorders are installed. |
| `sinks` | array&lt;[`SinkConfig`](#sinkconfig)&gt; | `[]` | Sink fan-out. Every entry's `kind:` is a plugin id (there is no `kind: prometheus` / `kind: otlp` shorthand), loaded from a `plugins[]` row. Default: none, so `/metrics` is not served until a `dev.mcpg.observability.prometheus` sink is listed. |

### `NamingConfig`

Prefixes applied to imported capability names / URIs.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `event_prefix` | string (optional) |  | Prepended to every imported event type name (e.g. `"github."`). The result must still be a valid event name. |
| `prompt_prefix` | string (optional) |  | Prepended to every imported prompt name. |
| `resource_uri_prefix` | string (optional) |  | Prepended to every imported resource URI (e.g. `"mcp://notion/"`). |
| `tool_prefix` | string (optional) |  | Prepended to every imported tool name (e.g. `"notion."`). |

### `NotificationFilterConfig`

Scoping filter for resource change notifications. Determines which subscribers receive `notifications/resources/updated` when the watch engine detects a change.

**Variants:**

- **`(unnamed variant)`** — Fan-out to all subscribers (default, no filter).

- **`(unnamed variant)`** — Only notify subscribers whose `principal_id` matches the event's user context.

- **`(unnamed variant)`** — Only notify the originating session.

- **`(unnamed variant)`** — CEL expression evaluated per subscriber. Variables: `subscriber.principal_id`, `subscriber.trust_level`, `subscriber.roles`, `subscriber.groups`, `subscriber.scopes`, `subscriber.attributes`, `event.uri`.
  - `expression`: string
  - `scope`: string

### `OAuthResourceMetadataConfig`

Configuration for the OAuth Protected Resource Metadata endpoint (RFC 9728).

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `additional_resources` | array&lt;string&gt; | `[]` | Further resource identifiers this gateway is reached at — one per extra hostname (a custom domain in front of the same instance). A client compares the published `resource` with the URL it connected to (RFC 9728 §3.3), so the metadata document and the `WWW-Authenticate` challenge name whichever of `resource` and these matches the request's `Host`; a request for an unlisted host gets the canonical `resource`. Each entry is validated like `resource`. |
| `allow_loopback_resource` | boolean | `false` | Local-development escape hatch: permit a loopback `resource` (`localhost` / `127.0.0.1` / `[::1]`). A wildcard host (`0.0.0.0` / `[::]`) is NEVER a valid resource identifier and is refused even with this set. Production deployments leave this `false` and configure the canonical public URL. |
| `authorization_servers` | array&lt;string&gt; | `[]` | Authorization server issuer URLs published in the metadata. When empty, derived from the configured verifiers: the `authorization_server` issuer first, then the `oidc_oauth` provider issuers, then `jwks.issuer`; with interactive sign-in (a `trusted_idps[].login` entry) the `authorization_server` issuer alone, since a client signs in at the first one listed. An explicit list is published as written, so with `authorization_server` it must name that issuer exactly as configured there, a trailing `/` included, or EMA clients cannot discover it. A list that is empty and derives nothing warns at config load: an MCP client needs at least one entry. |
| `bearer_methods_supported` | array&lt;string&gt; | (see type) | Bearer token presentation methods. Defaults to `["header"]`. |
| `resource` | string |  | The protected resource's canonical resource identifier (RFC 8707 `resource` / RFC 9728 `resource`). MUST be the real external, absolute URL clients reach the gateway at — the same value the authorization server binds tokens to as `aud`. A wildcard (`0.0.0.0`), bare loopback (`localhost`/`127.0.0.1`/`[::1]`), or derived `bind_address` value is refused at boot: it would publish a `resource` that does not match the audience the tokens carry, so audience-bound validation silently fails. Set the canonical public URL explicitly, or opt into the loopback form for local development with `allow_loopback_resource: true`. |
| `scopes_supported` | array&lt;string&gt; | `[]` | Scopes supported by this resource. Also sent as the `scope` parameter of the `WWW-Authenticate` challenge on an unauthenticated 401, as the scopes a client requests first; one that is not an RFC 6749 scope token (a space, `"`, `\`, a control or non-ASCII character) is left out of the challenge. `offline_access` is left out of both the metadata and the challenge, with a warning at config load: a refresh token is no requirement of the resource. |

### `ObservabilityConfig`

Top-level `observability:` block — the OpenTelemetry signal triad (logs / metrics / traces) plus audit fan-out.

Each signal carries a `sinks: [...]` list of [`SinkConfig`] entries. Each entry's `kind:` field dispatches to either a built-in sink factory (`stderr` / `stdout` / `file` / `otlp` / `prometheus`) or a plugin id resolved against the gateway's plugin registry at boot.

**Master switch.** `enabled: false` (default `true`) silences every child regardless of their own `enabled:` flags — useful for embedded use cases where the host process owns observability or for minimal-footprint test runs. Each child also has its own `enabled:` for finer-grained control. The accessor helpers below (`is_logs_on()`, `is_metrics_on()`, `is_traces_on()`, `is_audit_on()`) implement the AND-fold so call sites can't forget either flag.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `enabled` | boolean | `true` | Master kill switch. When `false`, every child is treated as disabled regardless of its own `enabled:` field — no logs emitted, no metrics endpoint registered, no traces pipeline started, no audit fan-out wired. Default `true`. |
| `logs` | [`LogsConfig`](#logsconfig) | (see type) | Logs signal — gateway internals + plugin-emitted log events fanned to the configured sink list. |
| `metrics` | [`MetricsConfig`](#metricsconfig) | (see type) | Metrics signal — gateway internals + plugin-emitted metric events fanned to the configured sink list. |
| `plugin_call_sampling_rate` | number (optional) |  | Per-call span sampling rate for native-plugin host-side spans. Range `[0.0, 1.0]`; `None` inherits the global subscriber sampler (no extra dampening). |
| `plugin_health_probe` | [`HealthProbeConfig`](#healthprobeconfig) | (see type) | Plugin health probe. Lives under `observability:` because the probe is observability-shaped (it watches plugin liveness and writes `PluginState::Degraded` for monitoring consumers). |
| `traces` | [`TracesConfig`](#tracesconfig) | (see type) | Traces signal — span lifecycle events fanned to the configured sink list. |

### `OidcOAuthConfig`

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `providers` | array&lt;[`OidcProviderConfig`](#oidcproviderconfig)&gt; |  | One or more identity providers. At least one is required. |
| `token_source` | [`TokenSourceConfig`](#tokensourceconfig) | (see type) | How to extract the bearer token from the request. |

### `OidcProviderConfig`

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `allow_any_audience` | boolean | `false` | Explicit opt-in to SKIP audience (`aud`) validation. When false (the default) an empty `audiences` is a hard config error at boot — otherwise a mistyped `audiences` key would silently disable audience binding and accept tokens minted for any gateway. Production MUST leave this false and set `audiences`; only the rare provider that genuinely issues no `aud` claim should opt in. |
| `allow_private_issuer` | boolean | `false` | Dev escape hatch: permit private/loopback ranges in OIDC URLs. Production MUST leave this false. |
| `allowed_issuer_hosts` | array&lt;string&gt; | `[]` | Optional hostname allowlist for OIDC discovery and JWKS fetches. Empty means only the private-range blocklist applies. |
| `audiences` | array&lt;string&gt; | `[]` |  |
| `claim_mappings` | [`ClaimMappingConfig`](#claimmappingconfig) | (see type) |  |
| `clock_skew_secs` | integer | `60` |  |
| `discovery_uri` | string (optional) |  |  |
| `issuer` | string |  |  |
| `verification` | [`VerificationConfig`](#verificationconfig) |  |  |

### `OnDeprecated`

Policy for `deprecated` servers.

**Variants:**

- **`serve_and_warn`** — Keep federating; log + count the deprecation.

- **`exclude`** — Drop the federation (clients see `list_changed`).

### `OperationToolConfig`

One tool that proposes an operation.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `action_key` | string (optional) |  | The same action proposed again with this key, while its operation is still `proposed`, revises that operation instead of proposing a new one: equal terms return it as it is, other terms make the next revision. A template over the arguments; unset, every call proposes a new operation. |
| `expires_after_secs` | integer | `900` | How long a revision can be confirmed, in seconds (60–86400). |
| `summary` | string |  | The terms in plain language, so the User can decide from them alone: what will happen, to what, and any cost, date or condition. A template over the call's arguments (`${arguments.order_id}`). The operation's `terms` are the validated arguments. |
| `tool` | string |  | The MCP tool name. |
| `url` | string (optional) |  | A page of the Company's website that shows the operation, a template over the arguments. |
| `user_approval_required` | boolean | `false` | Accept only the User's approval of each revision, not a standing permission. |

### `OperationsConfig`

`governance.access.personal_agent.operations`.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `confirm_wait_secs` | integer | `5` | How long a confirm waits for the action to finish before it answers `in_progress` with `Retry-After`, in seconds (1–30). |
| `endpoint` | string |  | The operations endpoint's public URL, published in `poppy.json` as `extensions.operations.endpoint`: an https URL on the origin of a `resource_metadata` resource, with the path `/poppy/operations`, where the gateway serves it. It takes DPoP Session Tokens only, so `governance.access.dpop` (or the embedded server's `dpop`) must be on. |
| `retain_final_secs` | integer | `604800` | How long a final operation stays readable, in seconds (3600–2592000). |
| `tools` | array&lt;[`OperationToolConfig`](#operationtoolconfig)&gt; |  | The tools that propose an operation. |
| `without_extension` | [`OperationsWithoutExtension`](#operationswithoutextension) | `"perform"` | What a tool call by a Personal Agent that does not list the extension does: `perform` runs the tool as without the extension; `refuse_agent` refuses such a Personal Agent on every request with `extension_required`, as `require_extensions` does. Plain MCP clients always run the tool. |

### `OperationsWithoutExtension`

See [`OperationsConfig::without_extension`].

**Allowed values:**

- `perform`
- `refuse_agent`

### `PersonalAgentAttributes`

Identity attribute names of the PAP values of a Session Token.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `account` | string | `"account"` | The account the Session is signed in to, set only while it is. |
| `client_id` | string | `"client_id"` | The Personal Agent's `client_id`: the URL of its client metadata document. |
| `session_id` | string | `"session_id"` | The Session the token was issued for. |
| `signed_in` | string | `"signed_in"` | `true` while the Session is signed in. Without this attribute, a caller is signed in when it has the `account` attribute. |
| `user_id` | string | `"user_id"` | The User ID the Personal Agent gave the User at this Company. A plain MCP client's Session has none. |

### `PersonalAgentConfig`

The Personal Agent Protocol profile of the resource.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `agent_extensions` | [`AgentExtensionsConfig`](#agentextensionsconfig) | (see type) | Where the gateway reads the extensions a Personal Agent supports. |
| `attributes` | [`PersonalAgentAttributes`](#personalagentattributes) | (see type) | The identity attributes that carry the Session Token's PAP values, filled by the verifier's claim mappings (for `oidc_oauth`, `claim_mappings.attribute_claim_mappings`). A caller with a `client_id` attribute is a Personal Agent; one without is a plain MCP client, which signed in with MCP's own flow. |
| `discovery` | [`PoppyDiscoveryConfig`](#poppydiscoveryconfig) (optional) |  | The Company's `poppy.json`, served at `GET /.well-known/poppy.json`. |
| `operations` | [`OperationsConfig`](#operationsconfig) (optional) |  | The operations extension, version 1: the listed tools propose an operation instead of acting, and the Personal Agent confirms it once at the operations endpoint. |
| `require_extensions` | array&lt;string&gt; | `[]` | Extensions a Personal Agent must list to use this server at all: one that does not is refused on every request with 403 and `WWW-Authenticate: <scheme> error="extension_required", extension="<name>"`. Plain MCP clients are not refused. A plain name (`operations`) is one the protocol defines; any other starts with a domain (`example.com/gift-wrap`). |

### `PipelinesConfig`

`pipelines:` config — pipeline state store + per-capability `store:` override. When `store` is unset, the pipeline KV inherits from the cluster's `key_value_store()` primitive.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `store` | [`StoreOverrideConfig`](#storeoverrideconfig) (optional) |  |  |

### `PluginEntryConfig`

Configuration for a single plugin entry.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `class` | string | `"tool_gate"` | Plugin class — the snake_case `PluginClass` variant the plugin implements. Must match the `class:` field in the plugin's own `plugin.yaml` manifest. Determines which plugin chain / slot the plugin is registered into. Valid values: `tool_gate`, `transform`, `identity_provider`, `backend`, `watch_strategy`, `http_route`, `audit_sink`, `store`, `cache`, `telemetry_sink`, `log_sink`, `metrics_sink`, `secret_provider`, `config_provider`, `transport`, `policy_engine`, `cluster`, `catalog_provider`, `credential_issuer`, `approval_notifier`, `content_store`. |
| `config` | any |  | Plugin-specific configuration passed to the plugin instance. |
| `disabled` | boolean | `false` | When `true`, the plugin entry is parsed + validated but not loaded at boot. Useful for keeping a plugin's config in source control while temporarily turning it off without removing the entry. Default `false`. |
| `enforce` | boolean | `true` | When false, the plugin runs in shadow mode: evaluate and log, but override Deny/Challenge → Allow. Defaults to true (enforce). |
| `ffi_limits` | [`PluginFfiLimitsConfig`](#pluginffilimitsconfig) (optional) |  | Per-plugin FFI hardening overrides for native cdylib plugins. `None` = inherit the spec defaults (1s lifecycle / 5s control / 30s data / 256 KiB payload). Ignored for Wasm plugins (those use `limits.timeout_ms`). |
| `granted_capabilities` | array&lt;any&gt; |  | Per-plugin typed host capability grants. Each entry is one of [`mcpg_plugin_protocol::capability::Capability`]'s known variants. Two equivalent YAML shapes accepted: |
| `http_route` | [`PluginHttpRouteConfig`](#pluginhttprouteconfig) (optional) |  | `http_route`-specific operator tuning. Ignored for non-`http_route` plugins. Absent = all defaults (enabled, namespaced mount, spec's own body cap + identity policy). |
| `id` | string |  | Operator alias for this entry — unique within the gateway's `plugins[]` array. Used as the registry key, audit attribution, and per-plugin observability target. When `ref` is omitted, the alias doubles as the artifact's manifest id (the simple, single-instance case). When `ref` is set, the alias is a separate operator-chosen label (multi-instance pattern). |
| `inline_dispatch` | boolean | `false` | **Inline fast-slot dispatch.** When `true`, this plugin's hot-path slots are called **inline** — without the `spawn_blocking` ferry or per-call timeout: the typed/borrowed `*_fast` vtable path for Tier-1 slots (`tool_gate`, cutting dispatch ~33×), and the synchronous `execute` slot for `backend` plugins (which also lets the sync tool dispatch bridge resolve the call on its first poll and skip `block_in_place`). This is an explicit operator-trust decision: the plugin's slots MUST be fast, non-blocking, and bounded, because a hung/blocking slot now wedges a runtime worker with no backstop. Defaults to `false` (the safe, ferried path). Only enable for trusted, pure-compute / in-process first-party plugins. |
| `kind` | string | `"native"` | Plugin tier: `"native"` or `"wasm"`. |
| `limits` | [`PluginResourceLimitsConfig`](#pluginresourcelimitsconfig) (optional) |  | Resource limits for Wasm plugins (ignored for native). |
| `observability` | [`PluginObservabilityToggle`](#pluginobservabilitytoggle) (optional) |  | Per-plugin observability triad override. `inherit` (default), `replace`, or `tee` semantics for each signal independently. Absent = all signals inherit the global `observability.{logs,metrics,traces}` config. Routing is keyed by `module_path_prefix` from the plugin manifest — events from this plugin's crate get the override; events from gateway code about a plugin call stay on the global path. |
| `ref` | string (optional) |  | Manifest id (artifact identity) — reverse-DNS, e.g. `dev.mcpg.policy.cedar`. Optional; defaults to `id` when absent. |
| `signature` | [`SignatureConfig`](#signatureconfig) (optional) |  | Plugin signature checks. Consolidates the content hash, the per-entry-overridable verification policy, and the trusted Ed25519 keys this plugin's artifact must verify against (per-entry, no global trust pool). |
| `source` | [`PluginSourceConfig`](#pluginsourceconfig) | (see type) | Source path or reference for the plugin artifact. |

### `PluginFfiLimitsConfig`

Per-plugin FFI hardening overrides for native cdylib plugins.

Native plugin calls are wrapped by the host in `spawn_blocking` + `tokio::time::timeout` and bounded `RString` returns. Defaults are the spec-level constants in `mcpg_plugin_protocol::abi` (`FFI_{LIFECYCLE,CONTROL,DATA}_TIMEOUT_DEFAULT_MS`, `FFI_MAX_PAYLOAD_BYTES`). Operators set per-plugin overrides here to widen the budget for a known-slow plugin (e.g. a backend that proxies an upstream multi-second API) or to tighten the cap on a plugin that has a stricter SLO.

`None` on any field means "inherit the spec default".

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `control_timeout_ms` | integer (optional) |  | Control slot timeout override (ms). Applies to config-set, snapshot, version, register-profile, refresh, describe, list-peers, list-catalog, etc. Default: `FFI_CONTROL_TIMEOUT_DEFAULT_MS = 5_000`. |
| `data_timeout_ms` | integer (optional) |  | Data slot timeout override (ms). Applies to execute, evaluate, transform, dispatch, http_route, sink-emit, etc. Default: `FFI_DATA_TIMEOUT_DEFAULT_MS = 30_000`. |
| `lifecycle_timeout_ms` | integer (optional) |  | Lifecycle slot timeout override (ms). Applies to `make`, `manifest`, `shutdown`, `drop_instance`, health probes. Default: `FFI_LIFECYCLE_TIMEOUT_DEFAULT_MS = 1_000`. |
| `max_payload_bytes` | integer (optional) |  | Max byte-length of any single `RString` returned by this plugin to the host. Overflow rejected with a slot-appropriate fallback + bumps `mcpg_plugin_payload_oversize_total`. Default: `FFI_MAX_PAYLOAD_BYTES = 262144` (256 KiB). |

### `PluginHttpRouteConfig`

Operator-side tuning for an `http_route` plugin entry. Every field is optional; the struct is omitted entirely for plugins that don't need any override.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `allow_path_override` | boolean | `false` | When `true`, plugin routes mount at the top-level paths the plugin declared (override mode), instead of the namespaced `/plugins/{id}/{entity}/` mount (the `false` default). The gate is this operator-set flag alone; the gateway refuses two plugins that claim the same top-level path. Override-mode dispatch is not yet wired — this field is the gate the dispatcher will consult once that support lands. |
| `disabled` | boolean | `false` | When `true`, the plugin is not registered at all. Operators use this to swap out a gateway built-in (e.g. the built-in `dev.mcpg.builtin.http.status`) for a custom implementation without patching the gateway. The gateway logs a warning if a disabled plugin also appears elsewhere in the plugins list with conflicting settings — disable is authoritative. |
| `max_body_bytes` | integer (optional) |  | Per-entity override for `RouteSpec.max_body_bytes`. When set, the dispatcher uses this value instead of the plugin's declared cap — operator tightens (or relaxes) the plugin's spec without a plugin rebuild. `None` = use the plugin's declared value. |
| `requires_identity` | boolean (optional) |  | Per-entity override for `RouteSpec.requires_identity`. When set, the dispatcher enforces this instead of the plugin's declared value. Typical use: operator tightens an endpoint the plugin declared anonymous. `None` = use the plugin's declared value. |

### `PluginObservabilityToggle`

Per-plugin observability toggle. Each signal is independent — operators can disable metrics for one plugin while leaving its logs and traces flowing. Events still route through the GLOBAL `observability.{logs,metrics,traces}.sinks` list when admitted; this struct only controls *whether* a plugin's events make it that far + at what level.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `logs` | [`SignalToggle`](#signaltoggle) (optional) |  | Logs toggle. `None` = inherit globals. |
| `metrics` | [`SignalToggle`](#signaltoggle) (optional) |  | Metrics toggle. `None` = inherit globals. Note: metrics has no `level` (metrics-rs has no levels) — the field is accepted in YAML for forward compat but ignored today. |
| `traces` | [`SignalToggle`](#signaltoggle) (optional) |  | Traces toggle. `None` = inherit globals. |

### `PluginRegistryAuthConfig`

Registry authentication configuration. At most one source of credentials is consulted at push/pull time: an explicit `username`+`password` pair (or env-interpolated variants), otherwise the docker config.json at `docker_config_path`, otherwise anonymous.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `docker_config_path` | string (optional) |  | Path to a docker config.json for credential helpers. Defaults to `~/.docker/config.json` when unset. |
| `password` | string (optional) |  | Literal password / bearer token (or `$VAR` / `env:VAR`). Wrapped in [`mcpg_sensitive::Sensitive`] so a stray `?config` log renders this field as `***` instead of the literal token. |
| `username` | string (optional) |  | Literal username (or `$VAR` / `env:VAR` for env-var interpolation). |

### `PluginRegistryConfig`

Configuration for resolving plugin artifacts from OCI registries. Covers default registry, local cache, auth, TLS, and signature policy.

This section is only consulted when at least one plugin entry has `source.oci` set. For purely local deployments (every plugin loaded from `source.path`), all defaults apply and the registry subsystem does nothing.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `auth` | [`PluginRegistryAuthConfig`](#pluginregistryauthconfig) | (see type) | Registry authentication strategy. |
| `cache_dir` | string (optional) |  | Cache root for plugin artefacts: pulled OCI blobs land under `<dir>/oci` (keyed by manifest digest, so digest-pinned references skip the network on subsequent boots) and packaged zips unpack under `<dir>/unpack`. When unset, blobs default to `$XDG_CACHE_HOME/mcpg/plugins/oci` (or `/var/cache/mcpg/plugins/oci` for system deployments) and the unpack cache to the process temp dir. On a pod with a read-only root filesystem SET THIS to a writable mount — otherwise the first OCI pull fails creating the default under `$HOME`, which crash-loops a fresh pod while a hot-reload on a running one fails closed and keeps serving the prior config. |
| `default_registry` | string | `"ghcr.io/mcpg-dev/source-code/plugins"` | Default registry when an `oci:` reference has no registry prefix. Example: `ghcr.io/mcpg-dev/source-code/plugins`. |
| `default_signature_policy` | [`SignaturePolicy`](#signaturepolicy) | `"enforce"` | Default signature verification policy applied to every `plugins[*]` entry that doesn't carry its own `signature.policy:` override. Defaults to `Warn` (log but don't fail) for first-rollout safety; flip to `Enforce` once trusted keys are wired up across all entries. |
| `insecure_registries` | array&lt;string&gt; | `[]` | Hostnames (optionally `host:port`) that the OCI client should reach over plain HTTP instead of HTTPS. `localhost`, `127.0.0.1`, and `::1` are always implicit — operators only need to list this for other dev / air-gap registries. |
| `mirrors` | array&lt;[`PluginRegistryMirrorConfig`](#pluginregistrymirrorconfig)&gt; | `[]` | Mirror registries tried in order before the reference's source registry. Supports air-gap / pull-through caches. |
| `require_integrity_anchor` | boolean | `false` | When set, every `oci:`-sourced plugin entry must carry an integrity anchor the gateway can enforce independently of the transport: a digest-pinned reference (`…@sha256:<hex>`), a `signature.sha256` artifact-hash pin, or `signature.trusted_keys`. An entry pulled by bare tag with no anchor is refused at boot. Recommended whenever `mirrors` or `insecure_registries` are configured, since a tag pulled over a mirror / plain-HTTP hop is otherwise trusted on the registry's word alone. Defaults to `false` (every entry accepted; configured anchors are still enforced downstream). |
| `revocation_list_path` | string (optional) |  | Optional path to a JSON revocation list. When set, the gateway loads the file at startup, indexes the revoked artefact SHA-256s, and refuses to load any plugin whose hash matches an entry — even if its Ed25519 signature is valid. Format documented in [`mcpg_plugin_host::revocation::RevocationListFile`]. Absent means "no revocation list" — every signed plugin is allowed. |
| `tls` | [`PluginRegistryTlsConfig`](#pluginregistrytlsconfig) | (see type) | TLS knobs for registry connections. |
| `trusted_keys` | array&lt;[`TrustedKeyConfig`](#trustedkeyconfig)&gt; |  | Gateway-wide Ed25519 trust anchors. An entry whose `signature.trusted_keys` is empty verifies against these (plus the built-in official mcpg release key); an entry that carries its own keys verifies against exactly those, so third-party vendors never pool into the global anchor set. |

### `PluginRegistryMirrorConfig`

A mirror registry entry. Mirrors are consulted in order before the reference's source registry, matching the common pull-through cache / air-gap deployment pattern.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `auth` | [`PluginRegistryAuthConfig`](#pluginregistryauthconfig) (optional) |  | Optional auth override for this mirror. When absent, inherits the top-level `plugin_registry.auth`. |
| `url` | string |  | Mirror URL — a prefix that replaces the source registry in resolved pull URLs. Example: `harbor.internal.corp/mcpg-plugins`. |

### `PluginRegistryTlsConfig`

TLS configuration for registry HTTPS connections.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `ca_cert` | string (optional) |  | Path to a PEM bundle with extra trusted root CAs. Useful for internal registries with private CAs. |
| `insecure` | boolean | `false` | Skip all TLS certificate verification. DANGEROUS — development-only escape hatch, emits a WARN at boot. |

### `PluginResourceLimitsConfig`

Resource limits for Wasm plugins.

These limits constrain the sandbox resources available to a Wasm plugin. If not specified, system defaults are used (64 MiB memory, 10M fuel, 100ms timeout).

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `fuel` | integer (optional) |  | Maximum fuel (instruction budget) per invocation (default: 10_000_000). |
| `memory_mb` | integer (optional) |  | Maximum linear memory in megabytes (default: 64). |
| `timeout_ms` | integer (optional) |  | Wall-clock timeout per invocation in milliseconds (default: 100). |

### `PluginSourceConfig`

Plugin artifact source configuration.

Exactly one of `path` / `oci` must be set. Both unset is invalid; both set is invalid. The source type determines how the gateway resolves the artifact at boot time.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `oci` | string (optional) |  | OCI reference (e.g. `ghcr.io/mcpg-dev/source-code/plugins/audit:protocol-1` or `plugins/audit@sha256:…`). At boot the gateway pulls the artifact, verifies the manifest digest, caches it to `gateway.plugin_registry.cache_dir`, and loads it through the same sidecar / packaged-zip path `path` would have taken. When the reference is missing a registry prefix, the `plugin_registry.default_registry` value is prepended — which is itself repointable per deployment via the `MCPG_DEFAULT_PLUGIN_REGISTRY` environment variable. |
| `path` | string (optional) |  | Path to the plugin artifact on the local filesystem. Accepts a raw `.so` / `.wasm` (with a sidecar `plugin.yaml`) or a packaged `.zip`. |

### `PolicyCacheConfig`

Configuration for the policy decision cache (L1 process-local).

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `enabled` | boolean | `false` |  |
| `max_entries` | integer | `10000` |  |
| `ttl_ms` | integer | `60000` |  |

### `PolicyConfig`

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `cache` | [`PolicyCacheConfig`](#policycacheconfig) | (see type) |  |
| `engine` | array&lt;[`KindRef`](#kindref)&gt; |  | Ordered chain of policy engines consulted at every decision point (`tool.call.pre`, `plugin.lifecycle.register`, etc.). Each entry is a [`KindRef`] — `kind:` resolves to a built-in keyword (`yaml-rules`), a short alias (`cedar`, `opa`, `casbin` → `dev.mcpg.policy.<alias>`), or a full reverse-domain plugin id. Chain semantics: the host walks the list in order, short-circuiting on the first `Allow` / `Deny`; `NotApplicable` falls through to the next engine. An empty chain is equivalent to `NotApplicable` everywhere — callers (e.g. `enforce_plugin_registration_policy`) decide whether that means "allow" (default-allow gateway) or "fail-closed" per their own policy posture. |
| `tool_access` | [`ToolAccessPolicyConfig`](#toolaccesspolicyconfig) | (see type) |  |

### `PoppyDiscoveryConfig`

The `poppy.json` document the gateway serves.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `document` | any |  | The document, served as it is with `Cache-Control: max-age=300`. It needs `protocol_version` `0.x`, `organization.name` and `organization.domain`, and https URLs for `auth.issuer` and every `apis[].url`. PAP binds the document to the host that serves it, so publish it on the Company's own domain only. |

### `PostgresUriMatch`

Maps a `postgres_listen_notify` payload to the URIs it changes.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `payload_field` | string |  | A top-level field of the JSON payload (string or number). |
| `uris` | array&lt;string&gt; |  | URI patterns; `{value}` is the payload field's value. A NOTIFY changes a watched URI equal to one of them. |

### `PromptArgumentConfig`

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `completions` | array&lt;string&gt; (optional) |  |  |
| `description` | string (optional) |  |  |
| `name` | string |  |  |
| `required` | boolean | `false` |  |

### `QuotasConfig`

`governance.quotas:` registry.

Three named-policy lists (rate_limits / budgets / concurrency) plus the storage backend that holds the runtime counters. Bindings opt into specific policies by id via their own per-binding `quotas:` block.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `budgets` | array&lt;[`BudgetPolicy`](#budgetpolicy)&gt; |  | Named cost / call-count / token-count budgets. Bindings reference by id. |
| `concurrency` | array&lt;[`ConcurrencyPolicy`](#concurrencypolicy)&gt; |  | Named concurrency caps. Bindings reference by id. |
| `on_error` | string | `"deny"` | Posture when the quota gate itself errors (e.g. a quota-store read/write failure): `deny` (default, fail-closed — refuse the call so a storage outage cannot silently disable rate-limit / budget / concurrency enforcement) or `allow` (fail-open — proceed without a permit). An empty value is treated as `deny`. |
| `rate_limits` | array&lt;[`RateLimitPolicy`](#ratelimitpolicy)&gt; |  | Named rate-limit policies. Bindings reference by id. |
| `store` | [`KindRef`](#kindref) | (see type) | Storage backend for quota counters / token-buckets / in-flight concurrency. Uses the standard `KindRef` discriminator. `kind: cluster` (default) routes through the cluster coordinator's KV role; `kind: memory` resets on restart (dev-only); `kind: <plugin-id>` pins to a loaded KV plugin. |

### `RateLimitPolicy`

One named rate-limit policy.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `burst` | integer (optional) |  | Bucket burst capacity — number of calls a caller can spend in quick succession before refill rate kicks in. Defaults to the per-second equivalent of `rate` (i.e., one second's worth). |
| `id` | string |  | Operator-chosen id. Bindings reference this via `tools[].quotas.rate_limit: <id>`. |
| `identity_claim` | string (optional) |  | JWT claim path used to key the bucket when `scope: per_identity`. Required for that scope; rejected for others. Common values: `sub`, `org_id`, `email`. |
| `kind` | string | `"token_bucket"` | Algorithm. v1.0 ships `token_bucket` only; `leaky_bucket` and `sliding_window` are not implemented. |
| `on_exceeded` | string | `"deny"` | Action when the bucket runs dry. `deny` returns a 429-style error; `queue` is reserved and currently aliases to `deny` for rate limits; `shed_load` drops silently. |
| `rate` | [`RateLimitRate`](#ratelimitrate) |  | Refill rate. Today only `calls_per_minute` is supported; future variants will land here. |
| `scope` | string | `"per_identity"` | Scope discriminator: how the bucket is keyed. `per_identity` keys by the JWT claim path in `identity_claim`; `global` shares one bucket across all callers; `per_session`, `per_tool` are also valid. |

### `RateLimitRate`

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `calls_per_minute` | integer |  | Calls allowed per minute. Bucket refills at this rate. |

### `RealtimeAdmissionConfig`

`mcp.realtime.admission`.

The gateway calls `tool` as the caller, through the whole tool-call path (policy, gates, the backend), with these arguments:

- `op`: `admit` (a caller opens realtime delivery), `renew` (it still holds it) or `release` (it let go; best effort). - `lease_id`: one id per held delivery, the same in all three calls and on every replica. A poll lease is one per principal, event, arguments and MCP client name and title, so two clients of one principal hold two leases, and so do two instances of one client with two titles. - `kind`: `events` or `resource`. - `delivery`: `stream`, `poll` or `webhook` for events; `listen` or `subscribe` for a resource. - `event`: `{name, arguments}` for events; `resource`: `{uri}` for a resource. - `client`: `{name, version}` of the MCP client, when it named itself.

The tool answers with an object that has a boolean `allow`. With `allow: true`, `renew_after_seconds` (or `renewAfterSeconds`) may shorten the renew interval. With `allow: false`, `error: {code, message, data}` reaches the caller: a numeric `code` is the JSON-RPC error code and `data` (or `details`) its data; any other `code` gives `-32025` (ResourceExhausted) with the whole `error` object as data.

The tool is internal: `tools/list` does not show it and a caller's own `tools/call` of it is refused.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `on_error` | [`AdmissionOnError`](#admissiononerror) | `"deny"` | What a call that fails or answers no decision means: `deny` (default) refuses the caller, `allow` admits it. |
| `renew_interval_ms` | integer | `60000` | How often a held stream or subscription is renewed. A poll lease and a webhook subscription are renewed when the caller polls or refreshes, at most this often. Set the lease lifetime on the tool's side to at least twice this. |
| `tool` | string |  | The tool binding to call. |

### `RealtimeConfig`

`mcp.realtime`.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `admission` | [`RealtimeAdmissionConfig`](#realtimeadmissionconfig) (optional) |  | Ask a tool of this gateway before a caller gets realtime delivery, while it holds it, and when it lets go. |

### `RedirectUriPolicy`

How the `https://` redirect URIs of a Client ID Metadata Document are admitted.

**Variants:**

- **`same_host`** — On exactly the host of the document's `client_id` URL.

- **`allowed_hosts`** — On any host `allowed_hosts` admits.

### `RefreshTokensConfig`

Refresh tokens (`interactive.refresh_tokens`). Every refresh rotates the token; presenting a spent one revokes the whole grant.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `absolute_ttl_secs` | integer | `2592000` | A grant expires this long after sign-in however it is used, in seconds (`idle_ttl_secs`–7776000; default 30 days). |
| `enabled` | boolean | `true` | Issue refresh tokens to clients whose grant types include `refresh_token`. |
| `idle_ttl_secs` | integer | `1209600` | A grant unused for this long expires, in seconds (3600–7776000; default 14 days). |
| `idp_unavailable_grace_secs` | integer | `3600` | How long refreshes keep working while the IdP cannot be reached, in seconds past the last successful check (0–86400). |
| `max_grants_per_principal` | integer | `50` | Grants one user may hold at once (1–1000); a new grant beyond it revokes the user's oldest. |
| `reuse_grace_secs` | integer | `0` | How long a spent refresh token may be presented again and receive the same successor, in seconds (0–60). `0` treats any second use as theft and revokes the grant. |
| `revalidate_interval_secs` | integer (optional) |  | How often a refresh checks the IdP sign-in, in seconds (60–86400). Defaults to `access_token_ttl_secs`. |
| `revalidate_with_idp` | boolean | `true` | Check the user's IdP sign-in on refresh: the stored IdP refresh token is redeemed at the IdP at most every `revalidate_interval_secs`, and a user the IdP no longer accepts loses every grant. While on, a sign-in without an IdP refresh token gets no gateway refresh token. |

### `RegistryAuthConfig`

Consumer auth presented to the registry API.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `credential` | string (optional) |  | Credential-issuer reference for `cred`: a standard `cred://<plugin_id>/<target>` URI. The issuer mints + refreshes the registry bearer under the gateway's machine identity; no static token lives in the config. |
| `headers` | map&lt;string, string&gt; |  | Arbitrary request headers for `headers` (e.g. `X-API-Key`); values support `${env.X}`. |
| `mode` | [`RegistryAuthMode`](#registryauthmode) | `"none"` |  |
| `token` | string (optional) |  | Bearer token for `bearer` (supports `${env.X}`). |

### `RegistryAuthMode`

**Variants:**

- **`none`** — Anonymous reads (the generic spec's default).

- **`bearer`** — `Authorization: Bearer <token>`.

- **`headers`** — Arbitrary static headers (API-key style sub-registries).

- **`cred`** — Bearer minted by a credential-issuer plugin (`credential` is a `cred://` URI) under the gateway's machine identity.

### `RegistryDefaultsConfig`

Defaults applied to every synthesized federation.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `auth` | [`AuthConfig`](#authconfig) | (see type) | Upstream auth for synthesized federations (same modes as a hand-written federation; per-server `servers.<name>.auth` overrides win). |
| `cache` | [`FederationCacheConfig`](#federationcacheconfig) | (see type) | Capability-cache TTL refresh. |
| `governance` | [`BackendGovernanceConfig`](#backendgovernanceconfig) | (see type) | Governance inherited by every synthesized federation (trust floor + CEL), exactly like a hand-written federation's block. |
| `import` | [`ImportConfig`](#importconfig) | (see type) | Surfaces to import. Defaults to everything — the point of auto-federation is the full surface; narrow it here if not. |
| `oauth_discovery` | [`RegistryOauthDiscoveryConfig`](#registryoauthdiscoveryconfig) | (see type) | Sync-time OAuth discovery (RFC 9728 protected-resource metadata → RFC 8414 AS metadata) for synthesized federations whose auth uses an OAuth credential mode: derives each server's audience + token endpoint and injects them as the issuer's per-call config (`auth.credential_config`). Off by default. |
| `synthesize` | [`SynthesizeConfig`](#synthesizeconfig) | (see type) | Change-notification synthesis for push-less servers. |
| `upstream_safety` | [`RegistryUpstreamSafetyConfig`](#registryupstreamsafetyconfig) | (see type) | Per-server upstream network posture. Only `allow_private_backends` is honored — stdio and insecure HTTP stay denied for registry-driven servers regardless. |

### `RegistryFilterConfig`

Which registry servers are eligible.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `exclude` | array&lt;string&gt; | `[]` | Server-name globs to exclude (exclude wins). |
| `include` | array&lt;string&gt; | (see type) | Server-name globs to include (exact or trailing-`*`). |
| `namespaces` | array&lt;string&gt; | `[]` | Publisher-namespace allowlist (the part before `/`, e.g. `com.acme`). Empty = all namespaces. The anti-typosquatting rail: registry namespace ownership is publisher-verified, so pinning namespaces pins trust. |

### `RegistryOauthDiscoveryConfig`

Sync-time OAuth discovery for registry servers.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `enabled` | boolean | `false` | Fetch each OAuth-mode server's RFC 9728 + RFC 8414 metadata at sync time. Servers whose discovery fails (and that have no prior discovered snapshot) are skipped — a server that cannot be authenticated against would only fail at dispatch. |

### `RegistrySafetyConfig`

Network posture for the registry endpoint.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `allow_insecure_http` | boolean | `false` | Permit `http://` (non-TLS) registry endpoints. |
| `allow_private_registry` | boolean | `false` | Permit a private / loopback registry address (normal for enterprise sub-registries; still an explicit opt-in). |

### `RegistryServerOverride`

Per-server override, keyed by registry server name.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `auth` | [`AuthConfig`](#authconfig) (optional) |  | Upstream auth override for this server. |
| `enabled` | boolean | `true` | Set false to exclude this server regardless of filters. |
| `headers` | map&lt;string, string&gt; |  | Values for the remote's declared request headers (secrets via `${env.X}`). Required-header declarations without a value here (or a registry-provided default) skip the server. |
| `variables` | map&lt;string, string&gt; |  | Values for `{variable}` templates in the server's remote URL. |
| `version` | string (optional) |  | Pin an exact registry version (default: track the registry's latest). |

### `RegistrySyncConfig`

Sync cadence + bounds.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `full_resync_hours` | integer | `24` | Hours between full crawls when `incremental` is on. Floor 1. |
| `incremental` | boolean | `false` | Crawl with `updated_since=<watermark>` between periodic full crawls instead of listing everything each tick. Status flips (including deletions) bump `updatedAt`, so deltas carry tombstones too; the periodic full crawl is the backstop for anything missed. Engages only once the registry has yielded `updatedAt` timestamps. |
| `interval_secs` | integer | `300` | Seconds between crawls. Each crawl lists the registry's latest server versions in full (cursor-paginated), so deletions are observed without a separate backstop. Floor 30. |
| `max_servers` | integer | `100` | Hard cap on federated servers from this registry. Servers beyond the cap (name-sorted) are skipped and reported — back-pressure against unbounded task/connection growth. |

### `RegistryUpstreamSafetyConfig`

Upstream network posture defaults for synthesized federations. Deliberately narrower than a hand-written federation's `upstream_safety`: the registry chooses which servers exist, so the dangerous knobs are not registry-reachable.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `allow_private_backends` | boolean | `false` | Permit private / loopback server addresses (internal remotes — the common enterprise case; still an explicit opt-in). |

### `RequestStateConfig`

`request_state:` config — the MRTR `requestState` codec that encrypts the resumption state of a request that waits for input (`InputRequiredResult`).

Lives under `mcp.configurations` because the codec manages runtime-emergent resumption state alongside sessions / pipelines / subscriptions / delivery / cancellation / idempotency — operator tunes the encryption key, the runtime mints + serves the rest.

```yaml mcp: configurations: request_state: # 32-byte ChaCha20-Poly1305 key, base64-encoded. # Generate via: head -c 32 /dev/urandom | base64 encryption_key: "<base64-32-byte-secret>" ```

Absent the key the gateway mints an ephemeral one at boot (with a WARN log) — pending resumptions issued before a gateway restart become undecodable after restart.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `encryption_key` | string (optional) |  | Base64-encoded 32-byte ChaCha20-Poly1305 secret. `None` ⇒ ephemeral key (random per process; resumptions lost on restart). |
| `strict_encryption` | boolean | `false` | Fail-closed guard for clustered resume. When `true` and the deployment is clustered (`cluster.kind != single_node`), the gateway REFUSES to boot if the `requestState` codec would fall back to an ephemeral per-process key — i.e. neither `encryption_key` nor a derivable `cluster.state_encryption_key_env` is available. An ephemeral key is undecodable on a peer, so a clustered (≤8 KiB inline) resume on another replica silently fails; this turns that silent fail-open into a loud boot error. Default `false`: a cluster whose clients never resume on another replica boots without a shared key. |

### `ResourceWatchConfig`

Per-binding resource watch configuration. Defines how changes to a resource are detected for `notifications/resources/updated`.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `notification_filter` | [`NotificationFilterConfig`](#notificationfilterconfig) (optional) |  | Notification filter — controls which subscribers receive the `notifications/resources/updated` message when a change is detected. Defaults to fan-out to all subscribers when absent. |
| `strategy` | [`WatchStrategyConfig`](#watchstrategyconfig) | (see type) | Strategy for detecting resource changes. |

### `ResponseCacheConfig`

Operator-facing config for the gateway-managed LLM response cache. The cache backs `BackendHost::cache_get` / `cache_put`; chat + embedding bindings opt in per-binding via their own `cache.enabled: true` knob, the cache only exists at all if this config is non-disabled.

`kind: in_process` is the default — content-addressed BLAKE3 LRU cache with 64 MiB byte cap, lost on restart. `kind: disabled` turns the cache off gateway-wide; per-binding `cache.enabled` becomes a no-op.

**Variants:**

- **`(unnamed variant)`**
  - `kind`: string
  - `max_bytes`: integer

- **`(unnamed variant)`**

### `ResponseConfig`

Per-call response limits.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `max_response_bytes` | integer | `2097152` | Cap on a single upstream call's response, enforced gateway-side. |

### `RetryConfig`

Per-binding retry configuration. Only applies to HTTP, gRPC, GraphQL, NATS, and Kafka bindings.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `initial_backoff_ms` | integer | `200` | Initial backoff delay in milliseconds. Doubled on each subsequent retry. |
| `max_attempts` | integer | `3` | Maximum number of retry attempts (not counting the initial attempt). |
| `retry_on_status_codes` | array&lt;integer&gt; | (see type) | HTTP status codes that trigger a retry (only applicable to HTTP/gRPC/GraphQL bindings). |
| `retry_on_transport_error` | boolean | `true` | Whether to retry on transport/connection errors. |

### `SchemaEntry`

A named schema entry in the registry. Exactly one source must be provided.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `file` | string (optional) |  | Path to a local JSON Schema file (relative to the config file). |
| `inline` | any |  | Inline JSON Schema definition. |
| `url` | string (optional) |  | URL to fetch the JSON Schema from at startup. |

### `SecretFormatConfig`

`secret:` — how a configured secret becomes the HMAC key.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `encoding` | [`TextEncoding`](#textencoding) | `"utf8"` | How the rest of the secret encodes the key. Default `utf8`. |
| `max_bytes` | integer (optional) |  | Longest key, in decoded bytes; a longer secret is refused at boot. Unset, no limit. |
| `min_bytes` | integer (optional) |  | Shortest key, in decoded bytes; a shorter secret is refused at boot. At least 1. Unset, any non-empty key. |
| `prefix` | string (optional) |  | Text every secret starts with, removed before decoding; a secret without it is refused at boot. |

### `SecretsConfig`

`gateway.secrets:` — directory-backed `${secret.NAME}` values, hot-reloaded on change. Every `${secret.NAME}` in the config resolves to the exact bytes of `<dir>/<NAME>` at config load. With `dir` unset, any `${secret.*}` reference is a config error.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `dir` | string (optional) |  | Directory holding one file per secret; `${secret.NAME}` reads `<dir>/<NAME>` (symlinks followed, so a mounted Kubernetes Secret volume works as-is). NAME must match `^[A-Za-z_][A-Za-z0-9_]{0,63}$`. Unset: the config may not reference any `${secret.*}`. |
| `poll_interval_ms` | integer | `5000` | Poll interval in milliseconds for `watch`. Values below 1000 are clamped to 1000 at spawn time (a warning is logged at validate time) — sub-second polling burns I/O for no operator-visible benefit. |
| `watch` | boolean | `true` | Poll `dir` and hot-reload the gateway when any file in it changes (added, removed, or rewritten). The reload re-resolves every `${secret.*}` reference, so a rotated value is live within one poll interval — no restart, no config publish. Only meaningful when `dir` is set. |

### `ServedRegistryConfig`

`mcp.registry:` — serve a v0.1 MCP-Registry view of this gateway. The catalog exposed is exactly one server entry: the gateway itself (its whole governed surface hangs off one MCP endpoint), so pointing a registry-driven client policy here yields "the approved server is MCPG".

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `description` | string (optional) |  | Human description shown by registry clients. |
| `enabled` | boolean | `false` | Serve `GET /v0.1/servers` (+ per-version fetches). Default off. |
| `name` | string | `""` | Published server name, reverse-DNS namespaced (`com.acme/gateway`). Required when enabled. |
| `url` | string (optional) |  | Canonical external MCP endpoint published in the entry's `remotes[]`. Defaults to `governance.access.resource_metadata.resource` when unset. |

### `ServerConfig`

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `aauth_resource_metadata` | [`AauthResourceMetadataConfig`](#aauthresourcemetadataconfig) (optional) |  | AAuth resource metadata. When set, the gateway serves the document at `/.well-known/aauth-resource.json` and attaches the `AAuth-Requirement: requirement=agent-token` challenge (plus `Accept-Signature-Scheme` / `Accept-Signature-Alg`) to authentication-required 401 responses, so AAuth-capable agents can discover that signing with an agent token would succeed. Pair with the `dev.mcpg.identity.aauth` identity plugin, which does the verifying. |
| `access_log` | boolean | `true` | Emit the per-request access log (`request received` / `request completed` INFO events, one pair per request). Default `true` (the gateway logs every request's lifecycle). Set `false` to suppress the access log on latency/throughput-sensitive deployments: it removes two structured-log events — and their field formatting + sink write — from every request. Audit events, error/warn logs, metrics, and traces are unaffected. Leave `true` unless request-level access logging is provided elsewhere (an ingress/sidecar) or not required. |
| `allow_private_backends` | boolean | `false` | Allow outbound connections to private/loopback/link-local IPs. Default `false` enables the DNS rebinding guard. Set `true` for container-network deployments where backends live on RFC 1918. |
| `allowed_origins` | array&lt;string&gt; | `[]` |  |
| `anonymous_rate_limit_burst` | integer | `100` | Burst allowance for `anonymous_rate_limit_per_min`. |
| `anonymous_rate_limit_per_min` | integer | `600` | Per-IP request-rate cap on the MCP endpoint for requests below cryptographically-verified trust — i.e. anonymous AND header-asserted identities (sustained requests/minute, with `anonymous_rate_limit_burst` headroom). A self-asserted `x-mcpg-subject-id` does NOT buy an exemption. Only Verified traffic (a real OIDC/JWKS/identity-plugin credential) skips this — it is attributable and metered per tenant. Defaults generous (600/min = 10 rps sustained per client IP), far above interactive agent use; `0` disables (e.g. when an upstream WAF throttles, or for single-IP load testing). Each replica counts its own requests, with no store call on unauthenticated traffic: behind a balancer that spreads one client over N replicas the client gets up to N x this rate, behind one that pins a client IP to a replica, this rate. |
| `bind_address` | string | `"127.0.0.1:8787"` |  |
| `browser_redirect_url` | string (optional) |  | Browser hand-off for the MCP endpoint. When set, a plain browser NAVIGATION to the MCP path — method GET or HEAD, `Accept` includes `text/html` and does not include `text/event-stream` — is answered with `303 See Other` to exactly this URL, before identity or any other processing. No MCP client matches: every MCP request is a POST, so the redirect only claims requests the MCP path otherwise answers with 405. The value is served literally — request data never enters the Location header. Typical target: a hosted inspector pre-filled with this gateway's URL. Must be `http`/`https`. |
| `canonical_url` | string (optional) |  | The one URL this gateway is addressed by. When set, a request arriving on any OTHER host is answered `308 Permanent Redirect` to the same path and query under this URL's origin — the MCP endpoint and the OAuth metadata alike — so the deployment advertises exactly one resource identity no matter how many names resolve to it. |
| `completion_rate_limit_per_sec` | integer (optional) |  | Per-principal rate limit on `completion/complete` requests (cap per second). `None` disables. Guards against broken autocomplete UIs. Anonymous callers share one bucket. Counted by the replica that serves the request. |
| `cors` | [`CorsConfig`](#corsconfig) (optional) |  | Cross-origin access for browser clients. Unset (the default) means the gateway answers no preflight, so a browser cannot call it directly at all — `allowed_origins` alone is the DNS-rebinding guard, which checks the `Origin` of requests that arrive rather than granting a browser permission to send them. A page must then reach the gateway through a same-origin proxy. |
| `enforce_request_meta` | boolean | `true` | Require the per-request `_meta` fields (`io.modelcontextprotocol/protocolVersion` and `io.modelcontextprotocol/clientCapabilities`) on every id-bearing request. A request without them is refused with `-32602` and HTTP `400`, as MCP `2026-07-28` requires. Set `false` only to serve non-conformant clients that omit them; `server/discover` requires them either way. |
| `extra_resource_uri_schemes` | array&lt;string&gt; | `[]` | Extra resource-URI schemes (beyond the built-in allow-list) treated as first-class by the resource normalizer. Matched case-insensitively. |
| `health_check` | [`HealthCheckConfig`](#healthcheckconfig) | (see type) | Periodic prober for every binding's backend (SQL server reachability, gRPC endpoint, REST upstream, ...). Distinct from `health_path:` above — that's the gateway's own liveness endpoint for load balancers; this prober actively pings each binding's underlying service and updates `PluginState::{Active, Degraded}` based on results. |
| `health_path` | string | `"/health"` |  |
| `max_request_body_mb` | integer | `4` | Maximum POST body accepted on the MCP endpoint, in MiB. Defaults to 4 MiB. `0` falls back to the default — an unbounded body is never acceptable on a public endpoint. |
| `max_sessions_per_tenant` | integer | `0` | Per-principal cap on internal session rows. 0 = unlimited. The stricter of this and the global cap wins. |
| `mcp_path` | string | `"/mcp"` |  |
| `request_timeout_ms` | integer | `30000` |  |
| `revalidate_mutated_tool_arguments` | boolean | `false` | Re-validate tool arguments against the tool's inputSchema after a tool_gate / transform plugin rewrites them. When false (default) only the caller's original arguments are validated. Opt-in defense-in-depth — plugins are operator-signed, so a rewrite that diverges from the published schema is normally trusted. |
| `scrub_process_env_after_boot` | boolean | `false` | After boot (plugins loaded, config-origin `env://` / `${env.X}` secrets already captured by the env secret provider's snapshot), remove those referenced env vars from the live process environment so a loaded cdylib can no longer read them via `std::env::var` / shared-process env. Opt-in defense-in-depth, default off. NOTE: this is NOT a hard boundary — it does not clear `/proc/self/environ` (the exec-time copy), so a hostile in-process plugin can still recover the original values there; it raises the bar against accidental/casual exposure. Enable only once every plugin resolves its secrets via the host (`cred://` / `env://`) rather than reading env directly. |
| `session_idle_timeout_ms` | integer | `900000` | How long an internal session row lives without use, in milliseconds. The gateway keeps a row for a caller while it holds state across requests: an open `subscriptions/listen` stream, a task, or a request that waits for input (`InputRequiredResult`). A row ends when it was not used for this long; its listen streams end with it, and the unfinished tasks it owns are cancelled. An identified caller's tasks belong to its principal, not to a row, and run until they finish or reach their TTL. |
| `shutdown_timeout_ms` | integer | `30000` |  |
| `tls` | [`TlsConfig`](#tlsconfig) (optional) |  |  |
| `transport` | [`TransportMode`](#transportmode) | `"http"` |  |
| `transports` | array&lt;[`KindRef`](#kindref)&gt; |  | Additional plugin-supplied transports started at boot alongside the primary HTTP / stdio listener (which continues to be governed by `transport:` and `bind_address:`). Each entry is a [`KindRef`] whose `kind:` is a registered Transport plugin id (`builtin-http` / `builtin-stdio` map to the in-tree HTTP / stdio paths and need no list entry). Each entry starts once, with its `config`; transports that fail to start halt the boot. Empty list (the default) = no extra transports beyond the primary listener. |
| `trust_proxy_ip` | boolean | `false` | Trust the headers a fronting proxy sets: the first `X-Forwarded-For` hop is the client IP of the anonymous rate limit and of the embedded authorization server's per-IP budgets (`/oauth/token`, `/oauth/revoke`, `/oauth/register` and the sign-in pages), and the first `X-Forwarded-Host` is the host that selects the protected resource identifier in the resource metadata and in the `WWW-Authenticate` challenge. Set ONLY when a trusted reverse proxy / edge fronts this gateway (the managed-cloud Envoy edge does) — the headers are spoofable otherwise. When false (default) the TCP peer address and the `Host` header are used. |
| `trust_subject_header` | boolean | `false` | Trust the `x-mcpg-subject-id` request header as a header-asserted identity. The header carries no proof of who the caller is, so when false (default) it is IGNORED and such requests resolve to Anonymous — only a verified credential (OIDC/JWKS/identity plugin) yields a non-anonymous principal. Set true ONLY behind a trusted upstream that authenticates the caller and injects this header. |
| `tunnel` | [`TunnelConfig`](#tunnelconfig) (optional) |  | Reverse-tunnel egress: dial out to an MCPG-Cloud relay and serve this gateway's MCP surface through the tunnel. `mcpg --tunnel` populates this. Absent / `enabled: false` = no tunnel. |
| `tunnel_federation` | [`TunnelFederationConfig`](#tunnelfederationconfig) (optional) |  | Reverse-federation ingress: how this gateway reaches same-org `tunnel://<name>` federation upstreams through the relay's federation ingress. Independent of `tunnel` (egress) — a gateway can federate other gateways' tunnels without dialing one of its own. |

### `SessionConfig`

Upstream-session behaviour.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `idle_timeout_secs` | integer | `600` |  |

### `SessionsConfig`

`sessions:` config — the store of the internal session rows the gateway keeps for callers that hold state across requests (tasks, requests that wait for input, `subscriptions/listen` streams), plus a per-capability `store:` override. Clients never see a session id. When `store` is unset, the session KV inherits from the cluster's `key_value_store()` primitive; when set, the override pins to an in-process backend (memory / file).

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `bind_session_owner` | boolean | `false` | Bind each session row to the principal that created it. When true, a `subscriptions/listen` stream opens on a row only when the caller's resolved principal matches the row's creator; a mismatch is refused as if the session did not exist (no existence leak). Default false. An anonymous row (no creating principal) can only be driven anonymously. Tasks, cancellation and resuming a request that waits for input check their own owner whatever this is set to. |
| `store` | [`StoreOverrideConfig`](#storeoverrideconfig) (optional) |  |  |
| `synthetic_session_key` | string (optional) |  | Base64-encoded 32-byte secret used to derive the id of the session row the gateway keeps for a verified caller. |

### `SignalToggle`

Per-plugin per-signal toggle. Four knobs:

- `enabled` (default `true`): when `false`, every event from this plugin's crate is dropped at the bridge before it reaches the sink fan-out — the "silence this noisy plugin" pattern. - `level` (logs / traces only): minimum severity an event must clear to be emitted. Composed into the bridge layer's permissive filter so per-plugin verbosity boosts AND suppressions both work. Accepted: `trace` / `debug` / `info` / `warn` / `error` (case-insensitive). - `mode` (default `inherit`): how to route events that pass the gate. `inherit` flows through the global sink list (the default behaviour). `replace` routes ONLY to the plugins listed under `sinks` — used for compliance carve-outs ("audit logs go to my SIEM, never to stdout"). `tee` fans out to BOTH the global sink list AND the per-plugin `sinks`. - `sinks`: plugin ids of the sink plugins to use under `mode: replace | tee`. Each id MUST match a registered sink plugin for the corresponding signal — log sink for `logs.sinks`, metrics sink for `metrics.sinks`, span sink for `traces.sinks`. If any id is unknown to the matching signal, the gateway refuses to boot (validated post-registration in `app::validate_per_plugin_sink_ids`). Listing a real log sink id under `metrics.sinks` is rejected — sink-kind crossover is a typo, not a feature.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `enabled` | boolean | `true` |  |
| `level` | string (optional) |  |  |
| `mode` | [`SinkMode`](#sinkmode) |  |  |
| `sinks` | array&lt;string&gt; |  |  |

### `SignatureConfig`

Per-plugin signature configuration.

Consolidates three signature concerns into one per-plugin block: - The content-hash pin. - The verification policy — per-plugin overridable, with the global default in `gateway.plugin_registry.default_signature_policy:`. - The Ed25519 trusted keys this artifact must verify against — per-plugin so plugins from different vendors can carry different keys without pooling them in one trust anchor.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `policy` | [`SignaturePolicy`](#signaturepolicy) (optional) |  | Verification policy for this plugin. `None` = inherit `gateway.plugin_registry.default_signature_policy:`. |
| `sha256` | string (optional) |  | SHA-256 content hash to pin (hex-encoded). When set, the gateway refuses to load the artifact if its computed hash doesn't match. |
| `trusted_keys` | array&lt;[`TrustedKeyConfig`](#trustedkeyconfig)&gt; |  | Ed25519 verification keys this artifact's signature must verify against. Empty = inherit gateway-wide defaults. |

### `SignatureFormatConfig`

`signature:` — where a request carries its signatures.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `encoding` | [`TextEncoding`](#textencoding) | `"hex"` | How a digest is written: `hex` (default) or `base64`. |
| `header` | string |  | The header with the signatures. It must appear once. |
| `key` | string (optional) |  | Items are `key=value` pairs, and the signatures are the values of this key. Needs `separator`. |
| `prefix` | string | `""` | Text before each digest, removed before decoding. An item without it is skipped. |
| `separator` | string (optional) |  | The header holds several items split by this text. Omitted, the whole value is one item. |

### `SignaturePolicy`

Signature verification policy for native plugin artefacts. The Ed25519 signature attached to the artefact (`<artifact>.sig` or the packaged `plugin.sig`) is the primary check; this policy governs behaviour when the signature is missing or invalid. Set per-plugin via `plugins[*].signature.policy:`, or as a gateway-wide default via `gateway.plugin_registry.default_signature_policy:`.

**Variants:**

- **`disabled`** — Signature checks are skipped entirely. Development only; gateway emits a `governance.plugin.signature_policy_disabled` audit event for any entry that resolves to this policy so the choice is visible in the compliance trail.

- **`warn`** — Log a warning for missing or invalid signatures but proceed with the load — ONLY while no trusted keys are configured. The built-in official key means an inheriting entry always has keys, so this behaves like `enforce` unless a config empties the trust set.

- **`enforce`** — Refuse to load any artefact whose signature is missing or does not verify against the configured trusted keys. The default: a stock gateway loads only signed plugins.

### `SignedTimestampConfig`

`signed_timestamp:` — where the signed timestamp is. Name exactly one of `header` and `key`.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `header` | string (optional) |  | The header that carries it. |
| `key` | string (optional) |  | The `key=value` item of the signature header that carries it. |
| `tolerance_secs` | integer | `300` | Largest age or skew, in seconds. Default 300. |

### `SigningAlgorithm`

JWS algorithm of an access-token signing key.

**Allowed values:**

- `HS256`
- `ES256`
- `EdDSA`
- `RS256`

### `SigningKeyConfig`

One key of `authorization_server.signing_keys`.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `alg` | [`SigningAlgorithm`](#signingalgorithm) |  | JWS algorithm: `HS256` (shared secret), `ES256` (P-256), `EdDSA` (Ed25519) or `RS256` (RSA, at least 2048 bits). |
| `kid` | string (optional) |  | Key identifier, stamped as the `kid` header of the tokens this key signs and published with its public key. Defaults to the RFC 7638 thumbprint of an asymmetric key, and to an identifier derived from the secret of an HS256 key (the same one `signing_secret` uses). |
| `private_key` | string (optional) |  | `ES256`, `EdDSA` and `RS256`: the PEM-encoded private key, PKCS#8 (`-----BEGIN PRIVATE KEY-----`, as `openssl genpkey` writes it; an RSA key may also be PKCS#1). Supply via `${secret.NAME}`, which reads the file verbatim, or `${env.X}`. |
| `secret` | string (optional) |  | HS256 only: the shared secret, at least 32 bytes. Supply via `${env.X}` or `${secret.NAME}`. |

### `SinkConfig`

One sink in an observability signal's `sinks: [...]` list. The `kind:` field dispatches to a built-in factory (`stderr`, `stdout`, `file`, `otlp`, `prometheus`) or to a plugin id (any other value is looked up in the plugin registry at boot).

`config:` is the sink-kind-specific config object. Built-in kinds validate their own `config:` shape at boot; for plugin sinks, the plugin's own config schema applies.

`level:` is an optional per-sink severity floor. When `None`, the sink inherits the signal's `level:`. Useful for `stderr: warn, file: debug` setups where the console is quiet but a file captures everything. Per-sink level overrides are parsed but not yet enforced; today signal-level `level:` is the only enforced floor.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `config` | any |  | Sink-specific config object. Schema depends on `kind:`. |
| `kind` | string |  | Sink kind. Built-in keywords: `stderr`, `stdout`, `file`, `otlp`, `prometheus`. Anything else is resolved as a plugin id at boot. |
| `level` | string (optional) |  | Per-sink severity floor. `None` = inherit signal-level `level:`. |

### `SinkMode`

How to route events for a per-plugin signal toggle. Operator schema: `mode: inherit | replace | tee`.

**Variants:**

- **`inherit`** — Inherit the global sink list — the same routing every other plugin's events use. Default.

- **`replace`** — Route admitted events ONLY to the per-plugin `sinks` list. Skips the global sink fan-out entirely. Used for compliance carve-outs (audit logs stay inside the SIEM).

- **`tee`** — Tee — admitted events flow to BOTH the global sink list AND the per-plugin `sinks` list. Useful when an operator wants to keep default routing but additionally mirror a noisy plugin's events to a debugging sink.

### `SkillSourceConfig`

One folder of skills under `mcp.skills.sources`.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `path` | string |  | The folder. A relative path resolves against the folder of the last config file. A config that comes from no file (inline, from a URL, pushed by a control plane) must give an absolute path; a relative one is refused at boot. The gateway logs the absolute folder of each source. Files and folders whose names start with `.` are not served. Symbolic links are followed (a Kubernetes ConfigMap mount is made of them); a broken link or a link loop is refused. |
| `prefix` | string (optional) |  | A path the skills of this source are served under, such as `acme/billing`: its folder `refunds/` is then `skill://acme/billing/refunds/SKILL.md`. Segments are separated by `/` and use letters, digits, `-`, `.`, `_` and `~`. Unset serves the skills at the root of the `skill://` namespace. |

### `SkillsConfig`

`mcp.skills:` — Agent Skills the gateway serves to clients over the MCP Skills extension (`io.modelcontextprotocol/skills`).

A skill is a folder with a `SKILL.md` at its root, whose YAML frontmatter holds at least `name` (equal to the folder's name) and `description`. Each folder of a source that holds a `SKILL.md` is one skill, served as `skill://<prefix>/<folder path>/SKILL.md` together with every other file of that folder. Clients find the skills with `skills/list` and `skills/get`, read each file with `resources/read`, and list a folder with `resources/directory/read`.

The files are read once, when the gateway starts or reloads its config, and served from memory, so each file's digest always matches its bytes. Reads go through the same access rules as any other resource.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `directory_read` | boolean | `true` | Serve `resources/directory/read` and declare `directoryRead: true`. Default `true`. |
| `governance` | [`BackendGovernanceConfig`](#backendgovernanceconfig) |  | Who may list and read the skills: the same block a binding takes. Applies to every skill file and folder, beside any `governance.policy.tool_access` rule filed under its URI. Unset `minimum_trust` takes `default_minimum_trust`. |
| `list_as_resources` | boolean | `true` | Also list each skill's `SKILL.md` in `resources/list`, for clients that do not speak the extension. Default `true`. |
| `sources` | array&lt;[`SkillSourceConfig`](#skillsourceconfig)&gt; | `[]` | The folders skills are served from. Empty (the default) serves no skills and does not declare the extension. |

### `StateKeyConfig`

One sealing key of `interactive.state_keys`.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `kid` | string |  | Key identifier recorded with every record it seals (`[A-Za-z0-9._-]`, 1–64 characters), unique in the list. |
| `secret` | string |  | The key material: 32 bytes, URL-safe base64 (`openssl rand -base64 32 \| tr '+/' '-_'`). Supply via `${secret.NAME}` or `${env.X}`. |

### `StorageConfig`

Top-level `storage:` block. Holds the gateway's content-store providers + the LLM response cache.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `default` | string (optional) |  | Provider id that bindings without an explicit `content_storage:` field route to. When unset, the gateway falls back to a provider with the conventional id `default`. Validated at boot — an unknown id fails fast. |
| `providers` | array&lt;[`StorageProviderConfig`](#storageproviderconfig)&gt; | `[]` | Content-store provider entries. Each entry produces an `Arc<dyn ContentStore>` registered under `id` in the gateway's runtime registry. Bindings reference providers by `id` via their own `content_storage:` field. |
| `response_cache` | [`ResponseCacheConfig`](#responsecacheconfig) | (see type) | Gateway-managed LLM response cache. Lives here (rather than under `plugins:`) so all "where bytes go to live" config shares one home. |

### `StorageProviderConfig`

One operator-declared content-store provider, an entry in `storage.providers: [...]`. The `kind` field selects the storage plugin (`in_process` / `file_system` / `s3` / future plugins); `config` is the per-plugin configuration object whose schema is owned by the plugin (see each plugin's `plugin.yaml`).

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `config` | any |  | Plugin-specific configuration JSON. Validated by the plugin at `build_profile` time; gateway boot fails fast if the shape doesn't match. |
| `id` | string |  | Operator-chosen id. Bindings reference providers via this id (`content_storage: <id>` on the binding entry). The conventional `default` id is the fallback when a binding doesn't specify its own AND `storage.default` is unset. |
| `kind` | string |  | Storage plugin kind (e.g. `in_process`, `file_system`, `s3`). Resolved against the gateway's content-store plugin registry at boot. |

### `StoreOverrideConfig`

`<capability>.store: { kind, … }` — produces an `Arc<dyn mcpg_cluster_api::KeyValueStore>` at boot.

Recognised `kind` values: `cluster`, `memory`, `file`. (`redis` and `nats` are not accepted here — set `cluster.kind: redis | nats` and use `kind: cluster` here, or omit the override entirely.)

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `kind` | string |  |  |

### `SubjectToken`

The subject token an `oauth_impersonation` credential issuer exchanges.

**Variants:**

- **`caller_bearer`** — The caller's bearer token, as presented to the gateway.

- **`idp_refresh_token`** — The refresh token of the caller's stored enterprise IdP sign-in.

- **`idp_id_token`** — An ID token of the caller's stored enterprise IdP sign-in.

### `SubscriberTrust`

Lowest trust tier allowed to hold a webhook subscription.

**Variants:**

- **`verified`** — A cryptographically verified principal.

- **`header_asserted`** — Also a principal named by a trusted request header.

### `SubscriptionsConfig`

`subscriptions:` config (resource subscriptions) — subscription store + per-capability `store:` override + per-session quota. When `store` is unset, the subscription KV inherits from the cluster's `key_value_store()` primitive.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `max_per_session` | integer | `100` | Maximum subscriptions per session (0 = unlimited). |
| `store` | [`StoreOverrideConfig`](#storeoverrideconfig) (optional) |  |  |

### `SynthesizeConfig`

Change-notification synthesis: when the upstream has no server→client push channel, the gateway can manufacture `notifications/resources/updated` for subscribed federated resources by polling them through the normal read path and hash-diffing the content (the watch engine's poll strategy). `list_changed` synthesis rides the existing capability TTL refresh (`cache.capability_ttl_secs`) and needs no knob here.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `poll_interval_ms` | integer | `30000` | Poll cadence for synthesized resource updates. Watchers are subscriber-gated: no subscribers, no polling. |
| `resources_updated` | [`SynthesizeMode`](#synthesizemode) | `"poll"` | When to poll-synthesize `resources/updated` for subscribed federated resources. |

### `SynthesizeMode`

Gate on synthesized change notifications. The gateway's listener on an upstream subscribes to list changes only, so `resources/updated` for subscribed federated resources comes from polling.

**Variants:**

- **`poll`** — Poll subscribed resources (the default).

- **`off`** — Never synthesize.

### `TaggedVariableCompletionSource`

**Variants:**

- **`(unnamed variant)`** — Static list of completion values. Same shape as the shorthand bare-list but with explicit `kind` tag.
  - `kind`: string
  - `values`: array&lt;string&gt;

- **`(unnamed variant)`** — Dynamic dispatch: at completion time, the gateway calls [`crate::backends::CapabilityRegistry::complete_argument`], which routes to the named backend's `BackendPlugin::complete_template_variable(binding_name, variable_name, prefix, &config)`. The backend returns up to 100 completions matching the prefix.
  - `backend`: string
  - `config`: any
  - `kind`: string

### `TasksConfig`

`tasks:` config (MCP Tasks) — task store + per-capability `store:` override + retention tuning. When `store` is unset, the task KV inherits from the cluster's `key_value_store()` primitive. Tuning fields (`default_ttl_ms`, `reaper_interval_ms`, `max_tasks_per_session`) are orthogonal and apply to whichever backend resolves.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `default_ttl_ms` | integer | `1800000` | TTL of a task the gateway creates for a task-augmented `tools/call`; the reaper deletes the task once it has elapsed. |
| `max_tasks_per_session` | integer | `256` | Maximum concurrent tasks one task owner holds (the principal, or the session row of an anonymous caller). Creation above this quota is rejected with JSON-RPC `-32603 Internal error` rather than silently succeeding. `0` disables the quota. |
| `reaper_interval_ms` | integer | `60000` | Background reaper sweep interval. The reaper deletes records whose `created_at + ttl` has elapsed. |
| `store` | [`StoreOverrideConfig`](#storeoverrideconfig) (optional) |  |  |

### `TextEncoding`

How bytes are written as text.

**Variants:**

- **`utf8`** — The text's own UTF-8 bytes.

- **`hex`** — Hexadecimal.

- **`base64`** — Standard base64, with or without padding.

### `TlsConfig`

TLS configuration for the HTTP transport.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `cert_path` | string |  |  |
| `client_ca_certs_path` | string (optional) |  | Optional path to a PEM bundle of CA certs that gate-keep client cert acceptance for mTLS. Required whenever `client_cert_required` is `"optional"` or `"mandatory"`; must be empty / absent when `"none"`. |
| `client_cert_required` | [`ClientCertMode`](#clientcertmode) | `"none"` | Client cert acceptance mode for mTLS connections: |
| `key_path` | string |  |  |
| `min_tls_version` | string | `"1.2"` | Minimum TLS version: `"1.2"` or `"1.3"`. Default `"1.2"`. |

### `TokenSourceConfig`

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `header_name` | string (optional) |  |  |
| `header_prefix` | string (optional) |  |  |
| `kind` | [`TokenSourceKind`](#tokensourcekind) | `"authorization_bearer"` |  |

### `TokenSourceKind`

**Allowed values:**

- `authorization_bearer`
- `custom_header`

### `ToolAccessPolicyConfig`

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `cel_allow_if` | string (optional) |  |  |
| `default_minimum_trust` | [`TrustLevelConfig`](#trustlevelconfig) | `"header_asserted"` |  |
| `rules` | array&lt;[`ToolTrustRuleConfig`](#tooltrustruleconfig)&gt; | `[]` |  |

### `ToolTrustRuleConfig`

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `cel_allow_if` | string (optional) |  |  |
| `event_name` | string (optional) |  | The MCP Events type the rule governs: who may see it in `events/list` and subscribe to it. A rule here never governs a tool of the same name. Set this or `tool_name`. |
| `minimum_trust` | [`TrustLevelConfig`](#trustlevelconfig) |  |  |
| `required_scopes` | array&lt;string&gt; |  | OAuth scopes the caller's token MUST carry to invoke this tool (SEP-2350). A caller authenticated but lacking any of these is denied with HTTP 403 + a `WWW-Authenticate: Bearer error="insufficient_scope", scope="…"` step-up challenge naming the missing scopes, rather than a bare 403 — so a capability-aware client can request the additional scopes and retry. Empty (the default) means no scope requirement. |
| `tool_name` | string |  | The tool, prompt or resource the rule governs. Set this or `event_name`. |

### `TracesConfig`

`observability.traces:` — the traces signal.

Span lifecycle events (every `tracing::info_span!()` / `debug_span!()` and every plugin-emitted span) flow through the configured sink list. The canonical sink is `otlp` (exports to an OpenTelemetry Collector). Default: traces disabled (operators opt in by setting `enabled: true` and adding sinks).

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `enabled` | boolean | `false` | Master enable for the traces signal. Default `false` — tracing has non-trivial overhead so operators opt in. |
| `propagate_context` | boolean | `true` | Propagate W3C trace context (`traceparent` / `tracestate`) headers to outbound binding calls. Defaults to `true` — downstream services join the same trace. |
| `service_name` | string | `"mcpg"` | Service name advertised to OTel collectors. Default `"mcpg"`. |
| `sinks` | array&lt;[`SinkConfig`](#sinkconfig)&gt; | `[]` | Sink fan-out. Each entry's `kind:` resolves to a built-in factory (`otlp`) or plugin id. Default: empty — operators add an `otlp` sink to ship to a collector. |

### `TransportMode`

Transport mode determines whether MCPG runs as an HTTP server or a stdio JSON-RPC process.

**Allowed values:**

- `http`
- `stdio`

### `TrustLevelConfig`

A caller trust level, lowest first.

**Allowed values:**

- `unauthenticated`
- `header_asserted`
- `verified`

### `TrustedIdpClaimMappingConfig`

Claim mapping of one trusted IdP's ID-JAGs (`trusted_idps[].claim_mappings`): the `oidc_oauth` `claim_mappings` shape without `scope_claim_paths`, because a minted token's scopes are the ones the grant allows. Paths are dotted (`realm_access.roles`); a list claim is an array of strings or a space-separated string.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `attribute_claim_mappings` | map&lt;string, string&gt; | `{}` | String claims copied into `identity.attributes`, as `{claim path: attribute name}`, for example `{acr: acr}`. The attributes the gateway sets itself (`client_id`, `idp`, `token_issuer`, `email`, `actor`, `tenant`, `amr`, the `grant_type`, `grant_id` and `auth_time` of interactive sign-in, `dpop_jkt` of a token presented with a DPoP proof, `authorization_details` and `authorization_details_types` of a token limited to authorization details, and every name starting with `subject_token`, which it reserves for a credential issuer) cannot be mapped to. |
| `group_claim_paths` | array&lt;string&gt; | `[]` | Claims whose values become `identity.groups`, in order, without duplicates. |
| `role_claim_paths` | array&lt;string&gt; | `[]` | Claims whose values become `identity.roles`, before any `client_roles` of the client. |
| `subject_claim` | string | `"sub"` | The string claim that identifies the user: the minted token's `sub` and the principal's subject. An ID-JAG without it is refused (`invalid_grant`). `act` (the actor, never the user) and claims that identify no user (`client_id`, `iss`, `aud`, `jti`) are refused. A claim other than `sub`, such as `email`, can be reassigned to another person by the IdP. |

### `TrustedIdpConfig`

One enterprise IdP trusted to issue ID-JAGs.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `allow_private_network` | boolean | `false` | Local-development escape hatch: permit `http://` and private/loopback IdP addresses, including a host name that resolves to one. Production deployments leave this `false`. |
| `allowed_algs` | array&lt;string&gt; | (see type) | JWS algorithms accepted on this IdP's ID-JAGs: any of `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ES256`, `ES384`, `EdDSA`, and by default all of them. An assertion signed with another algorithm is refused (`invalid_grant`). HMAC algorithms are never accepted. List only the IdP's own algorithm to refuse any other (Okta signs with `RS256`). With `login`, the same list applies to the ID tokens of sign-in. |
| `allowed_clients` | array&lt;string&gt; | `[]` | The clients this IdP may issue ID-JAGs for, and with `login` the clients whose users may sign in through it: `clients[].client_id` values, or metadata document URLs that `client_id_metadata_documents.allowed_hosts` admits. An assertion from this IdP presented by another client is refused (`invalid_grant`). A dynamically registered client never satisfies a non-empty list. Empty = every client. |
| `allowed_hosts` | array&lt;string&gt; | `[]` | Optional host allowlist for discovery/JWKS fetches (exact or subdomain match). Empty = any public host. |
| `claim_mappings` | [`TrustedIdpClaimMappingConfig`](#trustedidpclaimmappingconfig) | (see type) | Which ID-JAG claims (and, with `login`, ID token claims) name the user and become their groups, roles and attributes. The mapped values travel in the minted access token, so `identity.groups`, `identity.roles` and `identity.attributes` in `governance.policy` see them on every MCP request made with it. Okta's published ID-JAGs carry no group claim, so there is nothing to map groups from; policy can match Okta callers on `identity.attributes['client_id']`, and on `['email']` when the ID-JAG carries one. |
| `issuer` | string |  | The IdP's issuer identifier, compared exactly (a trailing `/` included) against the ID-JAG `iss` claim and against the `issuer` of the IdP's discovery document. Okta's org authorization server issues ID-JAGs as `https://{yourOktaDomain}`, without a trailing `/`. |
| `jwks` | any |  | The IdP's JSON Web Key Set (RFC 7517), inline: an object with a `keys` array, or the same document as a JSON string (for example `${env.IDP_JWKS}`). For an IdP the gateway cannot reach: no discovery or JWKS request is made, and a key rotation at the IdP needs a config change. Mutually exclusive with `jwks_uri`. |
| `jwks_uri` | string (optional) |  | JWKS endpoint override. When neither this nor `jwks` is set, the JWKS URI is taken from the IdP's OIDC discovery document (`{issuer}/.well-known/openid-configuration`) or, when the IdP serves none, from its RFC 8414 metadata (`/.well-known/oauth-authorization-server`); the document's `issuer` must equal `issuer`. Fetched keys are reused for 5 minutes; while the IdP cannot be reached or answers with a server error, a timeout or a rate limit, the last key set that was fetched keeps verifying for up to an hour, after which redemption answers `temporarily_unavailable`. Any other client error is a configuration problem, which redemption names (`invalid_grant`). Redirects and responses above 1 MiB are refused. |
| `login` | [`TrustedIdpLoginConfig`](#trustedidploginconfig) (optional) |  | The gateway's OIDC client at this IdP, which turns on interactive sign-in through it (at most one entry). Its users are the same principals as this IdP's ID-JAG users, and the IdP keeps accepting ID-JAGs. |
| `principal_issuer` | string (optional) |  | Make this IdP's users the same principals as the SSO users of the OIDC provider with this issuer (`governance.access.oidc_oauth` or the `dev.mcpg.identity.oidc` plugin), such as the Okta custom authorization server that signs the enterprise's SSO access tokens. An EMA caller is then reported with `identity.issuer` set to this value and `identity.auth_provider` set to `oidc_oauth:<this value>`, exactly as that provider reports its own users, so sessions, tasks, idempotency and quotas are shared between the two ways in, provided both name the user with the same subject (see `claim_mappings.subject_claim`, and the provider's own `subject_claim`; for Okta, `uid` there and the default `sub` here). Tell EMA callers apart by `identity.attributes['token_issuer']`. Unset: principals are namespaced by this IdP's `issuer`, with `auth_provider` `ema`. No two IdPs may share a value. |
| `required_tenant` | string (optional) |  | For a multi-tenant IdP: the `tenant` claim every ID-JAG (and, with `login`, every ID token) from it must carry, compared exactly. An assertion without it or with another value is refused (`invalid_grant`). Unset, a `tenant` claim is accepted as it comes and joins the principal namespace, since a multi-tenant IdP's `sub` is unique only within a tenant: the caller is reported with `identity.issuer` set to `{issuer}#{tenant}` (unless `principal_issuer` is set). |

### `TrustedIdpLoginConfig`

The gateway's own OIDC client at a trusted IdP (`governance.access.authorization_server.trusted_idps[].login`). Its presence turns interactive sign-in on through that IdP; at most one entry may have it. The IdP's `issuer`, `allowed_hosts`, `allow_private_network`, `allowed_algs` (the ID token signature), `claim_mappings`, `allowed_clients`, `required_tenant` and `principal_issuer` apply to sign-in exactly as to ID-JAGs, so a user who signs in and the same user arriving with an ID-JAG are one principal. The IdP keeps accepting ID-JAGs. Register `{authorization_server.issuer}/oauth/callback` as the sign-in redirect URI of this client at the IdP (`mcpg config check` prints it). For Okta Cross App Access the issuer is the org authorization server (`https://{org}.okta.com`) and this client is the OIDC app linked to the AI agent. Requires a license with the `sso.interactive_login` feature.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `assertion_audience` | [`LoginAssertionAudience`](#loginassertionaudience) (optional) |  | `private_key_jwt`: the assertion's `aud`: `token_endpoint` (the default: the URL of the endpoint the assertion is posted to, the token endpoint or, when a stored sign-in is revoked, the revocation endpoint, as Okta requires) or `issuer` (the IdP's issuer identifier). |
| `authorization_endpoint` | string (optional) |  | The IdP authorization endpoint. Unless this, `token_endpoint` and `revocation_endpoint` are all set, the endpoints are read from the IdP's OIDC discovery document (`{issuer}/.well-known/ openid-configuration`, then the RFC 8414 form), whose `issuer` must equal the configured one exactly. Each endpoint must be `https://` on the entry's `allowed_hosts` (`http://` and private addresses only with `allow_private_network`). |
| `authorize_params` | map&lt;string, string&gt; | `{}` | Extra parameters for the IdP authorization request, such as `acr_values` or `domain_hint`. The parameters the gateway sets itself (`response_type`, `client_id`, `redirect_uri`, `scope`, `state`, `nonce`, `code_challenge`, `code_challenge_method`, `request`, `request_uri`, `response_mode`, `prompt`, `max_age`, `login_hint`) are refused. |
| `client_auth` | [`LoginClientAuth`](#loginclientauth) (optional) |  | How the gateway authenticates at the IdP token endpoint: `client_secret_basic`, `client_secret_post` or `private_key_jwt`. Defaults to `private_key_jwt` when `private_key` is set and to `client_secret_basic` when `client_secret` is set. A pre-registered client is always confidential, so a stolen IdP refresh token is useless without this credential. Without `client_id` only `private_key_jwt` applies (the document publishes the public key); with no `private_key` there the gateway is a public client (`token_endpoint_auth_method: none`) that relies on PKCE alone. |
| `client_id` | string (optional) |  | The client identifier the IdP issued to the gateway (1–255 characters): a pre-registered client, which the gateway always prefers. Unset, the gateway's client id is the URL of its own Client ID Metadata Document (`interactive.client_metadata_document`), `{authorization_server.issuer}/oauth/client-metadata.json`, and a sign-in proceeds only while the IdP's discovery document advertises `client_id_metadata_document_supported: true`. That needs an `https://` issuer, the document enabled and at least one endpoint left to discovery. |
| `client_secret` | string (optional) |  | Shared secret for the two secret methods, at least 16 bytes. Supply via `${secret.NAME}` or `${env.X}`. Set this or `private_key`, not both. Needs `client_id`: a metadata document cannot carry a shared secret. |
| `display_name` | string (optional) |  | The IdP's name on the consent and connect pages (1–60 characters). Defaults to the IdP's host. |
| `key_id` | string (optional) |  | `private_key_jwt`: the `kid` header of the client assertion (at most 128 characters). Unset, the assertion carries no `kid`. |
| `max_age_secs` | integer (optional) |  | Longest time since the user last authenticated at the IdP that a sign-in accepts, in seconds (0–86400). Sent as `max_age`; the ID token must then carry `auth_time`. Unset, any session is accepted. |
| `private_key` | string (optional) |  | `private_key_jwt`: the PEM private key the client assertion is signed with (PKCS#8, or PKCS#1 for RSA), parsed and trial-signed at load. Supply via `${secret.NAME}`, which reads the file verbatim, or `${env.X}`. |
| `revocation_endpoint` | string (optional) |  | The IdP's RFC 7009 revocation endpoint, where a replaced or abandoned IdP refresh token is revoked. See `authorization_endpoint`. |
| `scopes` | array&lt;string&gt; | (see type) | Scopes requested at the IdP. Must include `openid`; at most 20, each once. Without `offline_access` the IdP issues no refresh token, so the gateway issues none while `refresh_tokens. revalidate_with_idp` is on and `idp_refresh_token` federations cannot work. |
| `signing_alg` | [`LoginSigningAlg`](#loginsigningalg) (optional) |  | `private_key_jwt`: the assertion's JWS algorithm, `RS256`, `PS256`, `ES256` or `EdDSA`. Defaults to the one the key type implies (RSA: `RS256`, P-256: `ES256`, Ed25519: `EdDSA`); a value the key cannot sign with is refused at load. |
| `timeout_ms` | integer | `5000` | Timeout of each request to the IdP, in milliseconds (500–10000). |
| `token_endpoint` | string (optional) |  | The IdP token endpoint, where authorization codes are redeemed and the stored sign-in is refreshed. See `authorization_endpoint`. |

### `TrustedKeyConfig`

One trusted-key entry inside `SignatureConfig.trusted_keys`.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `id` | string |  | Operator-chosen id for the key (audit-trail label). |
| `pem` | string |  | PEM-encoded public key. Multi-line literal in YAML. |

### `TunnelConfig`

Reverse-tunnel egress config. The gateway dials out to a relay and answers tunnelled MCP traffic through its own request path.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `enabled` | boolean | `false` | Master switch. `false` (default) dials no tunnel. |
| `exposure` | [`TunnelExposure`](#tunnelexposure) | `"public"` | `public` allocates a `<id>.tunnels.mcpg.cloud` URL (dev preview, third-party MCP clients); `private` (federation-only) allocates no public address and is reachable only as a `tunnel://` federation upstream from the same org. |
| `mode` | [`TunnelTrustMode`](#tunneltrustmode) | `"relay_terminated"` | `relay_terminated` (the relay sees plaintext) or `e2ee` (relay splices ciphertext — requires `private` exposure, mcpg-to-mcpg only). |
| `name` | string (optional) |  | Optional stable tunnel name, held by one gateway at a time within the org. When unset, the tunnel is named after this gateway's instance uid, which changes on every restart. A `public` tunnel's name is its host label (`<name>.tunnels.mcpg.cloud`), so it must be one DNS label: 1 to 63 letters, digits and `-`, neither starting nor ending with `-`, compared lowercase. The relay refuses any other public name with `tunnel_name_invalid`. |
| `relay_url` | string | `"wss://relay.tunnels.mcpg.cloud"` | Relay endpoint to dial (e.g. `wss://relay.tunnels.mcpg.cloud`). |

### `TunnelExposure`

Whether a tunnel gets a public hostname.

**Allowed values:**

- `public`
- `private`

### `TunnelFederationConfig`

Reverse-federation ingress config. A `tunnel://<name>/<path>` federation upstream resolves through the relay's federation ingress to `<relay_ingress_url>/federate/<name>/<path>`. This gateway authenticates its ORG to the relay with the `token` field below (carried in the `X-MCPG-Tunnel-Token` header, which the relay consumes and never forwards); the end-user's `Authorization` bearer flows through, untouched, to the tunnelled gateway as the MCP caller identity.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `relay_ingress_url` | string |  | Relay federation-ingress base URL, e.g. `https://relay.tunnels.mcpg.cloud`. Must be `http(s)`. |
| `token` | string (optional) |  | Org token presented to the relay in `X-MCPG-Tunnel-Token`. When unset, the gateway falls back to the `MCPG_TUNNEL_TOKEN` environment variable (the same org token used for egress dial), so a gateway that both dials and federates needs the token in one place. Supports `${env.X}`. |

### `TunnelTrustMode`

Who can read tunnelled payloads.

**Allowed values:**

- `relay_terminated`
- `e2ee`

### `UiGroup`

A labelled group of fields in a form/detail layout.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `fields` | array&lt;string&gt; |  |  |
| `label` | string |  |  |

### `UiSchema`

Widget/layout overlay — the tight mcpg-native uiSchema subset.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `groups` | array&lt;[`UiGroup`](#uigroup)&gt; (optional) |  | Labelled field groups / sections. |
| `order` | array&lt;string&gt; (optional) |  | Explicit field render order. |
| `widgets` | map&lt;string, [`UiWidget`](#uiwidget)&gt; |  | field-path → widget specification. |

### `UiWidget`

How a single field renders, plus its client-evaluated rules.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `enum_from` | [`EnumSource`](#enumsource) (optional) |  | Options sourced from a sibling tool result (via the action proxy). |
| `help` | string (optional) |  |  |
| `label` | string (optional) |  |  |
| `placeholder` | string (optional) |  |  |
| `required_if` | string (optional) |  | Client-evaluated conditional-required expression. |
| `visible_if` | string (optional) |  | Client-evaluated visibility expression. |
| `widget` | [`WidgetKind`](#widgetkind) |  |  |

### `UnsubscribeUnknown`

The answer to an `events/unsubscribe` naming no live subscription.

**Variants:**

- **`ok`** — `{}`, the same answer as for a subscription that existed.

- **`not_found`** — `NotFound` with `data.kind: "subscription"`.

### `UpstreamConfig`

Upstream connection details.

MCPG connects to the upstream as an MCP 2026-07-28 client: it sends `server/discover` at connect and refuses an upstream whose `supportedVersions` leave out `2026-07-28`. Every request carries the per-request `_meta` identity; over `streamable_http` it also carries the `Mcp-Method` / `Mcp-Name` / `Mcp-Param-{Name}` routing headers.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `args` | array&lt;string&gt; | `[]` | Arguments passed to the stdio `command`. |
| `auth` | [`AuthConfig`](#authconfig) | (see type) | How MCPG authenticates to the upstream. |
| `command` | string (optional) |  | Command to spawn for the `stdio` transport (ignored otherwise). |
| `env` | map&lt;string, string&gt; | `{}` | Extra environment for the stdio `command`. |
| `headers` | map&lt;string, string&gt; |  | Static request headers sent on every upstream call (API-key style upstreams, e.g. `X-API-Key`); values support `${env.X}`. Reserved protocol headers (`authorization`, `mcp-*`, `content-type`, `accept`) are rejected — auth goes through `auth`, the wire headers stay MCPG's. |
| `transport` | [`UpstreamTransport`](#upstreamtransport) | `"streamable_http"` | Wire transport. |
| `upstream_safety` | [`UpstreamSafetyConfig`](#upstreamsafetyconfig) | (see type) | SSRF / DNS-rebinding posture (http) + local-exec posture (stdio). |
| `url` | string | `""` | Base MCP endpoint URL (the upstream's `/mcp`). Required for the `streamable_http` transport; unused (empty) for `stdio`. |

### `UpstreamEventDelivery`

The upstream delivery mode of an imported event type.

**Variants:**

- **`auto`** — `webhook` when the type offers it and the gateway has a public address (`gateway.server.canonical_url`, or a public tunnel), else `push` when offered, else `poll`.

- **`webhook`** — An upstream webhook subscription per upstream subscription, delivering to `/webhooks/mcp-events/{federation}/{id}` on this gateway.

- **`push`** — One `events/stream` per upstream subscription.

- **`poll`** — An `events/poll` loop per upstream subscription.

### `UpstreamEventSharing`

Whose upstream subscriptions serve the subscribers of an imported type.

**Variants:**

- **`fan_in`** — One upstream subscription per set of arguments, held with the federation's catalogue credential, shared by every subscriber of those arguments.

- **`per_principal`** — One upstream subscription per subscriber and set of arguments, held with that subscriber's own upstream credential, minted from their stored sign-in. Needs `auth.mode: oauth_impersonation` with `subject_token: idp_refresh_token` or `idp_id_token`.

### `UpstreamSafetyConfig`

SSRF / DNS-rebinding posture for the upstream URL. Mirrors the HTTP binding's guard (`runtime/safe_dns.rs`).

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `allow_insecure_http` | boolean | `false` | Permit `http://` (non-TLS) upstreams. |
| `allow_private_backends` | boolean | `false` | Permit private / loopback upstream addresses. |
| `allow_stdio` | boolean | `false` | Permit the `stdio` transport, which spawns a local child process (arbitrary local execution — default-deny). |

### `UpstreamTransport`

Upstream wire transport.

**Variants:**

- **`streamable_http`** — MCP Streamable HTTP (POST + SSE).

- **`stdio`** — Local stdio child process.

### `UsageReportingConfig`

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `enabled` | boolean | `false` | Send the anonymous adoption ping. Defaults to `false`. `DO_NOT_TRACK=1` / `MCPG_TELEMETRY=off` disable regardless. |
| `endpoint` | string | `"https://telemetry.mcpg.dev/v1/usage"` | Ingest endpoint (HTTPS). Self-hostable — point it at your own collector. |

### `VariableCompletionSource`

Per-template-variable completion source.

The bare-list shorthand stays valid (post-launch shipping shape): `variable_completions: { region: ["us-east-1", "us-west-2"] }` is read by the `BareList` arm and treated as if the operator had written `{ kind: static, values: [...] }`. The tagged form is the new shape — `kind: dynamic` introduces backend dispatch.

Type: array&lt;string&gt; | [`TaggedVariableCompletionSource`](#taggedvariablecompletionsource)

### `VerificationConfig`

**Variants:**

- **`(unnamed variant)`**
  - `allow_hmac`: boolean
  - `allowed_algs`: array&lt;string&gt;
  - `kind`: string
  - `max_staleness_secs`: integer
  - `refresh_interval_secs`: integer
  - `timeout_ms`: integer

- **`(unnamed variant)`**
  - `client_id`: string
  - `client_secret_ref`: string
  - `introspection_url`: string
  - `kind`: string
  - `timeout_ms`: integer

- **`(unnamed variant)`** — JWTs are verified against the JWKS; opaque tokens are introspected.
  - `allow_hmac`: boolean
  - `allowed_algs`: array&lt;string&gt;
  - `client_id`: string
  - `client_secret_ref`: string
  - `introspection_timeout_ms`: integer
  - `introspection_url`: string
  - `kind`: string
  - `max_staleness_secs`: integer
  - `refresh_interval_secs`: integer
  - `timeout_ms`: integer

### `VerificationMode`

A proof of intent a callback endpoint may give.

**Variants:**

- **`challenge`** — A signed challenge the endpoint echoes in a 2xx response.

- **`allowlist`** — The callback host is on `verification.allowlist`.

- **`well_known`** — The callback's origin publishes `/.well-known/mcp-webhook-receiver.json` naming it: `{"callbacks": [...]}`, each entry a URL or a prefix ending in `/`. Provisional: the upstream sketch has not fixed the document's shape.

### `WatchStrategyConfig`

**Variants:**

- **`poll`** — Poll the resource periodically and compare SHA-256 hash.
  - `interval_ms`: integer

- **`nats_topic`** — Subscribe to a NATS subject — any message means the resource changed.
  - `subject`: string

- **`kafka_topic`** — Subscribe to a Kafka topic — any message means the resource changed.
  - `group_id`: string (optional)
  - `topic`: string

- **`webhook`** — Receive webhook POSTs from 3rd-party systems. MCPG exposes `/webhooks/resource-updated/{token}` and triggers `notifications/resources/updated` when a POST is received.
  - `previous_tokens`: array&lt;string&gt;
  - `token`: string

- **`sql_polling`** — SQL polling watch — `dev.mcpg.watch.sql_polling` plugin runs a scalar tracking query on a cadence and emits an event when the returned scalar advances. Spec mirrors the `[bindings.sql]` shape (`driver`, `url`, optional `pool` / `session_vars`, required `query` block, `interval_ms`); see the SQL binding plugin docs for the full field list. Pass-through here keeps the spec the single source of truth in the plugin crate.

- **`postgres_listen_notify`** — Postgres LISTEN/NOTIFY watch — `dev.mcpg.watch.postgres_listen_notify` plugin holds one dedicated connection per watch and re-emits NOTIFY payloads. Far lower overhead than polling for change-feed-style sources.
  - `channel`: string
  - `uri_match`: [`PostgresUriMatch`](#postgresurimatch) (optional)
  - `url`: string

- **`plugin`** — Generic escape hatch — delegate to ANY loaded `watch_strategy` plugin by its `kind()` discriminator. Use this for custom watch plugins that have no dedicated typed variant above (e.g. the Twilio plugin's `twilio_inbound` strategy). The remaining fields flatten into the spec passed to the plugin's `watch()`, so the plugin owns and validates its own spec schema. As in every strategy, `${env.X}`, `${secret.X}` and secret provider URIs in its strings are resolved first.
  - `kind`: string

### `WebhookEgressConfig`

`events.webhook.egress:` — the client that reaches callback URLs. It resolves the host on every attempt, refuses a host when any address is not globally routable, connects to the checked address, and never follows a redirect.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `allow_private_backends` | boolean | `false` | Admit callback hosts outside the public internet. For self-hosted deployments that deliver inside their own network. Default `false`. |
| `allowed_ports` | array&lt;integer&gt; | `[]` | Ports a callback URL may name. Empty (default) allows any port. |
| `attempt_timeout_ms` | integer | `10000` | Time allowed for one whole request, in milliseconds. Default 10 000. |
| `connect_timeout_ms` | integer | `3000` | Time allowed to open a connection, in milliseconds. Default 3 000. |
| `deny_hosts` | array&lt;string&gt; | `[]` | Hosts never contacted: a domain (with every name under it) or an IP address. Applies to existing subscriptions from their next delivery. |
| `probe_url` | string (optional) |  | A URL fetched with `GET`, through this egress policy, when webhook delivery starts and whenever the egress settings change. Any HTTP answer shows callbacks are reachable and sets `mcpg_events_egress_probe_ok` to `1`; no answer sets it to `0` and logs a warning. Must pass the policy above. Omitted, no probe. |

### `WebhookLimitsConfig`

`events.webhook.limits:` — subscription and delivery limits. A subscribe past a subscription limit answers `ResourceExhausted` naming the limit.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `per_host_concurrency` | integer | `8` | Concurrent delivery requests to one callback host. Default 8. |
| `per_principal` | integer | `100` | Subscriptions one principal may hold. Default 100. |
| `per_principal_callback_hosts` | integer | `5` | Distinct callback hosts one principal may name. Default 5. |
| `per_subscription_in_flight` | integer | `4` | Deliveries of one subscription in flight at once. Default 4. |
| `per_type` | integer | `5000` | Subscriptions on one event type. Default 5 000. |
| `total` | integer | `10000` | Subscriptions on this gateway. Default 10 000. |

### `WebhookRetryConfig`

`events.webhook.retry:` — retries of one delivery. A `410` or `413` answer is never retried.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `honor_retry_after` | boolean | `true` | Wait as long as a `Retry-After` answer asks, inside the window. Default `true`. |
| `max_attempts` | integer | `5` | Attempts per delivery, the first included. Default 5. |
| `window_ms` | integer | `900000` | Time after the first attempt within which retries happen, in milliseconds. Default 900 000 (15 minutes). On a gateway a control plane manages, the plan's retry window is the most it can be. |

### `WebhookSigningKeyConfig`

One key of `events.webhook.signing_keys`.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `kid` | string (optional) |  | Key identifier, published with the public key. Defaults to the RFC 7638 thumbprint of the key. |
| `private_key` | string |  | The Ed25519 private key in PKCS#8 PEM (`-----BEGIN PRIVATE KEY-----`, as `openssl genpkey -algorithm ed25519` writes it). Supply via `${secret.NAME}` or `${env.X}`. |

### `WebhookSuspensionConfig`

`events.webhook.suspension:` — when failing deliveries suspend a subscription. A refresh reactivates it.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `drop_no_expiry_after_ms` | integer | `604800000` | How long a suspended subscription with no expiry is kept before it is dropped, in milliseconds. Default 604 800 000 (7 days). |
| `failure_rate` | [`FailureRate`](#failurerate) | `0.95` | Share of failed attempts within `window_ms` that suspends delivery, greater than 0 and at most 1. Default 0.95. |
| `min_attempts` | integer | `100` | Fewest attempts within the window before the rate counts. Default 100. |
| `window_ms` | integer | `3600000` | The window the failure rate is measured over, in milliseconds. Default 3 600 000 (1 hour). |

### `WebhookTtlConfig`

`events.webhook.ttl:` — subscription grant lifetimes.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `allow_no_expiry` | boolean | `false` | Grant a subscription with no expiry when the client sends `ttlMs: null`. Off by default, when such a request receives a `max_ms` grant instead. |
| `clamp_to_token_expiry` | boolean | `true` | Never grant past the expiry of the subscriber's access token, when it is known (never below `min_ms`). Default `true`. |
| `default_ms` | integer | `3600000` | Grant for a subscribe that sends no `ttlMs`, in milliseconds. Default 3 600 000 (1 hour). |
| `max_ms` | integer | `86400000` | Longest grant; a longer `ttlMs` is lowered to it. Default 86 400 000 (24 hours). |
| `min_ms` | integer | `300000` | Shortest grant; a shorter `ttlMs` is raised to it. Default 300 000 (5 minutes). |

### `WebhookVerificationConfig`

`events.webhook.verification:` — how a callback endpoint proves it wants the deliveries before the first one.

| Field | Type | Default | Summary |
| --- | --- | --- | --- |
| `allowlist` | array&lt;string&gt; | `[]` | Callback hosts admitted without a challenge when `modes` lists `allowlist`. |
| `cache_ttl_ms` | integer | `86400000` | How long a passed verification is reused for the same principal and callback URL, in milliseconds. Default 86 400 000 (24 hours). |
| `modes` | array&lt;[`VerificationMode`](#verificationmode)&gt; | (see type) | Accepted proofs. `challenge` (default, and always required) POSTs a signed challenge that the endpoint echoes; `allowlist` also admits the hosts in `allowlist` without one; `well_known` admits a callback its origin's receiver document names. |
| `per_host_in_flight` | integer | `3` | Challenge requests in flight to one callback host. Default 3. |
| `per_host_per_min` | integer | `6` | Challenge requests per callback host per minute, across the cluster. Default 6. |
| `timeout_ms` | integer | `10000` | Time allowed for a challenge request, in milliseconds. Default 10 000. |

### `WidgetKind`

The closed widget vocabulary.

**Variants:**

- **`text`**

- **`array`** — Repeatable list of scalar inputs → a JSON array value.
