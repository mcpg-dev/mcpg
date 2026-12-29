# MCPG deployment templates

Canonical configurations covering the deployment topologies most operators land on. Each YAML is **valid against the live `AppConfig` schema** — CI runs `mcpg-config check` on every one of them, and you can validate any of them yourself with:

```bash
mcpg config check examples/deployments/<name>.yaml
```

The `mcpg` binary answers `config check` itself, against the schema of the gateway it would boot; the standalone `mcpg-config check` runs the same validation.

Each YAML carries a `# yaml-language-server: $schema=./config.schema.json` header. Open one in VS Code (with the [YAML extension](https://marketplace.visualstudio.com/items?itemName=redhat.vscode-yaml)) or any IntelliJ IDE and you get autocomplete + hover docs sourced from the gateway's own `///` rustdoc — no separate documentation lookup required.

## Pick a template

| Template | Use case |
|---|---|
| [`dev-single-node.yaml`](dev-single-node.yaml) | Local dev. One mock binding, stderr logs, no auth. |
| [`production-single-redis.yaml`](production-single-redis.yaml) | Single-instance prod. Redis-backed cluster primitives, OIDC, file audit. |
| [`production-redis-cluster.yaml`](production-redis-cluster.yaml) | Multi-replica via Redis. Delivery + cancellation buses on Redis pub/sub, per-replica file audit (forward to a SIEM), OTLP traces. |
| [`production-nats-cluster.yaml`](production-nats-cluster.yaml) | NATS JetStream variant of the cluster topology. Pick this when your platform already runs NATS. |
| [`air-gapped.yaml`](air-gapped.yaml) | Zero-outbound deploy. Local plugin tree, static JWKS, file storage, file audit. |
| [`multi-tenant.yaml`](multi-tenant.yaml) | Single gateway, many tenants. Per-tenant session quota, per-tenant rate limit, group-gated admin tools. |
| [`enterprise-managed-auth.yaml`](enterprise-managed-auth.yaml) | Embedded authorization server that redeems Okta Cross App Access (Agent SSO) ID-JAGs for MCP clients such as Claude and VS Code. NATS cluster with a shared single-use ledger. EMA needs no license; the NATS coordinator needs an Enterprise license. |
| [`interactive-login-okta.yaml`](interactive-login-okta.yaml) | Embedded authorization server with Okta: EMA ID-JAGs, interactive sign-in for Claude Code / VS Code / CLIs, and a Cross App Access upstream per user. Enterprise license (`sso.interactive_login`). |
| [`personal-agent-company.yaml`](personal-agent-company.yaml) | The MCP server a Personal Agent Protocol Company lists in its `poppy.json`: the Company's Session Tokens with Bearer and DPoP, `sign_in_required`, `poppy.json`, and a refund tool that the User confirms as an operation before it runs. DPoP needs a license with `oauth.dpop` (Enterprise). |
| [`mcp-apps.yaml`](mcp-apps.yaml) | MCP Apps: front Apps-capable servers (passthrough, capability advertisement, tighten-only CSP) and author UIs from config. |
| [`mcp-events-chatgpt.yaml`](mcp-events-chatgpt.yaml) | MCP Events for a ChatGPT developer-mode test: a cron event type and an on-demand signed inbound type, file stores, and ChatGPT sign-in through the embedded authorization server with a Client ID Metadata Document. Short-lived; non-production license declaration. |

## How they're meant to be used

These are **starting points**, not turnkey configs. Treat each YAML as a layer-zero base, then either:

1. **Copy and edit in place** for a one-off deployment.
2. **Layer overrides via [multi-file config support](https://mcpg.dev/docs/gateway/config-sources)** — combine a base template with environment-specific overrides:

   ```bash
   MCPG_CONFIG=examples/deployments/production-redis-cluster.yaml:./local-overrides.yaml mcpg
   ```

   `local-overrides.yaml` only needs to declare the fields you're changing — objects deep-merge with the base. Lists replace wholesale, so an override that changes `plugins` or an OIDC `providers` list restates the whole list.

## What's not in here

- **`MCPG_*` env vars** — every template has a comment block listing the env vars it expects. The gateway resolves `${env.X}` at config-load time, and `MCPG_*` overrides apply last (after every file).
- **Plugin sourcing** — templates that pull plugins name either the public registry with the tag `protocol-1` (`ghcr.io/mcpg-dev/plugins/<name>:protocol-1`) or a placeholder mirror (`registry.acme.example`). `protocol-1` moves to each new plugin release for plugin protocol 1, and a gateway keeps the build that its plugin cache holds. For production, write the exact version that you tested with your gateway (`:<version>`): a plugin that was built for another plugin interface is refused at boot. To pull through your own registry, list it under `gateway.plugin_registry.mirrors` (a mirror replaces the registry host and keeps the repository path) or point each `oci:` at it — `gateway.plugin_registry.default_registry` applies only to references that name no registry. For fully sealed deploys, pre-stage the artifacts and use `source.path` (see `air-gapped.yaml`).
- **TLS materials** — production templates assume cert/key paths exist on disk. Wire your secret manager / cert-manager into the listed paths.
- **A license token** — the `redis` and `nats` cluster coordinators are licensed plugins. The templates that use one read a license from `/etc/mcpg/license/license.jwt` and refuse to boot without a license that entitles `cluster.*` plugins (Enterprise: high availability is an Enterprise feature). To evaluate one outside production, replace the `license` block with `non_production_use: true`.

## Schema drift

`config.schema.json` in this directory is a snapshot of `AppConfig`'s JSON Schema, generated by `mcpg-config schema`. CI re-generates it and fails on drift, so the IDE autocomplete you see matches the gateway built from the same source. Operators who fork these templates can either:

- Pin to the committed schema (stable, breaks when MCPG bumps a major version with config changes), or
- Regenerate it from the release you run: `mcpg-config schema > config.schema.json`.
