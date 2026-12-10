# clAIrvoy

An open-source catalog of **AI harnesses**, their **host footprints** (installation paths, MCP configs, skills, plugins, hooks, policies, credentials), and their **network endpoints** — designed to plug directly into SIEMs, MDMs, osquery, proxies, and security data lakes so organizations can surface shadow AI usage.

In `clairvoy`, a **harness** is any client application, CLI, IDE, extension, or agent runtime that wraps model inference with user interaction, local state, or tool execution.

Source data lives in human-readable YAML. A self-contained Go CLI validates every entry against JSON Schemas and compiles `dist/` into inverted lookups and flat tables that detection pipelines actually want.

> [!IMPORTANT]
> **Status: Early Draft — Community Verification Needed**
>
> `clairvoy` is an active work-in-progress, not a finished production feed yet. The initial catalog was seeded from public documentation and research, so every entry currently carries `confidence: unverified` until a human verifies it on a real machine or network capture. No single person has every OS, package manager, MDM setup, and AI harness installed—**we need community help to make this production-ready:**
>
> 1. **Verify footprints on your OS** (Windows, Linux, macOS, WSL2) and graduate entries from `unverified` to `verified_observed` or `verified_docs` via a PR or the [**Verify or correct an existing entry**](./.github/ISSUE_TEMPLATE/verify-or-fix.yml) issue form.
> 2. **Confirm live network traffic** (regional inference hosts, OAuth/SSO flows, telemetry, and transcript-sharing domains).
> 3. **Add missing harnesses & local runtimes** (e.g., Ollama, LM Studio, Windsurf, Continue, Zed, JetBrains AI/Junie, Amazon Q, Warp).
> 4. **Field-test `dist/` outputs** in osquery/Fleet, Splunk, Sentinel, proxies, or DuckDB and report false positives or schema improvements.

---

## Repository layout

### `harnesses/`
One YAML file per AI harness. Modeling from the harness outward lets contributors research a single product (its macOS/Windows/Linux install paths, package IDs, MCP/skills/hooks directories, and network modes) in one place, while the build step inverts those relationships for detection.

Trimmed example from [`harnesses/kiro.yaml`](./harnesses/kiro.yaml):

```yaml
id: kiro
name: AWS Kiro
vendor: aws
surfaces: [ide, cli]
supports_conventions: [agents-md, agent-skills]
installations:
  - surface: ide
    method: dmg_pkg
    os: [macos]
    bundle_id: dev.kiro.desktop
    paths: [/Applications/Kiro.app, ~/Applications/Kiro.app]
artifacts:
  - type: mcp_config
    scope: user
    paths:
      unix: ["~/.kiro/settings/mcp.json"]
      windows: ["%USERPROFILE%\\.kiro\\settings\\mcp.json"]
modes:
  - id: default
    description: AWS Kiro managed service endpoints.
    endpoints: [app.kiro.dev, kiro.dev]
```

### `conventions/`
Shared, vendor-neutral filesystem standards read by many harnesses at once (such as `~/.agents/skills`, `AGENTS.md`, or `.mcp.json`). Defining them once avoids copy-paste drift across dozens of harness files and lets analysts distinguish shared supply-chain surfaces from harness-specific paths.

Example from [`conventions/agent-skills.yaml`](./conventions/agent-skills.yaml):

```yaml
id: agent-skills
name: Agent Skills (SKILL.md)
artifacts:
  - type: skills
    scope: user
    format: directory
    paths:
      unix: ["~/.agents/skills"]
      windows: ["%USERPROFILE%\\.agents\\skills"]
```

### `providers/`
Organizations that operate AI network infrastructure (frontier labs, hyperscalers, aggregators, or vendor-hosted backends). Keeping providers separate from harnesses avoids inventing fake cloud metadata for open-source harnesses that only make BYOK or local calls.

Example from [`providers/anthropic.yaml`](./providers/anthropic.yaml):

```yaml
id: anthropic
name: Anthropic
categories: [frontier_lab_api, frontier_lab_ui]
headquarters: US
homepage: https://www.anthropic.com
trust_center: https://trust.anthropic.com
```

### `endpoints/`
Network hostnames and match patterns grouped one file per provider, with purpose (`inference`, `web_ui`, `auth`, `console`, etc.), confidence, and sources. Machine-probed DNS IPs and TLS SANs are stored separately in `state/endpoint-enrichment.json` so nightly CI never creates merge conflicts in human YAML.

Trimmed example from [`endpoints/anthropic.yaml`](./endpoints/anthropic.yaml):

```yaml
- host_pattern: api.anthropic.com
  match_type: exact
  provider: anthropic
  provider_category: frontier_lab_api
  endpoint_purpose: inference
  confidence: unverified
  sources: [https://platform.claude.com/docs/en/api/overview]
```

### `dist/`
Compiled, deterministic outputs built from the YAML sources for downstream tools:

- **`dist/json/`** — Full catalogs plus inverted lookups (`endpoint-to-harnesses.json` and `path-to-harnesses.json`) for answering *"what harness owns this host or path?"*
- **`dist/tables/`** — Flat `.csv` and `.jsonl` tables (`harness_installations`, `harness_artifacts`, `endpoints`) for Splunk, Sentinel, Snowflake, Databricks, and DuckDB.
- **`dist/lists/`** — `domains.txt` and `domains-strict.txt` (excluding `shared_infrastructure: true` hosts) for DNS/proxy lists.
- **`dist/osquery/`** — `clairvoy-ai.pack.json` for macOS bundle IDs, cross-OS file paths, and local agent server listening ports.

Example from `dist/json/path-to-harnesses.json`:

```json
{
  "~/.kiro/settings/mcp.json": [
    {
      "harness_id": "kiro",
      "kind": "artifact",
      "artifact_type": "mcp_config",
      "scope": "user",
      "os": "macos"
    }
  ]
}
```

---

## CLI

`clairvoy` ships a Go CLI (`Go 1.26+`) in `cmd/clairvoy/` along with a short `clv` alias in `cmd/clv/`:

```bash
go run ./cmd/clairvoy validate        # Validate schemas, cross-references, and canonical path tokens
go run ./cmd/clairvoy build           # Compile all dist/ artifacts from YAML sources
go run ./cmd/clairvoy build -c        # Verify dist/ is up to date without modifying files (used in CI)
go run ./cmd/clairvoy resolve --help  # Probe DNS + TLS SANs into state/endpoint-enrichment.json
go run ./cmd/clv validate             # Same CLI via the short 'clv' alias
go test ./...                         # Run unit tests

# Install both `clairvoy` and `clv` binaries into $GOBIN:
go install github.com/internextuals/clairvoy/cmd/...@latest
```

> **YAML-only contributors:** Every YAML file includes a `# yaml-language-server` header pointing to `schemas/*.schema.json`, so editors like VS Code, Cursor, and Zed validate edits live without requiring Go locally.

---

## Contributing

- **Verify or fix an existing entry:** Tested a harness on your OS or spotted an inaccurate path/endpoint? File a [**Verify or correct an existing entry**](./.github/ISSUE_TEMPLATE/verify-or-fix.yml) issue or open a PR upgrading `confidence: unverified` to `verified_observed` / `verified_docs`.
- **Pull request:** Add or update YAML under `harnesses/`, `conventions/`, `providers/`, or `endpoints/` — see [CONTRIBUTING.md](./CONTRIBUTING.md).
- **Suggest new coverage:** Propose a harness or endpoint via [`new-harness.yml`](./.github/ISSUE_TEMPLATE/new-harness.yml) or [`new-endpoint.yml`](./.github/ISSUE_TEMPLATE/new-endpoint.yml).

## License

- **Data** (`providers/`, `endpoints/`, `conventions/`, `harnesses/`, `dist/`) — [CC BY 4.0](./LICENSE)
- **Code & schemas** (`cmd/`, `internal/`, `schemas/`, `.github/`) — [Apache 2.0](./LICENSE-CODE)
