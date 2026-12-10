# Contributing to clairvoy

Three paths, depending on whether you want to verify existing data, file a structured report, or submit YAML directly:

| Path | What you do | Best for |
| --- | --- | --- |
| **Verify / fix form** | Fill in [`verify-or-fix`](./.github/ISSUE_TEMPLATE/verify-or-fix.yml) with what you observed on your OS, proxy, or SIEM. | Confirming `unverified` entries or reporting inaccuracies without writing YAML. |
| **New entry form** | Fill in [`new-harness`](./.github/ISSUE_TEMPLATE/new-harness.yml) or [`new-endpoint`](./.github/ISSUE_TEMPLATE/new-endpoint.yml). | Suggesting missing tools or domains. |
| **Pull request** | Add, verify, or update YAML under `harnesses/`, `providers/`, `endpoints/`, or `conventions/`. | Engineers, repeat contributors. |

---

## Repository structure

In `clairvoy`, a **harness** is any client application, CLI, IDE, extension, or agent runtime that wraps model inference with user interaction, local state, or tool execution.

- `harnesses/<id>.yaml` — One file per AI harness. Multi-surface products that share local config (e.g., `kiro` IDE + `kiro-cli`, `codex` CLI + Desktop, `antigravity` IDE + `agy` CLI) share one file via `surfaces[]`.
- `providers/<id>.yaml` — Organizations operating AI network infrastructure.
- `endpoints/<provider>.yaml` — Hostnames/patterns operated by `<provider>`.
- `conventions/<id>.yaml` — Shared cross-harness standards (e.g., `agent-skills`, `agents-md`, `mcp-workspace-json`).
- `state/endpoint-enrichment.json` — Machine-managed DNS/TLS SAN probe results updated by nightly CI (never edit manually).

---

## Adding a harness (the 10-minute version)

1. Check [`schemas/harness.schema.json`](./schemas/harness.schema.json) and reference examples [`harnesses/claude-code.yaml`](./harnesses/claude-code.yaml) and [`harnesses/codex.yaml`](./harnesses/codex.yaml).
2. If the harness talks to a dedicated vendor cloud not yet in `providers/`, add `providers/<id>.yaml` and `endpoints/<id>.yaml` first.
3. Create `harnesses/<id>.yaml` starting with `# yaml-language-server: $schema=../schemas/harness.schema.json`:

```yaml
# yaml-language-server: $schema=../schemas/harness.schema.json
id: my-harness
name: My Harness
vendor: my-vendor
homepage: https://my-harness.dev
open_source: true
categories:
  - coding_assistant
surfaces:
  - cli
supports_conventions:
  - agent-skills
  - agents-md

installations:
  - surface: cli
    method: npm
    os: [macos, linux, windows]
    package_id: "@my-vendor/my-harness"
    process_names: [my-harness, node]
    confidence: verified_docs

artifacts:
  - type: mcp_config
    scope: user
    format: json
    paths:
      unix:
        - ~/.my-harness/mcp.json
      windows:
        - "%USERPROFILE%\\.my-harness\\mcp.json"
    confidence: verified_docs

byok_providers:
  - anthropic
  - openai
supports_local_endpoints: true

sources:
  - https://my-harness.dev/docs
```

4. Validate and rebuild `dist/` locally (if Go `1.26+` is installed):

```bash
go run ./cmd/clairvoy validate
go run ./cmd/clairvoy build
go test ./...
```

---

## Canonical path token rules

`clairvoy validate` (or `clv validate`) enforces canonical path prefixes so compiled SIEM and osquery outputs never leak user-specific or unparseable paths:

- **Forbidden everywhere:** `$HOME`, `${HOME}`, `/Users/<name>`, `/home/<name>`, `C:\Users\<name>`.
- **Unix keys (`unix`, `macos`, `linux`):** Must use forward slashes `/` and start with `~/`, `/`, `<workspace>/`, or (for `macos` `credentials` only) `keychain:`. Use `unix:` when macOS and Linux share the exact same path; never combine `unix` with `macos` or `linux` in the same `paths` block.
- **Windows key (`windows`):** Filesystem paths must use backslashes `\` and start with `%USERPROFILE%\`, `%LOCALAPPDATA%\`, `%APPDATA%\`, `%PROGRAMFILES%\`, `%PROGRAMFILES(X86)%\`, `%PROGRAMDATA%\`, or `<workspace>\`. Non-filesystem stores may use `wincred:` or `registry:`.
- **Workspace-agnostic key (`all`):** Only valid when `scope: workspace`, must start with `<workspace>/`, and cannot be combined with OS keys.
- **Installations (`installations[]`):** If `paths` is present, do not mix `windows` with `macos`/`linux` in `os`—split into separate Unix and Windows entries. Cross-platform `package_id`-only entries (like `npm` or `vscode_extension`) can use `[macos, linux, windows]`.

---

## Decision tables

### `surfaces`
`cli` · `ide` · `desktop_app` · `ide_extension` · `daemon_service` · `web`

### `artifacts[].type`

| Type | What it captures |
| --- | --- |
| `config` | Main user or workspace settings (`settings.json`, `config.toml`) |
| `managed_policy` | Enterprise MDM-enforced lock-down paths (`/Library/Application Support/...`, `/etc/...`) |
| `mcp_config` | MCP server definitions (`mcp.json`, `claude_desktop_config.json`) |
| `skills` | Reusable `SKILL.md` / command directories |
| `plugins_extensions` | Harness plugins, custom subagents, extension packs |
| `rules_instructions` | Steering / prompt files (`CLAUDE.md`, `GEMINI.md`, `.cursor/rules`) |
| `hooks` | Event-triggered shell hooks |
| `credentials` | Token files (`auth.json`, `.credentials.json`) or `keychain:` / `wincred:` entries |
| `transcripts_state` | Local session logs, SQLite state, memory/brain folders |

### `provider_category`

| Value | When the provider/harness is… |
| --- | --- |
| `frontier_lab_api` | A foundation-model lab API (Anthropic, OpenAI, Google AI Studio) |
| `frontier_lab_ui` | A consumer chat surface (`claude.ai`, `chatgpt.com`, `gemini.google.com`) |
| `hyperscaler_ai` | AI on a hyperscaler (AWS Bedrock, Azure OpenAI, GCP Vertex AI) |
| `aggregator` | A multi-model router (OpenRouter, Together, Replicate) |
| `coding_assistant` | A coding-focused IDE, CLI, or extension |
| `meeting_assistant` | A meeting bot vendor (Otter, Read, Fireflies) |
| `embedded_saas_ai` | A SaaS adding AI features |
| `self_hosted` | An on-prem or local runtime (Ollama, LM Studio) |
| `model_hub` | A model registry (Hugging Face) |
| `image_video_gen` | A media generator |
| `agent_platform` | An autonomous agent runner / gateway platform |

### `endpoint_purpose`
`inference` · `web_ui` · `console` · `auth` · `cdn_assets` · `model_download` · `file_upload` · `telemetry`

### `modes[].id`
- `default` — Out-of-the-box vendor configuration
- `byok` or `byok_<vendor>` — User-supplied API key (for open-source multi-provider harnesses, you can also use top-level `byok_providers: [anthropic, openai, ...]`)
- `proxied` — Vendor-side proxy obscuring the underlying model provider
- `self_hosted` — Local model endpoint
- `platform_managed` or `platform_managed_<platform>` — Enterprise hyperscaler routing (`platform_managed_bedrock`, `platform_managed_vertex`)

### `confidence`

Optional in YAML (defaults to `unverified` when omitted, and automatically filled as `unverified` in compiled `dist/` outputs):

| Value | When… |
| --- | --- |
| `verified_observed` | Directly observed and confirmed by a human on a live install, local filesystem, or network capture (set `last_verified: "YYYY-MM-DD"`) |
| `verified_docs` | Human-verified against official vendor docs or source code (link in `sources` and set `last_verified: "YYYY-MM-DD"`) |
| `unverified` | Default for initial drafts or unconfirmed entries awaiting human verification (omit `last_verified` until verified) |

---

## Code of conduct

Be honest about what is verified versus inferred. Never invent endpoints or installation paths, and avoid generic non-AI paths (like bare `~/.env` or `~/.aws/sso/cache`) that create noisy false positives in SIEM/osquery hunting.
