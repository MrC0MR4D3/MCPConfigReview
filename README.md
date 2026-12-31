# MCP Config Review

**Review a proposed MCP configuration before you trust it.** A small, offline
Python CLI that compares two explicitly supplied MCP configuration files and
produces a value-free change report. It never launches servers, connects to
endpoints, checks credentials, reads referenced files, or scans your computer.

MCP integrations can execute local code or use access tokens; treating changes
to their configuration like dependency changes is a sensible review step.
This tool is intentionally narrower than runtime scanners: the report omits
all input names, paths, commands, argument values, URLs, headers, environment
variable names, secrets and hashes. Even a change from one secret to another
is flagged by category without displaying either.

## Quick start

Python 3.11+; no runtime dependencies. Clone or download the source, then run:

```sh
python -m mcp_config_review examples/baseline.json examples/proposed.json
python -m mcp_config_review examples/baseline.json examples/proposed.json --json
```

Both examples are fictional and show changes, so exit code 1 is expected. To
install locally, run `python -m pip install .`, then use `mcp-config-review`.

Provide an approved baseline and a candidate config. Supported server maps:
`mcpServers` in strict JSON (common portable MCP format), `servers` in
strict JSON (editor-based format), or `mcp_servers` in TOML (e.g. Codex-style).
Additional per-server settings are compared under an "other_settings" category.
JSON with comments/trailing commas is not supported. Ambiguous server sections,
duplicate JSON keys, malformed files and malformed server entries fail closed.

## What the report does

- Reports added, removed, changed and unchanged servers. Server numbers follow
  the sorted union of server identifiers from both files. The identifiers
  themselves never appear. Use the files locally if you need to map a number
  back to a server.
- Identifies which categories changed: launcher, arguments, environment, headers,
  endpoint, tools, working directory, transport, sandbox, environment file,
  enabled state and other settings.
- Adds conservative review flags for shell launchers, remote non-loopback
  HTTP, malformed URLs, URL credentials/query strings, likely literal
  sensitive environment/header values, wildcard tools, explicit disabled
  sandboxing, and environment file references. These are prompts for a human
  review, not confirmed vulnerabilities.
- Reports previous, current, and newly introduced flags. JSON output contains
  fixed labels, numbers and booleans only; no input strings are copied into
  it. Review reports before sharing: counts and categories themselves disclose
  configuration structure.

Exit codes: 0 = no config changes or current review flags, 1 = changed or
flagged configuration, 2 = invalid/unreadable input.

## Design and limits

This is an AI-assisted early-stage OSS utility, not an audited security
product. It analyzes only fields in the supplied server maps and does not
assess global permissions, external files, runtime behavior, package
authenticity, prompt injection, OAuth scopes, actual network destinations, or
whether a server is safe. References are not expanded. Literal-secret warnings
are heuristic, not an exhaustive secret detector. It will not discover
unapproved servers outside the files you provide. No network, subprocesses,
telemetry or auto-discovery. Per-file limit 1 MiB; nesting and node count capped.

## Why review MCP configuration?

- [MCP security best practices](https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices)
- [OWASP MCP security cheat sheet](https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html)
- [VS Code MCP configuration reference](https://code.visualstudio.com/docs/agents/reference/mcp-configuration)

## Development

```sh
python -m unittest discover -s tests -v
```

Contributions welcome: use synthetic config fixtures and include regression
tests. Never attach real configuration secrets to issues. See LICENSE.
