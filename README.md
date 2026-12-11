# rigkit-audit

Your Claude Code settings say `Read(./.env)` is denied. Current Claude Code applies that rule to `cat .env` too, but then the agent runs `python -c "print(open('.env').read())"` through Bash, and the deny rule never sees a file name it recognizes.

`rigkit-audit` is a small MIT CLI that scans a repo's Claude Code and MCP config for gaps like that one. One file, zero dependencies, no network calls. It runs in about a second.

```sh
npx github:rigkit-dev/rigkit-audit .
```

Or clone it and run `node cli.mjs /path/to/repo`. Needs Node.js 22.18 or later.

## Example

```
$ rigkit-audit /path/to/repo
Score: 0/100  Grade: F  (5 findings)
  [HIGH] claude.no-pretool-hook (.claude/settings.json)
    No PreToolUse command hook found.
  [CRITICAL] claude.env-bash-bypass (.claude/settings.json)
    A .env Read denial has no recognized Bash hook coverage.
  [CRITICAL] claude.bypass-permissions (.claude/settings.json)
    Shared settings select permission bypass mode.
  [CRITICAL] mcp.hardcoded-secret (.mcp.json)
    A value resembles a hardcoded token.
  [MEDIUM] mcp.unpinned-npx (.mcp.json)
    An npx auto-install lacks a recognized exact package version.
```

## What it checks

- `.claude/settings.json`: missing PreToolUse hooks, `.env` read denials with no shell coverage, `bypassPermissions` mode
- `.claude/settings.local.json`: local bypass mode
- `.mcp.json`, `mcp.json`, `.cursor/mcp.json`: token-shaped secrets in config, `npx -y` launches without a pinned version

Symlinks, hard links and files over 1 MiB are skipped on purpose, so a hostile repo can't point the scanner somewhere else.

## Options

- `--json` prints the full report as JSON (handy in CI)
- Exit code 0 means the scan ran, even with findings. Exit code 2 means bad usage or an unreadable target.

## Limits

This is a static check. It tells you a hook is configured, not that the hook actually blocks anything. Test your hooks by hand.

## Want the hooks too?

The audit finds the holes. The [RigKit Agent Guardrails Kit](https://rigkit.gumroad.com/l/agent-guardrails-kit) closes them: PreToolUse policy hooks for Claude Code and Codex, a runaway-loop circuit breaker, an MCP handler wrapper and JSONL audit logs. TypeScript, zero runtime deps, 41 tests.

Building your own MCP server? See the [RigKit MCP Server Kit](https://rigkit.gumroad.com/l/mcp-server-kit).

## License

MIT
