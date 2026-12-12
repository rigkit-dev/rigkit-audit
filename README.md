# rigkit-audit

Your Claude Code settings say `Read(./.env)` is denied. Current Claude Code applies that rule to `cat .env` too, but then the agent runs `python -c "print(open('.env').read())"` through Bash. The [permissions docs](https://code.claude.com/docs/en/permissions) say it plainly: Read deny rules don't cover a script that opens the file itself.

`rigkit-audit` is a small MIT CLI that scans a repo's Claude Code and MCP config for gaps like that one. One file, zero dependencies, no network calls. It runs in about a second.

```sh
npx github:rigkit-dev/rigkit-audit .
```

That runs the current `main`. To pin a release, use `npx github:rigkit-dev/rigkit-audit#v1.0.1 .` instead. Or clone it and run `node cli.mjs /path/to/repo`. Needs Node.js 22.18 or later.

## Example

```
$ node cli.mjs /path/to/repo
rigkit-audit - /path/to/repo
Score: 0/100  Grade: F  (5 findings)
  [HIGH] claude.no-pretool-hook (.claude/settings.json)
    No PreToolUse command hook found.
    Fix: Configure and verify a local policy hook.
  [CRITICAL] claude.env-bash-bypass (.claude/settings.json)
    A .env Read denial has no recognized Bash hook coverage.
    Fix: Check Bash permissions and verify shell guardrails separately.
  [CRITICAL] claude.bypass-permissions (.claude/settings.json)
    Shared settings select permission bypass mode.
    Fix: Use a permission mode appropriate to your workload.
  [CRITICAL] mcp.hardcoded-secret (.mcp.json)
    A value resembles a hardcoded token.
    Fix: Inject credentials through the environment or a secret manager.
  [MEDIUM] mcp.unpinned-npx (.mcp.json)
    An npx auto-install lacks a recognized exact package version.
    Fix: Pin each auto-installed package to an exact version.
```

## What it checks

- `.claude/settings.json`: missing file, missing PreToolUse hooks, `.env` read denials with no shell coverage, `bypassPermissions` mode
- `.claude/settings.local.json`: local bypass mode
- `.mcp.json`, `mcp.json`, `.cursor/mcp.json`: token-shaped secrets in config, `npx -y` launches without a pinned version
- Any of these files: invalid JSON

Symlinks, hard links and files over 1 MiB are not read, so a hostile repo can't point the scanner somewhere else. They show up as a `config.unreadable` finding, so you know that file was not checked.

## Options

- `--json` prints the full report as JSON (handy in CI)
- Exit code 0 means the scan ran, even with findings. Exit code 2 means bad usage or an unreadable target.

## Limits

This is a static check. It tells you a hook is configured, not that the hook actually blocks anything. Test your hooks by hand, and turn on Claude Code's [sandbox](https://code.claude.com/docs/en/sandboxing) if you need limits enforced by the operating system.

## Want the hooks too?

The audit only reports gaps. The paid [RigKit Agent Guardrails Kit](https://rigkit.gumroad.com/l/agent-guardrails-kit) adds the enforcement side: PreToolUse policy hooks for Claude Code and Codex, a runaway-loop circuit breaker, an MCP handler wrapper and JSONL audit logs. TypeScript, zero runtime deps, 43 unit tests. Its shell rules are heuristics, so keep your client permissions and sandbox on.

Building your own MCP server? See the [RigKit MCP Server Kit](https://rigkit.gumroad.com/l/mcp-server-kit).

## License

MIT
