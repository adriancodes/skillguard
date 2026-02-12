# SkillGuard Plugin for Claude Code

Adds automatic security scanning to your Claude Code environment.

## What it does

- **Auto-scan on install**: Every skill added via `npx skills add` is automatically scanned for security vulnerabilities
- **On-demand scanning**: Use `/scan` or ask your agent to scan skills
- **Agent awareness**: Your agent knows about SkillGuard and can recommend scans when you discuss skill safety

## Installation

```bash
npx skills add adriancodes/skillguard
```

## Components

| Component | Description |
|-----------|-------------|
| **Skill** | Teaches agents how to use SkillGuard and interpret results |
| **Hook** | PostToolUse hook that auto-scans after `npx skills add` |
| **Command** | `/scan` slash command for on-demand security scanning |

## Requirements

- Node.js >= 20
- `jq` (for the auto-scan hook)

The plugin automatically installs `@adriancodes/skillguard` from npm when needed.
