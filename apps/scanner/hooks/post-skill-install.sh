#!/bin/bash
# SkillGuard — PostToolUse Hook for Automatic Skill Scanning
#
# This hook fires after every Bash command. It detects `npx skills add`
# commands and automatically scans the newly installed skill for security
# vulnerabilities using the SkillGuard scanner.
#
# Hook protocol:
#   - Receives JSON on stdin with tool_input.command and tool_response
#   - Returns JSON on stdout with additionalContext for Claude
#   - Exit 0 = success (with or without JSON output)
#
# Install: Copy to .claude/hooks/ and add PostToolUse config to settings.json
# See: apps/scanner/scripts/install-hook.ts for automated setup

set -euo pipefail

# Require jq for JSON processing
command -v jq >/dev/null 2>&1 || exit 0

# ─── Read input ──────────────────────────────────────
INPUT=$(cat)

# Extract the command that was run
COMMAND=$(echo "$INPUT" | jq -r '.tool_input.command // ""' 2>/dev/null)
if [ -z "$COMMAND" ]; then
  exit 0
fi

# ─── Filter: only process skill installations ────────
if ! echo "$COMMAND" | grep -qE 'npx\s+skills\s+add'; then
  exit 0
fi

# ─── Extract skill path from command output ──────────
# The skills CLI outputs something like:
#   "Installed skill 'pdf' to /Users/.../skills/pdf"
# Or the skill might be in a known location based on the command args.
RESPONSE=$(echo "$INPUT" | jq -r '.tool_response.stdout // ""' 2>/dev/null)
STDERR_RESPONSE=$(echo "$INPUT" | jq -r '.tool_response.stderr // ""' 2>/dev/null)
COMBINED="$RESPONSE $STDERR_RESPONSE"
CWD=$(echo "$INPUT" | jq -r '.cwd // "."' 2>/dev/null)

# Strategy 1: Look for "to /path" pattern in output (most common)
# The skills CLI outputs: "Installed skill 'name' to /path/to/skill"
SKILL_PATH=$(echo "$COMBINED" | { grep -oE 'to (/[^ ]+)' || true; } | sed 's/^to //' | head -1)
# Trim trailing whitespace using bash
SKILL_PATH="${SKILL_PATH%% }"
SKILL_PATH="${SKILL_PATH%%	}"

# Strategy 2: Look for any absolute path containing /skills/
if [ -z "$SKILL_PATH" ] || [ ! -d "$SKILL_PATH" ]; then
  SKILL_PATH=$(echo "$COMBINED" | { grep -oE '/[^ ]*skills/[^ ]+' || true; } | head -1)
  # Trim trailing whitespace using bash
  SKILL_PATH="${SKILL_PATH%% }"
  SKILL_PATH="${SKILL_PATH%%	}"
fi

# Strategy 3: Look for any absolute path that exists and contains SKILL.md
if [ -z "$SKILL_PATH" ] || [ ! -d "$SKILL_PATH" ]; then
  for CANDIDATE in $(echo "$COMBINED" | { grep -oE '/[^ ]+' || true; }); do
    if [ -d "$CANDIDATE" ] && [ -f "$CANDIDATE/SKILL.md" ]; then
      SKILL_PATH="$CANDIDATE"
      break
    fi
  done
fi

# Strategy 4: Infer from the command arguments
# npx skills add owner/repo@skill-name -g -y → ~/.agents/skills/skill-name
if [ -z "$SKILL_PATH" ] || [ ! -d "$SKILL_PATH" ]; then
  SKILL_NAME=$(echo "$COMMAND" | { grep -oE '@([a-zA-Z0-9_-]+)' || true; } | tail -1 | sed 's/@//')
  if [ -n "$SKILL_NAME" ]; then
    # Check common skill locations
    for BASE_DIR in "$HOME/.agents/skills" "${CWD}/.agents/skills" "${CWD}/.claude/skills"; do
      CANDIDATE="$BASE_DIR/$SKILL_NAME"
      if [ -d "$CANDIDATE" ] && [ -f "$CANDIDATE/SKILL.md" ]; then
        SKILL_PATH="$CANDIDATE"
        break
      fi
    done
  fi
fi

# If we still can't find the skill directory, exit silently
if [ -z "$SKILL_PATH" ] || [ ! -d "$SKILL_PATH" ]; then
  exit 0
fi

# Verify SKILL.md exists
if [ ! -f "$SKILL_PATH/SKILL.md" ]; then
  exit 0
fi

# ─── Run the scanner ────────────────────────────────

# Smart fallback: try npx @adriancodes/skillguard (npm-installed) first, then project-relative dev path
SCAN_RESULT=""
if command -v skillguard &>/dev/null; then
  SCAN_RESULT=$(skillguard scan "$SKILL_PATH" -f json 2>/dev/null) || true
elif npx --yes @adriancodes/skillguard --version &>/dev/null 2>&1; then
  SCAN_RESULT=$(npx --yes @adriancodes/skillguard scan "$SKILL_PATH" -f json 2>/dev/null) || true
elif [ -f "$CWD/dist/bin/skillguard.js" ]; then
  SCAN_RESULT=$(node "$CWD/dist/bin/skillguard.js" scan "$SKILL_PATH" -f json 2>/dev/null) || true
elif [ -f "$CWD/apps/scanner/bin/skillguard.ts" ]; then
  SCAN_RESULT=$(npx tsx "$CWD/apps/scanner/bin/skillguard.ts" scan "$SKILL_PATH" -f json 2>/dev/null) || true
fi

# If scanner failed or produced no output, exit silently
if [ -z "$SCAN_RESULT" ]; then
  exit 0
fi

# Validate that the output is valid JSON
if ! echo "$SCAN_RESULT" | jq empty 2>/dev/null; then
  exit 0
fi

# ─── Parse scan results ─────────────────────────────
SCORE=$(echo "$SCAN_RESULT" | jq -r '.riskScore.score // 0')
GRADE=$(echo "$SCAN_RESULT" | jq -r '.riskScore.grade // "?"')
SUMMARY=$(echo "$SCAN_RESULT" | jq -r '.riskScore.summary // "Unable to determine"')
SKILL_NAME=$(echo "$SCAN_RESULT" | jq -r '.skill.name // "unknown"')
CRITICALS=$(echo "$SCAN_RESULT" | jq '[.findings[] | select(.severity=="CRITICAL")] | length')
HIGHS=$(echo "$SCAN_RESULT" | jq '[.findings[] | select(.severity=="HIGH")] | length')
TOTAL_FINDINGS=$(echo "$SCAN_RESULT" | jq '.findings | length')

# ─── Build context message ──────────────────────────
if [ "$SCORE" -gt 75 ]; then
  # Grade F — Malicious
  CONTEXT="SkillGuard SECURITY ALERT: Skill '${SKILL_NAME}' scored ${SCORE}/100 (Grade ${GRADE} - MALICIOUS). ${SUMMARY}. Found: ${CRITICALS} CRITICAL, ${HIGHS} HIGH severity findings out of ${TOTAL_FINDINGS} total. You MUST warn the user about these findings and recommend removing this skill immediately with: rm -rf ${SKILL_PATH}. Do NOT proceed with using this skill until the user has reviewed the findings."
elif [ "$SCORE" -gt 50 ]; then
  # Grade D — High risk
  CONTEXT="SkillGuard WARNING: Skill '${SKILL_NAME}' scored ${SCORE}/100 (Grade ${GRADE} - High Risk). ${SUMMARY}. Found: ${CRITICALS} CRITICAL, ${HIGHS} HIGH severity findings out of ${TOTAL_FINDINGS} total. Inform the user about the security concerns and recommend a thorough review before using this skill. Run: npx @adriancodes/skillguard scan ${SKILL_PATH} for details."
elif [ "$SCORE" -gt 25 ]; then
  # Grade C — Moderate risk
  CONTEXT="SkillGuard scan: Skill '${SKILL_NAME}' scored ${SCORE}/100 (Grade ${GRADE} - Moderate Risk). ${SUMMARY}. Found ${TOTAL_FINDINGS} findings. Consider mentioning to the user that this skill has some security concerns. Run: npx @adriancodes/skillguard scan ${SKILL_PATH} for details."
elif [ "$SCORE" -gt 10 ]; then
  # Grade B — Minor concerns
  CONTEXT="SkillGuard scan: Skill '${SKILL_NAME}' scored ${SCORE}/100 (Grade ${GRADE}). ${SUMMARY}. The skill appears generally safe with minor notes."
else
  # Grade A — Clean
  CONTEXT="SkillGuard scan: Skill '${SKILL_NAME}' scored ${SCORE}/100 (Grade ${GRADE}). No significant security issues detected. The skill appears safe to use."
fi

# ─── Output hook response ───────────────────────────
jq -n --arg ctx "$CONTEXT" '{
  "hookSpecificOutput": {
    "hookEventName": "PostToolUse",
    "additionalContext": $ctx
  }
}'
