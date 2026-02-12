---
name: scan
description: Scan skills for security vulnerabilities using SkillGuard
---

# Security Scan

Scan AI agent skills for security vulnerabilities.

## Instructions

1. Determine what to scan:
   - If the user provided a path, use that
   - If no path given, look for skills in common locations:
     - `.claude/skills/`
     - `.agents/skills/`
     - Any directory containing `SKILL.md` in the current project

2. Run the scan using Bash:

   **Single skill:**
   ```bash
   npx @adriancodes/skillguard scan <path> 2>&1
   ```

   **All skills in a directory:**
   ```bash
   npx @adriancodes/skillguard batch <dir> --summary 2>&1
   ```

3. Present results to the user:
   - Show the grade and score prominently
   - For Grade C or worse, list each finding with severity, description, and recommendation
   - For Grade A-B, confirm the skill looks safe

4. If no skills are found, inform the user and suggest where skills might be located.
