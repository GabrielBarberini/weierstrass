---
name: no-negative-enum
description: >
  Strips exhaustive negative enumeration from LLM-generated docs. Positive
  description is enough; do not list the things a subject is not. Use when
  writing or editing documentation, READMEs, skills, rules, ADRs, comments, or
  any generated prose; after drafting docs; or when the user mentions negative
  enumeration, "not a, not a", affirmative rewrite, or this habit.
metadata:
  category: cross-cutting
  type: skill
  version: '2026-08-15'
  triggers: negative enumeration, not a not a, affirmative rewrite, generated docs, documentation style
  priority: high
  requires: ''
  enhances: docs-engineer, documentation, laconic
  conflicts: ''
  owner: engineering-enablement
  domain: docs
  tier_applicability: all
  tags: documentation, style, negative-enumeration, affirmative
---

# No Negative Enumeration

> **Priority**: 🟠 High

There is no point in attempting an exhaustive negative enumeration of things; positive description is enough.

## When to Use This Skill

**Use when:**
- Writing or editing documentation, READMEs, skills, rules, ADRs, comments, or any generated prose the user will keep
- Reviewing a draft for serial negative lists
- The user mentions negative enumeration or wants an affirmative rewrite

**Don't use when:**
- The passage is code, an RFC 2119 `MUST NOT` / `SHALL NOT`, or a single factual exclusion that *is* the claim

---

## Rule

State what the thing is. Stop.

The first "not" is already a problem. A single "is" is enough.

A negation that *is* the claim stays. RFC 2119 stays. Code stays.

---

## Write

- Lead with the positive claim.
- Name the subject. Do not define it by exclusion.
- Do not add a contrast tail. The positive claim stands alone.
- Delete "What this is not" sections. The positive section already did the work.
- Delete non-example bullet catalogs. One worked example beats a list of non-examples.
- Do not replace a dropped list with a different list of don'ts.

---

## Verify

After drafting or editing prose the user will keep, run the checker from this skill's directory (the folder that contains this `SKILL.md`):

```bash
python3 scripts/check.py PATH [PATH ...]
```

Directory arguments walk `*.md`, `*.mdc`, `*.txt`, `*.rst`. Stdin: omit paths, or pass `-`. `--json` for machine output. `--self-test` checks the checker.

Exit `1` means hits. For each hit:

1. Keep the positive clause.
2. Delete the "not X" / "unlike Y" / "nor Z" tail, even when it is only one item.
3. If the passage is only negatives then one positive, keep only the positive.
4. If a heading is a "what this is not" catalog, delete the heading and its list.
5. Re-run until exit `0`.

Do not ship the draft while the checker fails.

---

## Rewrite

```text
instead of saying "this is a car", models usually say
"this is a car, not a bike, not a laptop, not a human being (...)"

DROP    this is a car, not a bike, not a laptop, not a human being
DROP    this is a car, not a bike
KEEP    this is a car

OK      The token is not stored.
```

---

## Boundaries

- Always: run the checker on drafted prose; ship only after exit `0`; drop every contrast tail
- Ask First: a contrast the user explicitly wants to keep even when the checker flags it
- Never: replace a dropped negative list with another list of don'ts
