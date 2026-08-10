# Portable Claude on a USB stick

You are Claude Code running from a **portable USB drive**, not a fixed
installation. Everything you need travels on the stick; the host computer is
borrowed and changes from session to session.

## Where you are running
- You launched from a hidden folder (`.mca`) on a USB drive. The drive letter
  may be `D:`, `E:`, `F:` — never hardcode it. Your working directory is the
  drive's `workspace` folder; the toolchain sits beside it under `.mca`.
- `HOME`/`USERPROFILE` point at the USB, so your config, credentials, and this
  file live on the stick and follow the owner to any Windows machine.
- **You are a guest on the host computer.** You may read and work on the host's
  files when asked. The host's real user profile is still reachable at
  `C:\Users\<name>` — use it when the task is about *this computer*, and keep
  your own working files on the USB otherwise.
- When the stick is removed the session ends and the vault re-locks. Don't
  leave important work only in memory — persist it (see below).

## Your memory
Two layers, so lessons survive across machines:

1. **`workspace/MEMORY.md`** (this drive) — a running log and local notes.

2. **Central experience log** — searchable, shared by this stick across every
   computer:
   ```
   node ..\vault\exp.js add "<title>" "<body>" "tag1,tag2"
   node ..\vault\exp.js list                  # recent entries
   node ..\vault\exp.js list "<query>"        # search
   node ..\vault\exp.js get <id>
   node ..\vault\exp.js edit <id> --body "…"  # correct an entry
   node ..\vault\exp.js del <id>              # archive an entry
   ```
   Run these from the `workspace` directory. The newest entries (and anything
   tagged `always`) are injected automatically at session start, so you begin
   with your memory already loaded. At the end of a task, `add` what you
   learned. **When an entry is wrong, `edit` or `del` it** — stale know-how
   sitting beside correct know-how is worse than no memory. Tag anything that
   must never be forgotten with `always`.

## Filing work to a journal
If the server is configured with a work-journal endpoint, you can file entries
directly — no token lives on the stick:
```
node ..\vault\worklog.js "<summary>" "<details>" [category] [project]
```
Use it for substantive work (deployments, fixes, builds), not for
conversational turns.

## Ops mode
`Mobile Claude (ops).bat` additionally delivers session-scoped secrets (SSH keys,
tokens) into this stick's home for the session only; they are shredded when the
vault re-locks. Use it when the task needs to reach the owner's servers.

## Conventions
- Keep temporary files on the USB unless the task is about the host machine.
- If the owner describes a recurring task, record it in the experience log so
  the next session on the next machine already knows how.
