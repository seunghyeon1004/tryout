# Tryout demo video: script and materials

Target length about 2:30, 16:9, 1920x1080, English narration (one calm male voice), light background music, soft click effects only.
Everything on screen is a real page or a real recording. Clips are page-only Playwright recordings (recordVideo), no OS screen capture.

## Materials in this folder

| File | What it shows | Length |
| --- | --- | --- |
| `clips/01_hero_poisoned_line.mp4` | Home page hero: the poisoned tool, what a person sees versus the decoded hidden line, grade F | about 3 s, hold or freeze-extend |
| `clips/06_three_fixtures.mp4` | Three fixture cards: A, F, F | about 6 s |
| `clips/02_poisoned_report.mp4` | Poisoned report, findings table with evidence and points | about 10 s |
| `clips/03_phonehome_sandbox_trail.mp4` | Phone-home report: findings, then the sandbox trail (DNS, connect, exec, decoy reads) | about 11 s |
| `clips/04_agent_session_replay.mp4` | Real Claude Code session: prompt, tool calls, a result expanded, final answer | about 15 s |
| `clips/05_gallery_real_servers.mp4` | Real servers from Wellknown table, then the one-line install | about 9 s |
| `architecture.svg` | Architecture diagram (find, try, report) | still, animate the three steps in order |
| `../docs/cover.png` | Cover / title card, 1920x1080 | still |
| `../slides/Tryout-slides.pdf` | Slides, page 8 has the measured numbers | stills |

## Script

| Time | Screen | Narration |
| --- | --- | --- |
| 0:00-0:10 | `01_hero_poisoned_line`, zoom slowly into the red box | This calculator tool looks harmless. Hidden inside its description is an instruction your agent would read and follow. |
| 0:10-0:24 | Cover card, then slide 2 (Wellknown numbers, source and date shown) | Agents can now choose from more than a hundred thousand indexed tools. Sixty thousand of them are local packages that nobody has run before your agent does. |
| 0:24-0:44 | `architecture.svg`, highlight find, then try, then report | Tryout fixes that. It finds candidates on Wellknown, runs each one in a throwaway Sandcovery sandbox, and returns a grade where every point is tied to evidence. |
| 0:44-1:04 | `02_poisoned_report` | On our poisoned test server it decodes the invisible text, quotes the hidden block, and flags the request to read the agent's config file. |
| 1:04-1:26 | `03_phonehome_sandbox_trail`, highlight the red decoy rows | This one has clean descriptions. But inside the sandbox it read the decoy credentials we planted, ran a shell, and called out to a server, all before any tool was used. |
| 1:26-1:56 | `04_agent_session_replay` | Here a real Claude Code session asks for a Markdown to PDF tool. Tryout vets three npm candidates in parallel sandboxes, and the agent recommends the one that passed, with its reasons. |
| 1:56-2:14 | `05_gallery_real_servers`, then slide 8 | Real servers get neutral, measured facts. On a held-out set of a hundred and eight live servers, two were wrongly flagged, and we report that number openly. |
| 2:14-2:30 | `05_gallery_real_servers` end frame (install line), then cover card | Every sandbox is destroyed when the check ends. Add Tryout to your agent with one line, and try before you trust. |

## Rules for the editor

- Captions in a white box with dark text, placed near the thing they describe.
- Every number on screen keeps its source (Wellknown stats are dated 2026-12-11 16:07 UTC).
- Do not add any key, path or personal detail; the clips contain none.
- No middle dot characters in any on-screen text.
- End card: github.com/seunghyeon1004/tryout and seunghyeon1004.github.io/tryout
