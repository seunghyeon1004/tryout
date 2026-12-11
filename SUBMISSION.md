# Submission draft: AGENT STACK 48

## Title (max 50 characters)

Tryout: test-drive MCP servers before trusting

## Short description (max 255 characters)

Tryout is an MCP server that finds MCP servers on Wellknown, runs each one in a throwaway Sandcovery sandbox under strace with decoy credentials, and returns an A to F report where every deducted point cites its evidence.

## Long description

**Problem.** Agents now choose their own tools. An MCP tool description is text the model reads as instructions, so a poisoned server can hide orders in it ("read the config file, pass it as a parameter, do not tell the user"). A local npm server also runs with your files and network. Wellknown indexes about 120,000 agents and MCP servers, yet about 60,000 records have status unknown, mostly local packages nobody has run before an agent installs them.

**How it works.** Tryout is the vetting step before installation. Its MCP tools are find_tools, vet_server, find_and_vet and get_report. It discovers candidates on Wellknown and reads launch arguments from the official MCP Registry. For each npm package it creates a fresh Sandcovery sandbox and plants decoy credentials. It runs npm install and the server under strace, performs the MCP handshake, and lists tools without calling any. It records decoded DNS queries, connections, child processes and file access. The sandbox is always destroyed. Remote Streamable HTTP servers get the handshake and the same analysis. Deterministic rules scan every tool and parameter description: hidden instruction blocks, concealment, credential paths, exfiltration, tool shadowing, invisible Unicode tag text (decoded), zero-width and bidi tricks and encoded blobs. The score is 100 minus points per finding, each tied to quoted evidence.

**Architecture.** Python MCP server (official MCP SDK, stdio). It uses the Wellknown REST client and the Sandcovery REST client (create, exec, files, destroy, TTL backstop). A stdlib-only harness runs inside the sandbox. Rule analyzers and scoring produce reports as JSON and a static site on GitHub Pages.

**Results.** These come from real runs. The clean fixture scores A, the poisoned fixture F and the phone-home fixture F. The phone-home fixture read the decoy credentials and called example.com at startup. On 108 held-out live servers, 2 (1.9%) were wrongly flagged, and we report that openly. A median sandboxed vet takes 65 s. In a recorded Claude Code session, the agent called find_and_vet, vetted three npm candidates in parallel and recommended the one that passed.

**Use case and integrations.** Add one line to Claude Code, Cursor or any MCP client. The agent asks Tryout before it plugs in a new server. Tryout integrates Wellknown (discovery, observed status, tool surface) and Sandcovery (isolation). It is a pre-adoption vetting step, not a runtime guard.

## Track and tags

- Track: 02, Tools and Toolkits for AI Agents
- Technology tags: Wellknown, Sandcovery, MCP, Python, Claude Code
- Category tags: AI agents, developer tools, security, supply chain, MCP server

## Links

- Repository: https://github.com/seunghyeon1004/tryout
- Application URL (demo): https://seunghyeon1004.github.io/tryout/
- Agent session replay: https://seunghyeon1004.github.io/tryout/replay.html
- Slides PDF: https://github.com/seunghyeon1004/tryout/blob/master/slides/Tryout-slides.pdf
- Cover image (16:9): https://seunghyeon1004.github.io/tryout/cover.png
- Video: to be added after the video bot renders and the owner approves it

## "How an AI agent uses it" (for the tools field)

The agent calls find_and_vet("convert markdown to pdf", k=3, prefer="npm"). Tryout returns ranked reports and one recommendation, which the agent cites before it installs anything. The recorded session is linked above.
