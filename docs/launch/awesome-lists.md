# Awesome Lists Plan

Awesome lists are curated and each one has its own scope, formatting,
maintenance and self-promotion rules. **Read the target list's current
`CONTRIBUTING.md`, pull request template and recent merged PRs immediately
before submitting.** Do not assume an entry is eligible because it fits the
topic. Submit from the owner's real GitHub account (or a genuine contributor's
account with the owner's knowledge), disclose affiliation, never use fake
accounts, never mass-open PRs, and never ask for stars/upvotes in exchange.

## awesome-selfhosted — wait until eligible

**Rule to respect:** awesome-selfhosted requires projects to meet a minimum
repository age (currently 4 months at the time of writing) in addition to
other criteria (open-source license, active maintenance, self-hosting
instructions, no proprietary dependencies, etc.). **Verify the current rule
text and exact wording before acting.**

- Project public since: December 2026.
- 4-month rule means earliest eligibility is around/after **April 2027**.
  Confirm the exact first-public-commit date and calculate 4 full months; if
  in doubt, wait a little longer rather than submitting early.
- Do not submit now and do not ask maintainers for an exception. Prepare the
  PR draft, then set a reminder for April 2027.
- Before submitting in April 2027:
  - [ ] Re-read `CONTRIBUTING.md` and the current eligibility rules.
  - [ ] Confirm the repository has been public for the required period.
  - [ ] Confirm Apache-2.0 is detected and `LICENSE` is present.
  - [ ] Confirm installation/self-hosting docs are clear (README,
        [`docs/DOCKER.md`](../DOCKER.md), release bundles, config reference).
  - [ ] Search the list for Arremon/Minnow and for similar entries; pick the
        current correct category and alphabetical position.
  - [ ] Check whether the list requires a specific `Source Code` link, demo
        URL, language/license tags, or a minimum star/activity threshold (do
        not fake or buy stars).
  - [ ] Verify no broken links in the README or linked docs.
  - [ ] Use the exact entry format of neighboring entries; do not reformat the
        file or reorder unrelated entries.

**Draft entry (adapt to the current template/category — do not copy blindly):**

```markdown
- [Arremon](https://github.com/Sean-Khorasani/Arremon) - Compact event-driven C11 web server and reverse proxy with HTTP/1.1, HTTP/2, HTTP/3/QUIC, TLS, FastCGI, WebSocket/SSE, API gateway features and optional LLM/MCP guardrails. ([Source Code](https://github.com/Sean-Khorasani/Arremon)) `Apache-2.0` `C`
```

Notes:
- Description must stay neutral and factual; no "fastest", no benchmark
  claims, no "best".
- Mention the optional `llm_guard` feature only as a secondary capability; it
  is not a standalone LLM product.
- If the list separates "Web servers" and "Proxies" or requires a demo URL,
  follow the list's current structure and provide the verified website
  <https://sean-khorasani.github.io/Arremon/>.
- If the list uses a YAML/JSON data file or different tag format, adapt to
  that format exactly.

**Draft PR description:**

```text
Adds Arremon, an open-source (Apache-2.0) event-driven C11 web server and
reverse proxy for Linux with HTTP/1.1, HTTP/2, HTTP/3/QUIC, TLS, FastCGI,
WebSocket/SSE, API gateway features, native/WASM extension points and optional
LLM/MCP guardrails.

- Source: https://github.com/Sean-Khorasani/Arremon
- License: Apache-2.0
- Docs: https://github.com/Sean-Khorasani/Arremon#documentation
- Repository has been public for at least the required period (first public
  commit: [OWNER: verify date]).
- I am the project maintainer.

I checked the current contribution guidelines and placed the entry in
alphabetical order in the most appropriate category. Please let me know if the
category or wording should change.
```

## Other awesome lists to evaluate

Existence, scope and rules change; verify each list before preparing a PR.
Some lists reject self-promotion, application-style projects, or projects
without a large user base; a rejection is not an invitation to argue or
resubmit.

| Candidate list (verify current repo/activity) | Fit | What to check before submitting |
|---|---|---|
| awesome-c | Possible if it accepts applications/tools as well as libraries | Current scope/category, whether self-promotion is allowed, entry format, alphabetical order, whether a PR or issue is preferred |
| awesome-cpp | Weak fit (C++-focused) | Only submit if there is an explicit C/network-server category and maintainers accept C projects; otherwise skip |
| awesome-sysadmin | Possible (ops/server tooling) | Verify the list is active and accepting PRs, whether it includes web servers/proxies, and its current format |
| awesome-devops | Possible if entries include servers/proxies | Check scope, whether project entries are accepted, and self-promo rules |
| awesome-llm-security / awesome-ai-security / awesome-mcp lists | Possible for the `llm_guard` module/example only if scope fits | Verify the list exists and is maintained; check whether it lists tools/frameworks versus research/papers; do not misrepresent `llm_guard` as a full security platform or an MCP server |
| Topic-specific awesome lists found via GitHub search (`awesome <topic>`) | Case-by-case | Check last activity, CONTRIBUTING, open/closed PR quality, existing entries, and whether the list accepts new projects |

Suggested discovery method: search GitHub for `awesome-<topic>` lists (for
example C, Linux, web servers, reverse proxy, self-hosting, LLM security),
inspect recent commits/merged PRs, and only submit where Arremon clearly fits
an existing category at the time of the PR.

### Draft generic entry (adapt format to the list)

```markdown
- [Arremon](https://github.com/Sean-Khorasani/Arremon) - Compact event-driven C11 web server and reverse proxy for Linux with HTTP/1.1, HTTP/2, HTTP/3/QUIC, TLS, FastCGI, WebSocket/SSE, zero-downtime reloads, native modules and optional LLM/MCP guardrails.
```

For a C list that already implies C, drop "C11"; for a security list, lead with
the relevant capability (for example, "in-process LLM/MCP guardrail module and
example targeting selected OWASP LLM01/LLM02 risks and MCP method/tool/header
policy") and keep the limits honest. Do not claim it is a complete security
suite, an AI router or an ML classifier.

### Draft generic PR body

```text
Adds Arremon to <category>:

- Repo: https://github.com/Sean-Khorasani/Arremon
- License: Apache-2.0
- Language/platform: C11, Linux
- Summary: compact event-driven web server and reverse proxy with HTTP/1.1,
  HTTP/2, HTTP/3/QUIC, TLS, FastCGI, WebSocket/SSE, API gateway features,
  native modules/WASM filters, zero-downtime reloads, and an optional
  llm_guard module/example for selected OWASP LLM01/LLM02 and MCP policy.

I followed the current CONTRIBUTING format and placed the entry in
alphabetical order. I am the maintainer. Happy to adjust wording/category.
```

## Rules checklist for every awesome-list PR

- [ ] Read the current `CONTRIBUTING.md` and PR template immediately before
      opening the PR.
- [ ] Check the list is active (recent commits/merged PRs) and accepting new
      entries.
- [ ] Search for existing Arremon/Minnow entries and duplicate links.
- [ ] Confirm the project meets any age, maintenance, license, docs or
      dependency rules.
- [ ] Use the exact entry format and alphabetical placement; change only the
      entry and (if required) table of contents.
- [ ] Disclose affiliation in the PR body.
- [ ] No fake accounts, no bought stars, no vote/star solicitation, no
      mass-filing the same PR across many lists at once.
- [ ] Respond politely to review comments; if declined, accept it and do not
      spam reopenings. Re-check rules before trying another list.
