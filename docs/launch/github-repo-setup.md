# GitHub Repository Setup

Settings for <https://github.com/Sean-Khorasani/Arremon>. The description,
homepage, 20 topics, Discussions toggle, private vulnerability reporting and
release assets were applied through the GitHub API on 2026-12-30 using the
owner's existing authorization. The steps below remain as documentation and
for owner verification/re-application; do not commit tokens or credentials.
The social preview upload and final release/website checks remain manual
owner steps.

## Proposed repository metadata

**About description (short):**

```text
Compact event-driven C11 web server and reverse proxy for Linux: HTTP/1.1–3, TLS, FastCGI, API gateway, native modules, zero-downtime reloads, llm_guard.
```

(Adjust if the GitHub description limit or desired wording changes. Keep it
factual; no "fastest" or unsupported metrics.)

**Homepage URL:**

```text
https://sean-khorasani.github.io/Arremon/
```

Publish the site from `website/` (GitHub Pages or the chosen static host) and
verify the URL loads before or immediately after setting it. If Pages is not
live yet, set the homepage once it is; do not point it at a placeholder page.

**Topics (20, lowercase with hyphens; verify GitHub accepts each):**

```text
c
c11
linux
web-server
reverse-proxy
http2
http3
quic
tls
fastcgi
websocket
sse
api-gateway
webassembly
llm-security
prompt-injection
mcp
self-hosted
epoll
pkcs11
```

GitHub allows up to 20 topics; these cover language/platform, protocols,
features and the 0.8.1 guardrail work. Swap `pkcs11` or others if you prefer
different priorities; avoid unrelated/topic-spam tags.

## Social preview

- Create `press/assets/social-preview.png` at 1280×640 (GitHub's recommended
  social preview size; check current guidance), under the current file-size
  limit. See `docs/BRAND.md` for palette and asset conventions.
- Use the dark background (`#0b1020`), Arremon logo/wordmark and a factual
  subtitle such as "Compact C11 web server and reverse proxy for Linux".
  Optional protocol list: HTTP/1.1 · HTTP/2 · HTTP/3 · TLS · FastCGI. Do not
  add awards, benchmark numbers, user counts or testimonials.
- Upload manually: repository **Settings → General → Social preview**.
  (There is no need to script this; the REST API does not expose a simple
  social-preview upload endpoint.)
- After uploading, check the preview by pasting the repo URL into a link
  preview/Chat/Open Graph debugger if desired.

## Discussions categories

Enable Discussions: **Settings → Features → Discussions** (or repo Settings
checkbox), then customize categories. Suggested categories (rename/reorder to
taste; GitHub provides default categories such as Announcements, General,
Ideas, Q&A, Show and tell, Polls):

| Category | Format | Description | Notes |
|---|---|---|---|
| Announcements | Announcement | Release and project news | Restrict posting to maintainers if available |
| General | Open discussion | General Arremon discussion | Default |
| Ideas | Open discussion | Feature and module proposals | Ask for use case and constraints |
| Q&A | Question/answer | Installation, config, protocol and module questions | Mark answers as solutions |
| Show and tell | Open discussion | Deployments, modules, integrations and examples | Ask for reproducible details, no secrets |
| llm_guard | Open discussion | Rule tuning, false positives/negatives, MCP policy feedback | Require synthetic examples; never real secrets/PII |
| Polls | Poll (optional) | Community priority polls | Optional; skip if unused |

Link the Discussions page from the README or release announcement only after
it is enabled.

## Manual steps (web UI)

1. Open <https://github.com/Sean-Khorasani/Arremon>.
2. Click the gear next to **About**:
   - paste the description;
   - set the website/homepage URL (once live);
   - add the topics above;
   - keep "Releases", "Packages" (if used), "Deployments" etc. as appropriate.
3. **Settings → General → Social preview**: upload the 1280×640 image.
4. **Settings → Features**: enable **Discussions**, then configure categories
   and posting permissions.
5. **Settings → Security**: enable private vulnerability reporting to match
   `SECURITY.md` (which points reporters to
   <https://github.com/Sean-Khorasani/Arremon/security/advisories/new>) and
   confirm the setting is active before launch.
6. **Releases**: create tag `v0.8.1` (or the chosen tag convention) and upload
   the 24 assets from the local, git-ignored `release/` build (including the
   combined SBOM and `.sha256` sidecar), pasting or adapting
   [`press/release-notes-0.8.1.md`](../../press/release-notes-0.8.1.md).
   Verify `SHA256SUMS` is included and all links work.
7. Verify the README renders, license shows Apache-2.0, and no relative links
   point to unpublished files. Files/locations referenced by launch docs:
   `website/`, `press/assets/`, `docs/blog/`, `docs/tutorials/`,
   `docs/comparisons/`, `docs/papers/`, `docs/DOCKER.md`, `docs/launch/` —
   publish/commit these before linking them externally.

## `gh` CLI steps (owner runs locally, authenticated)

```sh
# Description, homepage and topics (adjust / run once site and wording are final)
gh repo edit Sean-Khorasani/Arremon \
  --description "Compact event-driven C11 web server and reverse proxy for Linux: HTTP/1.1–3, TLS, FastCGI, API gateway, native modules, zero-downtime reloads, llm_guard." \
  --homepage "https://sean-khorasani.github.io/Arremon/" \
  --add-topic c --add-topic c11 --add-topic linux --add-topic web-server \
  --add-topic reverse-proxy --add-topic http2 --add-topic http3 --add-topic quic \
  --add-topic tls --add-topic fastcgi --add-topic websocket --add-topic sse \
  --add-topic api-gateway --add-topic webassembly --add-topic llm-security \
  --add-topic prompt-injection --add-topic mcp --add-topic self-hosted \
  --add-topic epoll --add-topic pkcs11
```

REST API equivalents (set `GH_TOKEN` in your shell, never commit it):

```sh
# Repository description and homepage
gh api --method PATCH repos/Sean-Khorasani/Arremon \
  -f description="Compact event-driven C11 web server and reverse proxy for Linux: HTTP/1.1–3, TLS, FastCGI, API gateway, native modules, zero-downtime reloads, llm_guard." \
  -f homepage="https://sean-khorasani.github.io/Arremon/"

# Topics (PUT replaces the full list)
gh api --method PUT repos/Sean-Khorasani/Arremon/topics \
  -H "Accept: application/vnd.github+json" \
  --input - <<'JSON'
{"names":["c","c11","linux","web-server","reverse-proxy","http2","http3","quic","tls","fastcgi","websocket","sse","api-gateway","webassembly","llm-security","prompt-injection","mcp","self-hosted","epoll","pkcs11"]}
JSON
```

Social preview upload and Discussions category configuration are simplest via
the web UI; use GraphQL/REST only if you already have a workflow for it.

## Release upload checklist

- [ ] Tag/version matches `src/common.h` (`0.8.1`).
- [ ] Upload the 4 binary variant zips, 13 example bundle zips, packages (if
      built), `SHA256SUMS`, and `arremon-0.8.1-SBOM.json` + `.sha256` — 24
      assets in the 0.8.1 release.
- [ ] Release title: `Arremon 0.8.1` (or `v0.8.1` consistently).
- [ ] Notes: use [`press/release-notes-0.8.1.md`](../../press/release-notes-0.8.1.md)
      or [`docs/launch/release-announcement-0.8.1.md`](release-announcement-0.8.1.md).
- [ ] Mark as latest release (if appropriate) and verify the tag source matches
      the built commit.
- [ ] Test one zip download and `sha256sum -c SHA256SUMS` locally.
