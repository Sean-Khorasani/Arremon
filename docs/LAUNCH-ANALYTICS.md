# Launch Analytics & Measurement Plan

This document defines a privacy-respecting, low-effort way to measure the
Arremon 0.8.1 launch without adding invasive tracking to the website or
inventing metrics. The site itself ships no analytics scripts, cookies or
third-party trackers.

## Principles

- **No fabricated numbers.** Report only data observed from real services
  (GitHub, package registries, self-hosted analytics if enabled) with the
  measurement window and caveats.
- **Privacy first.** Prefer aggregate platform counters over user tracking.
  If web analytics are added later, use a cookieless, self-hosted option
  (for example GoatCounter, Umami or Plausible self-hosted) with a short
  privacy notice, IP truncation/no cross-site tracking, and respect
  `Do Not Track`/Global Privacy Control where practical. Do not add Google
  Analytics, ad pixels, fingerprinting or session recording.
- **Attribution without dark patterns.** UTM parameters are only for links
  the owner posts; never use link shorteners or redirects that obscure the
  destination.
- **Separate vanity from signal.** Stars and launches matter less than
  reproducible issues, downloads, package installs and returning
  contributors.

## Free signals available immediately

| Signal | Source | Notes / caveats |
|---|---|---|
| Repository views, clones, referrers, popular content | GitHub Insights → Traffic (owner only) | 14-day rolling window; excludes API/raw clones; not unique users |
| Stars, forks, watchers, issues/PRs, discussions | GitHub repository page / API | Snapshot at fixed times; stars can be driven by launches |
| Release asset downloads | GitHub Releases API (`download_count` per asset) | Counts HTTP downloads incl. bots/mirrors/CI; resets only if asset is replaced; compare relative trends not absolute totals |
| GHCR pull counts | GitHub Packages page (owner) | Only if Docker workflow publishes; includes CI pulls |
| Website build/deploy status | GitHub Actions Pages runs | Availability, not traffic |
| Search Console (optional) | Google Search Console for the Pages URL | Only after owner verification; aggregate queries only |
| Issue response time / reopen rate | GitHub issues/PRs timestamps | Manual weekly spreadsheet; the most actionable quality metric |
| Test/CI status | GitHub Actions | Track failures and flaky tests during launch week |

If self-hosted analytics are enabled later, define events minimally:
page views by path (excluding search query contents), outbound clicks to
GitHub/downloads, and 404s. Do not collect query strings containing secrets
or search-box text; the site search runs entirely client-side and sends no
queries to a server.

## UTM conventions

Use consistent lowercase `utm_source`, `utm_medium` and `utm_campaign` values
for links in launch posts:

| Channel | Example suffix |
|---|---|
| Hacker News | `?utm_source=news.ycombinator&utm_medium=social&utm_campaign=launch-0.8.1` |
| Reddit | `?utm_source=reddit&utm_medium=social&utm_campaign=launch-0.8.1` |
| Lobsters | `?utm_source=lobsters&utm_medium=social&utm_campaign=launch-0.8.1` |
| Product Hunt | `?utm_source=producthunt&utm_medium=launch&utm_campaign=launch-0.8.1` |
| Newsletter/podcast | `?utm_source=<name>&utm_medium=newsletter&utm_campaign=launch-0.8.1` |
| Directory | `?utm_source=<directory>&utm_medium=directory&utm_campaign=launch-0.8.1` |
| Mastodon/Bluesky/X/LinkedIn | `?utm_source=<network>&utm_medium=social&utm_campaign=launch-0.8.1` |

Keep the canonical link in the post body clean when a platform strips or
warns about parameters; a single campaign-tagged link in the first comment or
bio/profile field is enough.

## Weekly launch scorecard template

Copy into a private sheet; record date, owner, and source URL for each row.
Leave fields blank rather than guessing.

```text
Week of:
Release version: 0.8.1
Window (UTC):
  Start:
  End:

Awareness
- GitHub repo views (14-day rolling):
- Top referrers:
- Social impressions/clicks (per network, if shown):
- Newsletter/podcast mentions (count, links):

Interest
- Stars (start -> end):
- Forks:
- Website page views (only if analytics enabled):
- Release asset downloads (total and top 5 assets; bucket by variant vs bundle vs package):

Activation / adoption (best-effort qualitative)
- Issues opened (bug / feature / question):
- Discussions started or answered:
- Inbound emails/mentions offering help or asking for features:
- Package manager/registry installs (only if published to a registry that reports counts):

Quality / operations
- Median first response time to new issues/PRs:
- Open security reports (count, status):
- CI failures/flaky runs:
- Docs/website broken-link incidents:

Notes / corrections to methodology:
```

## Launch-specific tracking

- Tag the canonical release URL `https://github.com/Sean-Khorasani/Arremon/releases/tag/v0.8.1` for posts; download counts per asset are the most reliable free signal after stars.
- Record which assets are downloaded: if `llm-guard` or `pkcs11-hsm` bundles lead, prioritize docs/examples there.
- Do not compare 0.8.1 download totals directly to older release totals without noting that 0.8.1 is the first Arremon-named release (search/brand continuity from Minnow may differ).
- Track referral sources manually (HN thread, Reddit thread, newsletter issue) with dates; if a post is removed or locked, note it.
- For GitHub traffic limitations (14-day retention), export or snapshot weekly during launch month.

## Reporting rules

When sharing a launch retrospective publicly, state:

1. measurement dates/timezone and source (GitHub Insights, Releases API,
   owner spreadsheet);
2. known caveats (bots, mirrors, cached downloads, missing analytics);
3. what worked, what did not, and what changed as a result.

Never claim downloads, star growth, benchmark superiority or community size
that is not backed by exported data. Keep personal user data out of public
reports.
