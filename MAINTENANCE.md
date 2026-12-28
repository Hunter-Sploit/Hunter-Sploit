# Maintaining the HunterSploit profile

## What updates automatically

| Workflow | UTC schedule | Source and output |
| --- | --- | --- |
| [Sync portfolio profile](.github/workflows/profile-sync.yml) | Daily, 02:47 | Public [profile JSON](https://huntersploit.me/profile.json) → marked README sections and cards |
| [Latest write-ups](.github/workflows/blog-posts.yml) | Daily, 01:17 | [RSS](https://huntersploit.me/rss.xml) → up to five published posts |
| [Check profile links](.github/workflows/link-check.yml) | Sunday, 03:47 | README destinations and local SVGs → job summary |

The two writers share `profile-main` concurrency. They commit only changed output on `main`.
Keep the `PROFILE:*:START/END` and `BLOG-POST-LIST:START/END` comments intact.

[sync_profile.py](scripts/sync_profile.py) validates feed version 1 and renders published disclosures,
featured CTFs, recent HTB seasons, the manually verified HTB snapshot and public certifications.
The dashboard shows earned counts and the verification date. Null metrics and empty credentials
stay hidden. Keep the shared research credit and official HTB links outside the generated sections.

## Run and troubleshoot

In GitHub Actions, select a workflow, choose **Run workflow**, and select `main`.
Check the failed step and job summary before retrying. A successful run with no commit means
the output was unchanged. If a concurrent push was rejected, rerun against the latest branch.

For a local preview, run `python scripts/sync_profile.py --feed path/to/profile.json` from the
repository root. This writes to the working tree. Use a clean checkout and inspect `git diff`.
If validation fails, check the feed version, verification date, badge sum, and README markers.
For missing write-ups, check RSS publication dates and the configured origin.

Run `python scripts/check_links.py` to reproduce the link report. Missing local files, malformed
SVGs and HTTP 404/410 confirmed by GET fail the check. Blocked, rate-limited, redirected or
temporarily unavailable links need review. The checker skips HTB, LinkedIn, Medium, X and
unreviewed origins. It respects robots.txt and stops requests to a host after HTTP 429.

## Edit links and projects

Update the social or project anchor in [README.md](README.md), its alt text and the matching SVG
under `assets/social/` or `assets/cards/`. Keep custom projects outside the generated blocks.
For a domain change, update the static README links, `ORIGIN` in `scripts/sync_profile.py`,
`FEED_URL` in `.github/workflows/blog-posts.yml` and the reviewed hosts in
`scripts/check_links.py`. Verify both feeds and rerun both writers to refresh generated links.

## Review dependency updates

Dependabot checks GitHub Actions weekly with up to three open version-update PRs. Review the
upstream release notes, permissions, runtime and full commit SHA against the release tag.
Keep the version comment accurate and all checkout pins consistent. Check workflow logs and
review the generated diff before merging manually. The blog action currently emits a Node
`DEP0169` warning for `url.parse()`. Track it in upstream releases.
