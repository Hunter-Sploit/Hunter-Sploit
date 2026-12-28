"""Refresh the marked profile sections from the portfolio's public static JSON."""

import argparse
import json
import re
from collections import Counter
from datetime import date, datetime, timezone
from html import escape
from pathlib import Path
from urllib.request import HTTPRedirectHandler, build_opener
from xml.etree import ElementTree

ORIGIN = "https://huntersploit.me"
CARDS = Path("assets/cards")
MUTED = "#8b949e"
BLUE = "#58a6ff"
GREEN = "#9fef00"
TODAY = datetime.now(timezone.utc).date()


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise ValueError("Unexpected portfolio redirect")


def fetch():
    with build_opener(NoRedirect).open(ORIGIN + "/profile.json", timeout=15) as response:
        if response.status != 200 or response.headers.get_content_type() != "application/json":
            raise ValueError("Expected the public JSON feed")
        return response.read(256001)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def fields(obj, names):
    require(type(obj) is dict and obj.keys() == set(names.split()), f"Expected fields: {names}")


def unique(pairs):
    require(len(dict(pairs)) == len(pairs), "Duplicate JSON key")
    return dict(pairs)


def count(value, minimum=0, maximum=999999999):
    require(type(value) is int and minimum <= value <= maximum, "Invalid count")


def label(value, limit=60):
    require(isinstance(value, str) and 0 < len(value) <= limit
            and re.fullmatch(r"[\w .,:+'/-]+", value) and value == value.strip(), "Invalid label")


def past(value):
    require(isinstance(value, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}", value)
            and date.fromisoformat(value) <= TODAY, "Invalid verification or publication date")


def text(x, y, size, value, color="#e6edf3", weight=600, anchor="middle"):
    return (f'<text x="{x}" y="{y}" font-size="{size}" font-weight="{weight}" '
            f'fill="{color}" text-anchor="{anchor}">{escape(str(value))}</text>')


def card(width, height, title, desc, body, background="#161b22"):
    svg = f"""<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" role="img" aria-labelledby="title desc">
  <title id="title">{escape(title)}</title>
  <desc id="desc">{escape(desc)}</desc>
  <rect x="1" y="1" width="{width-2}" height="{height-2}" rx="14" fill="{background}" stroke="#30363d" stroke-width="2"/>
  <g font-family="Arial, Helvetica, sans-serif" fill="#e6edf3">
    {body}
  </g>
</svg>
"""
    ElementTree.fromstring(svg)
    return svg


def research(records, assets):
    rows = ["| Disclosure | Product | Vulnerability | Severity (CVSS) |", "| --- | --- | --- | --- |"]
    levels = Counter()
    products = set()
    cves = 0
    seen = set()
    for d in records:
        fields(d, "id published product type severity score version url" + (" alias" if "alias" in d else ""))
        past(d["published"])
        key = d["id"]
        require(key not in seen, "Duplicate disclosure identifier")
        seen.add(key)
        if "alias" in d:
            require(key.startswith("CVE-") and re.fullmatch(r"GHSA(?:-[a-z0-9]{4}){3}", d["alias"])
                    and d["alias"] not in seen, "Invalid or duplicate advisory alias")
            seen.add(d["alias"])
        if d["url"] == "/research/#" + key.lower():
            require(re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", key.lower()) and not key.startswith("CVE-"),
                    "Invalid disclosure anchor")
            url = ORIGIN + d["url"]
        elif re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,12}", key):
            require(d["url"] == "https://www.cve.org/CVERecord?id=" + key, "Wrong CVE reference")
            cves += 1
        else:
            require(re.fullmatch(r"GHSA(?:-[a-z0-9]{4}){3}", key)
                    and re.fullmatch(r"https://github.com/[\w-]+/[\w.-]+/security/advisories/" + key, d["url"]),
                    "Invalid advisory")
        if not d["url"].startswith("/"):
            url = d["url"]
        if d["product"] is not None:
            label(d["product"])
            products.add(d["product"])
        score = d["score"]
        severity = d["severity"]
        require(severity in (None, "critical", "high", "medium", "low", "info"), "Invalid severity")
        rating = severity.title() if severity else "Unrated"
        if score is not None or d["version"] is not None:
            require(type(score) in (int, float) and 0 <= score <= 10 and round(score, 1) == score
                    and d["version"] in ("2.0", "3.0", "3.1", "4.0"), "Invalid CVSS")
            rating += f' {score:.1f} (v{d["version"]})'
        levels[severity] += 1
        kind = d["type"] or "Not specified"
        require(d["type"] != "", "Empty vulnerability type")
        label(kind, 120)
        # Compact, approved labels for records with broad portfolio categories.
        kind = {"CVE-2026-112285": "Coupon limit bypass",
                "GHSA-7wrm-pcw6-4g9m": "HTML execution via file upload"}.get(
                    d.get("alias", key), kind.replace("Stored cross-site scripting", "Stored XSS"))
        rows.append(f'| [{key}]({url}) | {d["product"] or "Not specified"} | {kind} | {rating} |')

    summary = [(cves, "Published CVEs"), (len(records)-cves, "Additional advisories"), (len(products), "Affected products")]
    if summary[1][0] == 1:
        summary[1] = (1, "Additional advisory")
    body = []
    for x, (number, name) in zip((140, 400, 660), summary):
        body.extend([text(x, 63, 46, number, BLUE, 700), text(x, 99, 24, name)])
    body.append('<path d="M270 28V99M530 28V99M28 119H772" stroke="#30363d" stroke-width="2"/>')
    colors = {"critical": "#ff7373", "high": "#ff938a", "medium": "#e3b66b", "low": "#8ac9ac", "info": BLUE, None: MUTED}
    distribution = []
    for level, color in colors.items():
        if levels[level]:
            distribution.append((f"{(level or 'unrated').title()} {levels[level]}", color))
    step = min(175, 760 // len(distribution))
    for i, (name, color) in enumerate(distribution):
        x = 400 + (i - (len(distribution)-1)/2) * step - len(name)*6
        if set(levels) == {"high", "medium", "low"}:
            x = (220, 360, 554)[i]
        body.append(f'<circle cx="{x:g}" cy="151" r="6" fill="{color}"/>')
        body.append(text(int(x)+16, 159, 23, name, MUTED, 600, "start"))
    desc = (f"{cves} published CVEs, {len(records)-cves} additional security "
            f"{'advisory' if len(records)-cves == 1 else 'advisories'}, {len(products)} affected products")
    severity = ", ".join(name for name, _ in distribution)
    assets["research"] = card(800, 184, "Vulnerability research", f"{desc}. {severity}.", "\n    ".join(body))
    counts = ", ".join(f"{levels[level]} {level or 'unrated'}" for level in colors if levels[level])
    return f"![{desc}. Severity distribution: {counts}.](assets/cards/research.svg)\n\n" + "\n".join(rows)


def linked(url, name, width, alt):
    return f'  <a href="{url}"><img src="assets/cards/{name}.svg" width="{width}" alt="{escape(alt)}"></a>'


def centered(links):
    return '<p align="center">\n' + "\n".join(links) + "\n</p>"


def competition(a, assets):
    fields(a, "title team rank total solved challenges evidence")
    label(a["title"], 52)
    if a["team"] is not None:
        label(a["team"], 21)
    evidence = a["evidence"]
    certificate = re.fullmatch(r"/media/certificates/([a-z0-9-]+)\.webp", evidence)
    entry = re.fullmatch(r"/achievements/#([a-z0-9-]+)", evidence)
    require(certificate or entry, "Invalid competition evidence")
    name = (certificate or entry)[1]
    key = "-".join(name.split("-")[:2])
    if key in assets or key == "research" or key.startswith(("htb-", "season-", "smart-crack", "portfolio")):
        key = "ctf-" + name
    require(key not in assets, "Duplicate competition card")
    title = a["title"].replace("Cyber Apocalypse CTF ", "HTB Cyber Apocalypse ")
    team = a["team"]
    rank = f'{a["rank"]:,} / {a["total"]:,}'
    percent = f'{100*a["rank"]/a["total"]:.2f}%'
    body = [
        text(24, 43, min(26, 800//len(title)), title, weight=700, anchor="start"),
        text(24, 80, 22, "Team "+team if team else "Team result", MUTED, 500, "start"),
        text(456, 80, 22, "Top "+percent, BLUE, 700, "end"),
        '<path d="M24 102H456" stroke="#30363d" stroke-width="2"/>',
        text(24, 150, 34, rank, weight=700, anchor="start"),
    ]
    team_label = f"Team {team}" if team else "Team result"
    desc = f"{team_label}. Rank {rank} teams."
    alt = f'{title} {"participation certificate" if certificate else "result"}. {team or "Team"} ranked {a["rank"]:,} of {a["total"]:,} teams, top {percent}'
    if a["challenges"] is not None:
        count(a["challenges"], 1, 99999)
        count(a["solved"], 0, a["challenges"])
        solved = f'{a["solved"]:,} / {a["challenges"]:,}'
        body.append(text(274, 150, 34, solved, weight=700, anchor="start"))
        desc += f" {solved} challenges solved."
        alt += f', with {a["solved"]} of {a["challenges"]} challenges solved'
    else:
        require(a["solved"] is None, "Missing challenge total")
    body.append(text(24, 185, 21, "Team rank", MUTED, 400, "start"))
    if a["challenges"] is not None:
        body.extend([text(274, 185, 21, "Solved", MUTED, 400, "start"),
                     progress(24, 211, 432, a["solved"], a["challenges"], BLUE)])
    assets[key] = card(480, 244, title, desc + f" Top {percent}.", "\n    ".join(body))
    return linked(ORIGIN+evidence, key, 380, alt+".")


def season(a, assets):
    fields(a, "season tier rank total url")
    count(a["season"], 1, 999)
    label(a["tier"], 12)
    require(re.fullmatch(r"https://labs\.hackthebox\.com/achievement/season/2072058/[1-9][0-9]*", a["url"]), "Wrong season URL")
    name = f'Season {a["season"]}'
    tier = a["tier"]
    color = {"Silver": "#c1cbd8", "Platinum": "#9edeea", "Ruby": "#ff8f9f"}.get(tier, GREEN)
    rank = f'{a["rank"]:,} / {a["total"]:,}'
    body = f"""<g transform="translate(30 24)" fill="none" stroke="{color}" stroke-width="3" stroke-linejoin="round">
      <path d="M20 0L39 11V33L20 44L1 33V11Z M1 11L20 22L39 11M20 22V44"/>
      <path d="M1 33L20 22L39 33" opacity=".5"/>
    </g>
    {text(88, 42, 22, name, GREEN, 600, "start")}
    {text(88, 74, 30, tier, weight=700, anchor="start")}
    <path d="M25 94H295" stroke="#30363d" stroke-width="2"/>
    {text(160, 142, min(32, 480//len(rank)), rank, weight=700)}
    {text(160, 177, 22, "Individual rank", MUTED, 400)}"""
    key = f'season-{a["season"]}'
    assets[key] = card(320, 202, "Hack The Box "+name, f"{tier}, individual rank {rank}.", body)
    return linked(a["url"], key, 245, f'Hack The Box {name}, {tier}. Individual rank {a["rank"]:,} of {a["total"]:,}.')

def progress(x, y, width, earned, total, color=GREEN):
    track = f'<rect x="{x}" y="{y}" width="{width}" height="6" rx="3" fill="#30363d"/>'
    if earned == total:
        track = ""
    if earned == 0:
        return track
    filled = max(2, round(width * earned / total))
    return (track + "\n    " if track else "") + f'<rect x="{x}" y="{y}" width="{filled}" height="6" rx="3" fill="{color}"/>'


def training(htb, assets):
    fields(htb, "lastVerified shared labs academy")
    shared, labs, academy = htb["shared"], htb["labs"], htb["academy"]
    fields(shared, "level xpRank weeklyStreak xp xpPeriod combinedBadges")
    fields(labs, "hackerRank globalRanking machinesSolved machinesTotal challengesSolved challengesTotal "
                 "sherlocksSolved sherlocksTotal badges badgesTotal")
    fields(academy, "modulesCompleted skillPathsCompleted jobRolePathsCompleted badges badgesTotal certifications")
    verified = htb["lastVerified"]
    period = shared["xpPeriod"]
    require((shared["xp"] is None and period is None)
            or (shared["xp"] is not None and period in ("lifetime", "rolling-12-months")), "Missing XP period")
    if labs["badges"] is not None and academy["badges"] is not None:
        count(labs["badges"])
        count(academy["badges"])
        count(shared["combinedBadges"], 0, 1999999998)
        require(shared["combinedBadges"] == labs["badges"] + academy["badges"], "Inconsistent badge total")
    else:
        require(shared["combinedBadges"] is None, "Combined badges need both counts")
    for rank in (shared["xpRank"], labs["hackerRank"]):
        if rank is not None:
            require(re.fullmatch(r"[A-Za-z][A-Za-z0-9 -]{0,23}", rank), "Invalid rank label")

    metrics = []
    for key, name in (("level", "Level"), ("weeklyStreak", "Weekly streak"),
                      ("xp", "Lifetime XP" if period == "lifetime" else "XP (last 12 months)")):
        value = shared[key]
        if value is not None:
            count(value)
            suffix = (" week" if value == 1 else " weeks") if key == "weeklyStreak" else ""
            metrics.append((name, f"{value:,}" + suffix))

    tiles = []
    for group, fields_to_show in (
        (labs, [("Machines solved", "machinesSolved", "machinesTotal"),
                ("Challenges solved", "challengesSolved", "challengesTotal"),
                ("Sherlocks solved", "sherlocksSolved", "sherlocksTotal"),
                ("Labs badges", "badges", "badgesTotal"),
                ("Global ranking", "globalRanking", None)]),
        (academy, [("Academy badges", "badges", "badgesTotal"),
                   ("Modules completed", "modulesCompleted", None),
                   ("Skill paths completed", "skillPathsCompleted", None),
                   ("Job role paths completed", "jobRolePathsCompleted", None),
                   ("Certifications", "certifications", None)]),
    ):
        for name, key, total_key in fields_to_show:
            value = group[key]
            total = group[total_key] if total_key else None
            if total is not None:
                count(total, 1)
                require(value is not None, "Total without a verified count")
            if value is not None:
                count(value, int(key == "globalRanking"), total or 999999999)
                tiles.append((name, f"{value:,}"))

    ranks = [("XP rank", shared["xpRank"]), ("Labs rank", labs["hackerRank"])]
    ranks = [(name, value) for name, value in ranks if value is not None]
    if not (ranks or metrics or tiles):
        require(verified is None, "Verification date without metrics")
        return ""
    past(verified)

    # Keep the verified progress together, even when only one group has data.
    body = []
    y = 18
    def panel(x, y, width, height):
        body.append(f'<rect x="{x}" y="{y}" width="{width}" height="{height}" rx="14" fill="#172231" stroke="#2a394b"/>')

    if ranks or metrics:
        panel(18, y, 764, 126)
        header = sorted(metrics + ranks, key=lambda t: t[0] not in ("Level", "XP rank"))
        for i, (name, value) in enumerate(header):
            width = 764 / len(header)
            center = round(18 + width * (i + .5))
            if i:
                body.append(f'<path d="M{round(18 + width*i)} 43v76" stroke="#354559" stroke-width="2"/>')
            size = min(48 if name == "Level" else 30, int((width - 20) / (.64 * len(value))))
            body.append(text(center, 82, size, value, GREEN if name in ("Level", "XP rank") else "#e6edf3", 700))
            if name == "Weekly streak":
                body.append(f'<path transform="translate({center-77} 91) scale(.72)" fill="{GREEN}" d="M14 0C17 12 28 12 28 24A14 14 0 0 1 0 24C0 17 4 12 8 8C7 14 10 16 12 16C15 11 12 6 14 0Z"/>')
                center += 12
            body.append(text(center, 110, 20, name, "#aab8c8", 500))
        y += 142

    activity = [t for t in tiles if t[0].endswith("solved")]
    badges = [t for t in tiles if t[0].endswith("badges")]
    extras = [t for t in tiles if t not in activity + badges]
    for row in [activity, badges] + [extras[i:i+2] for i in range(0, len(extras), 2)]:
        if not row:
            continue
        width = (764 - 14 * (len(row)-1)) // len(row)
        for i, (name, value) in enumerate(row):
            x = 18 + i*(width + 14)
            panel(x, y, width, 116)
            center = x + width // 2
            body.append(text(center, y+56, min(39, int((width-24)/(.62*len(value)))), value, GREEN, 700))
            body.append(text(center, y+92, min(23, int((width-18)/(.58*len(name)))), name, "#c0ccda", 500))
        y += 130

    stamp = "Manually verified " + verified
    body.append(text(400, y+20, 21, stamp, "#aab8c8", 500))
    desc = ". ".join(f"{name}: {value}" for name, value in metrics + ranks + tiles) + ". " + stamp + "."
    assets["htb-dashboard"] = card(800, y+40, "Hack The Box progress", desc, "\n    ".join(body), "#101924")
    return f'![Hack The Box progress. {escape(desc)}](assets/cards/htb-dashboard.svg)'


def credentials(records):
    if not records:
        return "<!-- Future section: Certifications & Training -->"
    lines = ["## Certifications & Training", ""]
    for record in records:
        fields(record, "title issuer date url")
        label(record["title"], 110)
        label(record["issuer"])
        past(record["date"])
        require(re.fullmatch(r"https://[a-z0-9.-]+\.[a-z]{2,}/[A-Za-z0-9_/-]+", record["url"]),
                "Expected a public credential URL")
        lines.append(f'- [{record["title"]}]({record["url"]}) · {record["issuer"]} · {record["date"]}')
    return "\n".join(lines)


def generate(data):
    fields(data, "schemaVersion disclosures ctfs seasons certifications htb")
    require(type(data["schemaVersion"]) is int and data["schemaVersion"] == 1, "Unsupported feed version")
    for group, key in (("disclosures", "id"), ("ctfs", "evidence"), ("seasons", "season"), ("certifications", "url")):
        items = data[group]
        require(isinstance(items, list) and len(items) <= 200 and (items or group == "certifications"),
                "Missing or oversized collection: " + group)
        require(len({item[key] for item in items}) == len(items), "Duplicate " + group)
        if group == "seasons":
            numbers = [item["season"] for item in items]
            require(len(numbers) <= 3 and numbers == sorted(numbers, reverse=True), "Invalid season selection")
        if group in ("ctfs", "seasons"):
            for item in items:
                count(item["total"], 1, 9999999)
                count(item["rank"], 1, item["total"])

    assets = {}
    sections = {
        "RESEARCH": research(data["disclosures"], assets),
        "CTF": centered(competition(item, assets) for item in data["ctfs"]),
        "HTB": training(data["htb"], assets),
        "SEASONS": centered(season(item, assets) for item in data["seasons"]),
        "CERTIFICATIONS": credentials(data["certifications"]),
    }
    return sections, assets


def synchronize(raw, root):
    require(0 < len(raw) <= 256000, "Invalid feed size")
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    sections, assets = generate(data)
    path = root / "README.md"
    original = path.read_text(encoding="utf-8")
    # Shared attribution is editorial text outside the generated table.
    identifiers = {d["id"] for d in data["disclosures"]} | {d.get("alias") for d in data["disclosures"]}
    for key in re.findall(r"^For ((?:CVE|GHSA)-[\w-]+),", original, re.M):
        require(key in identifiers, "Check shared attribution before removing " + key)
    updated = original
    obsolete = set()
    for name, body in sections.items():
        start = f"<!-- PROFILE:{name}:START -->"
        end = f"<!-- PROFILE:{name}:END -->"
        require(updated.count(start) == updated.count(end) == 1, "Missing or repeated section: " + name)
        before, _, tail = updated.partition(start)
        old, closing, after = tail.partition(end)
        require(closing and "<!-- PROFILE:" not in old and "BLOG-POST-LIST:" not in old, "Invalid section boundaries")
        if name in ("HTB", "SEASONS", "CTF"):
            obsolete.update(re.findall(r'(?:src="|\()assets/cards/([a-z0-9-]+\.svg)', old))
        if name == "HTB" and "Manually verified " in old:
            previous = max(re.findall(r"Manually verified (\d{4}-\d{2}-\d{2})", old))
            require((data["htb"]["lastVerified"] or "") >= previous, "Stale HTB snapshot")
        updated = before + start + "\n" + body + "\n" + end + after

    # No filesystem changes until every section, card and marker has passed validation.
    outputs = {root / CARDS / (name + ".svg"): svg for name, svg in assets.items()}
    if updated != original:
        outputs[path] = updated
    for target, content in outputs.items():
        if not target.exists() or target.read_text(encoding="utf-8") != content:
            target.write_text(content, encoding="utf-8", newline="\n")
    for filename in obsolete:
        if f"assets/cards/{filename}" not in updated:
            (root / CARDS / filename).unlink(missing_ok=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--feed", type=Path, help="Use a locally built profile.json for review")
    feed = parser.parse_args().feed
    synchronize(feed.read_bytes() if feed else fetch(), Path(__file__).resolve().parents[1])
