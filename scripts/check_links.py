"""Check the profile's Markdown and HTML links without crawling linked pages."""

import os
import re
import sys
from functools import lru_cache
from html import escape
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener
from urllib.robotparser import RobotFileParser
from xml.etree import ElementTree

ROOT = Path(__file__).resolve().parents[1]
AGENT = "HunterSploitProfileLinkCheck"
PUBLIC = {"huntersploit.me", "github.com", "www.cve.org"}
RESTRICTED = {"hackthebox.com", "linkedin.com", "medium.com", "x.com"}
rate_limited = set()


def destinations(markdown):
    matches = re.findall(r'\]\(([^)\s]+)\)|(?:href|src)="([^"]+)"', markdown)
    return sorted({link or image for link, image in matches})


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def request(url, method):
    req = Request(url, method=method, headers={"User-Agent": AGENT})
    try:
        with build_opener(NoRedirect).open(req, timeout=8) as response:
            return response.status, response.read(512000) if url.endswith("/robots.txt") else b""
    except HTTPError as error:
        error.close()
        return error.code, b""


@lru_cache(maxsize=None)
def policy(host):
    status, content = request("https://" + host + "/robots.txt", "GET")
    if status != 200:
        return None, status
    if len(content) >= 512000:
        raise ValueError("Oversized robots.txt")
    robots = RobotFileParser()
    robots.parse(content.decode("utf-8").splitlines())
    return robots, status


def check(url):
    parsed = urlsplit(url)
    if not parsed.scheme and not parsed.netloc:
        path = (ROOT / parsed.path).resolve()
        if not path.is_relative_to(ROOT) or not path.is_file():
            return "Broken", "Missing local file"
        if path.suffix == ".svg":
            try:
                root = ElementTree.parse(path).getroot()
                if root.tag != "{http://www.w3.org/2000/svg}svg":
                    return "Broken", "Invalid SVG root"
            except ElementTree.ParseError:
                return "Broken", "Malformed SVG"
        return "OK", "Local file"

    if parsed.scheme != "https" or parsed.netloc != parsed.hostname:
        return "Review", "Unsupported URL"
    host = parsed.hostname
    if any(host == domain or host.endswith("." + domain) for domain in RESTRICTED):
        return "Skipped", "Access policy, manual review"
    if host not in PUBLIC:
        return "Skipped", "Origin needs review"
    if host in rate_limited:
        return "Rate limited", "Skipped after HTTP 429"
    try:
        rules, status = policy(host)
        if rules and not rules.can_fetch(AGENT, url):
            return "Skipped", "Disallowed by robots.txt"
        if status in (200, 404, 410):
            status, _ = request(url, "HEAD")
            if status in (404, 405, 410, 501):
                status, _ = request(url, "GET")
    except (URLError, OSError, ValueError) as error:
        return "Review", str(error)
    if 200 <= status < 300:
        return "OK", str(status)
    if status in (404, 410):
        return "Broken", f"GET {status}"
    if status in (401, 403, 407, 451, 999):
        return "Blocked", str(status)
    if status == 429:
        rate_limited.add(host)
        return "Rate limited", str(status)
    if status == 408 or status >= 500:
        return "Unavailable", str(status)
    return "Review", f"HTTP {status}"


def safe(value):
    return escape(value).replace("|", "%7C").replace("\n", " ").replace("`", "'")


def main():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    results = [(url, *check(url)) for url in destinations(readme)]
    summary = ["## Profile link check", "", "| Result | Destination | Detail |", "| --- | --- | --- |"]
    for url, state, detail in results:
        summary.append(f"| {state} | `{safe(url)}` | {safe(detail)} |")
    output = "\n".join(summary) + "\n"
    print(output)
    if os.getenv("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as report:
            report.write(output)
    return int(any(state == "Broken" for _, state, _ in results))


if __name__ == "__main__":
    sys.exit(main())
