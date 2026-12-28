"""Render the pinned GitHub statistics action's SVG as a five-tile dashboard."""

import re
import sys
from pathlib import Path
from tempfile import NamedTemporaryFile
from xml.etree import ElementTree as ET

SVG = "{http://www.w3.org/2000/svg}"
NUMBER = re.compile(r"(?:0|[1-9][0-9]*|[1-9][0-9]{0,2}(?:,[0-9]{3})+|[1-9][0-9]*(?:\.[0-9]+)?[kKmMbBtT])")
# Identifier, label, icon path, and tile origin.
TILES = (
    ("stars", "Stars earned", "M12 2 15 9 22 10 17 15 18 22 12 18 6 22 7 15 2 10 9 9Z", 20, 20),
    ("commits", "Commits (last year)", "M1 12H6M18 12H23M6 12a6 6 0 1 0 12 0a6 6 0 1 0-12 0", 279, 20),
    ("prs", "Pull requests", "M6 8V16M14 4H17Q19 4 19 7V16M14 4L16 2M14 4L16 6M6 2a3 3 0 1 0 0 6a3 3 0 1 0 0-6M6 16a3 3 0 1 0 0 6a3 3 0 1 0 0-6M19 16a3 3 0 1 0 0 6a3 3 0 1 0 0-6", 538, 20),
    ("issues", "Issues", "M12 2a10 10 0 1 0 0 20a10 10 0 1 0 0-20M12 7V13M12 17V17.2", 20, 174),
    ("contribs", "Repositories contributed to (last year)", "M5 18V5Q5 2 8 2H20V17H8Q5 17 5 19T8 22H20M9 6V13", 409, 174),
)


def extract(source):
    root = ET.parse(source).getroot()
    if root.tag != SVG + "svg":
        raise ValueError("Expected an SVG document")
    values = {}
    for key, *_ in TILES:
        nodes = root.findall(f".//{SVG}text[@data-testid='{key}']")
        if len(nodes) != 1 or len(nodes[0]):
            raise ValueError(f"Missing, duplicate or nested metric: {key}")
        value = (nodes[0].text or "").strip()
        if not NUMBER.fullmatch(value) or len(value) > 15:
            raise ValueError(f"Invalid value for {key}")
        values[key] = value
    return values


def render(values):
    description = "; ".join(f"{label}: {values[key]}" for key, label, *_ in TILES)
    lines = [
        '<svg xmlns="http://www.w3.org/2000/svg" width="800" height="374" viewBox="0 0 800 374" role="img" aria-labelledby="title desc">',
        '  <title id="title">HunterSploit GitHub activity</title>',
        f'  <desc id="desc">{description}. Automatically updated via GitHub Actions.</desc>',
        '  <rect x="1" y="1" width="798" height="372" rx="16" fill="#0d1117" stroke="#30363d" stroke-width="2"/>',
        '  <g font-family="Arial, Helvetica, sans-serif" text-anchor="middle">',
    ]
    for key, label, icon, x, y in TILES:
        width = 242 if y == 20 else 371
        center = width // 2
        value = values[key]
        size = min(48, int((width - 32) / (0.6 * len(value))))
        lines.extend([
            f'    <g transform="translate({x} {y})">',
            f'      <rect width="{width}" height="138" rx="12" fill="#161b22" stroke="#30363d"/>',
            f'      <path transform="translate({center - 12} 16)" d="{icon}" fill="none" stroke="#58a6ff" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/>',
            f'      <text x="{center}" y="88" font-size="{size}" font-weight="700" fill="#e6edf3">{value}</text>',
            f'      <text x="{center}" y="119" font-size="20" fill="#8b949e">{label}</text>',
            '    </g>',
        ])
    lines.extend([
        '    <text x="400" y="350" font-size="19" fill="#8b949e">Automatically updated via GitHub Actions</text>',
        '  </g>',
        '</svg>',
    ])
    return "\n".join(lines) + "\n"


def update(source, destination):
    output = render(extract(source))
    ET.fromstring(output)
    temp = NamedTemporaryFile(dir=destination.parent, delete=False)
    temporary = Path(temp.name)
    try:
        with temp:
            temp.write(output.encode("utf-8"))
        temporary.replace(destination)
    finally:
        temporary.unlink(missing_ok=True)


if __name__ == "__main__":
    update(Path(sys.argv[1]), Path(sys.argv[2]))
