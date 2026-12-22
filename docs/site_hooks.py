"""Adds the GitHub wiki's pages to the site as its output reference.

The wiki stays the only place those pages are written. The build reads them from
docs/wiki, where the wiki repository is cloned (the workflow does it; so does anyone
building locally).
"""

import re
from pathlib import Path

from mkdocs.exceptions import PluginError
from mkdocs.structure.files import File

ROOT = Path(__file__).resolve().parent


def unescape_pipes(text):
    """GitHub needs \\| for a pipe in a table's code span; Python-Markdown prints the backslash."""
    return "\n".join(
        re.sub(r"`[^`]*`", lambda m: m[0].replace("\\|", "|"), line) if line.startswith("|") else line
        for line in text.split("\n")
    )


def on_files(files, config):
    pages = sorted((ROOT / "wiki").glob("*.md"))
    if not pages:
        raise PluginError("docs/wiki is empty: clone the project's .wiki.git repository there")
    for page in pages:
        # _Sidebar.md and _Footer.md are furniture for GitHub's own wiki.
        if page.name.startswith("_"):
            continue
        name = "index.md" if page.name == "Home.md" else page.name
        files.append(File.generated(config, f"reference/{name}", content=unescape_pipes(page.read_text("utf-8"))))
    # One screenshot, shared with the README.
    shot = ROOT / "assets" / "tyto-interactive-progress.png"
    files.append(File.generated(config, f"assets/{shot.name}", content=shot.read_bytes()))
    return files
