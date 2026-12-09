#!/usr/bin/env python3
"""Verify generated customer links, assets and fragment targets."""
from html.parser import HTMLParser
import os
from pathlib import Path
from urllib.parse import unquote, urljoin, urlsplit


class Document(HTMLParser):
    def __init__(self, path):
        super().__init__()
        self.ids = set()
        self.urls = set()
        self.feed(path.read_text(encoding="utf-8"))

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if attrs.get("id"):
            self.ids.add(attrs["id"])
        for attribute in ("href", "src"):
            if attrs.get(attribute):
                self.urls.add(attrs[attribute])
        if tag in {"img", "source"} and attrs.get("srcset"):
            self.urls.update(source.split()[0] for source in attrs["srcset"].split(",") if source.strip())


site = "https://lasa.secureobs.com"
version = os.environ.get("LASA_DOCS_VERSION")
base = f"/{version}/" if version else "/"
root = Path("dist").resolve()
pages = {path: Document(path) for path in root.rglob("*.html")}
errors = set()
for path, page in pages.items():
    relative = path.relative_to(root).as_posix()
    url = site + base + relative.removesuffix("index.html")
    for link in page.urls:
        target = urlsplit(urljoin(url, link))
        if target.netloc != "lasa.secureobs.com" or target.scheme not in {"http", "https"}:
            continue
        pathname = unquote(target.path)
        if not pathname.startswith(base):
            errors.add(f"{relative}: {link} leaves the documentation version")
            continue
        local = (root / pathname.removeprefix(base)).resolve()
        if local.is_dir():
            local /= "index.html"
        if not local.is_relative_to(root) or not local.is_file():
            errors.add(f"{relative}: missing {link}")
        elif target.fragment and local in pages and unquote(target.fragment) not in pages[local].ids:
            errors.add(f"{relative}: missing anchor {link}")

if not pages or errors:
    raise SystemExit("\n".join(sorted(errors)) or "No HTML pages were found")
print(f"Verified links, assets and anchors across {len(pages)} documentation pages.")
