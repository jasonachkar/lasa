#!/usr/bin/env python3
"""Stage the customer Markdown and public downloads used by Starlight."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess  # nosec B404 # subprocess runs fixed tools with argument lists
import unicodedata

root = Path(__file__).resolve().parent.parent
site = root / "docs-site"
content = site / "src/content/docs"
pages = content / "customer"
public = root / ".build/docs-public"
version = os.environ.get("LASA_DOCS_VERSION", "")
base = "/" + version
base = base.rstrip("/") + "/"


def legacy_heading(text):
    text = unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode()
    return re.sub(r"[-\s]+", "-", re.sub(r"[^\w\s-]", "", text).strip().lower())


def legacy_anchor(identifier):
    return f'<div id="{identifier}" class="legacy-heading-anchor"></div>\n'


def site_links(text):
    text = text.replace("](../../README.md)", f"]({base})")
    text = text.replace("](../../deploy/systemd/", f"]({base}assets/systemd/")
    text = text.replace("](../../schemas/", f"]({base}assets/schemas/")
    return re.sub(r"\]\(([a-z0-9-]+)\.md(?=[)#])", rf"]({base}\1/", text)


def convert_tabs(markdown: str) -> tuple[str, bool]:
    """Convert <!-- lasa:tabs --> blocks into Starlight <Tabs>/<TabItem> MDX."""
    if "<!-- lasa:tabs -->" not in markdown:
        return markdown, False

    out = []
    lines = markdown.splitlines(keepends=True)
    in_tabs = False
    in_item = False
    for line in lines:
        stripped = line.strip()
        if stripped == "<!-- lasa:tabs -->":
            out.append("<Tabs>\n")
            in_tabs = True
            in_item = False
            continue
        if in_tabs and stripped.startswith("<!-- lasa:tab:") and stripped.endswith("-->"):
            label = stripped[len("<!-- lasa:tab:"):-len("-->")].strip()
            if in_item:
                out.append("</TabItem>\n")
            out.append(f'<TabItem label={json.dumps(label)}>\n\n')
            in_item = True
            continue
        if in_tabs and stripped == "<!-- lasa:endtabs -->":
            if in_item:
                out.append("</TabItem>\n")
                in_item = False
            out.append("</Tabs>\n")
            in_tabs = False
            continue
        # Skip duplicate ### heading right after a tab marker so the tab label isn't repeated.
        if in_item and stripped.startswith("### "):
            continue
        out.append(line)
    return "".join(out), True


for path in (pages, public):
    if path.exists():
        shutil.rmtree(path)
    path.mkdir(parents=True)

for source in sorted((root / "docs/customer").glob("*.md")):
    if source.is_symlink():
        raise SystemExit(f"Customer page must be a regular file: {source}")
    heading, _, markdown = source.read_text(encoding="utf-8").partition("\n")
    if not heading.startswith("# "):
        raise SystemExit(f"Customer page must start with its title: {source}")
    title = heading.removeprefix("# ")
    # Starlight already links to the homepage in its header. Keep this link in
    # the source Markdown for readers of the packaged documentation.
    markdown = re.sub(r"^\s*\[Documentation home\]\(\.\./\.\./README\.md\)(?: · |\n+)", "", markdown, count=1)
    markdown = site_links(markdown)
    if "../maintainer/" in markdown or "../../README.md" in markdown:
        raise SystemExit(f"Customer page links to maintainer content: {source}")
    if source.stem == "cli-reference":
        for heading in ("lasa explain <finding-id> --report <path>", "lasa report --input <path> --format <format>"):
            marker = f"\n## `{heading}`\n"
            markdown = markdown.replace(marker, "\n" + legacy_anchor(legacy_heading(heading)) + marker)
    markdown, has_tabs = convert_tabs(markdown)
    frontmatter = f"---\ntitle: {json.dumps(title)}\nslug: {source.stem}\n---\n"
    imports = "import { Tabs, TabItem } from '@astrojs/starlight/components';\n\n" if has_tabs else ""
    dest_name = f"{source.stem}.mdx" if has_tabs else source.name
    (pages / dest_name).write_text(frontmatter + imports + legacy_anchor(legacy_heading(title)) + "\n" + markdown, encoding="utf-8")

for name, source in (("systemd", root / "deploy/systemd"), ("schemas", root / "schemas")):
    shutil.copytree(source, public / "assets" / name)
shutil.copyfile(site / "src/assets/logo.svg", public / "assets/logo.svg")

licenses = public / "assets/licenses"
licenses.mkdir()
with (licenses / "NOTICE.txt").open("w", encoding="utf-8") as notice:
    notice.write("LASA documentation website licenses\n")
    for package in ("astro", "@astrojs/starlight", "@expressive-code/core", "pagefind", "shiki"):
        directory = site / "node_modules" / package
        package_version = json.loads((directory / "package.json").read_text(encoding="utf-8"))["version"]
        notice.write(f"\n--- {package} {package_version} ---\n\n")
        license_path = directory / "LICENSE"
        files = sorted(license_path.iterdir()) if license_path.is_dir() else [license_path]
        for file in files:
            notice.write(file.read_text(encoding="utf-8") + "\n")
    notice.write("\n\nEarlier LASA documentation assets\n\n")
    notice.write((site / "legacy-notices.txt").read_text(encoding="utf-8"))

digest = hashlib.sha256()
for directory in (site / "src", site / "plugins", public):
    for file in sorted(directory.rglob("*")):
        if file.is_file():
            name = file.relative_to(root).as_posix()
            digest.update(name.encode() + b"\0" + file.read_bytes())
for file in (site / "astro.config.mjs", site / "package-lock.json"):
    digest.update(file.name.encode() + b"\0" + file.read_bytes())
git_bin = shutil.which("git")
if not git_bin:
    raise SystemExit("git executable not found on PATH")
revision = subprocess.check_output([git_bin, "rev-parse", "HEAD"], cwd=root, text=True).strip()  # nosec B603 # argv list, no shell; arguments are fixed, local paths or workflow-provided revisions
(public / "build-info.json").write_text(
    json.dumps({
        "source_revision": revision,
        "content_sha256": digest.hexdigest(),
        "version": version,
    }, sort_keys=True) + "\n",
    encoding="utf-8",
)
print(f"Prepared {1 + len(list(pages.glob('*.md*')))} customer pages")
