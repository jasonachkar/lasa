#!/usr/bin/env python3
"""Tests for the documentation markers, and the command-block inventory."""
import pathlib
import unittest

from docs_markup import MarkupError, command_blocks, convert

ROOT = pathlib.Path(__file__).resolve().parent.parent
GROUP = """<!-- lasa:os -->
<!-- lasa:os:windows -->
**Windows**

```powershell
lasa scan --output "$HOME\\a b.json"
```
<!-- lasa:os:macos -->
**macOS**
text
<!-- lasa:os:linux -->
**Linux**

#### Kept heading
<!-- lasa:endos -->
"""


class Markers(unittest.TestCase):
    def test_os_group(self):
        out, tabs = convert(GROUP)
        self.assertFalse(tabs)
        self.assertEqual(out.count('class="os-block"'), 3)
        self.assertIn("#### Kept heading", out)
        self.assertNotIn("**Windows**", out)

    def test_headings_inside_tabs_are_kept(self):
        out, tabs = convert("<!-- lasa:tabs -->\n<!-- lasa:tab:Arch -->\n### Arch\n### Notes\n<!-- lasa:endtabs -->\n")
        self.assertTrue(tabs)
        self.assertIn("### Notes", out)
        self.assertNotIn("### Arch", out)

    def test_malformed_markers_fail(self):
        for bad in (
            "<!-- lasa:os -->\n",
            "<!-- lasa:endos -->",
            "<!-- lasa:os:linux -->",
            GROUP.replace("os:macos", "os:windows"),
            GROUP.replace("<!-- lasa:os:linux -->\n**Linux**", ""),
            "<!-- lasa:tabs -->\n<!-- lasa:tabs -->",
            "<!-- lasa:tab:A -->",
            "<!-- lasa:tabs -->\n<!-- lasa:tab:A -->\n<!-- lasa:tab:A -->",
            "<!-- lasa:platform beos -->\n```sh\nlasa scan\n```",
            "<!-- lasa:nope -->",
        ):
            with self.subTest(bad=bad), self.assertRaises(MarkupError):
                convert(bad)

    def test_platform_syntax_is_never_labelled_shared(self):
        for command in ("sudo lasa scan", "lasa scan --roots /etc", "lasa scan | head",
                        "lasa scan > out.txt", 'lasa keys trust --dir "$HOME/x"', "brew upgrade lasa"):
            kinds = [kind for *_, kind in command_blocks(f"```sh\n{command}\n```")]
            self.assertEqual(kinds, [None], command)
        self.assertEqual([k for *_, k in command_blocks("```sh\nlasa explain <finding-id>\n```")], ["shared"])

    def test_every_published_command_block_is_classified(self):
        pages = sorted((ROOT / "docs/customer").glob("*.md")) + [ROOT / "docs-site/src/content/docs/index.mdx"]
        missing = []
        for page in pages:
            text = page.read_text(encoding="utf-8")
            if page.suffix == ".md":
                convert(text)
            for line, language, body, kind in command_blocks(text):
                titled = page.suffix == ".mdx" and ' title="' in text.split("\n")[line]
                if kind is None and not titled:
                    missing.append(f"{page.relative_to(ROOT)}:{line + 1}: {body[0] if body else language}")
        self.assertEqual(missing, [], "\n" + "\n".join(missing))


if __name__ == "__main__":
    unittest.main()
