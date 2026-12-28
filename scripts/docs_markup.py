"""Turn the LASA comment markers in customer Markdown into website markup.

The sources stay readable as plain Markdown, which is how they ship in
packages. Three marker families are understood:

  <!-- lasa:os --> <!-- lasa:os:linux --> ... <!-- lasa:endos -->
      Operating-system variants of one task, following the site selector.
  <!-- lasa:tabs --> <!-- lasa:tab:Label --> ... <!-- lasa:endtabs -->
      Independent choices such as a Linux distribution. Not synchronized.
  <!-- lasa:platform linux -->
      The next command block only works on the named platforms.
"""
import json
import re

OS_NAMES = {"windows": "Windows", "macos": "macOS", "linux": "Linux"}
SHELL_LANGUAGES = {"sh", "bash", "zsh", "shell", "powershell"}
OUTPUT_LANGUAGES = {"text", "json", "yaml"}
# Shell syntax that means a block is not the same on every platform.
_PLATFORM_SYNTAX = re.compile(r"(^|\s)(sudo|export)\s|[$|;\\`~]|&&|(^|[\s=])/[A-Za-z]|(?<!<)(?<![a-z-])>")


class MarkupError(ValueError):
    pass


def command_blocks(markdown):
    """Yield (line, language, body lines, classification) for each fence.

    classification is "os" inside an OS group, a platform list after a platform
    marker, "shared" for portable lasa commands, "output", or None.
    """
    lines = markdown.split("\n")
    in_os, platforms, index = False, None, 0
    while index < len(lines):
        stripped = lines[index].strip()
        if stripped == "<!-- lasa:os -->":
            in_os = True
        elif stripped == "<!-- lasa:endos -->":
            in_os = False
        elif match := re.fullmatch(r"<!-- lasa:platform ([a-z ]+) -->", stripped):
            platforms = match[1].split()
            if unknown := set(platforms) - set(OS_NAMES):
                raise MarkupError(f"line {index + 1}: unknown platform {sorted(unknown)}")
        elif match := re.match(r"^\s*```(\w*)", lines[index]):
            end = index + 1
            while end < len(lines) and lines[end].strip() != "```":
                end += 1
            if end == len(lines):
                raise MarkupError(f"line {index + 1}: unterminated code block")
            body = lines[index + 1:end]
            language = match[1]
            if language in OUTPUT_LANGUAGES:
                kind = "output"
            elif in_os:
                kind = "os"
            elif platforms:
                kind = platforms
            elif language in SHELL_LANGUAGES and language != "powershell" and is_portable(body):
                kind = "shared"
            else:
                kind = None
            yield index, language, body, kind
            platforms, index = None, end
        elif stripped:
            platforms = None
        index += 1


def is_portable(body):
    commands = [line.strip() for line in body]
    commands = [line.split("  #")[0].rstrip() for line in commands if line and not line.startswith("#")]
    return bool(commands) and all(
        line.startswith("lasa ") and not _PLATFORM_SYNTAX.search(line) for line in commands
    )


def label_blocks(markdown):
    """Add a visible platform title to every command block outside OS groups."""
    lines = markdown.split("\n")
    for index, _, _, kind in command_blocks(markdown):
        if kind == "shared":
            title = "All platforms"
        elif isinstance(kind, list):
            title = " and ".join(OS_NAMES[name] for name in kind)
        else:
            continue
        lines[index] += f' title="{title}"'
    return "\n".join(line for line in lines if not line.strip().startswith("<!-- lasa:platform "))


def _switch():
    buttons = "".join(
        f'<button type="button" data-os-choice="{key}" aria-pressed="false">{name}</button>'
        for key, name in OS_NAMES.items()
    )
    return f'<div class="os-switch" role="group" aria-label="Commands for">{buttons}</div>\n'


def convert(markdown):
    """Return (markdown, uses_tabs). Raise MarkupError on malformed markers."""
    markdown = label_blocks(markdown)
    out, stack, seen, expect_label, fenced = [], [], [], None, False
    for number, line in enumerate(markdown.split("\n"), 1):
        stripped = line.strip()
        fail = lambda message: MarkupError(f"line {number}: {message}")
        if stripped.startswith("```"):
            fenced = not fenced
        if fenced or not stripped.startswith("<!-- lasa:"):
            if expect_label and stripped:
                name = OS_NAMES[expect_label]
                if stripped.lstrip("# ").strip("*: ") != name:
                    raise fail(f"an OS variant must start with a '{name}' label")
                expect_label = None
                continue
            # The tab itself shows its label, so drop only a heading repeating it.
            if stack and stack[-1][0] == "tab" and re.match(r"#{3,6} ", stripped) \
                    and stripped.lstrip("# ") == stack[-1][1]:
                continue
            out.append(line)
            continue
        kinds = [entry[0] for entry in stack]
        if expect_label:
            raise fail("empty OS variant")
        if stripped == "<!-- lasa:os -->":
            if "os" in kinds or "variant" in kinds:
                raise fail("OS groups cannot be nested")
            stack.append(("os", None))
            seen.append(set())
            out += ['<div class="os-group">', _switch()]
        elif match := re.fullmatch(r"<!-- lasa:os:(\w+) -->", stripped):
            key = match[1]
            if key not in OS_NAMES or "os" not in kinds:
                raise fail(f"unexpected OS variant {key!r}")
            if stack[-1][0] == "variant":
                stack.pop()
                out += ["", "</div>"]
            if stack[-1][0] != "os":
                raise fail("close the inner tabs before the next OS variant")
            if key in seen[-1]:
                raise fail(f"duplicated OS variant {key!r}")
            seen[-1].add(key)
            stack.append(("variant", key))
            out += [f'<div class="os-block" data-os="{key}">', f'<p class="os-label">{OS_NAMES[key]}</p>', ""]
            expect_label = key
        elif stripped == "<!-- lasa:endos -->":
            if not stack or stack[-1][0] != "variant":
                raise fail("endos without an open OS variant")
            stack.pop()
            stack.pop()
            if seen.pop() != set(OS_NAMES):
                raise fail("an OS group needs Windows, macOS and Linux variants")
            out += ["", "</div>", "</div>"]
        elif stripped == "<!-- lasa:tabs -->":
            if "tabs" in kinds:
                raise fail("tab groups cannot be nested")
            stack.append(("tabs", set()))
            out.append("<Tabs>")
        elif match := re.fullmatch(r"<!-- lasa:tab:(.+) -->", stripped):
            label = match[1].strip()
            if stack and stack[-1][0] == "tab":
                stack.pop()
                out.append("</TabItem>")
            if not stack or stack[-1][0] != "tabs":
                raise fail("tab outside a tab group")
            if label in stack[-1][1]:
                raise fail(f"duplicated tab {label!r}")
            stack[-1][1].add(label)
            stack.append(("tab", label))
            out += [f"<TabItem label={json.dumps(label)}>", ""]
        elif stripped == "<!-- lasa:endtabs -->":
            if not stack or stack[-1][0] != "tab":
                raise fail("endtabs without an open tab")
            stack.pop()
            stack.pop()
            out += ["</TabItem>", "</Tabs>"]
        else:
            raise fail(f"unknown marker {stripped!r}")
    if stack:
        raise MarkupError("unclosed lasa marker group")
    return "\n".join(out), "<Tabs>" in out
