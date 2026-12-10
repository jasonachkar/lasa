# Presentation QA

Run from the repository root. Build and run the scanner in Linux, including when the browser tests run on macOS. Use the Go version in `go.mod` and the Node version in `docs-site/package.json`.

## Terminal and HTML reports

```sh
make build fmt vet deps
mkdir -p .build
go test -json ./... > .build/go-tests.jsonl
bash test/installed-smoke.sh
```

For the installed smoke test, put the installed `lasa` on `PATH` and run as an ordinary user in a disposable Linux environment. To create a repeatable input for presentation tests, scan harmless files in a temporary directory.

```sh
mkdir -p .build/ui/candidate/reports
fixture=$(mktemp -d)
mkdir -p "$fixture/etc/sudoers.d"
touch "$fixture/etc/sudoers.d/backup" "$fixture/etc/sudoers.d/deploy"
chmod 666 "$fixture/etc/sudoers.d/backup" "$fixture/etc/sudoers.d/deploy"
bin/lasa scan --profile container --roots "$fixture/etc/sudoers.d" \
  --format json --output .build/ui/recorded.report.json
python3 test/ui/fixtures.py .build/ui/recorded.report.json .build/ui/fixtures
for report in .build/ui/fixtures/*.json; do
  name=$(basename "$report" .json)
  bin/lasa report --input "$report" --format html --output ".build/ui/candidate/reports/$name.html" || exit 1
done
```

The generated fixtures cover 0 to 1,000 findings, suppression, partial and failed coverage, wide text and escaping. Report the details of the original scan separately from the generated inputs.

```sh
npm --prefix docs-site ci
npm --prefix docs-site exec -- playwright install chromium firefox webkit
mkdir -p .build/ui-tools
npm install --prefix .build/ui-tools --ignore-scripts --no-audit --save-exact \
  @xterm/xterm@6.0.0 lighthouse@13.8.0

for width in 32 44 60 80 100 110 140 180 220; do
  TERM=xterm-256color python3 test/ui/record-terminal.py --columns "$width" \
    --output ".build/ui/candidate/report-$width.ans" -- \
    bin/lasa report --input .build/ui/fixtures/3.json || exit 1
done
node docs-site/scripts/terminal-screenshot.mjs .build/ui/candidate/report-80.ans 80 \
  .build/ui/candidate/report-80-dark.png dark
node docs-site/scripts/report-audit.mjs .build/ui/candidate
```

Capture terminal backgrounds separately using `COLORTERM=truecolor` with `COLORFGBG='0;15'` or `COLORFGBG='15;0'`. Repeat for `NO_COLOR=1`, `TERM=dumb`, CI, piped and redirected output. For scans on macOS, the recording command can be a Linux container invocation using `docker run -it`. Keep real host scan data out of the fixtures.

## Documentation

```sh
export LASA_DOCS_TEST_SITE="$PWD/.build/ui/site"
bash test/docs.sh
npm --prefix docs-site run check
PLAYWRIGHT_JSON_OUTPUT_FILE="$PWD/.build/ui/candidate/playwright.json" \
  npm --prefix docs-site test -- --reporter=list,json
```

Serve the staged Pages tree with `LASA_DOCS_PORT=4511 python3 docs-site/scripts/serve-test-site.py` in a separate shell with `LASA_DOCS_TEST_SITE` set. Set `baseline` to the live site origin and `candidate` to `http://127.0.0.1:4511`. Run the same checks on both origins. Test builds have their own release numbers and exercise version switching with older versions.

```sh
baseline=https://lasa.secureobs.com
candidate=http://127.0.0.1:4511
audit_status=0
for side in baseline candidate; do
  if [ "$side" = baseline ]; then origin=$baseline; else origin=$candidate; fi
  npm --prefix docs-site run audit:live -- "$origin" "$PWD/.build/ui/$side/docs" || audit_status=1
  node docs-site/scripts/capture-interactions.mjs "$origin" ".build/ui/$side/interactions" || audit_status=1
  .build/ui-tools/node_modules/.bin/lighthouse "$origin" \
    --only-categories=performance,accessibility \
    --chrome-flags='--headless --no-first-run' --save-assets --output=json \
    --output-path="$PWD/.build/ui/$side/lighthouse.json" || audit_status=1
done
[ "$audit_status" -eq 0 ]
node docs-site/scripts/contact-sheet.mjs .build/ui/home-comparison.png \
  .build/ui/{baseline,candidate}/docs/chromium/{390-dark,1440-light}-reduce/home-fold.png
```

The visual audit discovers routes from the version manifest, sitemap and page links. It saves full and above-the-fold screenshots for Chromium, Firefox and WebKit at 10 viewport widths in both themes and motion modes. Use `LASA_QA_WIDTHS`, `LASA_QA_BROWSERS` and `LASA_QA_MOTION` for focused retests. Review contact sheets for every route, then open individual images and interaction traces for layout and keyboard checks. The accessibility results cover the WCAG checks axe can run automatically.

For a consolidated result, run `python3 test/ui/summarize.py .build/ui/candidate .build/go-tests.jsonl > .build/ui/qa-summary.md`. The report, screenshots, traces and temporary files remain under the ignored `.build/` directory.

## Release and publishing

Use the [documentation publishing procedure](publishing.md) to stage the site on a disposable checkout of the distribution repository. Inspect the resulting Git diff and compare package paths, installer, formula, public keys, CNAME and historical versions against the checkout's starting commit. Run `make packages VERSION=0.0.0` and `VERSION=0.0.0 bash test/publish-site.sh` on Linux to exercise the existing package publication process with test keys.

Run `bash test/release-security.sh` after dependency changes to check the release manifest and SBOM inventory.
