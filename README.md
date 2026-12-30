# CSP Policy Workbench

An offline workbench for reading, linting, and comparing Content-Security-Policy headers. It can also check whether a resource would be allowed to load and turn browser violation reports into a starting policy. The application uses only the Python standard library and requires Python 3.11 or newer.

## Screenshots

![Policy editor, directive table, and lint findings](screenshots/overview.png)

![Checking a resource URL against a policy](screenshots/url-tester.png)

![Generating a policy from Reporting API reports](screenshots/reports.png)

![Comparing two policies](screenshots/diff.png)

![Command-line output](screenshots/terminal.png)

## How to use

The project runs directly from a checkout without installing anything. To get the `csp-workbench` command as well, install it in editable mode:

```sh
git clone https://github.com/HisokaDrip/csp-policy-workbench.git
cd csp-policy-workbench
python -m venv .venv
. .venv/bin/activate
pip install -e .
```

Start the web interface:

```sh
python -m csp_policy_workbench serve
```

Open http://127.0.0.1:8765. Use `--port` to choose another port. The server only listens on `127.0.0.1`.

Lint a policy, evaluate a resource, process reports, or compare policies:

```sh
python -m csp_policy_workbench lint examples/legacy-site.txt
python -m csp_policy_workbench lint "default-src 'self'; object-src 'none'" --fail-on high

python -m csp_policy_workbench check examples/strict-site.txt \
  https://api.example.com:8443/v1/status --type connect --origin https://example.com

python -m csp_policy_workbench check examples/strict-site.txt --inline \
  --nonce 'Tm9uY2VFeGFtcGxlMTIzNDU2Nzg5MA==' --content 'console.log(1)'

python -m csp_policy_workbench suggest examples/reports-legacy.json
python -m csp_policy_workbench suggest examples/reports-reporting-api.json --mode merge

python -m csp_policy_workbench diff examples/legacy-site.txt examples/strict-site.txt
```

Policy arguments can be a policy string, a file path, or `-` to read stdin. Prefix a file path with `@` to force it to be read as a file. Add `--json` to any of these commands for JSON output. `check` exits with status 1 when the resource is blocked; `lint --fail-on` is useful in CI.

To analyze several policies, separate them with commas, like a combined response header, or paste one `Content-Security-Policy:` or `Content-Security-Policy-Report-Only:` header per line. All enforced policies must allow a resource. Report-only policies are shown but do not block it.

The report importer accepts legacy `csp-report` objects, Reporting API arrays, and newline-delimited JSON. By default, `suggest` builds a policy from the reported resources. Resources that the original policy already allowed won't generate reports, so use `--mode merge` to keep the original policy's narrower sources while removing broad ones. Review either result in report-only mode before enforcing it. Inline content is not enabled automatically because the samples included in browser reports can be truncated.

### Tests

```sh
pip install pytest
pytest
```

## Problems faced

- **Headless Chrome never finished taking screenshots.** Chrome loaded the page but hung without writing a PNG, even for a plain local HTML file. Adding `--incognito`, while still using a separate temporary `--user-data-dir`, made the screenshots work.
- **The first browser render was blank.** The closing script tag in `index.html` had an extra backslash, so the browser treated the rest of the HTML as part of the script. The server was returning every file normally, which made this easy to miss. Fixing the tag restored the page and started the API requests.
- **Unquoted CSP keywords weren't flagged.** The linter only looked for missing quotes among invalid source expressions, but `self` and `none` are also valid hostname syntax. A test caught this, and unquoted keywords now produce their own warning.

## License

MIT
