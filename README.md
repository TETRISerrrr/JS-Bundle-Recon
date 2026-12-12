# JS Bundle Recon

JS Bundle Recon analyzes JavaScript bundles and websites to find API endpoints, HTTP methods, routes, external URLs, assets, and possible exposed secrets. Results are saved as a JSON report. Secret values are masked by default.

## Install

Requires Python 3.10 or newer.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Usage

Analyze a local JavaScript file (no network requests are made in this mode):

```bash
python main.py --file ./app.js --origin https://example.com --out report.json
```

`--origin` is optional and is used to resolve relative URLs found in the file.

Scan a website:

```bash
python main.py https://example.com --out report.json
```

To include an authorized CDN, add `--allow-host cdn.example.com`. Use `--aggressive` to inspect referenced source maps.

For all options:

```bash
python main.py --help
```

`statically_linked` means a route was linked to a request in the source code. It does not confirm that the endpoint is reachable or that the server accepts the request.
