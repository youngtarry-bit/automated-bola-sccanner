# bola-shop

Automated BOLA/IDOR detection (OWASP API1:2023) plus a deliberately vulnerable
shopping API to test it on.

    pip install flask requests
    python shop/app.py &                                   # VulnShop on 127.0.0.1:5000
    python scanner/bola_scan.py targets/shop.json --json report.json

Exit code is 1 when findings exist (CI-friendly).
To scan crAPI or another API, write a new targets/*.json: base_url, login,
two users, and endpoint templates ({id} placeholders + a list endpoint to harvest IDs).

Only test systems you own or are authorised to test.

## CI
`.github/workflows/bola-scan.yml` runs the pytest suite, then scans VulnShop and
uploads `report.json` as a build artifact. For a real staging API, copy the
`scan-demo` job, use your own target file, and drop `continue-on-error` so any
finding fails the build.

## Tests
    pip install -r requirements.txt
    pytest tests -v

## Generate a target from an OpenAPI spec
    python scanner/openapi_import.py targets/shop.openapi.json \
        --list-map /api/users=/api/me -o targets/generated.json
Then fill in `login` and `users` (two test accounts) and run `bola_scan.py`.
Operations it can't map (no list endpoint to harvest IDs, multiple path params)
are reported on stderr as `skipped:` instead of being silently dropped.
