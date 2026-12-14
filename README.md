# Catalog Gate — Governance as Code

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

`catalog-gate` validates **ODCS v3.x**, **dbt (`schema.yml`)**, and declarative YAML data contracts in pull requests, reports **SARIF 2.1.0** findings to GitHub Code Scanning, calculates downstream **lineage blast radius**, and syncs governed metadata to **Marmot** or **OpenMetadata**.

## Quickstart (GitHub Action)

```yaml
name: Governance Gate
on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  pull-requests: write
  security-events: write

jobs:
  catalog-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - name: Run Catalog Gate
        id: gate
        uses: OpenDataGIS/catalog-gate@v1
        with:
          adapter: marmot # marmot | openmetadata | none
          catalog-url: ${{ vars.CATALOG_URL }}
          api-key: ${{ secrets.CATALOG_API_KEY }}
          sources: "contracts/**/*.yaml"
          impact-analysis: ${{ github.event_name == 'pull_request' }}
          sync: ${{ github.ref == 'refs/heads/main' }}

      - name: Upload SARIF to GitHub Security
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: ${{ steps.gate.outputs.sarif-path }}
```

## Local CLI

```bash
go install github.com/OpenDataGIS/catalog-gate@latest

# Offline validation + SARIF
catalog-gate validate --sources "contracts/**/*.yaml"

# Full run with Marmot lineage impact & breaking-change check against main
catalog-gate run \
  --adapter marmot \
  --catalog-url https://marmot.example.org \
  --api-key "$CATALOG_API_KEY" \
  --base-ref origin/main \
  --impact=true
```

## Built-in Governance Rules

| Rule | Severity | Check |
| --- | --- | --- |
| `CG001` | `error` | Contract declares `owner` (or `team` in ODCS) |
| `CG002` | `error` | Contract declares non-empty `description` |
| `CG003` | `error` | Contracts with `pii` columns/tags declare `confidential` or `restricted` classification |
| `CG004` | `warning` | Contract declares `sla` or retention |
| `CG005` | `error` | No removed columns or column type changes against `--base-ref` |
| `CG006` | `error` | Dynamic required fields from catalog metamodel (`GET /api/v1/metamodel` when supported) |

Custom rules can be added via `--policy-dir` using declarative `.yaml` files (`required_fields`, `required_tags`, `allowed_classifications`, `require_column_description_on_pii`) or `.rego` policies (`package cataloggate`, `deny` set, evaluated when `opa` is on `PATH`).

## License

MIT © Open Data & GIS Developments
