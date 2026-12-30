# JSON Patch Lab

Interactive **RFC 6902 JSON Patch** workbench running on Cloudflare Workers with zero external dependencies.

## Features
- **Diff Generator (`POST /api/diff`)**: Computes minimal RFC 6902 `add`, `remove`, and `replace` operations with proper JSON Pointer escaping (`~0`, `~1`), plus an automatic **reverse rollback patch** and byte/operation stats.
- **Patch Validator & Applier (`POST /api/apply`)**: Applies `add`, `remove`, `replace`, `move`, `copy`, and `test` operations to any JSON document with exact failing-index diagnostics.
- **Responsive Dark/Light UI**: Mobile-first layout with built-in presets, JSON formatter, swap, and clipboard copy.

## Endpoints
- `GET /` — Interactive web UI
- `GET /health` — Health check (`{"ok":true}`)
- `POST /api/diff` — Body: `{"source": ..., "target": ...}`
- `POST /api/apply` — Body: `{"document": ..., "patch": [...]}`