# Updating the ConnectSecure OpenAPI spec

`schema/connectsecure-openapi.json` is ConnectSecure's own API documentation, the file behind `https://<your pod>.myconnectsecure.com/apidocs/`, converted from YAML to JSON. It is embedded in the server and feeds `cs_api_search`, `cs_api_describe`, `cs_api_get` and `cs_api_invoke`.

To update it, with [uv](https://docs.astral.sh/uv/) installed:

```bash
uv run tools/spec/fetch.py https://pod101.myconnectsecure.com
```

It needs no sign-in, and lists the paths that were added or removed. Then rebuild, or point a running server at the new file with `CS_SPEC_FILE`.

Risk tiers come from `Modules/ConnectSecure/Catalog/api-overlay.json`. Review every added operation there: ConnectSecure's documentation doesn't say what a write does.
