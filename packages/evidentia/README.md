# evidentia

The Evidentia meta-package: provides the `evidentia` CLI and the optional REST API.

This package depends on `evidentia-core`, `evidentia-ai`, `evidentia-eval`, `evidentia-collectors`, and `evidentia-integrations`. The web console with the REST API and the MCP server are extras, and so are the database and cloud drivers of the collectors.

## Install

```bash
pip install evidentia

# With the web console, the MCP server, and the drivers of all collectors
pip install 'evidentia[gui,mcp]' 'evidentia-collectors[all]'
```

## CLI

```bash
evidentia --help
cb --help                # short alias

evidentia init       # scaffold a new project
evidentia gap analyze --inventory my-controls.yaml --frameworks soc2-tsc --output report.json
evidentia risk generate --context system-context.yaml --gaps report.json
```

## REST API

```bash
pip install 'evidentia[gui]'
evidentia serve      # start FastAPI server on port 8000
```

License: Apache 2.0
