# Shepard

A read-only Linux triage and monitoring MCP server (`server_shepard.py`) with a companion `tmux` health helper (`tmux_health.py`) and smoke test (`smoke_test_shepard.py`).

## Requirements

- Python 3.11+ and [`uv`](https://docs.astral.sh/uv/)
- Standard Linux utilities as needed by individual tools (`ss`, `systemctl`, `journalctl`, `tcpdump`)

## Quick Start

1. Copy the baseline template and customize it for your host:

   ```bash
   cp baseline.md.example baseline.md
   ```

2. Run the smoke test:

   ```bash
   python3 smoke_test_shepard.py
   ```

3. Configure your MCP client over `stdio`:

   ```json
   {
     "mcpServers": {
       "shepard": {
         "command": "uv",
         "args": ["run", "/path/to/shepard/server_shepard.py"]
       }
     }
   }
   ```

## Optional `tmux` Status Helper

```bash
chmod +x tmux_health.py
```

Add to `~/.tmux.conf`:

```tmux
set -g status-interval 5
set -g status-right-length 60
set -g status-right "#(/path/to/shepard/tmux_health.py) | %H:%M"
```

## Security Scope

- All MCP tools are read-only and invoke external commands without shell interpolation.
- File hashing and log/capture inspection resolve symlinks and enforce root directory allowlists.
