import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

REPO_DIR = Path(__file__).resolve().parent


class McpStdioClient:
    """Minimal JSON-RPC stdio client for smoke-testing an MCP server."""

    def __init__(self, proc: subprocess.Popen[str]) -> None:
        self.proc = proc
        self._next_id = 1

    def send(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        req_id = self._next_id
        self._next_id += 1

        msg: dict[str, Any] = {
            "jsonrpc": "2.0",
            "id": req_id,
            "method": method,
        }
        if params is not None:
            msg["params"] = params

        assert self.proc.stdin is not None
        assert self.proc.stdout is not None

        self.proc.stdin.write(json.dumps(msg) + "\n")
        self.proc.stdin.flush()

        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            line = self.proc.stdout.readline()
            if not line:
                stderr_out = ""
                if self.proc.stderr is not None:
                    stderr_out = self.proc.stderr.read()
                raise RuntimeError(
                    f"Server exited early while waiting for response to '{method}'. "
                    f"stderr:\n{stderr_out}"
                )

            line = line.strip()
            if not line:
                continue

            try:
                payload = json.loads(line)
            except json.JSONDecodeError:
                continue

            if payload.get("id") == req_id:
                if "error" in payload:
                    raise RuntimeError(
                        f"RPC error on '{method}': {json.dumps(payload['error'], indent=2)}"
                    )
                return payload.get("result", {})

        raise TimeoutError(f"Timed out waiting for JSON-RPC response to '{method}'.")

    def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        msg: dict[str, Any] = {
            "jsonrpc": "2.0",
            "method": method,
        }
        if params is not None:
            msg["params"] = params

        assert self.proc.stdin is not None
        self.proc.stdin.write(json.dumps(msg) + "\n")
        self.proc.stdin.flush()


def _extract_tool_payload(result: dict[str, Any]) -> Any:
    if "structuredContent" in result and result["structuredContent"] is not None:
        return result["structuredContent"]
    content = result.get("content", [])
    if content and isinstance(content, list) and content[0].get("type") == "text":
        text = content[0].get("text", "")
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            return text
    return result


def run_smoke_test() -> int:
    server_script = REPO_DIR / "server_shepard.py"
    proc = subprocess.Popen(
        ["uv", "run", str(server_script)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
    )

    client = McpStdioClient(proc)

    try:
        init_res = client.send(
            "initialize",
            {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "shepard-smoke-test", "version": "0.1.0"},
            },
        )
        server_info = init_res.get("serverInfo", {})
        print(
            f"[PASS] initialize -> server={server_info.get('name', 'unknown')} "
            f"version={server_info.get('version', 'unknown')}"
        )
        client.notify("notifications/initialized")

        tools_res = client.send("tools/list")
        tool_names = sorted(t["name"] for t in tools_res.get("tools", []))
        print(f"[PASS] tools/list -> {len(tool_names)} tools: {', '.join(tool_names)}")

        resources_res = client.send("resources/list")
        resource_uris = sorted(r["uri"] for r in resources_res.get("resources", []))
        print(
            f"[PASS] resources/list -> {len(resource_uris)} resources: "
            f"{', '.join(resource_uris)}"
        )

        for uri in ("triage://baseline", "triage://allowed-paths"):
            res = client.send("resources/read", {"uri": uri})
            contents = res.get("contents", [])
            preview = contents[0].get("text", "")[:80].replace("\n", " ") if contents else ""
            print(f"[PASS] resources/read({uri}) -> {len(contents)} item(s) | {preview!r}")

        with tempfile.NamedTemporaryFile(
            mode="w",
            prefix="shepard_smoke_",
            suffix=".log",
            dir="/tmp",
            encoding="utf-8",
            delete=False,
        ) as tmp:
            tmp_path = Path(tmp.name)
            tmp.write("1970-01-01T00:00:00Z INFO smoke test fixture started\n")
            tmp.write("1970-01-01T00:00:01Z WARN sample event for filter check\n")

        try:
            tool_calls: list[tuple[str, dict[str, Any]]] = [
                ("system_summary", {}),
                ("listening_sockets", {}),
                ("recent_auth_events", {"lines": 10}),
                ("triage_file", {"file_path": str(tmp_path)}),
                ("failed_systemd_units", {}),
                ("query_journal", {"lines": 10}),
                ("baseline_drift_check", {"max_load_1m": 5.0}),
                (
                    "inspect_log_or_capture",
                    {
                        "file_path": str(tmp_path),
                        "max_lines": 20,
                        "keywords": ["WARN"],
                    },
                ),
            ]

            for name, args in tool_calls:
                raw_result = client.send("tools/call", {"name": name, "arguments": args})
                is_error = bool(raw_result.get("isError"))
                payload = _extract_tool_payload(raw_result)
                if is_error:
                    raise RuntimeError(f"Tool '{name}' returned isError=True: {payload}")
                if isinstance(payload, dict) and payload.get("ok") is False:
                    raise RuntimeError(f"Tool '{name}' reported ok=False: {payload}")
                print(f"[PASS] tools/call({name}) -> ok")
        finally:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass

        print("\nAll Shepard MCP smoke checks passed.")
        return 0

    except Exception as exc:
        print(f"\n[FAIL] {exc}", file=sys.stderr)
        return 1

    finally:
        if proc.stdin and not proc.stdin.closed:
            proc.stdin.close()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)


if __name__ == "__main__":
    sys.exit(run_smoke_test())
