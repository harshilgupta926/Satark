"""Every /api path the web app calls must be served by the backend, a Next route handler, or the
browser-only workspace, so no button or form can call an endpoint that does not exist."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WEB = ROOT / "web" / "src"
# Not SATARK endpoints: the optional local Ollama server's native chat API, and path prefixes assembled at runtime.
IGNORED = {"/api/chat", "/api"}


def _normalise(path: str) -> str:
    return re.sub(r"\{[^}/]*\}", "{}", path.split("?")[0].rstrip("/"))


def backend_routes() -> set[str]:
    routes, prefixes = set(), {""}
    for file in list(ROOT.glob("*.py")) + list((ROOT / "integrations").glob("*.py")):
        text = file.read_text(encoding="utf-8")
        for match in re.finditer(r"APIRouter\([^)]*prefix=[\"']([^\"']+)", text):
            prefixes.add(match.group(1))
        for match in re.finditer(r"@\w+\.(?:get|post|put|patch|delete)\(\s*[\"']([^\"']+)", text):
            routes.add(match.group(1))
    return {_normalise(prefix + route) for route in routes for prefix in prefixes}


def next_routes() -> set[str]:
    found = set()
    for handler in (WEB / "app" / "api").rglob("route.ts"):
        relative = "/api/" + "/".join(handler.relative_to(WEB / "app" / "api").parts[:-1])
        found.add(_normalise(relative))
    return found


def used_paths() -> dict[str, str]:
    used: dict[str, str] = {}
    for file in list(WEB.rglob("*.ts")) + list(WEB.rglob("*.tsx")) + list(WEB.rglob("*.mjs")):
        for match in re.finditer(r"[\'\"`](/api/[A-Za-z0-9_\-/${}.]*)", file.read_text(encoding="utf-8")):
            path = _normalise(re.sub(r"\$\{[^}]*\}", "{}", match.group(1)))
            used.setdefault(path, str(file.relative_to(ROOT)))
    return used


class WebApiRouteCoverageTests(unittest.TestCase):
    def test_every_called_api_path_exists_somewhere(self):
        served = backend_routes() | next_routes()
        catch_all = (WEB / "app" / "api" / "[...path]" / "route.ts").is_file()
        self.assertTrue(catch_all, "the proxy route is what forwards unlisted /api paths to the backend")
        patterns = [re.compile("^" + re.escape(route).replace(re.escape("{}"), "[^/]+") + "$") for route in served]
        missing = []
        for path, origin in sorted(used_paths().items()):
            if path in IGNORED or path.endswith("/"):
                continue
            concrete = path.replace("{}", "x")
            if not any(pattern.match(concrete) for pattern in patterns) and not any(
                    re.fullmatch(re.escape(route).replace(re.escape("{}"), "[^/]+"), concrete) for route in served):
                # Directory-style prefixes such as /api/auth are completed at runtime (e.g. /api/auth/mfa/status).
                if any(route.startswith(path + "/") for route in served):
                    continue
                missing.append(f"{path} (used in {origin})")
        self.assertEqual(missing, [], "web code calls API paths that nothing serves")

    def test_every_proxied_call_uses_a_method_the_backend_accepts(self):
        """A button that POSTs to a GET-only route passes a path check but fails for the user."""
        import firstlight_api

        backend = []
        for path, operations in firstlight_api.app.openapi()["paths"].items():
            pattern = re.compile("^" + re.sub(r"\\\{[^}]*\\\}", "[^/]+", re.escape(path)) + "$")
            backend.append((pattern, {method.upper() for method in operations}))
        handlers = {}
        for handler in (WEB / "app" / "api").rglob("route.ts"):
            route = "/api/" + "/".join(handler.relative_to(WEB / "app" / "api").parts[:-1])
            text = handler.read_text(encoding="utf-8")
            exported = set(re.findall(r"export (?:const|async function|function) (GET|POST|PUT|PATCH|DELETE)\b", text))
            handlers[route] = (exported, "proxySatarkApi" in text)
        call = re.compile(r"(?:authenticatedFetch|fetch|api)\(\s*(['\"`])(/api/[^'\"`]*)\1([^;]{0,400})", re.S)
        checked, wrong = 0, []
        for file in list(WEB.rglob("*.ts")) + list(WEB.rglob("*.tsx")) + list(WEB.rglob("*.mjs")):
            text = file.read_text(encoding="utf-8")
            for match in call.finditer(text):
                path = re.sub(r"\$\{[^}]*\}", "x", match.group(2)).split("?")[0].rstrip("/")
                if path in IGNORED:
                    continue
                found = re.search(r"method\s*:\s*['\"](\w+)['\"]", match.group(3))
                method = found.group(1).upper() if found else "GET"
                where = f"{file.relative_to(ROOT)}:{text[:match.start()].count(chr(10)) + 1}"
                checked += 1
                specific = next((route for route in handlers if route != "/api/[...path]" and re.fullmatch(
                    re.sub(r"\\\[[^\]]+\\\]", "[^/]+", re.escape(route)), path)), None)
                if specific:
                    exported, proxied = handlers[specific]
                    if method not in exported:
                        wrong.append(f"{method} {path}: Next handler {specific} exports {sorted(exported)} ({where})")
                        continue
                    if not proxied:
                        continue
                allowed = set().union(*[methods for pattern, methods in backend if pattern.match(path)] or [set()])
                if method not in allowed:
                    wrong.append(f"{method} {path}: backend allows {sorted(allowed) or 'nothing'} ({where})")
        self.assertGreater(checked, 50, "the call scanner stopped finding the web app's API calls")
        self.assertEqual(wrong, [], "web code calls an API path with a method nothing accepts")


if __name__ == "__main__":
    unittest.main()
