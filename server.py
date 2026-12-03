#!/usr/bin/env python3
"""ShipReady MCP Server (zero-dependency Python 3 stdio JSON-RPC 2.0).

Exposes ShipReady static pre-launch security checks inside Cursor, Claude Code,
and Windsurf so AI coding agents can check repos for Supabase RLS, exposed
secrets, and unsigned Stripe webhooks locally.
"""

from __future__ import annotations

import base64
import fnmatch
import importlib.util
import json
import os
import re
import stat
from bisect import bisect_right
from contextlib import ExitStack
from collections.abc import Iterable
import sys
try:
    import tomllib
except ImportError:  # Python 3.10
    try:
        import tomli as tomllib
    except ImportError:
        tomllib = None
from pathlib import Path
from typing import Any

SERVER_INFO = {"name": "shipready-mcp", "version": "0.1.0"}
# Handshake-era revisions this server implements (2025-03-26 omitted: it requires JSON-RPC batches).
SUPPORTED_PROTOCOL_VERSIONS = ("2025-11-25", "2025-06-18", "2024-11-05")
RULES_BASE = "https://shipmate.agency/rules/"
LOCKDOWN_NOTE = (
    "Automated static checks cannot verify business-logic IDOR, multi-tenant edge cases, "
    "or payment flows. Want a person to test your app and ship fixes in one PR? "
    "https://shipmate.agency/lockdown"
)

FALLBACK_RULES = [
    {"id": "SR-SUPA-001", "slug": "supabase-missing-rls", "severity": "medium", "title": "SQL table created without Row Level Security"},
    {"id": "SR-SUPA-002", "slug": "supabase-policy-using-true", "severity": "medium", "title": "Write policy allows everyone with USING (true)"},
    {"id": "SR-SUPA-003", "slug": "supabase-service-role-key-exposed", "severity": "high", "title": "Supabase service_role key in source code"},
    {"id": "SR-SUPA-004", "slug": "supabase-public-schema-exposed", "severity": "medium", "title": "Tables listed to the anon key in the public schema"},
    {"id": "SR-SEC-001", "slug": "secret-in-public-env-var", "severity": "high", "title": "Server secret in a client-exposed env var"},
    {"id": "SR-SEC-002", "slug": "hardcoded-api-key", "severity": "high", "title": "API key or private key hardcoded in source"},
    {"id": "SR-SEC-003", "slug": "env-file-not-gitignored", "severity": "medium", "title": "Env file present and not in .gitignore"},
    {"id": "SR-PAY-001", "slug": "stripe-webhook-no-signature-check", "severity": "medium", "title": "Stripe webhook handler without signature check"},
    {"id": "SR-WEB-001", "slug": "missing-csp", "severity": "medium", "title": "Content-Security-Policy header missing"},
    {"id": "SR-WEB-002", "slug": "missing-hsts", "severity": "medium", "title": "Strict-Transport-Security header missing"},
    {"id": "SR-WEB-003", "slug": "missing-x-frame-options", "severity": "low", "title": "Clickjacking protection missing"},
    {"id": "SR-WEB-004", "slug": "missing-nosniff", "severity": "low", "title": "X-Content-Type-Options: nosniff missing"},
    {"id": "SR-WEB-005", "slug": "missing-referrer-policy", "severity": "low", "title": "Referrer-Policy header missing"},
    {"id": "SR-WEB-007", "slug": "exposed-dotfile", "severity": "high", "title": "Env or git file served publicly"},
]
RULE_BY_ID = {r["id"]: r for r in FALLBACK_RULES}

SKIP_DIRS = {".git", "node_modules", ".next", "dist", "build", ".venv", "venv", "__pycache__"}
PUBLIC_SECRET_RE = re.compile(
    r"\b(?:NEXT_PUBLIC_|VITE_|PUBLIC_)[A-Z0-9_]+\s*=",
    re.IGNORECASE,
)
HARDCODED_KEY_RE = re.compile(r"\b(?:[sr]k_live_[A-Za-z0-9]{16,}|sk-(?:proj-|ant-)?[A-Za-z0-9_-]{24,}|ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{60,})\b")
# The service_role key is a JWT whose payload says role=service_role; the literal word is not in it.
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]+\.(eyJ[A-Za-z0-9_-]+)\.[A-Za-z0-9_-]+")
SB_SECRET_RE = re.compile(r"\bsb_secret_[A-Za-z0-9_-]{20,}")
CREATE_TABLE_RE =re.compile(r"create\s+table\s+(?:if\s+not\s+exists\s+)?([a-zA-Z0-9_.\"]+)", re.IGNORECASE)
ENABLE_RLS_RE = re.compile(
    r"alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?([a-zA-Z0-9_.\"]+)\s+enable\s+row\s+level\s+security", re.IGNORECASE
)
POLICY_RE = re.compile(r"create\s+policy[^;]*", re.IGNORECASE)  # one statement, so checks cannot bleed into the next policy
FOR_SELECT_RE = re.compile(r"\bfor\s+select\b", re.IGNORECASE)  # no FOR clause means FOR ALL
ALLOW_ALL_RE = re.compile(r"\b(?:using|with\s+check)\s*\(\s*true\s*\)", re.IGNORECASE)
# service_role bypasses RLS anyway, so a policy granted only TO service_role opens nothing
SERVICE_ROLE_ONLY_RE = re.compile(r"\bto\s+service_role\b(?!\s*,)", re.IGNORECASE)


def _load_shipready_module() -> Any | None:
    candidates = []
    env_path = os.environ.get("SHIPREADY_CHECK_PY")
    if env_path:
        candidates.append(Path(env_path))
    candidates.append(Path(__file__).resolve().parent / "check.py")
    for cand in candidates:
        if cand.is_file():
            spec = importlib.util.spec_from_file_location("shipready_check", cand)
            if spec and spec.loader:
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)
                return mod
    return None


def _jwt_role(payload: str) -> Any:
    try:
        return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4))).get("role")
    except (ValueError, AttributeError, RecursionError):
        return None


def _scan_sources(sources: Iterable[tuple[str, str | None]], gitignore: str, has_env: bool, *, bounded: bool) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []

    def add(rule_id: str, rel: str, line: int, detail: str) -> None:
        if bounded and len(findings) >= MAX_FINDINGS:
            raise ValueError("Too many findings. Audit a smaller directory.")
        r = RULE_BY_ID[rule_id]
        findings.append({
            "rule_id": rule_id,
            "severity": r["severity"],
            "title": r["title"],
            "file": rel,
            "line": line,
            "detail": detail,
            "fix_url": f"{RULES_BASE}{r['slug']}/",
        })

    # shortcut: root .gitignore only, negations ignored; use `git check-ignore` if this misfires.
    ignore_patterns = [p.strip().lstrip("/") for p in gitignore.splitlines() if p.strip() and p.strip()[0] not in "#!"]

    if bounded and any(len(pattern) > 1024 for pattern in ignore_patterns):
        raise ValueError("Ignore pattern exceeds scan limits.")
    ignore_budget = 200_000

    def gitignored(name: str) -> bool:
        nonlocal ignore_budget
        for pattern in ignore_patterns:
            ignore_budget -= 1
            if bounded and ignore_budget < 0:
                raise ValueError("Ignore rules exceed scan limits. Audit a smaller directory.")
            if fnmatch.fnmatchcase(name, pattern):
                return True
        return False

    if has_env and not gitignored(".env"):
        add("SR-SEC-003", ".env", 1, ".env file exists and is not listed in .gitignore")

    created: list[tuple[str, str, int]] = []
    rls_enabled: set[str] = set()
    for rel, text in sources:
        if text is None or len(text) > 512_000:
            continue
        fname = Path(rel).name
        newlines = [i for i, c in enumerate(text) if c == "\n"]
        if fname.endswith(".sql"):
            for m in CREATE_TABLE_RE.finditer(text):
                if bounded and len(created) >= MAX_ENTRIES:
                    raise ValueError("SQL inventory exceeds scan limits. Audit a smaller directory.")
                created.append((m.group(1).replace('"', ""), rel, bisect_right(newlines, m.start()) + 1))
            rls_enabled.update(m.group(1).replace('"', "").split(".")[-1].lower() for m in ENABLE_RLS_RE.finditer(text))
            for m in POLICY_RE.finditer(text):
                if not FOR_SELECT_RE.search(m.group(0)) and ALLOW_ALL_RE.search(m.group(0)) and not SERVICE_ROLE_ONLY_RE.search(m.group(0)):
                    add("SR-SUPA-002", rel, bisect_right(newlines, m.start()) + 1, "Write policy uses USING (true) or WITH CHECK (true)")

        for m in PUBLIC_SECRET_RE.finditer(text):
            if not any(word in m.group().upper() for word in ("SECRET", "SERVICE_ROLE", "PRIVATE", "API_KEY", "TOKEN")):
                continue
            add("SR-SEC-001", rel, bisect_right(newlines, m.start()) + 1, f"Client-exposed secret env var: {m.group(0).split('=')[0].strip()}")

        # Keys in a gitignored .env are where they belong; only committed files count.
        ignored_env = fname.startswith(".env") and gitignored(fname)
        for m in ([] if ignored_env else HARDCODED_KEY_RE.finditer(text)):
            add("SR-SEC-002", rel, bisect_right(newlines, m.start()) + 1, "Hardcoded live API key detected")

        for m in ([] if ignored_env else JWT_RE.finditer(text)):
            if _jwt_role(m.group(1)) == "service_role":
                add("SR-SUPA-003", rel, bisect_right(newlines, m.start()) + 1, "Hardcoded Supabase service_role JWT")
        for m in ([] if ignored_env else SB_SECRET_RE.finditer(text)):
            add("SR-SUPA-003", rel, bisect_right(newlines, m.start()) + 1, "Hardcoded Supabase secret key (sb_secret_)")

        # An unsigned handler often never imports stripe, so the path or event names count too.
        is_stripe = "stripe" in rel.lower() or "stripe" in text.lower() or "checkout.session" in text
        if "webhook" in rel.lower() and is_stripe and "constructEvent" not in text:
            add("SR-PAY-001", rel, 1, "Stripe webhook handler does not call stripe.webhooks.constructEvent")

    # RLS is often enabled in a later migration, so match tables across all .sql files.
    for tbl, rel, line in created:
        if tbl.split(".")[-1].lower() not in rls_enabled:
            add("SR-SUPA-001", rel, line, f"Table {tbl} created without ENABLE ROW LEVEL SECURITY")
    return findings


# The security and launch passes must inspect the same bounded files, including .gitignore.
MAX_ENTRIES = 12_000
MAX_BYTES = 32 * 1024 * 1024
MAX_FINDINGS = 1_000
MANIFESTS = {"package.json", "package-lock.json", "Cargo.toml", "pyproject.toml"}
LAUNCH_SKIP = SKIP_DIRS | {"target", "vendor", "coverage", "tests", "__tests__", "fixtures", ".claude"}


def _open_entry(path, parent=None, *, directory=False):
    if os.name == "nt":
        # Pin directories against rename/delete while enumerating their children. Open reparse points themselves.
        import _winapi
        import msvcrt
        flags = 0x00200000 | (0x02000000 if directory else 0)  # OPEN_REPARSE_POINT, BACKUP_SEMANTICS
        handle = _winapi.CreateFile(str(path), 0x80000000, 3, 0, 3, flags, 0)
        fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
        info = os.fstat(fd)
        if info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT or directory != stat.S_ISDIR(info.st_mode):
            os.close(fd)
            raise OSError("Skipped link or changed entry")
        return fd
    flags = os.O_RDONLY | os.O_NOFOLLOW | (os.O_DIRECTORY if directory else os.O_NONBLOCK)
    return os.open(path, flags, dir_fd=parent)


def _inventory(root: Path, skip: set[str]):
    files: dict[str, str | None] = {}
    folders: set[str] = set()
    skipped: set[str] = set()
    entries = used = 0
    def visit(fd: int, prefix: str, depth: int) -> None:
        nonlocal entries, used
        try:
            with os.scandir(root / prefix if os.name == "nt" else fd) as children:
                for child in children:
                    entries += 1
                    if entries > MAX_ENTRIES or depth > 64:
                        raise ValueError("Repository exceeds scan limits. Audit a smaller directory.")
                    name = child.name
                    rel = prefix + name
                    try:
                        if child.is_dir(follow_symlinks=False):
                            if name not in skip:
                                subdir = _open_entry(child.path, fd, directory=True)
                                folders.add(rel)
                                visit(subdir, rel + "/", depth + 1)
                            continue
                        if not child.is_file(follow_symlinks=False):
                            continue
                        files[rel] = None
                        cap = 8_000_000 if name in MANIFESTS else 512_000
                        if child.stat(follow_symlinks=False).st_size > cap:
                            skipped.add(rel)
                            continue
                        with os.fdopen(_open_entry(child.path, fd), "rb") as f:
                            info = os.fstat(f.fileno())
                            if not stat.S_ISREG(info.st_mode) or info.st_size > cap:
                                skipped.add(rel)
                                continue
                            data = f.read(min(cap, MAX_BYTES - used) + 1)
                        used += len(data)
                        if used > MAX_BYTES:
                            raise ValueError("Repository exceeds scan byte limit. Audit a smaller directory.")
                        if len(data) > cap or b"\0" in data:
                            skipped.add(rel)
                            continue
                        files[rel] = data.decode("utf-8-sig")
                    except (OSError, UnicodeError):
                        skipped.add(rel)
        finally:
            os.close(fd)

    # Anchor every selected component, including a symlink placed above the repository root.
    absolute = root if root.is_absolute() else Path.cwd() / root
    if sys.platform == "darwin" and absolute.parts[1:2] in {("var",), ("tmp",), ("etc",)}:
        absolute = Path("/private", *absolute.parts[1:])  # macOS system aliases
    with ExitStack() as opened:
        current = Path(absolute.anchor)
        fd = _open_entry(current, directory=True)
        opened.callback(os.close, fd)
        for part in absolute.parts[1:]:
            current /= part
            fd = _open_entry(current if os.name == "nt" else part, fd, directory=True)
            opened.callback(os.close, fd)
        visit(os.dup(fd), "", 0)
    return files, folders, skipped


def _fallback_scan(root: Path) -> list[dict[str, Any]]:
    # The standalone security tool also supports large repositories and streams one file at a time.
    def sources():
        for directory, dirs, names in os.walk(root):
            dirs[:] = [name for name in dirs if name not in SKIP_DIRS]
            for name in names:
                path = Path(directory) / name
                try:
                    if not path.is_symlink() and path.is_file() and path.stat().st_size <= 512_000:
                        yield path.relative_to(root).as_posix(), path.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue

    ignore_file = root / ".gitignore"
    gitignore = ignore_file.read_text(encoding="utf-8", errors="ignore") if not ignore_file.is_symlink() and ignore_file.is_file() else ""
    return _scan_sources(sources(), gitignore, (root / ".env").is_file(), bounded=False)


def scan_repo(path_str: str) -> dict[str, Any]:
    target = Path(path_str).expanduser().resolve()
    if not target.exists() or not target.is_dir():
        raise ValueError(f"Directory does not exist: {path_str}")

    mod = _load_shipready_module()
    if mod is not None and hasattr(mod, "check_repo"):
        raw = mod.check_repo(target)
        findings = []
        for f in raw:
            if getattr(f, "status", "") == "PASS":
                continue
            rid = getattr(f, "rule", "") or ""
            if not rid:
                continue
            r = RULE_BY_ID.get(rid, {"severity": "medium", "title": rid, "slug": ""})
            findings.append({
                "rule_id": rid,
                "severity": r["severity"],
                "title": str(getattr(f, "title", r["title"])),
                "file": str(getattr(f, "location", "")),
                "line": int(getattr(f, "line", 1) or 1),
                "detail": str(getattr(f, "detail", r["title"])),
                "fix_url": f"{RULES_BASE}{r['slug']}/" if r["slug"] else RULES_BASE,
            })
        engine = "shipready-check.py"
    else:
        findings = _fallback_scan(target)
        engine = "shipready-mcp-standalone"

    return {
        "engine": engine,
        "scanned_path": str(target),
        "finding_count": len(findings),
        "findings": findings,
        "next_step": LOCKDOWN_NOTE,
    }


DISCLAIMER = "Automated launch prep and code hygiene only. Not legal advice and no guarantee of compliance."
STACK = {
    "analytics": {
        "Google Analytics": r"google-analytics\.com|gtag/js|react-ga4|\bgtag\s*\(",
        "Google Tag Manager": r"googletagmanager\.com/(?:gtm\.js|ns\.html)|\bGTM-[A-Z0-9]{4,}",
        "PostHog": r"\bposthog\b", "Mixpanel": r"\bmixpanel\b",
        "Meta Pixel": r"connect\.facebook\.net|facebook\.com/tr[/?]|\bfbq\s*\(",
        "TikTok Pixel": r"analytics\.tiktok\.com|\bttq\.(?:load|track|page)",
        "Hotjar": r"\bhotjar\b|\bhj\s*\(", "Microsoft Clarity": r"clarity\.ms|@microsoft/clarity|\bclarity\s*\(",
        "Sentry": r"@sentry/|\bsentry[_-]sdk\b|\bSentry\.init",
        "Intercom": r"@intercom/|widget\.intercom\.io|\bIntercom\s*\(",
    },
    "auth_db": {
        "Supabase": r"\bsupabase\b", "Firebase": r"\bfirebase\b|firebase_admin", "Clerk": r"@clerk/|clerk[-_]backend[-_]api|\bclerk(?:Client|Middleware)",
        "Auth0": r"\bauth0\b", "Prisma": r"@prisma/client|\bPrismaClient\b|provider\s*=\s*['\"]prisma-client",
        "Drizzle": r"\bdrizzle-orm\b",
    },
    "payments": {
        "Stripe": r"\bstripe\b", "Lemon Squeezy": r"lemon[-_ ]?squeezy", "Paddle": r"@paddle/|paddle\.com|\bpaddle(?:[-_]billing|\.Initialize)",
        "RevenueCat": r"revenuecat|react-native-purchases|\bpurchases_flutter\b",
    },
    "ai_providers": {
        "OpenAI": r"\bopenai\b", "Anthropic": r"\banthropic\b", "Google GenAI": r"@google/(?:generative-ai|genai)|google[-.](?:genai|generativeai)|from\s+google\s+import\s+genai|@ai-sdk/google\b",
        "Replicate": r"\breplicate\b", "Vercel AI SDK": r"@ai-sdk/|(?:from\s*|require\(\s*)['\"]ai['\"]",
    },
}
# Ordinary words in copy (especially "replicate" and "stripe") do not establish an integration.
SOURCE_SDK = {
    name: rf"""(?:['"@/]|\b(?:from|import|new)\s+){token}\b|\b{token}\s*\.(?:init|capture|subscriptions|webhooks|billing|checkout|chat|messages|run|models)\b|\b{token}\s*\("""
    for name, token in [("Stripe", "stripe"), ("Replicate", "replicate"), ("OpenAI", "openai"),
                        ("Anthropic", "anthropic"), ("PostHog", "posthog"), ("Mixpanel", "mixpanel")]
}
POLICIES = {"privacy": r"privacy(?:[-_]policy)?", "terms": r"terms(?:[-_]of[-_](?:service|use)|[-_]and[-_]conditions)?",
            "refunds": r"(?:refunds?|cancellations?)(?:[-_]policy)?"}
CONSENT = r"""gtag\s*\(\s*['"]consent['"]|\b(?:c15t|cookie[-_]?consent|cookiebot|onetrust|iubenda|termly|silktide|klaro)\b"""
CLAIM = r"\b(?:100%\s+guaranteed|zero[- ]risk|soc\s*2[- ]certified|hipaa[- ]compliant)\b"
COPYLEFT = re.compile(r"\b(?:A?GPL|LGPL|SSPL)(?:[-v]?\d+(?:\.\d+)*(?:-only|-or-later|\+)?)?\b|(?:Affero |Lesser )?General Public License|Server Side Public License", re.I)
SOURCES = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".html", ".htm", ".astro", ".vue", ".svelte",
           ".css", ".py", ".rs", ".rb", ".go", ".php", ".swift", ".kt", ".dart", ".prisma", ".sql", ".mdx"}


def _manifest_info(path: Path, source: str) -> tuple[str, list[str]]:
    """Return direct runtime dependencies and explicitly declared copyleft metadata."""
    licenses = set()
    deps = []

    def license_signal(owner, value):
        if isinstance(value, dict):
            value = value.get("type", value.get("text", ""))
        for entry in value if isinstance(value, list) else [value]:
            if isinstance(entry, dict):
                entry = entry.get("type", "")
            if isinstance(entry, str) and (match := COPYLEFT.search(entry)):
                licenses.add(f"{str(owner)[:160]}: {match.group()}")
                if len(licenses) > MAX_FINDINGS:
                    raise OverflowError("Too many license findings. Audit a smaller manifest.")

    if path.suffix == ".json":
        manifest = json.loads(source)
        if not isinstance(manifest, dict):
            raise ValueError("Expected a manifest object")
        packages = manifest.get("packages", {}) if path.name == "package-lock.json" else {"": manifest}
        if not isinstance(packages, dict):
            raise ValueError("Expected a lockfile packages object")
        for location, package in packages.items():
            if not isinstance(package, dict):
                continue
            if not location:
                direct = package.get("dependencies", {})
                if isinstance(direct, dict):
                    deps.extend(direct)
                optional = package.get("optionalDependencies", {})
                if isinstance(optional, dict):
                    deps.extend(optional)
            license_value = package.get("license", package.get("licenses", ""))
            license_signal(location or package.get("name") or "project", license_value)
        # npm v1 locks can carry dependency metadata without a packages table.
        if path.name == "package-lock.json" and "packages" not in manifest:
            # v1 does not distinguish direct from transitive runtime dependencies.
            pending = [manifest.get("dependencies")]
            while pending:
                entries = pending.pop()
                if not isinstance(entries, dict):
                    continue
                for name, package in entries.items():
                    if isinstance(package, dict):
                        license_value = package.get("license", "")
                        license_signal(name, license_value)
                        pending.append(package.get("dependencies"))
    elif tomllib:
        data = tomllib.loads(source)
        project = data.get("project", {}) if path.name == "pyproject.toml" else data.get("package", {})
        tool = data.get("tool", {})
        poetry = tool.get("poetry", {}) if isinstance(tool, dict) else {}
        workspace = data.get("workspace", {})
        workspace_package = workspace.get("package", {}) if isinstance(workspace, dict) else {}
        for metadata in (data, project, poetry, workspace, workspace_package):
            if not isinstance(metadata, dict):
                continue
            license_value = metadata.get("license", "")
            license_signal("manifest", license_value)
            dependencies = metadata.get("dependencies", {})
            if isinstance(dependencies, list):
                deps.extend(re.split(r"[ <>=!~;\[]", r, maxsplit=1)[0] for r in dependencies if isinstance(r, str))
            elif isinstance(dependencies, dict):
                deps.extend(dependencies)
                for name, entry in dependencies.items():
                    if isinstance(entry, dict):
                        license_signal(name, entry.get("license", ""))
                        if isinstance(entry.get("package"), str):
                            deps.append(entry["package"])
            classifiers = metadata.get("classifiers", [])
            for classifier in classifiers if isinstance(classifiers, list) else []:
                if isinstance(classifier, str) and classifier.startswith("License ::"):
                    license_signal("classifier", classifier)
    else:
        # Keep Python 3.10 standalone support. Read explicit TOML fields only.
        section = ""
        array_field = ""
        for line in source.splitlines():
            clean = line.split("#", 1)[0].strip()
            if clean.startswith("[") and clean.endswith("]"):
                section = clean.strip("[]")
                array_field = ""
                continue
            if section in {"project", "package", "tool.poetry", "workspace.package"}:
                if re.match(r"license\s*=", clean):
                    license_signal("manifest", clean.partition("=")[2])
                field = re.match(r"(dependencies|classifiers)\s*=\s*\[", clean)
                if field:
                    array_field = field[1]
                if array_field == "dependencies":
                    deps.extend(re.findall(r"""['"]([A-Za-z0-9_.-]+)""", clean))
                if array_field == "classifiers" and "License ::" in clean:
                    license_signal("classifier", clean)
                if clean.endswith("]"):
                    array_field = ""
            elif section in {"dependencies", "workspace.dependencies", "tool.poetry.dependencies"} and "=" in clean:
                name, _, entry = clean.partition("=")
                deps.append(name.strip(" '\""))
                renamed = re.search(r"""\bpackage\s*=\s*['"]([\w.-]+)""", entry)
                if renamed:
                    deps.append(renamed[1])
                if re.search(r"""(?:[{,]\s*)license\s*=""", entry):
                    license_signal(name.strip(), entry)
    return "\n".join(deps), sorted(licenses)


def launch_legal_audit(path: str, app_name: str = "") -> dict[str, Any]:
    if not isinstance(path, str) or not path.strip():
        raise ValueError("Missing required string argument: path")
    if not isinstance(app_name, str):
        raise ValueError("app_name must be a string")
    if len(app_name) > 100 or not all(c.isprintable() for c in app_name):
        raise ValueError("Use a single-line app name of up to 100 characters.")
    root = Path(path).expanduser()
    files, folders, skipped = _inventory(root, LAUNCH_SKIP)
    security = _scan_sources(files.items(), files.get(".gitignore") or "", ".env" in files, bounded=True)
    stack: dict[str, dict[str, str]] = {group: {} for group in STACK}
    policies, policy_links, signals, pii, assets = set(), set(), set(), set(), set()
    findings: list[dict[str, str]] = []
    unreadable = set(skipped)
    partial_manifests = []

    def flag(kind: str, evidence: str, fix: str) -> None:
        if len(findings) >= MAX_FINDINGS:
            raise ValueError("Too many findings. Audit a smaller directory.")
        findings.append({"id": kind, "evidence": evidence, "fix": fix})

    assets.update(d for d in folders if Path(d).name.lower() in {"fonts", "images", "icons"})
    for rel, content in sorted(files.items()):
        file = Path(rel)
        name = file.name
        if re.search(r"\.(?:test|spec|check)\.|^test_.*\.py$|_test\.(?:py|go)$", name):
            continue
        if file.suffix.lower() in {".ttf", ".otf", ".woff", ".woff2", ".jpg", ".jpeg", ".png", ".svg", ".webp", ".avif", ".gif"}:
            assets.add(file.parent.as_posix())
        if content and file.parent == Path(".") and re.fullmatch(r"licen[sc]e(?:\..+)?|copying(?:\..+)?", name, re.I):
            signals.add("license")
        if content and re.fullmatch(r"third[-_ ]party[-_ ]notices?(?:\..+)?", name, re.I):
            signals.add("notices")
        manifest = name in MANIFESTS
        if not manifest and file.suffix.lower() not in SOURCES | {".md", ".mdoc", ".txt"}:
            continue
        if content is None:
            unreadable.add(rel)
            continue
        document = file.suffix.lower() in {".html", ".htm", ".md", ".mdx", ".mdoc", ".txt"}
        parents = set(file.parts[:-1])
        route_file = "api" not in parents and (bool(parents & {"pages", "routes", "public", "views", "templates"})
                                               or "app" in parents and file.stem == "page")
        for key, match in POLICIES.items():
            if (document or route_file) and re.search(rf"(?:^|/){match}(?:/(?:page|index|\+page))?\.[a-z0-9]+$", rel, re.I):
                policies.add(key)
        marketing = re.search(r"(?:^|/)(?:marketing|landing|home|index|page|pricing)(?:[/._-]|$)", rel, re.I)
        if file.suffix.lower() not in SOURCES and not manifest and not marketing:
            continue
        try:
            if manifest:
                content, licenses = _manifest_info(file, content)
                if file.suffix == ".toml" and tomllib is None:
                    partial_manifests.append(rel)
        except (ValueError, OSError, RecursionError):
            unreadable.add(rel)
            continue
        if manifest:
            for license_value in licenses:
                flag("copyleft", f"{rel} · {license_value}", "Identify distribution and notice obligations with the owner before changing or replacing this dependency.")
        direct_ai = manifest and "ai" in content.splitlines()
        for group, vendors in STACK.items():
            for vendor, pattern in vendors.items():
                if re.search(pattern if manifest else SOURCE_SDK.get(vendor, pattern), content, re.I) or (vendor == "Vercel AI SDK" and direct_ai):
                    stack[group].setdefault(vendor, rel)
        if file.suffix == ".prisma":
            stack["auth_db"].setdefault("Prisma", rel)
        if manifest:
            continue
        if file.suffix == ".prisma" or "drizzle" in content.lower() or "drizzle" in rel.lower():
            for field, pattern in {"email": r"email(?:_?address)?", "phone": r"phone(?:_?number)?",
                                   "address": r"(?:(?:billing|shipping|street)_?)?address(?:_?line_?[12])?",
                                   "dob": r"dob|date_?of_?birth|birth_?date", "ssn": r"ssn|social_?security_?number"}.items():
                if re.search(rf"\b(?:{pattern})\b", content, re.I):
                    pii.add(field)
        for key, match in POLICIES.items():
            if re.search(rf"""\b(?:href|to)\s*=\s*\{{?\s*['"]/(?:[\w.-]+/)*{match}(?:\.html?)?/?(?:['"#?])""", content, re.I):
                policy_links.add(key)
            if re.search(rf"""(?:path\s*[:=]\s*|(?:app|router)\.get\(\s*)['"]/{match}/?['"]""", content, re.I):
                policies.add(key)
        for key, pattern in {
            "consent": CONSENT, "users": r"""\b(?:model\s+User|create\s+table\s+(?:if\s+not\s+exists\s+)?(?:public\.)?["\x60]?users|(?:pg|sqlite|mysql)Table\(\s*['"]users|signIn|signUp)\b""",
            "delete": r"\bdelete_?(?:account|user)\s*\(|/delete[-_]account(?:/|['\"]|$)|\b(?:app|router)\.delete\(\s*['\"]/(?:api/)?account['\"]",
            "cancel": r"\b(?:billing|customer)[_-]?portal\b|\bcancel_?subscription\s*\(|subscriptions?\.(?:cancel|del|delete)\s*\(|cancel_at_period_end\s*[:=]\s*(?:true|True)\b",
        }.items():
            if re.search(pattern, content, re.I) or key in {"delete", "cancel"} and re.search(pattern, "/" + rel, re.I):
                signals.add(key)
        if re.search(r"fonts\.(?:googleapis|gstatic)\.com\b", content, re.I):
            flag("remote-font", rel, "Replace the Google Fonts request with licensed local files or a system font. Verify the page makes no font request to Google.")
        if marketing:
            for claim in sorted(set(re.findall(CLAIM, content, re.I))):
                flag("claim", f"{rel} · {' '.join(claim.split())}", "Remove the claim or replace it with specific wording supported by evidence the owner approves.")

    for key in POLICIES:
        if key not in policies:
            flag(f"missing-{key}", f"No matching {key} route or document found", f"Add /{key} using the app's routing convention, link it in the footer and test the link. Mark unknown business terms for owner review.")
    if stack["analytics"] and "consent" not in signals:
        flag("consent", ", ".join(sorted(stack["analytics"])), "Trace when each SDK loads. Gate optional tracking on consent, support withdrawal, and test before opt-in and after refusal.")
    if ("users" in signals or stack["auth_db"].keys() & {"Supabase", "Firebase", "Clerk", "Auth0"}) and "delete" not in signals:
        flag("delete-account", "Account SDK or user model present", "Confirm accounts exist. Add authenticated self-service deletion scoped to the current account, with confirmation and an ownership test.")
    if stack["payments"] and "cancel" not in signals:
        flag("billing-portal", ", ".join(sorted(stack["payments"])), "Confirm subscriptions are sold. If so, add a server-authorized cancellation or portal link for the current customer and test it.")
    if "license" not in signals:
        flag("license", "No root license file found", "Ask the owner which rights they grant before adding license text.")
    if "notices" not in signals:
        flag("notices", "No third-party notices file found", "Collect applicable dependency licenses and attributions in THIRD_PARTY_NOTICES.")
    if any(stack.values()) or pii:
        flag("disclosures", "See stack_evidence and pii_fields", "Trace each detected integration to production use. Update the privacy policy, subprocessor list and applicable AI disclosure with confirmed data, purposes and recipients. Leave retention and contract terms for owner review.")
    for finding in security:
        flag("security", f"{finding['rule_id']} · {finding['file']}:{finding['line']}", f"Review {finding['title']}. Apply the relevant fix and add a regression check. {finding['fix_url']}")
    brand = app_name.strip() or "your app name"
    return {
        "disclaimer": DISCLAIMER,
        "summary": f"{len(findings)} review items. Address verified code changes in one tested PR. Confirm disclosures against actual data handling.",
        "detected_stack": {group: sorted(vendors) for group, vendors in stack.items()},
        "detected_policies": sorted(policies), "policy_link_signals": sorted(policy_links),
        "static_security": {"engine": "shipready-mcp-standalone", "finding_count": len(security)},
        "partial_manifests": partial_manifests,
        "flow_markers": sorted(signals & {"consent", "delete", "cancel"}),
        "stack_evidence": stack, "pii_fields": sorted(pii), "asset_folders": sorted(assets), "skipped_files": sorted(unreadable),
        "agent_fixable": findings,
        "manual_legal": [f"Search {brand} in the USPTO trademark database: https://tmsearch.uspto.gov/",
                         "Review LLC or other formation choices with your adviser.", "Collect font, icon and image license receipts for the listed asset folders.",
                         "Confirm vendor contracts, retention and license obligations. Have a lawyer review the policies before scaling."],
        "human_verification": ["Verify multi-tenant RLS isolation and Delete Account ownership (IDOR).",
                               "Verify live Stripe webhook integrity and subscription state.", "A buyer questionnaire or pentest attestation needs human evidence.",
                               "$950 Launch Lockdown: one fix PR · https://shipmate.agency/lockdown",
                               "Free passive snapshot · https://shipmate.agency/check?intent=launch",
                               "$2,950 Pentest + Letter · https://shipmate.agency/check?intent=buyer"],
    }


def list_rules() -> dict[str, Any]:
    return {
        "count": len(FALLBACK_RULES),
        "rules": [{**r, "url": f"{RULES_BASE}{r['slug']}/"} for r in FALLBACK_RULES],
    }


TOOLS = [
    {
        "name": "launch_legal_audit",
        "description": "Inventory local launch policies, vendors, consent, billing, license and security signals. " + DISCLAIMER,
        "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}, "app_name": {"type": "string", "maxLength": 100}}, "required": ["path"]},
    },
    {
        "name": "shipready_scan_repo",
        "description": "Scan a local app repository for common vibe-coded / Next.js / Supabase / Stripe security issues (missing RLS, USING true, exposed secrets, unsigned Stripe webhooks) and return exact rule fix URLs.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Absolute or relative path to the local repository directory."}
            },
            "required": ["path"],
        },
    },
    {
        "name": "shipready_list_rules",
        "description": "List all 14 ShipReady security rules with severity and documentation URLs on shipmate.agency/rules/.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


def handle_request(msg: Any) -> dict[str, Any] | None:
    if not isinstance(msg, dict) or not isinstance(msg.get("method"), str):
        req_id = msg.get("id") if isinstance(msg, dict) else None
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32600, "message": "Invalid Request"}}
    method = msg.get("method")
    req_id = msg.get("id")

    if method == "notifications/initialized" or req_id is None:
        return None
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "initialize":
        requested = (msg.get("params") or {}).get("protocolVersion")
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": requested if requested in SUPPORTED_PROTOCOL_VERSIONS else SUPPORTED_PROTOCOL_VERSIONS[0],
                "capabilities": {"tools": {}},
                "serverInfo": SERVER_INFO,
            },
        }
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        params = msg.get("params") or {}
        name = params.get("name")
        args = params.get("arguments") or {}
        if name not in {t["name"] for t in TOOLS}:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": f"Unknown tool: {name}"}}
        try:
            if not isinstance(args, dict):
                raise ValueError("arguments must be an object")
            if name == "shipready_list_rules":
                data = list_rules()
            elif name == "launch_legal_audit":
                data = launch_legal_audit(args.get("path"), args.get("app_name", ""))
            elif name == "shipready_scan_repo":
                if not isinstance(args.get("path"), str) or not args["path"].strip():
                    raise ValueError("Missing required string argument: path")
                data = scan_repo(args["path"])
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": json.dumps(data, indent=2)}]},
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"isError": True, "content": [{"type": "text", "text": str(exc)}]},
            }
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def read_message(stream: Any) -> tuple[dict[str, Any] | None, bool]:
    """Read either Content-Length framed or newline-delimited JSON-RPC from stdin."""
    while True:
        line = stream.readline()
        if not line:
            return None, False
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.lower().startswith(b"content-length:"):
            length = int(stripped.split(b":", 1)[1].strip())
            while True:
                hdr = stream.readline()
                if not hdr or hdr in (b"\r\n", b"\n"):
                    break
            body = stream.read(length)
            return json.loads(body.decode("utf-8")), True
        return json.loads(stripped.decode("utf-8")), False


def write_message(stream: Any, payload: dict[str, Any], framed: bool) -> None:
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    if framed:
        stream.write(f"Content-Length: {len(raw)}\r\n\r\n".encode("ascii") + raw)
    else:
        stream.write(raw + b"\n")
    stream.flush()


def main() -> int:
    stdin = sys.stdin.buffer
    stdout = sys.stdout.buffer
    while True:
        try:
            msg, framed = read_message(stdin)
        except ValueError:  # bad JSON, bad UTF-8 or bad Content-Length: report and keep serving
            write_message(stdout, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}, False)
            continue
        if msg is None:
            break
        try:
            resp = handle_request(msg)
        except Exception:  # e.g. params of the wrong type; one bad request must not end the session
            resp = {"jsonrpc": "2.0", "id": msg.get("id"), "error": {"code": -32603, "message": "Internal error"}}
        if resp is not None:
            write_message(stdout, resp, framed)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
