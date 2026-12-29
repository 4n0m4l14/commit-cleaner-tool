#!/usr/bin/env python3
"""
commit_cleaner.py — Herramienta quirúrgica (y ocasionalmente nuclear) para
limpiar commits, archivos sensibles y fugas de datos en repositorios Git/GitHub.

Cero dependencias externas: únicamente Python 3 estándar + Git CLI.
Todo lo que le pidas borrar aquí se borra DE VERDAD (incluyendo reflogs,
stashes, refs/original y objetos inalcanzables).
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path, PurePosixPath
from typing import Any

# ---------------------------------------------------------------------------
# Constantes: patrones de secretos y archivos sensibles
# ---------------------------------------------------------------------------

DEFAULT_REPLACEMENT = "***REDACTED***"

SENSITIVE_FILE_PATTERNS: tuple[str, ...] = (
    ".env",
    ".env.*",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "credentials.json",
    "service-account*.json",
    "secrets.yaml",
    "secrets.yml",
    ".npmrc",
    ".pypirc",
    ".netrc",
    "*.kdbx",
    "*.jks",
)

RAW_SECRET_PATTERNS: tuple[tuple[str, str, int], ...] = (
    ("AWS Access Key ID", r"AKIA[0-9A-Z]{16}", 0),
    (
        "AWS Secret Access Key",
        r"(?i)aws(.{0,20})?(secret|access)(.{0,20})?['\"][0-9a-zA-Z/+]{40}['\"]",
        0,
    ),
    ("GitHub Token", r"gh[pousr]_[A-Za-z0-9_]{36,255}", 0),
    ("GitHub Fine-Grained PAT", r"github_pat_[A-Za-z0-9_]{22,255}", 0),
    (
        "OpenAI / Stripe API Key",
        r"(?:sk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}|(?:sk|pk)_live_[0-9a-zA-Z]{24,})",
        0,
    ),
    ("Google API Key", r"AIza[0-9A-Za-z\-_]{35}", 0),
    ("Slack Token", r"xox[baprs]-[0-9a-zA-Z-]{10,}", 0),
    (
        "Private Key PEM",
        r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----"
        r"[\s\S]*?"
        r"-----END (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----",
        re.MULTILINE,
    ),
    (
        "Database URL con credenciales",
        r"(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s/]+:[^@\s/]+@[^\s'\"]+",
        0,
    ),
    (
        "Asignación genérica de secreto",
        r"(?i)(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|jwt[_-]?secret|client[_-]?secret|db[_-]?password|password)\s*[:=]\s*['\"]?[A-Za-z0-9_\-./+=]{12,}['\"]?",
        0,
    ),
)

SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (name, re.compile(expr, flags)) for name, expr, flags in RAW_SECRET_PATTERNS
)

RESIDUAL_GIT_FILES: tuple[str, ...] = (
    "ORIG_HEAD",
    "COMMIT_EDITMSG",
    "FETCH_HEAD",
    "MERGE_MSG",
    "MERGE_HEAD",
)


# ---------------------------------------------------------------------------
# Tipos de datos para reportes
# ---------------------------------------------------------------------------


@dataclass
class Finding:
    kind: str  # "secret_blob", "secret_message", "sensitive_file", "working_tree_secret", "working_tree_file", "unreachable_secret"
    rule: str
    location: str
    commit: str | None
    match: str


class CleanerError(RuntimeError):
    """Error controlado del limpiador de commits."""


# ---------------------------------------------------------------------------
# Utilidades de enmascarado, borrado seguro y coincidencias
# ---------------------------------------------------------------------------


def mask_secret(value: str) -> str:
    """Enmascara el centro de un secreto para no volver a filtrarlo en terminal."""
    clean = value.replace("\r", " ").replace("\n", " ").strip()
    if len(clean) > 10:
        return f"{clean[:4]}...{clean[-4:]}"
    return "****"


def secure_delete_file(path: Path) -> None:
    """Sobrescribe con ceros un archivo temporal antes de eliminarlo."""
    try:
        if path.exists() and path.is_file():
            size = path.stat().st_size
            if size > 0:
                with path.open("r+b") as fh:
                    fh.write(b"\x00" * size)
                    fh.flush()
                    os.fsync(fh.fileno())
            path.unlink()
    except OSError:
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass


def normalize_posix_path(raw: str) -> str:
    p = raw.replace("\\", "/").strip()
    while p.startswith("./"):
        p = p[2:]
    return p


def match_path(path: str, patterns: list[str] | tuple[str, ...]) -> bool:
    """
    Evalúa si una ruta relativa coincide con alguno de los patrones dados:
    - Ruta exacta ('config/.env')
    - Prefijo de directorio ('secrets/' o 'secrets')
    - Glob sobre el nombre base ('*.pem', '.env*')
    - Glob sobre la ruta completa ('**/secrets/*.json', 'certs/*.key')
    """
    norm = normalize_posix_path(path)
    pure = PurePosixPath(norm)
    basename = pure.name
    parts = pure.parts

    for raw_pat in patterns:
        pat = normalize_posix_path(raw_pat)
        if not pat:
            continue

        # Prefijo de directorio explícito (termina en '/')
        if pat.endswith("/"):
            dir_prefix = pat.rstrip("/")
            if norm == dir_prefix or norm.startswith(dir_prefix + "/"):
                return True
            continue

        # Coincidencia exacta
        if norm == pat:
            return True

        # Si no contiene wildcards ni '/', puede ser nombre de archivo o carpeta
        has_wildcards = any(ch in pat for ch in "*?[]")
        if "/" not in pat:
            if has_wildcards:
                if fnmatch.fnmatch(basename, pat) or fnmatch.fnmatch(norm, pat):
                    return True
            else:
                if basename == pat or pat in parts[:-1]:
                    return True
            continue

        # Patrón con '/'
        if not has_wildcards and norm.startswith(pat + "/"):
            return True

        if fnmatch.fnmatch(norm, pat):
            return True

        # Soporte sencillo para '**/...'
        if pat.startswith("**/"):
            subpat = pat[3:]
            if fnmatch.fnmatch(norm, subpat) or fnmatch.fnmatch(basename, subpat):
                return True

        try:
            if pure.match(pat):
                return True
        except Exception:
            pass

    return False


def is_binary_bytes(data: bytes) -> bool:
    return b"\x00" in data


def decode_bytes(data: bytes) -> tuple[str, str]:
    try:
        return data.decode("utf-8"), "utf-8"
    except UnicodeDecodeError:
        return data.decode("latin-1"), "latin-1"


def apply_redactions(
    text: str,
    literal_replacements: list[tuple[str, str]],
    regex_patterns: list[tuple[str, str]],
    auto_secrets: bool,
    default_replacement: str,
) -> tuple[str, int]:
    """Aplica reemplazos literales (ordenados de mayor a menor longitud), regex y auto-secretos."""
    updated = text
    total_hits = 0

    for needle, repl in sorted(literal_replacements, key=lambda kv: len(kv[0]), reverse=True):
        if needle and needle in updated:
            count = updated.count(needle)
            updated = updated.replace(needle, repl)
            total_hits += count

    for expr, repl in regex_patterns:
        compiled = re.compile(expr, re.MULTILINE)
        updated, count = compiled.subn(repl, updated)
        total_hits += count

    if auto_secrets:
        for _name, compiled in SECRET_PATTERNS:
            updated, count = compiled.subn(default_replacement, updated)
            total_hits += count

    return updated, total_hits


def find_text_matches(
    text: str,
    literal_strings: list[str],
    regex_patterns: list[str],
    auto_secrets: bool,
) -> list[tuple[str, str]]:
    """Devuelve lista de (nombre_regla, valor_encontrado)."""
    hits: list[tuple[str, str]] = []
    for needle in literal_strings:
        if needle and needle in text:
            hits.append(("Literal", needle))
    for expr in regex_patterns:
        compiled = re.compile(expr, re.MULTILINE)
        for m in compiled.finditer(text):
            hits.append((f"Regex({expr})", m.group(0)))
    if auto_secrets:
        for name, compiled in SECRET_PATTERNS:
            for m in compiled.finditer(text):
                hits.append((name, m.group(0)))
    return hits


def load_secrets_file(path: Path, default_replacement: str) -> list[tuple[str, str]]:
    """
    Lee un archivo con secretos (uno por línea).
    Formatos soportados:
      secreto_literal
      secreto_literal==>REEMPLAZO_CUSTOM
    Ignora líneas vacías y comentarios que empiecen por '#'.
    """
    if not path.is_file():
        raise CleanerError(f"No existe el archivo de secretos: {path}")
    pairs: list[tuple[str, str]] = []
    for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "==>" in line:
            secret, repl = line.split("==>", 1)
            secret = secret.strip()
            repl = repl.strip() or default_replacement
        else:
            secret, repl = line, default_replacement
        if secret:
            pairs.append((secret, repl))
    return pairs


# ---------------------------------------------------------------------------
# Capa Git
# ---------------------------------------------------------------------------


def run_git(
    repo: Path,
    args: list[str],
    *,
    input_bytes: bytes | None = None,
    check: bool = True,
    env_extra: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[bytes]:
    env = os.environ.copy()
    if args and args[0] == "filter-branch":
        env["FILTER_BRANCH_SQUELCH_WARNING"] = "1"
    if env_extra:
        env.update(env_extra)
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        input=input_bytes,
        capture_output=True,
        check=False,
        env=env,
    )
    if check and proc.returncode != 0:
        stderr = proc.stderr.decode("utf-8", errors="replace").strip()
        stdout = proc.stdout.decode("utf-8", errors="replace").strip()
        detail = stderr or stdout or f"código {proc.returncode}"
        raise CleanerError(f"Error en 'git {' '.join(args)}': {detail}")
    return proc


def run_git_text(
    repo: Path,
    args: list[str],
    *,
    check: bool = True,
    env_extra: dict[str, str] | None = None,
) -> str:
    proc = run_git(repo, args, check=check, env_extra=env_extra)
    return proc.stdout.decode("utf-8", errors="replace")


def ensure_git_repo(repo: Path) -> Path:
    resolved = repo.expanduser().resolve()
    if not resolved.exists():
        raise CleanerError(f"La ruta del repositorio no existe: {resolved}")
    proc = run_git(resolved, ["rev-parse", "--show-toplevel"], check=False)
    if proc.returncode != 0:
        raise CleanerError(
            f"'{resolved}' no es un repositorio Git. "
            "No puedo borrar commits de la nada (todavía)."
        )
    return Path(proc.stdout.decode("utf-8").strip()).resolve()


def get_git_dir(repo: Path) -> Path:
    raw = run_git_text(repo, ["rev-parse", "--absolute-git-dir"]).strip()
    return Path(raw).resolve()


def is_working_tree_dirty(repo: Path) -> bool:
    return bool(run_git_text(repo, ["status", "--porcelain"]).strip())


def get_current_branch(repo: Path) -> str:
    proc = run_git(repo, ["symbolic-ref", "--short", "HEAD"], check=False)
    if proc.returncode == 0:
        branch = proc.stdout.decode("utf-8").strip()
        if branch:
            return branch
    fallback = run_git_text(repo, ["rev-parse", "--abbrev-ref", "HEAD"]).strip()
    if not fallback or fallback == "HEAD":
        raise CleanerError(
            "HEAD está desacoplado (detached HEAD). Cambia a una rama o indica --branch."
        )
    return fallback


def list_refs(repo: Path, prefix: str) -> list[str]:
    out = run_git_text(repo, ["for-each-ref", "--format=%(refname)", prefix]).strip()
    return [line for line in out.splitlines() if line]


def list_branches(repo: Path) -> list[str]:
    out = run_git_text(repo, ["for-each-ref", "--format=%(refname:short)", "refs/heads/"]).strip()
    return [line for line in out.splitlines() if line]


def resolve_commit(repo: Path, ref: str) -> str:
    proc = run_git(repo, ["rev-parse", "--verify", f"{ref}^{{commit}}"], check=False)
    if proc.returncode != 0:
        raise CleanerError(f"El commit o referencia '{ref}' no existe en este repositorio.")
    return proc.stdout.decode("utf-8").strip()


def resolve_rev_range(
    repo: Path,
    *,
    all_refs: bool,
    depth: int | None,
    since_commit: str | None,
    branch: str | None,
) -> tuple[list[str], bool]:
    """
    Devuelve (rev_list_args, rewrite_tags).
    Si no se especifica ni --all ni --depth ni --since-commit, asume --all.
    """
    if depth is not None and since_commit is not None:
        raise CleanerError("No puedes combinar --depth y --since-commit a la vez. Decide qué quieres.")
    if all_refs and (depth is not None or since_commit is not None):
        raise CleanerError("No combines --all con --depth o --since-commit.")

    if depth is None and since_commit is None:
        return ["--all"], True

    target_branch = branch or get_current_branch(repo)
    resolve_commit(repo, target_branch)

    if depth is not None:
        if depth < 1:
            raise CleanerError("--depth debe ser un entero >= 1.")
        total = int(run_git_text(repo, ["rev-list", "--count", target_branch]).strip() or "0")
        if total == 0:
            raise CleanerError(f"La rama '{target_branch}' no tiene commits.")
        if depth >= total:
            return [target_branch], False
        base = run_git_text(repo, ["rev-parse", f"{target_branch}~{depth}"]).strip()
        return [f"{base}..{target_branch}"], False

    assert since_commit is not None
    since_sha = resolve_commit(repo, since_commit)
    anc = run_git(repo, ["merge-base", "--is-ancestor", since_sha, target_branch], check=False)
    if anc.returncode != 0:
        raise CleanerError(
            f"El commit '{since_commit}' ({since_sha[:8]}) no es ancestro de '{target_branch}'."
        )
    return [f"{since_sha}..{target_branch}"], False


def create_backup_bundle(repo: Path, bundle_path: Path) -> None:
    resolved_bundle = bundle_path.expanduser().resolve()
    try:
        resolved_bundle.relative_to(repo.resolve())
        raise CleanerError(
            "¡Ni se te ocurra guardar el backup dentro del repositorio! "
            "El bundle contiene todos los secretos filtrados. Elige una ruta externa."
        )
    except ValueError:
        pass

    resolved_bundle.parent.mkdir(parents=True, exist_ok=True)
    run_git(repo, ["bundle", "create", str(resolved_bundle), "--all"])
    print(f"[BACKUP] Bundle creado en: {resolved_bundle}")
    print(
        "[AVISO] Ese bundle TODAVÍA contiene los secretos originales. "
        "Cuando verifiques la limpieza, destrúyelo con 'shred -u' o 'rm -f'."
    )


def print_banner(title: str, lines: list[str]) -> None:
    sep = "=" * 72
    print(f"\n{sep}")
    print(f"  {title}")
    print(sep)
    for line in lines:
        print(f"  {line}")
    print(f"{sep}\n")


def confirm_destructive_action(
    summary_lines: list[str],
    *,
    auto_yes: bool,
    dry_run: bool,
    push_force: bool,
) -> bool:
    lines = list(summary_lines)
    lines.append("")
    lines.append("EFECTOS IRREVERSIBLES:")
    lines.append("- Reescribe o destruye historial Git SIN papelera de reciclaje.")
    lines.append("- Purgará reflogs, refs/original, stashes (salvo --keep-stash) y ejecutará gc --aggressive.")
    if push_force:
        lines.append("- EJECUTARÁ 'git push --force' sobre el remoto configurado.")

    if dry_run:
        print_banner("[DRY-RUN] SIMULACIÓN — NO SE MODIFICARÁ NADA", lines)
        return True

    print_banner("ADVERTENCIA DESTRUCTIVA — LEE ANTES DE ARREPENTIRTE", lines)

    if auto_yes:
        print("[--yes] Confirmación automática activada. Que sea lo que el destino quiera.")
        return True

    try:
        answer = input("Escribe BORRAR para confirmar y ejecutar esta operación: ").strip()
    except (EOFError, KeyboardInterrupt):
        print("\nOperación cancelada. Tus secretos siguen ahí, sanos y filtrados.")
        return False

    if answer.upper() != "BORRAR":
        print("Confirmación no recibida ('BORRAR'). Abortando sin tocar un solo bit.")
        return False
    return True


def build_internal_filter_cmd(mode: str) -> str:
    script = str(Path(__file__).resolve())
    return f"{shlex.quote(sys.executable)} {shlex.quote(script)} --_internal-filter {shlex.quote(mode)}"


def run_with_filter_config(
    repo: Path,
    cfg: dict[str, Any],
    filter_args: list[str],
    rev_range: list[str],
    *,
    rewrite_tags: bool,
    prune_empty: bool = False,
) -> None:
    tmp_cfg = tempfile.NamedTemporaryFile(
        mode="w", prefix="cc_cfg_", suffix=".json", delete=False, encoding="utf-8"
    )
    tmp_cache = tempfile.NamedTemporaryFile(
        mode="w", prefix="cc_cache_", suffix=".json", delete=False, encoding="utf-8"
    )
    cfg_path = Path(tmp_cfg.name)
    cache_path = Path(tmp_cache.name)
    try:
        os.chmod(cfg_path, 0o600)
        os.chmod(cache_path, 0o600)
        tmp_cache.write("{}")
        tmp_cache.close()

        full_cfg = dict(cfg)
        full_cfg["blob_cache_path"] = str(cache_path)
        json.dump(full_cfg, tmp_cfg, ensure_ascii=False)
        tmp_cfg.close()

        cmd = ["filter-branch", "-f"]
        if prune_empty:
            cmd.append("--prune-empty")
        cmd.extend(filter_args)
        if rewrite_tags:
            cmd.extend(["--tag-name-filter", "cat"])
        cmd.append("--")
        cmd.extend(rev_range)

        run_git(repo, cmd, env_extra={"COMMIT_CLEANER_CFG": str(cfg_path)})
    finally:
        secure_delete_file(cfg_path)
        secure_delete_file(cache_path)


# ---------------------------------------------------------------------------
# Handlers internos para callbacks de git filter-branch
# ---------------------------------------------------------------------------


def _load_internal_config() -> dict[str, Any]:
    cfg_path = os.environ.get("COMMIT_CLEANER_CFG")
    if not cfg_path:
        raise CleanerError("Falta variable interna COMMIT_CLEANER_CFG.")
    return json.loads(Path(cfg_path).read_text(encoding="utf-8"))


def _internal_purge_index() -> int:
    cfg = _load_internal_config()
    patterns: list[str] = cfg.get("patterns", [])
    proc = subprocess.run(["git", "ls-files", "-z"], capture_output=True, check=False)
    if proc.returncode != 0 or not proc.stdout:
        return 0
    matched: list[str] = []
    for raw in proc.stdout.split(b"\x00"):
        if not raw:
            continue
        rel = raw.decode("utf-8", errors="surrogateescape")
        if match_path(rel, patterns):
            matched.append(rel)
    if not matched:
        return 0
    chunk_size = 200
    for i in range(0, len(matched), chunk_size):
        chunk = matched[i : i + chunk_size]
        res = subprocess.run(
            ["git", "rm", "-f", "--cached", "--ignore-unmatch", "--", *chunk],
            capture_output=True,
            check=False,
        )
        if res.returncode != 0:
            sys.stderr.buffer.write(res.stderr)
            return res.returncode
    return 0


def _internal_redact_index() -> int:
    cfg = _load_internal_config()
    cache_path = Path(cfg["blob_cache_path"])
    literal_repls: list[tuple[str, str]] = [tuple(x) for x in cfg.get("literal_replacements", [])]
    regex_repls: list[tuple[str, str]] = [tuple(x) for x in cfg.get("regex_replacements", [])]
    auto_secrets: bool = bool(cfg.get("auto_secrets", False))
    default_repl: str = cfg.get("default_replacement", DEFAULT_REPLACEMENT)
    include_binary: bool = bool(cfg.get("include_binary", False))

    try:
        cache: dict[str, str] = json.loads(cache_path.read_text(encoding="utf-8"))
    except Exception:
        cache = {}
    cache_dirty = False

    proc = subprocess.run(["git", "ls-files", "-s", "-z"], capture_output=True, check=False)
    if proc.returncode != 0 or not proc.stdout:
        return 0

    updates: list[tuple[str, str, str]] = []
    for raw in proc.stdout.split(b"\x00"):
        if not raw:
            continue
        meta_b, path_b = raw.split(b"\t", 1)
        mode, sha, _stage = meta_b.decode("ascii").split(" ")
        if mode == "160000":  # submódulo
            continue
        rel = path_b.decode("utf-8", errors="surrogateescape")

        if sha not in cache:
            blob_proc = subprocess.run(
                ["git", "cat-file", "blob", sha], capture_output=True, check=False
            )
            if blob_proc.returncode != 0:
                cache[sha] = sha
                cache_dirty = True
                continue
            raw_bytes = blob_proc.stdout
            if not include_binary and is_binary_bytes(raw_bytes):
                cache[sha] = sha
                cache_dirty = True
                continue
            text, encoding = decode_bytes(raw_bytes)
            new_text, hits = apply_redactions(
                text, literal_repls, regex_repls, auto_secrets, default_repl
            )
            if hits > 0 and new_text != text:
                new_bytes = new_text.encode(encoding, errors="replace")
                hash_proc = subprocess.run(
                    ["git", "hash-object", "-w", "--stdin"],
                    input=new_bytes,
                    capture_output=True,
                    check=True,
                )
                new_sha = hash_proc.stdout.decode("ascii").strip()
                cache[sha] = new_sha
            else:
                cache[sha] = sha
            cache_dirty = True

        new_sha = cache[sha]
        if new_sha != sha:
            updates.append((mode, new_sha, rel))

    if cache_dirty:
        cache_path.write_text(json.dumps(cache), encoding="utf-8")

    for mode, new_sha, rel in updates:
        res = subprocess.run(
            ["git", "update-index", "--cacheinfo", f"{mode},{new_sha},{rel}"],
            capture_output=True,
            check=False,
        )
        if res.returncode != 0:
            sys.stderr.buffer.write(res.stderr)
            return res.returncode
    return 0


def _internal_redact_msg() -> int:
    cfg = _load_internal_config()
    literal_repls: list[tuple[str, str]] = [tuple(x) for x in cfg.get("literal_replacements", [])]
    regex_repls: list[tuple[str, str]] = [tuple(x) for x in cfg.get("regex_replacements", [])]
    auto_secrets: bool = bool(cfg.get("auto_secrets", False))
    default_repl: str = cfg.get("default_replacement", DEFAULT_REPLACEMENT)

    raw_msg = sys.stdin.buffer.read()
    text, encoding = decode_bytes(raw_msg)
    new_text, _ = apply_redactions(text, literal_repls, regex_repls, auto_secrets, default_repl)
    sys.stdout.buffer.write(new_text.encode(encoding, errors="replace"))
    return 0


def _internal_truncate_parent() -> int:
    cfg = _load_internal_config()
    target_root = cfg.get("target_root_sha", "")
    current = os.environ.get("GIT_COMMIT", "")
    raw_parents = sys.stdin.read()
    if current == target_root:
        # Sin padres => este commit pasa a ser la nueva raíz
        return 0
    sys.stdout.write(raw_parents)
    return 0


def _internal_rewrite_env() -> int:
    cfg = _load_internal_config()
    old_email: str | None = cfg.get("old_email")
    old_name: str | None = cfg.get("old_name")
    anonymize_all: bool = bool(cfg.get("anonymize_all", False))
    new_name: str = cfg["new_name"]
    new_email: str = cfg["new_email"]

    def matches(name_val: str, email_val: str) -> bool:
        if anonymize_all:
            return True
        email_ok = old_email is None or email_val.lower() == old_email.lower()
        name_ok = old_name is None or name_val == old_name
        return (old_email is not None or old_name is not None) and email_ok and name_ok

    exports: list[str] = []
    if matches(os.environ.get("GIT_AUTHOR_NAME", ""), os.environ.get("GIT_AUTHOR_EMAIL", "")):
        exports.append(f"export GIT_AUTHOR_NAME={shlex.quote(new_name)}")
        exports.append(f"export GIT_AUTHOR_EMAIL={shlex.quote(new_email)}")
    if matches(os.environ.get("GIT_COMMITTER_NAME", ""), os.environ.get("GIT_COMMITTER_EMAIL", "")):
        exports.append(f"export GIT_COMMITTER_NAME={shlex.quote(new_name)}")
        exports.append(f"export GIT_COMMITTER_EMAIL={shlex.quote(new_email)}")
    if exports:
        sys.stdout.write("\n".join(exports) + "\n")
    return 0


def dispatch_internal_filter(mode: str) -> int:
    handlers = {
        "purge-index": _internal_purge_index,
        "redact-index": _internal_redact_index,
        "redact-msg": _internal_redact_msg,
        "truncate-parent": _internal_truncate_parent,
        "rewrite-env": _internal_rewrite_env,
    }
    if mode not in handlers:
        sys.stderr.write(f"Modo interno desconocido: {mode}\n")
        return 1
    return handlers[mode]()


# ---------------------------------------------------------------------------
# Escaneo de secretos, archivos sensibles y objetos inalcanzables
# ---------------------------------------------------------------------------


def collect_blob_paths(repo: Path, rev_args: list[str] | None = None) -> tuple[dict[str, set[str]], dict[str, set[str]]]:
    """
    Devuelve:
      - blob_paths: {blob_sha: {ruta1, ruta2, ...}}
      - blob_commits: {blob_sha: {commit_sha, ...}}
    """
    args = ["rev-list", "--objects"] + (rev_args if rev_args else ["--all"])
    raw = run_git_text(repo, args)
    candidates: list[str] = []
    hint_paths: dict[str, str] = {}
    for line in raw.splitlines():
        if not line:
            continue
        if " " in line:
            sha, path = line.split(" ", 1)
            hint_paths[sha] = path
        else:
            sha = line
        candidates.append(sha)

    blob_shas: set[str] = set()
    if candidates:
        check_input = ("\n".join(candidates) + "\n").encode("ascii")
        check_proc = run_git(repo, ["cat-file", "--batch-check"], input_bytes=check_input)
        for line in check_proc.stdout.decode("ascii", errors="replace").splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[1] == "blob":
                blob_shas.add(parts[0])

    blob_paths: dict[str, set[str]] = {sha: set() for sha in blob_shas}
    blob_commits: dict[str, set[str]] = {sha: set() for sha in blob_shas}

    for sha in blob_shas:
        if sha in hint_paths:
            blob_paths[sha].add(hint_paths[sha])

    # Recorre historial para registrar todas las rutas reales (incl. copias idénticas)
    log_args = ["log", "--raw", "--no-abbrev", "--format=COMMIT:%H"] + (rev_args if rev_args else ["--all"])
    log_out = run_git_text(repo, log_args)
    current_commit = ""
    for line in log_out.splitlines():
        if line.startswith("COMMIT:"):
            current_commit = line[7:].strip()
            continue
        if line.startswith(":"):
            try:
                meta, path_part = line.split("\t", 1)
            except ValueError:
                continue
            fields = meta[1:].split()
            if len(fields) >= 5:
                dst_sha = fields[3]
                if dst_sha in blob_paths:
                    blob_paths[dst_sha].add(path_part)
                    if current_commit:
                        blob_commits[dst_sha].add(current_commit)

    return blob_paths, blob_commits


def collect_unreachable_objects(repo: Path) -> tuple[list[str], list[str]]:
    """Devuelve (unreachable_or_dangling_commits, unreachable_or_dangling_blobs)."""
    proc = run_git(repo, ["fsck", "--full", "--unreachable", "--dangling"], check=False)
    output = proc.stdout.decode("utf-8", errors="replace")
    commits: list[str] = []
    blobs: list[str] = []
    for line in output.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[0] in ("unreachable", "dangling"):
            obj_type, sha = parts[1], parts[2]
            if obj_type == "commit":
                commits.append(sha)
            elif obj_type == "blob":
                blobs.append(sha)
    return sorted(set(commits)), sorted(set(blobs))


def scan_working_tree(
    repo: Path,
    *,
    file_patterns: list[str] | tuple[str, ...] = SENSITIVE_FILE_PATTERNS,
    literal_strings: list[str] | None = None,
    regex_patterns: list[str] | None = None,
    auto_secrets: bool = True,
    show_secrets: bool = False,
) -> list[Finding]:
    findings: list[Finding] = []
    literals = literal_strings or []
    regexes = regex_patterns or []

    for root, dirs, files in os.walk(repo):
        # Nunca escanear .git ni caches de Python
        dirs[:] = [d for d in dirs if d not in (".git", "__pycache__")]
        for fname in files:
            fpath = Path(root) / fname
            rel = normalize_posix_path(str(fpath.relative_to(repo)))

            if match_path(rel, file_patterns):
                findings.append(
                    Finding(
                        kind="working_tree_file",
                        rule="Archivo sensible",
                        location=rel,
                        commit="WORKING_TREE",
                        match=rel,
                    )
                )

            try:
                if fpath.is_symlink() or not fpath.is_file():
                    continue
                if fpath.stat().st_size > 5 * 1024 * 1024:  # omitir archivos > 5 MB
                    continue
                raw = fpath.read_bytes()
            except OSError:
                continue

            if is_binary_bytes(raw):
                continue
            text, _ = decode_bytes(raw)
            for rule, val in find_text_matches(text, literals, regexes, auto_secrets):
                findings.append(
                    Finding(
                        kind="working_tree_secret",
                        rule=rule,
                        location=rel,
                        commit="WORKING_TREE",
                        match=val if show_secrets else mask_secret(val),
                    )
                )
    return findings


def scan_repository(
    repo: Path,
    *,
    rev_args: list[str] | None = None,
    file_patterns: list[str] | tuple[str, ...] = SENSITIVE_FILE_PATTERNS,
    literal_strings: list[str] | None = None,
    regex_patterns: list[str] | None = None,
    auto_secrets: bool = True,
    include_working_tree: bool = True,
    include_unreachable: bool = False,
    show_secrets: bool = False,
) -> list[Finding]:
    findings: list[Finding] = []
    literals = literal_strings or []
    regexes = regex_patterns or []
    scope = rev_args if rev_args else ["--all"]

    # 1. Mensajes de commit
    raw_commits = run_git_text(repo, ["rev-list", *scope]).splitlines()
    for csha in raw_commits:
        if not csha:
            continue
        msg = run_git_text(repo, ["log", "-n", "1", "--format=%B", csha])
        for rule, val in find_text_matches(msg, literals, regexes, auto_secrets):
            findings.append(
                Finding(
                    kind="secret_message",
                    rule=rule,
                    location=f"commit:{csha[:8]}",
                    commit=csha[:8],
                    match=val if show_secrets else mask_secret(val),
                )
            )

    # 2. Blobs y archivos sensibles en historial
    blob_paths, blob_commits = collect_blob_paths(repo, scope)
    seen_sensitive_paths: set[str] = set()
    for sha, paths in blob_paths.items():
        first_commit = next(iter(blob_commits.get(sha, set())), None)
        short_commit = first_commit[:8] if first_commit else None

        for path in sorted(paths):
            if path not in seen_sensitive_paths and match_path(path, file_patterns):
                seen_sensitive_paths.add(path)
                findings.append(
                    Finding(
                        kind="sensitive_file",
                        rule="Archivo sensible en historial",
                        location=path,
                        commit=short_commit,
                        match=path,
                    )
                )

        raw = run_git(repo, ["cat-file", "blob", sha]).stdout
        if is_binary_bytes(raw):
            continue
        text, _ = decode_bytes(raw)
        loc = ", ".join(sorted(paths)) if paths else f"blob:{sha[:8]}"
        for rule, val in find_text_matches(text, literals, regexes, auto_secrets):
            findings.append(
                Finding(
                    kind="secret_blob",
                    rule=rule,
                    location=loc,
                    commit=short_commit,
                    match=val if show_secrets else mask_secret(val),
                )
            )

    # 3. Objetos inalcanzables / dangling (si se pide)
    if include_unreachable:
        _ucommits, ublobs = collect_unreachable_objects(repo)
        for sha in ublobs:
            raw = run_git(repo, ["cat-file", "blob", sha], check=False).stdout
            if is_binary_bytes(raw):
                continue
            text, _ = decode_bytes(raw)
            for rule, val in find_text_matches(text, literals, regexes, auto_secrets):
                findings.append(
                    Finding(
                        kind="unreachable_secret",
                        rule=rule,
                        location=f"unreachable-blob:{sha[:8]}",
                        commit=None,
                        match=val if show_secrets else mask_secret(val),
                    )
                )

    # 4. Working tree
    if include_working_tree:
        findings.extend(
            scan_working_tree(
                repo,
                file_patterns=file_patterns,
                literal_strings=literals,
                regex_patterns=regexes,
                auto_secrets=auto_secrets,
                show_secrets=show_secrets,
            )
        )

    return findings


def print_findings(findings: list[Finding], *, as_json: bool = False) -> None:
    if as_json:
        print(json.dumps([asdict(f) for f in findings], indent=2, ensure_ascii=False))
        return

    if not findings:
        print("[OK] Cero fugas detectadas. Hoy duermes tranquilo (pero igual rota las claves por si acaso).")
        return

    print(f"\n[ALERTA] Se encontraron {len(findings)} hallazgo(s):\n")
    for idx, f in enumerate(findings, start=1):
        commit_info = f" [{f.commit}]" if f.commit else ""
        print(f"  {idx:3d}. ({f.kind}){commit_info} {f.rule} -> {f.location} | match: {f.match}")
    print()


# ---------------------------------------------------------------------------
# Limpieza profunda (deep-clean) y verificación forense
# ---------------------------------------------------------------------------


def deep_clean(
    repo: Path,
    *,
    clear_stash: bool = True,
    drop_notes: bool = False,
) -> dict[str, Any]:
    git_dir = get_git_dir(repo)
    removed_refs: list[str] = []
    removed_files: list[str] = []

    for ref in list_refs(repo, "refs/original/"):
        run_git(repo, ["update-ref", "-d", ref], check=False)
        removed_refs.append(ref)

    if drop_notes:
        for ref in list_refs(repo, "refs/notes/"):
            run_git(repo, ["update-ref", "-d", ref], check=False)
            removed_refs.append(ref)

    if clear_stash:
        run_git(repo, ["stash", "clear"], check=False)
        if list_refs(repo, "refs/stash"):
            run_git(repo, ["update-ref", "-d", "refs/stash"], check=False)
            removed_refs.append("refs/stash")

    for name in RESIDUAL_GIT_FILES:
        fpath = git_dir / name
        if fpath.exists() and fpath.is_file():
            secure_delete_file(fpath)
            removed_files.append(name)

    run_git(repo, ["reflog", "expire", "--expire=now", "--expire-unreachable=now", "--all"])
    run_git(repo, ["repack", "-Ad"])
    run_git(repo, ["prune-packed"])
    run_git(repo, ["prune", "--expire=now"])
    run_git(repo, ["gc", "--prune=now", "--aggressive"])

    ucommits, ublobs = collect_unreachable_objects(repo)
    return {
        "removed_refs": removed_refs,
        "removed_files": removed_files,
        "remaining_unreachable_commits": ucommits,
        "remaining_unreachable_blobs": ublobs,
    }


def verify_clean(
    repo: Path,
    *,
    purged_paths: list[str] | None = None,
    forbidden_strings: list[str] | None = None,
    forbidden_patterns: list[str] | None = None,
    check_auto_secrets: bool = False,
    forbidden_commits: set[str] | None = None,
    expect_single_commit: bool = False,
    expected_head: str | None = None,
    scope_all: bool = True,
    old_email: str | None = None,
    old_name: str | None = None,
    rev_args_for_author_check: list[str] | None = None,
) -> bool:
    print("[VERIFY] Ejecutando verificación forense post-limpieza...")
    ok = True

    # 1. refs/original vacío
    orig_refs = list_refs(repo, "refs/original/")
    if orig_refs:
        print(f"  [FAIL] Aún existen refs/original: {orig_refs}")
        ok = False
    else:
        print("  [OK] refs/original/ completamente vacío.")

    # 2. Objetos inalcanzables / dangling
    ucommits, ublobs = collect_unreachable_objects(repo)
    if ucommits or ublobs:
        print(
            f"  [FAIL] Quedan objetos inalcanzables/dangling: "
            f"{len(ucommits)} commit(s), {len(ublobs)} blob(s)."
        )
        ok = False
    else:
        print("  [OK] Cero commits o blobs inalcanzables/dangling en el almacén de objetos.")

    # 3. Single commit (para nuke)
    if expect_single_commit:
        all_commits = [c for c in run_git_text(repo, ["rev-list", "--branches", "--tags"]).splitlines() if c]
        if len(all_commits) != 1:
            print(f"  [FAIL] Se esperaba 1 solo commit tras nuke, pero hay {len(all_commits)}.")
            ok = False
        elif expected_head and all_commits[0] != expected_head:
            print(f"  [FAIL] HEAD inesperado: {all_commits[0]} != {expected_head}")
            ok = False
        else:
            print(f"  [OK] Historial reducido exactamente a 1 commit raíz ({all_commits[0][:8]}).")

    # 4. Commits descartados (truncate / nuke)
    if forbidden_commits:
        reachable = set(c for c in run_git_text(repo, ["rev-list", "--branches", "--tags"]).splitlines() if c)
        still_alive = sorted(forbidden_commits & reachable)
        if still_alive:
            print(
                f"  [FAIL] {len(still_alive)} commit(s) descartado(s) siguen alcanzables "
                f"(¿otra rama o tag los retiene?): {[s[:8] for s in still_alive[:5]]}"
            )
            ok = False
        else:
            print(f"  [OK] Todos los {len(forbidden_commits)} commit(s) descartados han sido erradicados.")

    # 5. Archivos purgados (cuando scope_all=True)
    if purged_paths and scope_all:
        blob_paths, _ = collect_blob_paths(repo, ["--branches", "--tags"])
        leftovers = sorted({p for paths in blob_paths.values() for p in paths if match_path(p, purged_paths)})
        if leftovers:
            print(f"  [FAIL] Archivos purgados aún presentes en el historial: {leftovers}")
            ok = False
        else:
            print("  [OK] Cero rastros de los archivos purgados en el historial.")

    # 6. Secretos redactados (cuando scope_all=True)
    if (forbidden_strings or forbidden_patterns or check_auto_secrets) and scope_all:
        rem = scan_repository(
            repo,
            rev_args=["--branches", "--tags"],
            file_patterns=(),
            literal_strings=forbidden_strings or [],
            regex_patterns=forbidden_patterns or [],
            auto_secrets=check_auto_secrets,
            include_working_tree=False,
            include_unreachable=True,
            show_secrets=False,
        )
        if rem:
            print(f"  [FAIL] Todavía quedan {len(rem)} coincidencia(s) prohibida(s) en el historial.")
            print_findings(rem)
            ok = False
        else:
            print("  [OK] Cero rastros de las cadenas/patrones prohibidos en blobs, mensajes e inalcanzables.")

    # 7. Verificación de autores reescritos
    if old_email or old_name:
        scope = rev_args_for_author_check or ["--branches", "--tags"]
        fmt = "%H%x1f%an%x1f%ae%x1f%cn%x1f%ce"
        bad_authors: list[str] = []
        for line in run_git_text(repo, ["log", f"--format={fmt}", *scope]).splitlines():
            if not line:
                continue
            csha, an, ae, cn, ce = line.split("\x1f")
            if old_email and (ae.lower() == old_email.lower() or ce.lower() == old_email.lower()):
                if old_name is None or an == old_name or cn == old_name:
                    bad_authors.append(csha[:8])
            elif old_email is None and old_name and (an == old_name or cn == old_name):
                bad_authors.append(csha[:8])
        if bad_authors:
            print(f"  [FAIL] Autores antiguos siguen apareciendo en: {bad_authors[:10]}")
            ok = False
        else:
            print("  [OK] Cero commits conservan el autor/committer antiguo en el alcance.")

    # 8. Escaneo general de aviso (no falla si hay secretos *no relacionados*, solo advierte)
    other = scan_repository(
        repo,
        rev_args=["--branches", "--tags"],
        file_patterns=SENSITIVE_FILE_PATTERNS,
        auto_secrets=True,
        include_working_tree=False,
        include_unreachable=False,
        show_secrets=False,
    )
    if not other:
        print("  [OK] Escaneo final del historial: 0 secretos ni archivos sensibles detectados.")
    else:
        print(
            f"  [AVISO] El escaneo general detectó {len(other)} otro(s) posible(s) hallazgo(s) "
            "no cubiertos por esta operación. Ejecuta 'scan' para revisarlos."
        )

    return ok


# ---------------------------------------------------------------------------
# Force-push al remoto y playbook post-incidente
# ---------------------------------------------------------------------------


def print_github_playbook(remote: str = "origin", branch: str = "main") -> None:
    print_banner(
        "LA INCÓMODA VERDAD SOBRE GITHUB (PLAYBOOK POST-INCIDENTE)",
        [
            "1. ROTA TODAS LAS CLAVES YA. Los bots escanean repos públicos en segundos.",
            "   Reescribir Git NO borra la clave de la memoria de quien ya la copió.",
            "2. En GitHub pueden quedar rastros en:",
            "   - Caché de commits huérfanos accesible por SHA directo.",
            "   - Refs ocultas de Pull Requests (refs/pull/*).",
            "   - Forks, issues, comentarios y logs de GitHub Actions.",
            "   Si la fuga fue crítica, contacta con GitHub Support para purgar caché.",
            "3. Avisa a tu equipo para que NO vuelvan a subir los commits viejos:",
            f"   git fetch {remote} && git reset --hard {remote}/{branch}",
            "   (O mejor todavía: que borren su carpeta y vuelvan a clonar).",
        ],
    )


def push_cleaned_repo(
    repo: Path,
    *,
    remote: str,
    branch: str | None = None,
    push_all: bool = True,
    prune_remote: bool = False,
) -> None:
    remotes = [r.strip() for r in run_git_text(repo, ["remote"]).splitlines() if r.strip()]
    if remote not in remotes:
        raise CleanerError(
            f"No existe el remoto '{remote}' en el repositorio. Remotos disponibles: {remotes or '(ninguno)'}"
        )

    if push_all:
        print(f"[PUSH] Ejecutando 'git push --force --all {remote}'...")
        run_git(repo, ["push", "--force", "--all", remote])
        tags = list_refs(repo, "refs/tags/")
        if tags:
            print(f"[PUSH] Ejecutando 'git push --force --tags {remote}'...")
            run_git(repo, ["push", "--force", "--tags", remote])
    else:
        target_branch = branch or get_current_branch(repo)
        print(f"[PUSH] Ejecutando 'git push --force {remote} {target_branch}'...")
        run_git(repo, ["push", "--force", remote, target_branch])

    if prune_remote and branch:
        print(f"[PUSH] Eliminando ramas/tags remotos sobrantes en '{remote}'...")
        ls_heads = run_git_text(repo, ["ls-remote", "--heads", remote]).splitlines()
        for line in ls_heads:
            if not line:
                continue
            _sha, ref = line.split("\t", 1)
            if ref != f"refs/heads/{branch}":
                run_git(repo, ["push", remote, f":{ref}"], check=False)
        ls_tags = run_git_text(repo, ["ls-remote", "--tags", remote]).splitlines()
        for line in ls_tags:
            if not line:
                continue
            _sha, ref = line.split("\t", 1)
            if ref.endswith("^{}"):
                continue
            run_git(repo, ["push", remote, f":{ref}"], check=False)

    print_github_playbook(remote=remote, branch=branch or get_current_branch(repo))


# ---------------------------------------------------------------------------
# Subcomandos
# ---------------------------------------------------------------------------


def cmd_scan(args: argparse.Namespace) -> int:
    repo = ensure_git_repo(Path(args.repo))
    patterns = list(SENSITIVE_FILE_PATTERNS) + (args.path or [])
    findings = scan_repository(
        repo,
        rev_args=["--all"],
        file_patterns=patterns,
        literal_strings=args.string or [],
        regex_patterns=args.pattern or [],
        auto_secrets=not args.no_auto_secrets,
        include_working_tree=not args.no_working_tree,
        include_unreachable=args.include_unreachable,
        show_secrets=args.show_secrets,
    )
    print_findings(findings, as_json=args.json)
    return 2 if findings else 0


def cmd_purge_files(args: argparse.Namespace) -> int:
    repo = ensure_git_repo(Path(args.repo))
    patterns = list(args.path or [])
    if args.sensitive_defaults:
        patterns.extend(SENSITIVE_FILE_PATTERNS)
    # Deduplicar manteniendo orden
    patterns = list(dict.fromkeys(patterns))
    if not patterns:
        raise CleanerError("Debes indicar al menos un --path o --sensitive-defaults.")

    if not args.dry_run and is_working_tree_dirty(repo):
        raise CleanerError(
            "El árbol de trabajo tiene cambios sin commitear. "
            "Haz commit/stash o límpialo antes de reescribir el historial."
        )

    rev_range, rewrite_tags = resolve_rev_range(
        repo,
        all_refs=args.all,
        depth=args.depth,
        since_commit=args.since_commit,
        branch=args.branch,
    )
    scope_all = rev_range == ["--all"]

    # Detectar archivos afectados en el alcance
    blob_paths, blob_commits = collect_blob_paths(repo, rev_range)
    matched_files = sorted({p for paths in blob_paths.values() for p in paths if match_path(p, patterns)})
    affected_commits: set[str] = set()
    for sha, paths in blob_paths.items():
        if any(match_path(p, patterns) for p in paths):
            affected_commits.update(blob_commits.get(sha, set()))

    summary = [
        f"Operación: PURGE-FILES ({'todo el historial' if scope_all else ' '.join(rev_range)})",
        f"Repositorio: {repo}",
        f"Patrones a erradicar: {', '.join(patterns)}",
        f"Archivos coincidentes encontrados: {len(matched_files)}",
        f"Commits afectados aprox.: {len(affected_commits)}",
    ]
    for mf in matched_files[:20]:
        summary.append(f"  - {mf}")
    if len(matched_files) > 20:
        summary.append(f"  ... y {len(matched_files) - 20} más.")

    if not confirm_destructive_action(
        summary, auto_yes=args.yes, dry_run=args.dry_run, push_force=args.push_force
    ):
        return 1

    if args.dry_run:
        return 0

    if args.backup_bundle:
        create_backup_bundle(repo, Path(args.backup_bundle))

    if not matched_files:
        print("[INFO] Ningún archivo en el alcance coincide con los patrones. Ejecutando deep-clean igualmente.")
    else:
        try:
            run_with_filter_config(
                repo,
                {"patterns": patterns},
                ["--index-filter", build_internal_filter_cmd("purge-index")],
                rev_range,
                rewrite_tags=rewrite_tags,
                prune_empty=not args.keep_empty,
            )
        except CleanerError as exc:
            if "Not a valid object name HEAD" in str(exc) and not args.keep_empty:
                raise CleanerError(
                    "Todos los commits del alcance quedaron vacíos tras purgar esos archivos. "
                    "Vuelve a intentarlo con --keep-empty o usa el subcomando 'nuke'."
                ) from exc
            raise

    if args.add_gitignore:
        gi_path = repo / ".gitignore"
        existing = (
            gi_path.read_text(encoding="utf-8", errors="replace").splitlines()
            if gi_path.exists()
            else []
        )
        added: list[str] = []
        for pat in patterns:
            if pat not in existing:
                existing.append(pat)
                added.append(pat)
        if added:
            gi_path.write_text("\n".join(existing) + "\n", encoding="utf-8")
            print(f"[GITIGNORE] Añadido(s) {len(added)} patrón(es) a .gitignore: {added}")

    dc = deep_clean(repo, clear_stash=not args.keep_stash)
    print(f"[DEEP-CLEAN] Refs eliminadas: {len(dc['removed_refs'])}, archivos residuales: {len(dc['removed_files'])}")

    ok = verify_clean(repo, purged_paths=patterns, scope_all=scope_all)
    if not ok:
        print("[ERROR] La verificación forense detectó restos. Se bloquea el force-push automático.")
        return 1

    if args.push_force:
        push_cleaned_repo(
            repo,
            remote=args.remote,
            branch=args.branch,
            push_all=scope_all,
        )
    return 0


def cmd_redact(args: argparse.Namespace) -> int:
    repo = ensure_git_repo(Path(args.repo))
    default_repl = args.replacement
    literal_repls: list[tuple[str, str]] = [(s, default_repl) for s in (args.string or []) if s]

    if args.secrets_file:
        literal_repls.extend(load_secrets_file(Path(args.secrets_file), default_repl))

    regex_repls: list[tuple[str, str]] = [(p, default_repl) for p in (args.pattern or []) if p]

    if not literal_repls and not regex_repls and not args.auto_secrets:
        raise CleanerError(
            "No indicaste qué redactar. Usa --string, --secrets-file, --pattern o --auto-secrets."
        )

    if not args.dry_run and is_working_tree_dirty(repo):
        raise CleanerError(
            "El árbol de trabajo tiene cambios sin commitear. "
            "Haz commit/stash o límpialo antes de reescribir el historial."
        )

    rev_range, rewrite_tags = resolve_rev_range(
        repo,
        all_refs=args.all,
        depth=args.depth,
        since_commit=args.since_commit,
        branch=args.branch,
    )
    scope_all = rev_range == ["--all"]

    literals_only = [k for k, _ in literal_repls]
    regex_only = [k for k, _ in regex_repls]
    findings = scan_repository(
        repo,
        rev_args=rev_range,
        file_patterns=(),
        literal_strings=literals_only,
        regex_patterns=regex_only,
        auto_secrets=args.auto_secrets,
        include_working_tree=False,
        include_unreachable=False,
        show_secrets=False,
    )

    summary = [
        f"Operación: REDACT ({'todo el historial' if scope_all else ' '.join(rev_range)})",
        f"Repositorio: {repo}",
        f"Reglas: {len(literal_repls)} literales, {len(regex_repls)} regex, auto-secretos={'SÍ' if args.auto_secrets else 'NO'}",
        f"Reemplazo por defecto: {default_repl}",
        f"Limpiar mensajes de commit: {'NO' if args.no_clean_messages else 'SÍ'}",
        f"Incluir binarios: {'SÍ' if args.include_binary else 'NO'}",
        f"Coincidencias detectadas en alcance: {len(findings)}",
    ]

    if not confirm_destructive_action(
        summary, auto_yes=args.yes, dry_run=args.dry_run, push_force=args.push_force
    ):
        return 1

    if args.dry_run:
        print_findings(findings)
        return 0

    if args.backup_bundle:
        create_backup_bundle(repo, Path(args.backup_bundle))

    filter_args = ["--index-filter", build_internal_filter_cmd("redact-index")]
    if not args.no_clean_messages:
        filter_args.extend(["--msg-filter", build_internal_filter_cmd("redact-msg")])

    run_with_filter_config(
        repo,
        {
            "literal_replacements": [list(x) for x in literal_repls],
            "regex_replacements": [list(x) for x in regex_repls],
            "auto_secrets": bool(args.auto_secrets),
            "default_replacement": default_repl,
            "include_binary": bool(args.include_binary),
        },
        filter_args,
        rev_range,
        rewrite_tags=rewrite_tags,
    )

    dc = deep_clean(repo, clear_stash=not args.keep_stash)
    print(f"[DEEP-CLEAN] Refs eliminadas: {len(dc['removed_refs'])}, archivos residuales: {len(dc['removed_files'])}")

    ok = verify_clean(
        repo,
        forbidden_strings=literals_only,
        forbidden_patterns=regex_only,
        check_auto_secrets=bool(args.auto_secrets),
        scope_all=scope_all,
    )
    if not ok:
        print("[ERROR] La verificación forense detectó restos. Se bloquea el force-push automático.")
        return 1

    if args.push_force:
        push_cleaned_repo(
            repo,
            remote=args.remote,
            branch=args.branch,
            push_all=scope_all,
        )
    return 0


def _find_refs_holding_commits(repo: Path, commits: set[str], exclude_ref: str | None = None) -> list[str]:
    if not commits:
        return []
    holding: list[str] = []
    for ref in list_refs(repo, "refs/heads/") + list_refs(repo, "refs/tags/"):
        if exclude_ref and ref == exclude_ref:
            continue
        reachable = set(c for c in run_git_text(repo, ["rev-list", ref]).splitlines() if c)
        if reachable & commits:
            holding.append(ref)
    return holding


def cmd_truncate(args: argparse.Namespace) -> int:
    repo = ensure_git_repo(Path(args.repo))
    target_branch = args.branch or get_current_branch(repo)
    resolve_commit(repo, target_branch)

    if not args.dry_run and is_working_tree_dirty(repo):
        raise CleanerError(
            "El árbol de trabajo tiene cambios sin commitear. "
            "Haz commit/stash o límpialo antes de truncar commits."
        )

    rev_list = [c for c in run_git_text(repo, ["rev-list", target_branch]).splitlines() if c]
    total = len(rev_list)
    if total == 0:
        raise CleanerError(f"La rama '{target_branch}' no tiene commits.")

    discarded: set[str] = set()
    mode_desc = ""
    op_kind = ""
    target_root_sha = ""
    reset_target_sha = ""
    squash_base_sha: str | None = None

    if args.keep_last is not None:
        n = args.keep_last
        if n < 1:
            raise CleanerError("--keep-last debe ser >= 1. Si quieres borrar todo, usa 'nuke'.")
        if n >= total:
            print(f"[INFO] La rama '{target_branch}' solo tiene {total} commit(s). Nada que truncar.")
            return 0
        target_root_sha = rev_list[n - 1]
        discarded = set(
            c for c in run_git_text(repo, ["rev-list", f"{target_root_sha}^@"]).splitlines() if c
        )
        op_kind = "re_root"
        mode_desc = f"Conservar únicamente los últimos {n} commit(s); nueva raíz será {target_root_sha[:8]}"

    elif args.truncate_before is not None:
        target_root_sha = resolve_commit(repo, args.truncate_before)
        anc = run_git(repo, ["merge-base", "--is-ancestor", target_root_sha, target_branch], check=False)
        if anc.returncode != 0:
            raise CleanerError(f"'{args.truncate_before}' no es ancestro de '{target_branch}'.")
        discarded = set(
            c for c in run_git_text(repo, ["rev-list", f"{target_root_sha}^@"]).splitlines() if c
        )
        if not discarded:
            print(f"[INFO] {target_root_sha[:8]} ya es un commit raíz. Nada que cortar antes de él.")
            return 0
        op_kind = "re_root"
        mode_desc = f"Eliminar todo lo anterior a {target_root_sha[:8]} (nueva raíz)"

    elif args.drop_last is not None:
        n = args.drop_last
        if n < 1:
            raise CleanerError("--drop-last debe ser >= 1.")
        if n >= total:
            raise CleanerError(
                f"La rama '{target_branch}' tiene {total} commit(s); no puedes hacer --drop-last {n}. "
                "Para borrar TODO el historial usa el subcomando 'nuke'."
            )
        reset_target_sha = run_git_text(repo, ["rev-parse", f"{target_branch}~{n}"]).strip()
        discarded = set(
            c for c in run_git_text(repo, ["rev-list", f"{reset_target_sha}..{target_branch}"]).splitlines() if c
        )
        op_kind = "reset"
        mode_desc = f"Descartar los últimos {n} commit(s) de '{target_branch}' hasta {reset_target_sha[:8]}"

    elif args.drop_after is not None:
        reset_target_sha = resolve_commit(repo, args.drop_after)
        anc = run_git(repo, ["merge-base", "--is-ancestor", reset_target_sha, target_branch], check=False)
        if anc.returncode != 0:
            raise CleanerError(f"'{args.drop_after}' no es ancestro de '{target_branch}'.")
        discarded = set(
            c for c in run_git_text(repo, ["rev-list", f"{reset_target_sha}..{target_branch}"]).splitlines() if c
        )
        if not discarded:
            print(f"[INFO] '{target_branch}' ya está en {reset_target_sha[:8]}. Nada que descartar.")
            return 0
        op_kind = "reset"
        mode_desc = f"Retroceder '{target_branch}' a {reset_target_sha[:8]} y destruir {len(discarded)} commit(s) posterior(es)"

    elif args.squash_last is not None:
        n = args.squash_last
        if n < 1:
            raise CleanerError("--squash-last debe ser >= 1.")
        if n >= total:
            squash_base_sha = None
            discarded = set(rev_list)
            mode_desc = f"Aplastar TODOS los {total} commit(s) de '{target_branch}' en 1 solo commit"
        else:
            squash_base_sha = run_git_text(repo, ["rev-parse", f"{target_branch}~{n}"]).strip()
            discarded = set(
                c for c in run_git_text(repo, ["rev-list", f"{squash_base_sha}..{target_branch}"]).splitlines() if c
            )
            mode_desc = (
                f"Aplastar los últimos {n} commit(s) de '{target_branch}' en 1 commit "
                f"(padre: {squash_base_sha[:8]})"
            )
        op_kind = "squash"

    else:
        raise CleanerError("Debes elegir un modo de truncado.")

    other_refs = _find_refs_holding_commits(repo, discarded, exclude_ref=f"refs/heads/{target_branch}")
    summary = [
        f"Operación: TRUNCATE ({mode_desc})",
        f"Repositorio: {repo}",
        f"Rama objetivo: {target_branch} ({total} commit(s) actuales)",
        f"Commits que serán eliminados: {len(discarded)}",
    ]
    if other_refs:
        if args.prune_other_refs:
            summary.append(f"Se ELIMINARÁN estas otras refs que retenían commits viejos: {other_refs}")
        else:
            summary.append(
                f"AVISO: Estas refs retienen commits descartados y seguirán manteniéndolos vivos "
                f"(usa --prune-other-refs para borrarlas): {other_refs}"
            )

    if not confirm_destructive_action(
        summary, auto_yes=args.yes, dry_run=args.dry_run, push_force=args.push_force
    ):
        return 1

    if args.dry_run:
        return 0

    if args.backup_bundle:
        create_backup_bundle(repo, Path(args.backup_bundle))

    if op_kind == "re_root":
        # Reescribir todas las refs para que ramas descendientes de target_root también se re-enraícen
        run_with_filter_config(
            repo,
            {"target_root_sha": target_root_sha},
            ["--parent-filter", build_internal_filter_cmd("truncate-parent")],
            ["--all"],
            rewrite_tags=True,
        )
    elif op_kind == "reset":
        if get_current_branch(repo) != target_branch:
            run_git(repo, ["checkout", target_branch])
        run_git(repo, ["reset", "--hard", reset_target_sha])
    elif op_kind == "squash":
        tree = run_git_text(repo, ["rev-parse", f"{target_branch}^{{tree}}"]).strip()
        msg = args.message or "Squashed clean commit"
        ct_args = ["commit-tree", tree]
        if squash_base_sha:
            ct_args.extend(["-p", squash_base_sha])
        ct_args.extend(["-m", msg])
        new_sha = run_git_text(repo, ct_args).strip()
        if get_current_branch(repo) != target_branch:
            run_git(repo, ["checkout", target_branch])
        run_git(repo, ["reset", "--hard", new_sha])

    # Comprobar otras refs que aún retengan los commits descartados
    remaining_holding = _find_refs_holding_commits(repo, discarded)
    if remaining_holding:
        if args.prune_other_refs:
            for ref in remaining_holding:
                if ref == f"refs/heads/{target_branch}":
                    continue
                run_git(repo, ["update-ref", "-d", ref], check=False)
                print(f"[PRUNE-REF] Eliminada ref: {ref}")
        else:
            print(
                f"[AVISO] Aún hay refs que mantienen vivos los commits descartados: {remaining_holding}. "
                "Usa --prune-other-refs para erradicarlas por completo."
            )

    dc = deep_clean(repo, clear_stash=not args.keep_stash)
    print(f"[DEEP-CLEAN] Refs eliminadas: {len(dc['removed_refs'])}, archivos residuales: {len(dc['removed_files'])}")

    final_holding = _find_refs_holding_commits(repo, discarded)
    check_commits = discarded if not final_holding else None
    ok = verify_clean(repo, forbidden_commits=check_commits)
    if not ok:
        print("[ERROR] La verificación forense detectó restos. Se bloquea el force-push automático.")
        return 1

    if args.push_force:
        push_cleaned_repo(
            repo,
            remote=args.remote,
            branch=target_branch,
            push_all=(op_kind == "re_root" and not args.prune_other_refs),
        )
    return 0


def _collect_safe_paths_to_remove(repo: Path, patterns: list[str]) -> list[Path]:
    repo_root = repo.resolve()
    targets: list[Path] = []
    seen: set[Path] = set()

    for raw_pat in patterns:
        # Comprobar ruta literal directa primero (segura contra path traversal)
        candidate = (repo_root / raw_pat).resolve()
        try:
            candidate.relative_to(repo_root)
        except ValueError:
            raise CleanerError(
                f"Ruta fuera del repositorio bloqueada por seguridad: '{raw_pat}'"
            )
        if candidate != repo_root and candidate.exists() and candidate not in seen:
            seen.add(candidate)
            targets.append(candidate)

    for root, dirs, files in os.walk(repo_root, topdown=True):
        dirs[:] = [d for d in dirs if d != ".git"]
        for dname in list(dirs):
            dpath = (Path(root) / dname).resolve()
            rel = normalize_posix_path(str(dpath.relative_to(repo_root)))
            if match_path(rel, patterns) or match_path(rel + "/", patterns):
                if dpath not in seen:
                    seen.add(dpath)
                    targets.append(dpath)
        for fname in files:
            fpath = (Path(root) / fname).resolve()
            rel = normalize_posix_path(str(fpath.relative_to(repo_root)))
            if match_path(rel, patterns):
                if fpath not in seen:
                    seen.add(fpath)
                    targets.append(fpath)

    return targets


def cmd_nuke(args: argparse.Namespace) -> int:
    repo = ensure_git_repo(Path(args.repo))
    target_branch = args.branch or get_current_branch(repo)
    remove_targets = _collect_safe_paths_to_remove(repo, args.remove_path or [])
    excluded_rels = {normalize_posix_path(str(p.relative_to(repo))) for p in remove_targets}

    # Gate de seguridad: escanear lo que quedará en el árbol de trabajo
    wt_findings = scan_working_tree(repo, file_patterns=SENSITIVE_FILE_PATTERNS, auto_secrets=True)
    blocking_findings = [
        f
        for f in wt_findings
        if not any(
            f.location == ex or f.location.startswith(ex.rstrip("/") + "/") for ex in excluded_rels
        )
    ]

    if blocking_findings and not args.allow_secrets_in_tree:
        print(
            "\n[BLOQUEO DE SEGURIDAD] ¡Alto ahí, campeón! Vas a borrar TODO el historial "
            "para volver a commitear secretos que SIGUEN en tu carpeta de trabajo:"
        )
        print_findings(blocking_findings)
        print(
            "Elimínalos primero, pásalos con --remove-path, o (bajo tu responsabilidad) "
            "usa --allow-secrets-in-tree."
        )
        return 2

    other_branches = [b for b in list_branches(repo) if b != target_branch]
    tags = list_refs(repo, "refs/tags/")
    total_commits = int(run_git_text(repo, ["rev-list", "--count", "--all"]).strip() or "0")

    summary = [
        "Operación: NUKE (BORRADO TOTAL DEL HISTORIAL)",
        f"Repositorio: {repo}",
        f"Commits actuales que serán destruidos: {total_commits}",
        f"Nueva rama única: {target_branch} | Mensaje: {args.message!r}",
        f"Otras ramas a borrar: {0 if args.keep_branches else len(other_branches)} {([] if args.keep_branches else other_branches)}",
        f"Tags a borrar: {0 if args.keep_tags else len(tags)}",
        f"Archivos del árbol a eliminar antes del commit: {len(remove_targets)}",
    ]
    for p in remove_targets[:15]:
        summary.append(f"  - {p.relative_to(repo)}")

    if not confirm_destructive_action(
        summary, auto_yes=args.yes, dry_run=args.dry_run, push_force=args.push_force
    ):
        return 1

    if args.dry_run:
        return 0

    if args.backup_bundle:
        create_backup_bundle(repo, Path(args.backup_bundle))

    # 1. Eliminar rutas indicadas del working tree
    for path in sorted(remove_targets, key=lambda p: len(p.parts), reverse=True):
        if path.is_dir() and not path.is_symlink():
            shutil.rmtree(path, ignore_errors=False)
        elif path.exists() or path.is_symlink():
            path.unlink()

    # 2. Crear commit raíz único desde el árbol limpio
    run_git(repo, ["add", "-A"])
    tree = run_git_text(repo, ["write-tree"]).strip()
    new_sha = run_git_text(repo, ["commit-tree", tree, "-m", args.message]).strip()

    # 3. Actualizar rama objetivo y HEAD
    run_git(repo, ["update-ref", f"refs/heads/{target_branch}", new_sha])
    run_git(repo, ["symbolic-ref", "HEAD", f"refs/heads/{target_branch}"])
    run_git(repo, ["reset", "--hard", new_sha])

    # 4. Borrar otras ramas, tags, notes, original
    if not args.keep_branches:
        for b in other_branches:
            run_git(repo, ["update-ref", "-d", f"refs/heads/{b}"], check=False)
    if not args.keep_tags:
        for t in tags:
            run_git(repo, ["update-ref", "-d", t], check=False)

    dc = deep_clean(repo, clear_stash=True, drop_notes=True)
    print(f"[DEEP-CLEAN] Refs eliminadas: {len(dc['removed_refs'])}, archivos residuales: {len(dc['removed_files'])}")

    ok = verify_clean(
        repo,
        expect_single_commit=(args.keep_branches and not other_branches) or not args.keep_branches,
        expected_head=new_sha,
    )
    if not ok:
        print("[ERROR] La verificación forense detectó restos. Se bloquea el force-push automático.")
        return 1

    if args.push_force:
        push_cleaned_repo(
            repo,
            remote=args.remote,
            branch=target_branch,
            push_all=False,
            prune_remote=args.prune_remote,
        )
    return 0


def cmd_rewrite_authors(args: argparse.Namespace) -> int:
    repo = ensure_git_repo(Path(args.repo))
    if not args.anonymize_all and not args.old_email and not args.old_name:
        raise CleanerError(
            "Debes especificar --old-email, --old-name o --anonymize-all."
        )
    if not args.dry_run and is_working_tree_dirty(repo):
        raise CleanerError(
            "El árbol de trabajo tiene cambios sin commitear. "
            "Haz commit/stash o límpialo antes de reescribir autores."
        )

    rev_range, rewrite_tags = resolve_rev_range(
        repo,
        all_refs=args.all,
        depth=args.depth,
        since_commit=args.since_commit,
        branch=args.branch,
    )
    scope_all = rev_range == ["--all"]

    summary = [
        f"Operación: REWRITE-AUTHORS ({'todo el historial' if scope_all else ' '.join(rev_range)})",
        f"Repositorio: {repo}",
        f"Filtro: {'TODOS los autores' if args.anonymize_all else f'email={args.old_email!r}, name={args.old_name!r}'}",
        f"Nueva identidad: {args.new_name} <{args.new_email}>",
    ]

    if not confirm_destructive_action(
        summary, auto_yes=args.yes, dry_run=args.dry_run, push_force=args.push_force
    ):
        return 1

    if args.dry_run:
        return 0

    if args.backup_bundle:
        create_backup_bundle(repo, Path(args.backup_bundle))

    env_cmd = f'eval "$({build_internal_filter_cmd("rewrite-env")})"'
    run_with_filter_config(
        repo,
        {
            "old_email": args.old_email,
            "old_name": args.old_name,
            "anonymize_all": bool(args.anonymize_all),
            "new_name": args.new_name,
            "new_email": args.new_email,
        },
        ["--env-filter", env_cmd],
        rev_range,
        rewrite_tags=rewrite_tags,
    )

    dc = deep_clean(repo, clear_stash=not args.keep_stash)
    print(f"[DEEP-CLEAN] Refs eliminadas: {len(dc['removed_refs'])}, archivos residuales: {len(dc['removed_files'])}")

    ok = verify_clean(
        repo,
        old_email=args.old_email if not args.anonymize_all else None,
        old_name=args.old_name if not args.anonymize_all else None,
        rev_args_for_author_check=rev_range,
    )
    if not ok:
        print("[ERROR] La verificación forense detectó restos. Se bloquea el force-push automático.")
        return 1

    if args.push_force:
        push_cleaned_repo(
            repo,
            remote=args.remote,
            branch=args.branch,
            push_all=scope_all,
        )
    return 0


def cmd_deep_clean(args: argparse.Namespace) -> int:
    repo = ensure_git_repo(Path(args.repo))
    summary = [
        "Operación: DEEP-CLEAN (limpieza forense de residuos internos Git)",
        f"Repositorio: {repo}",
        f"Limpiar stashes: {'NO' if args.keep_stash else 'SÍ'}",
        f"Eliminar refs/notes/*: {'SÍ' if args.drop_notes else 'NO'}",
        "Ejecutará: reflog expire --expire=now --all, repack -Ad, prune --expire=now, gc --prune=now --aggressive",
    ]
    if not confirm_destructive_action(
        summary, auto_yes=args.yes, dry_run=args.dry_run, push_force=False
    ):
        return 1
    if args.dry_run:
        return 0

    dc = deep_clean(repo, clear_stash=not args.keep_stash, drop_notes=args.drop_notes)
    print(f"[DEEP-CLEAN] Refs eliminadas: {dc['removed_refs']}")
    print(f"[DEEP-CLEAN] Archivos residuales eliminados: {dc['removed_files']}")

    ok = verify_clean(repo)
    return 0 if ok else 1


# ---------------------------------------------------------------------------
# Asistente interactivo
# ---------------------------------------------------------------------------


def _prompt_choice(label: str, options: list[tuple[str, str]]) -> str:
    print(f"\n{label}")
    for key, desc in options:
        print(f"  [{key}] {desc}")
    valid = {k for k, _ in options}
    while True:
        ans = input("Elige una opción: ").strip()
        if ans in valid:
            return ans
        print(f"Opción inválida. Válidas: {', '.join(sorted(valid))}")


def _prompt_scope() -> dict[str, Any]:
    c = _prompt_choice(
        "¿Hasta qué nivel de commits quieres limpiar?",
        [
            ("1", "TODO el historial (--all)"),
            ("2", "Solo los últimos N commits (--depth N)"),
            ("3", "Desde un commit concreto en adelante (--since-commit SHA)"),
        ],
    )
    if c == "1":
        return {"all": True, "depth": None, "since_commit": None}
    if c == "2":
        n = int(input("¿Cuántos últimos commits (N)? ").strip())
        return {"all": False, "depth": n, "since_commit": None}
    sha = input("SHA o referencia del commit base: ").strip()
    return {"all": False, "depth": None, "since_commit": sha}


def cmd_interactive(args: argparse.Namespace) -> int:
    print_banner(
        "COMMIT CLEANER TOOL — MODO INTERACTIVO",
        [
            "¿Otro becario subió la API key de producción en el commit 'fix final ahora si'?",
            "Respira hondo. Vamos a borrar el desastre con precisión quirúrgica.",
        ],
    )
    repo_raw = input(f"Ruta del repositorio Git [{args.repo}]: ").strip() or args.repo
    repo = ensure_git_repo(Path(repo_raw))

    action = _prompt_choice(
        "¿Qué operación quieres ejecutar?",
        [
            ("1", "Escanear fugas (scan — solo lectura)"),
            ("2", "Purgar archivos del historial (purge-files)"),
            ("3", "Redactar secretos/cadenas/regex (redact)"),
            ("4", "Truncar o aplastar historial hasta un nivel (truncate)"),
            ("5", "Opción NUCLEAR: borrar TODO y dejar 1 commit limpio (nuke)"),
            ("6", "Reescribir autores/correos (rewrite-authors)"),
            ("7", "Limpieza forense profunda (deep-clean)"),
        ],
    )

    if action == "1":
        ns = argparse.Namespace(
            repo=str(repo),
            path=[],
            string=[],
            pattern=[],
            no_auto_secrets=False,
            no_working_tree=False,
            include_unreachable=input("¿Incluir objetos inalcanzables? (s/N): ").strip().lower() == "s",
            show_secrets=False,
            json=False,
        )
        return cmd_scan(ns)

    dry_run = input("¿Ejecutar primero en modo simulación --dry-run? (S/n): ").strip().lower() != "n"
    backup = ""
    push_force = False
    if not dry_run:
        backup = input("Ruta para backup bundle EXTERNO (vacío para omitir): ").strip()
        if action in ("2", "3", "4", "5", "6"):
            push_force = input("¿Ejecutar 'git push --force' al terminar? (s/N): ").strip().lower() == "s"

    common = {
        "repo": str(repo),
        "dry_run": dry_run,
        "backup_bundle": backup or None,
        "yes": False,
        "push_force": push_force,
        "remote": "origin",
        "keep_stash": False,
        "branch": None,
    }

    if action == "2":
        raw_paths = input("Rutas/globs separados por coma (ej: .env,*.pem,secrets/): ").strip()
        paths = [p.strip() for p in raw_paths.split(",") if p.strip()]
        sens = input("¿Añadir también patrones sensibles por defecto? (s/N): ").strip().lower() == "s"
        scope = _prompt_scope()
        ns = argparse.Namespace(
            **common,
            **scope,
            path=paths,
            sensitive_defaults=sens,
            keep_empty=False,
            add_gitignore=input("¿Añadir patrones a .gitignore? (s/N): ").strip().lower() == "s",
        )
        return cmd_purge_files(ns)

    if action == "3":
        raw_strs = input("Cadenas literales separadas por coma (vacío si no): ").strip()
        strings = [s.strip() for s in raw_strs.split(",") if s.strip()]
        auto = input("¿Activar detección automática --auto-secrets? (s/N): ").strip().lower() == "s"
        repl = input(f"Texto de reemplazo [{DEFAULT_REPLACEMENT}]: ").strip() or DEFAULT_REPLACEMENT
        scope = _prompt_scope()
        ns = argparse.Namespace(
            **common,
            **scope,
            string=strings,
            secrets_file=None,
            pattern=[],
            auto_secrets=auto,
            replacement=repl,
            no_clean_messages=False,
            include_binary=False,
        )
        return cmd_redact(ns)

    if action == "4":
        sub = _prompt_choice(
            "¿Cómo quieres truncar el historial?",
            [
                ("1", "Conservar los últimos N commits (--keep-last)"),
                ("2", "Descartar los últimos N commits (--drop-last)"),
                ("3", "Aplastar los últimos N commits en 1 (--squash-last)"),
                ("4", "Borrar todo lo anterior a un SHA (--truncate-before)"),
                ("5", "Borrar todo lo posterior a un SHA (--drop-after)"),
            ],
        )
        prune = input("¿Eliminar otras ramas/tags que retengan commits borrados? (s/N): ").strip().lower() == "s"
        kw: dict[str, Any] = {
            "keep_last": None,
            "drop_last": None,
            "squash_last": None,
            "truncate_before": None,
            "drop_after": None,
            "message": None,
            "prune_other_refs": prune,
        }
        if sub == "1":
            kw["keep_last"] = int(input("N commits a conservar: ").strip())
        elif sub == "2":
            kw["drop_last"] = int(input("N commits a descartar: ").strip())
        elif sub == "3":
            kw["squash_last"] = int(input("N commits a aplastar: ").strip())
            kw["message"] = input("Mensaje del commit aplastado [Squashed clean commit]: ").strip() or "Squashed clean commit"
        elif sub == "4":
            kw["truncate_before"] = input("SHA que será la nueva raíz: ").strip()
        elif sub == "5":
            kw["drop_after"] = input("SHA destino al que retroceder: ").strip()
        return cmd_truncate(argparse.Namespace(**common, **kw))

    if action == "5":
        msg = input("Mensaje para el único commit limpio [Initial commit]: ").strip() or "Initial commit"
        rem_raw = input("Rutas a borrar del working tree (coma, vacío si no): ").strip()
        rem_paths = [p.strip() for p in rem_raw.split(",") if p.strip()]
        ns = argparse.Namespace(
            **common,
            message=msg,
            remove_path=rem_paths,
            keep_tags=False,
            keep_branches=False,
            allow_secrets_in_tree=False,
            prune_remote=False,
        )
        return cmd_nuke(ns)

    if action == "6":
        old_email = input("Email antiguo (vacío para todos): ").strip() or None
        new_name = input("Nuevo nombre: ").strip()
        new_email = input("Nuevo email: ").strip()
        scope = _prompt_scope()
        ns = argparse.Namespace(
            **common,
            **scope,
            old_email=old_email,
            old_name=None,
            anonymize_all=(old_email is None),
            new_name=new_name,
            new_email=new_email,
        )
        return cmd_rewrite_authors(ns)

    ns = argparse.Namespace(
        repo=str(repo),
        dry_run=dry_run,
        yes=False,
        keep_stash=False,
        drop_notes=True,
    )
    return cmd_deep_clean(ns)


# ---------------------------------------------------------------------------
# Parser CLI
# ---------------------------------------------------------------------------


def _add_common_mutation_flags(p: argparse.ArgumentParser, *, include_remote: bool = True) -> None:
    p.add_argument("--repo", default=".", help="Ruta del repositorio Git (por defecto: '.')")
    p.add_argument("--dry-run", action="store_true", help="Simula la operación sin modificar nada.")
    p.add_argument("--backup-bundle", help="Crea un git bundle de respaldo FUERA del repositorio.")
    p.add_argument("--yes", action="store_true", help="Omite la confirmación interactiva ('BORRAR').")
    p.add_argument("--keep-stash", action="store_true", help="No limpia los stashes en el deep-clean.")
    if include_remote:
        p.add_argument("--push-force", action="store_true", help="Ejecuta git push --force si la verificación pasa.")
        p.add_argument("--remote", default="origin", help="Nombre del remoto (por defecto: 'origin').")


def _add_scope_flags(p: argparse.ArgumentParser) -> None:
    g = p.add_mutually_exclusive_group()
    g.add_argument("--all", action="store_true", help="Aplicar a todo el historial y todas las ramas/tags.")
    g.add_argument("--depth", type=int, help="Aplicar únicamente a los últimos N commits de la rama.")
    g.add_argument("--since-commit", help="Aplicar únicamente a commits posteriores al SHA indicado.")
    p.add_argument("--branch", help="Rama objetivo (por defecto: rama actual).")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="commit_cleaner.py",
        description=(
            "Limpiador quirúrgico y nuclear de commits, archivos sensibles y fugas de datos en Git/GitHub. "
            "Cero dependencias externas."
        ),
    )
    parser.add_argument("--_internal-filter", dest="internal_filter", help=argparse.SUPPRESS)

    sub = parser.add_subparsers(dest="command")

    # scan
    p_scan = sub.add_parser("scan", help="Escanea fugas de secretos y archivos sensibles (solo lectura).")
    p_scan.add_argument("--repo", default=".", help="Ruta del repositorio Git.")
    p_scan.add_argument("--path", action="append", help="Patrón adicional de archivo sensible (repetible).")
    p_scan.add_argument("--string", action="append", help="Cadena literal exacta a buscar (repetible).")
    p_scan.add_argument("--pattern", action="append", help="Expresión regular adicional a buscar (repetible).")
    p_scan.add_argument("--no-auto-secrets", action="store_true", help="Desactiva los patrones de secretos integrados.")
    p_scan.add_argument("--no-working-tree", action="store_true", help="No escanea el árbol de trabajo actual.")
    p_scan.add_argument("--include-unreachable", action="store_true", help="Escanea también blobs inalcanzables/dangling.")
    p_scan.add_argument("--show-secrets", action="store_true", help="Muestra los valores completos (¡cuidado!).")
    p_scan.add_argument("--json", action="store_true", help="Salida estructurada en JSON.")
    p_scan.set_defaults(func=cmd_scan)

    # purge-files
    p_purge = sub.add_parser("purge-files", help="Elimina archivos/carpetas sensibles del historial Git.")
    _add_common_mutation_flags(p_purge)
    _add_scope_flags(p_purge)
    p_purge.add_argument("--path", action="append", help="Archivo, carpeta o glob a purgar (repetible).")
    p_purge.add_argument("--sensitive-defaults", action="store_true", help="Incluye la lista integrada (.env, *.pem, etc.).")
    p_purge.add_argument("--keep-empty", action="store_true", help="Conserva commits que queden vacíos.")
    p_purge.add_argument("--add-gitignore", action="store_true", help="Añade los patrones purgados a .gitignore.")
    p_purge.set_defaults(func=cmd_purge_files)

    # redact
    p_redact = sub.add_parser("redact", help="Reemplaza API keys, contraseñas o regex en código y mensajes.")
    _add_common_mutation_flags(p_redact)
    _add_scope_flags(p_redact)
    p_redact.add_argument("--string", action="append", help="Cadena literal a redactar (repetible).")
    p_redact.add_argument("--secrets-file", help="Archivo con secretos (1 por línea o secreto==>REEMPLAZO).")
    p_redact.add_argument("--pattern", action="append", help="Regex adicional a redactar (repetible).")
    p_redact.add_argument("--auto-secrets", action="store_true", help="Redacta automáticamente patrones conocidos (AWS, GH, PEM...).")
    p_redact.add_argument("--replacement", default=DEFAULT_REPLACEMENT, help=f"Texto de reemplazo (por defecto: '{DEFAULT_REPLACEMENT}').")
    p_redact.add_argument("--no-clean-messages", action="store_true", help="No reescribe mensajes de commit.")
    p_redact.add_argument("--include-binary", action="store_true", help="Intenta redactar también archivos con bytes NUL.")
    p_redact.set_defaults(func=cmd_redact)

    # truncate
    p_trunc = sub.add_parser("truncate", help="Borra commits hasta un nivel o aplasta los últimos N commits.")
    _add_common_mutation_flags(p_trunc)
    p_trunc.add_argument("--branch", help="Rama objetivo (por defecto: rama actual).")
    g_mode = p_trunc.add_mutually_exclusive_group(required=True)
    g_mode.add_argument("--keep-last", type=int, help="Conserva los últimos N commits y corta todo lo anterior.")
    g_mode.add_argument("--truncate-before", help="Elimina todo lo anterior al SHA dado (nueva raíz).")
    g_mode.add_argument("--drop-last", type=int, help="Descarta los últimos N commits.")
    g_mode.add_argument("--drop-after", help="Retrocede la rama al SHA dado y borra lo posterior.")
    g_mode.add_argument("--squash-last", type=int, help="Aplasta los últimos N commits en un único commit limpio.")
    p_trunc.add_argument("--message", help="Mensaje del nuevo commit al usar --squash-last.")
    p_trunc.add_argument("--prune-other-refs", action="store_true", help="Borra otras ramas/tags que retengan commits descartados.")
    p_trunc.set_defaults(func=cmd_truncate)

    # nuke
    p_nuke = sub.add_parser("nuke", help="Opción NUCLEAR: borra TODO el historial y deja 1 commit limpio.")
    _add_common_mutation_flags(p_nuke)
    p_nuke.add_argument("--branch", help="Rama única resultante (por defecto: rama actual).")
    p_nuke.add_argument("--message", default="Initial commit", help="Mensaje del único commit nuevo.")
    p_nuke.add_argument("--remove-path", action="append", help="Ruta/glob a borrar del working tree antes de commitear.")
    p_nuke.add_argument("--keep-tags", action="store_true", help="Conserva los tags existentes (¡pueden retener historial viejo!).")
    p_nuke.add_argument("--keep-branches", action="store_true", help="Conserva otras ramas (¡pueden retener historial viejo!).")
    p_nuke.add_argument("--allow-secrets-in-tree", action="store_true", help="Permite continuar aunque queden secretos en el árbol.")
    p_nuke.add_argument("--prune-remote", action="store_true", help="Con --push-force, borra también ramas/tags remotos sobrantes.")
    p_nuke.set_defaults(func=cmd_nuke)

    # rewrite-authors
    p_auth = sub.add_parser("rewrite-authors", help="Reescribe el nombre/email de autor y committer.")
    _add_common_mutation_flags(p_auth)
    _add_scope_flags(p_auth)
    p_auth.add_argument("--old-email", help="Email antiguo a reemplazar.")
    p_auth.add_argument("--old-name", help="Nombre antiguo a reemplazar.")
    p_auth.add_argument("--anonymize-all", action="store_true", help="Reemplaza TODOS los autores/committers.")
    p_auth.add_argument("--new-name", required=True, help="Nuevo nombre.")
    p_auth.add_argument("--new-email", required=True, help="Nuevo email.")
    p_auth.set_defaults(func=cmd_rewrite_authors)

    # deep-clean
    p_dc = sub.add_parser("deep-clean", help="Limpieza forense de reflogs, stashes, refs/original y gc agresivo.")
    _add_common_mutation_flags(p_dc, include_remote=False)
    p_dc.add_argument("--drop-notes", action="store_true", help="Elimina también refs/notes/*.")
    p_dc.set_defaults(func=cmd_deep_clean)

    # interactive
    p_int = sub.add_parser("interactive", help="Asistente interactivo en español.")
    p_int.add_argument("--repo", default=".", help="Ruta por defecto del repositorio Git.")
    p_int.set_defaults(func=cmd_interactive)

    return parser


def main(argv: list[str] | None = None) -> int:
    # Fast-path para callbacks internos de git filter-branch
    raw_argv = sys.argv[1:] if argv is None else argv
    if len(raw_argv) >= 2 and raw_argv[0] == "--_internal-filter":
        return dispatch_internal_filter(raw_argv[1])

    parser = build_parser()
    args = parser.parse_args(raw_argv)
    if not getattr(args, "command", None):
        ns = argparse.Namespace(repo=".")
        try:
            return cmd_interactive(ns)
        except CleanerError as exc:
            print(f"[ERROR] {exc}", file=sys.stderr)
            return 1

    try:
        return int(args.func(args))
    except CleanerError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nInterrumpido por el usuario.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
