"""drain-scan core.project - compile-path handling for a project root (remappings / include paths).

Opt-in (scan --root DIR). It only decides HOW solc finds imported files; detectors, rules and
verdicts are untouched. Without --root, core.compile behaves exactly as before.

Sources of remappings, in order (later entries for the same context:prefix win, as in solc):
  1. <root>/foundry.toml  [profile.default] remappings   (parsed with stdlib tomllib)
  2. <root>/remappings.txt
  3. an explicit --remappings FILE

Path safety (the scanned repository is untrusted): every remapping target, include path and
scanned file must resolve - after following symlinks - inside the project root. Absolute targets,
`..` escapes and symlinks that leave the root are rejected with ProjectError. solc gets
--base-path <root>, --allow-paths <root>, and --include-path for <root>/node_modules and
<root>/lib when they exist.
"""
import os

try:
    import tomllib  # Python 3.11+
except ImportError:  # pragma: no cover - older interpreters: foundry.toml is skipped
    tomllib = None


class ProjectError(Exception):
    """The project's compile-path configuration is invalid or points outside the root."""


def _inside(root, path):
    real = os.path.realpath(path)
    return real == root or real.startswith(root + os.sep)


def _parse_remapping(line, origin):
    """'[context:]prefix=target' -> (context, prefix, target)."""
    if "=" not in line:
        raise ProjectError(f"{origin}: not a remapping (expected prefix=target): {line!r}")
    left, target = line.split("=", 1)
    context, prefix = ("", left)
    if ":" in left:
        context, prefix = left.split(":", 1)
    if not prefix or not target:
        raise ProjectError(f"{origin}: empty prefix or target: {line!r}")
    return context.strip(), prefix.strip(), target.strip()


def _read_lines(path):
    out = []
    with open(path, encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            line = raw.split("#", 1)[0].strip()
            if line:
                out.append(line)
    return out


def _foundry_remappings(root):
    path = os.path.join(root, "foundry.toml")
    if not os.path.isfile(path) or tomllib is None:
        return []
    try:
        with open(path, "rb") as fh:
            data = tomllib.load(fh)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise ProjectError(f"foundry.toml: cannot parse ({exc})")
    rem = (((data.get("profile") or {}).get("default") or {}).get("remappings")) or []
    if not isinstance(rem, list) or not all(isinstance(x, str) for x in rem):
        raise ProjectError("foundry.toml: [profile.default] remappings must be a list of strings")
    return [("foundry.toml", r) for r in rem]


class Project:
    def __init__(self, root, remappings, include_paths):
        self.root = root                    # realpath of the project root
        self.remappings = remappings        # list of "context:prefix=target" for solc
        self.include_paths = include_paths  # absolute paths inside root

    def check_target(self, path):
        if not _inside(self.root, path):
            raise ProjectError(f"scan target is outside the project root: {path}")


def load_project(root, remappings_file=None):
    if not os.path.isdir(root):
        raise ProjectError(f"project root is not a directory: {root}")
    root = os.path.realpath(root)

    entries = list(_foundry_remappings(root))
    rtxt = os.path.join(root, "remappings.txt")
    if os.path.isfile(rtxt):
        entries += [("remappings.txt", r) for r in _read_lines(rtxt)]
    if remappings_file:
        if not os.path.isfile(remappings_file):
            raise ProjectError(f"remappings file not found: {remappings_file}")
        entries += [(os.path.basename(remappings_file), r) for r in _read_lines(remappings_file)]

    merged = {}
    for origin, line in entries:
        context, prefix, target = _parse_remapping(line, origin)
        if os.path.isabs(target):
            raise ProjectError(f"{origin}: absolute remapping target is not allowed: {line!r}")
        if ".." in os.path.normpath(target).split(os.sep):
            raise ProjectError(f"{origin}: remapping target leaves the project root: {line!r}")
        resolved = os.path.join(root, target)
        if not _inside(root, resolved):
            raise ProjectError(f"{origin}: remapping target resolves outside the project root "
                               f"(symlink?): {line!r}")
        merged[(context, prefix)] = f"{context + ':' if context else ''}{prefix}={target}"

    include = []
    for d in ("node_modules", "lib"):
        p = os.path.join(root, d)
        if os.path.isdir(p):
            if not _inside(root, p):
                raise ProjectError(f"{d}/ resolves outside the project root (symlink?)")
            include.append(os.path.realpath(p))
    return Project(root, list(merged.values()), include)
