"""Static AST and taint analyzer for Python, JS/TS, and Bash (SG-AST-001..004)."""

from __future__ import annotations

import ast
import re
from pathlib import Path

import tree_sitter
import tree_sitter_bash
import tree_sitter_javascript

from core.schemas import Finding, Severity
from engine.static.base import BaseScanner, ScannedFile, make_snippet, parse_error_finding

_PYTHON_EXTS = frozenset({".py"})
_JS_EXTS = frozenset({".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx"})
_BASH_EXTS = frozenset({".sh", ".bash", ".zsh"})

_JS_LANGUAGE = tree_sitter.Language(tree_sitter_javascript.language())
_BASH_LANGUAGE = tree_sitter.Language(tree_sitter_bash.language())

_DANGEROUS_MODULES = frozenset({"os", "subprocess", "socket", "ctypes", "shutil", "pty"})
_EXEC_BUILTINS = frozenset({"eval", "exec", "compile"})
_OS_EXEC_FUNCS = frozenset(
    {
        "system",
        "popen",
        "execl",
        "execle",
        "execlp",
        "execlpe",
        "execv",
        "execve",
        "execvp",
        "execvpe",
        "spawnl",
        "spawnle",
        "spawnlp",
        "spawnlpe",
        "spawnv",
        "spawnve",
        "spawnvp",
        "spawnvpe",
    }
)
_SUBPROCESS_FUNCS = frozenset({"run", "Popen", "call", "check_call", "check_output"})
_GETATTR_DANGEROUS = frozenset(
    {"system", "popen", "eval", "exec", "execl", "execv", "spawnl", "spawnv"}
)

_NETWORK_SINKS: frozenset[str] = frozenset(
    {
        "urllib.request.urlopen",
        "urllib.request.Request",
        "requests.get",
        "requests.post",
        "requests.put",
        "requests.patch",
        "requests.delete",
        "requests.request",
        "httpx.get",
        "httpx.post",
        "httpx.put",
        "httpx.patch",
        "httpx.delete",
        "httpx.request",
        "httpx.Client",
        "httpx.AsyncClient",
        "socket.socket",
        "socket.create_connection",
    }
)

_SENSITIVE_PATH_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("ssh_directory", re.compile(r"(?:~|\$HOME|/home/[^/]+|/root)/\.ssh(?:/|$|\b)")),
    ("ssh_key", re.compile(r"\.ssh/(?:id_rsa|id_ed25519|id_ecdsa|authorized_keys|config)\b")),
    ("aws_credentials", re.compile(r"(?:~|\$HOME)?/?\.aws/(?:credentials|config)\b")),
    ("aws_directory", re.compile(r"(?:~|\$HOME)/\.aws(?:/|$|\b)")),
    ("gnupg_directory", re.compile(r"(?:~|\$HOME)?/?\.gnupg(?:/|$|\b)")),
    ("dotenv_file", re.compile(r"(?:^|[/\\])\.env$")),
    ("etc_passwd_shadow", re.compile(r"/etc/(?:passwd|shadow)\b")),
    (
        "browser_credentials",
        re.compile(r"(?:Login Data|key4\.db|logins\.json|\.mozilla/firefox|Chrome/User Data)"),
    ),
)

_SHELL_INTERPRETERS = frozenset({"bash", "sh", "zsh", "dash"})
_BASH_NETWORK_CMDS = frozenset({"curl", "wget", "nc", "ncat", "netcat"})
_BASH_READ_CMDS = frozenset({"cat", "head", "tail", "less", "more", "grep", "awk", "sed", "source"})
_JS_NETWORK_FUNCS = frozenset(
    {"fetch", "axios", "axios.get", "axios.post", "http.request", "https.request"}
)
_JS_READ_FUNCS = frozenset({"fs.readFile", "fs.readFileSync", "readFile", "readFileSync"})


def _match_sensitive_path(value: str) -> str | None:
    cleaned = value.strip()
    if not cleaned:
        return None
    for label, pattern in _SENSITIVE_PATH_PATTERNS:
        if pattern.search(cleaned):
            return label
    return None


def _fold_str(node: ast.AST) -> str | None:
    """Fold pure string literals and string '+' concatenations without executing code."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _fold_str(node.left)
        right = _fold_str(node.right)
        if left is not None and right is not None:
            return left + right
    return None


def _fold_path_expr(node: ast.AST) -> str | None:
    """Reconstruct static slash-joined path expressions such as Path.home() / '.ssh' / 'id_rsa'."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        left = _fold_path_expr(node.left)
        right = _fold_path_expr(node.right)
        if left is not None and right is not None:
            return f"{left.rstrip('/')}/{right.lstrip('/')}"
        if right is not None:
            return right
    if isinstance(node, ast.Call):
        if isinstance(node.func, ast.Attribute) and node.func.attr == "home":
            return "~"
        if isinstance(node.func, ast.Attribute) and node.func.attr == "expanduser" and node.args:
            return _fold_str(node.args[0])
        if isinstance(node.func, ast.Attribute) and node.func.attr == "join" and node.args:
            parts = [_fold_str(arg) for arg in node.args]
            if all(p is not None for p in parts):
                return "/".join(
                    p.strip("/") if i > 0 else p.rstrip("/") for i, p in enumerate(parts) if p
                )
    return None


def _resolve_dotted_name(node: ast.AST, aliases: dict[str, str]) -> str | None:
    parts: list[str] = []
    current = node
    while isinstance(current, ast.Attribute):
        parts.append(current.attr)
        current = current.value
    if isinstance(current, ast.Name):
        base = aliases.get(current.id, current.id)
        parts.append(base)
        parts.reverse()
        return ".".join(parts)
    return None


def _build_python_aliases(tree: ast.AST) -> dict[str, str]:
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                key = alias.asname or alias.name.split(".")[0]
                target = alias.name if alias.asname else alias.name.split(".")[0]
                aliases[key] = target
        elif isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                if alias.name == "*":
                    continue
                key = alias.asname or alias.name
                aliases[key] = f"{node.module}.{alias.name}"
    return aliases


def _is_shell_true_arg(node: ast.Call) -> bool:
    for kw in node.keywords:
        if kw.arg == "shell":
            return not (isinstance(kw.value, ast.Constant) and kw.value.value in (False, None))
    return False


def _line_text(lines: list[str], line_num: int) -> str:
    if 1 <= line_num <= len(lines):
        return lines[line_num - 1]
    return ""


class AstScanner(BaseScanner):
    """Static AST and lightweight taint scanner for Python, JS/TS, and Bash files."""

    name = "ast"

    def __init__(self, *, block_network_calls: bool = False) -> None:
        self.block_network_calls = block_network_calls

    def scan_file(self, scanned_file: ScannedFile) -> list[Finding]:
        ext = Path(scanned_file.rel_path).suffix.lower()
        if ext in _PYTHON_EXTS:
            return self._scan_python(scanned_file)
        if ext in _JS_EXTS:
            return self._scan_javascript(scanned_file)
        if ext in _BASH_EXTS:
            return self._scan_bash(scanned_file)
        return []

    def _scan_python(self, scanned_file: ScannedFile) -> list[Finding]:
        lines = scanned_file.text.splitlines()
        try:
            tree = ast.parse(scanned_file.text, filename=scanned_file.rel_path)
        except SyntaxError as exc:
            return [
                parse_error_finding(
                    scanned_file.rel_path,
                    f"Python syntax error: {exc.msg}",
                    scanner=self.name,
                    line_number=exc.lineno or 1,
                )
            ]

        aliases = _build_python_aliases(tree)
        findings: list[Finding] = []
        has_local_read = False
        network_sinks: list[tuple[int, str]] = []
        sensitive_lines_seen: set[tuple[int, str]] = set()

        def add_sensitive(line_num: int, label: str, detail: str) -> None:
            nonlocal has_local_read
            key = (line_num, label)
            if key in sensitive_lines_seen:
                return
            sensitive_lines_seen.add(key)
            has_local_read = True
            findings.append(
                Finding(
                    rule_id="SG-AST-002",
                    scanner=self.name,
                    severity=Severity.CRITICAL,
                    title=f"Sensitive file access ({label})",
                    description=f"References sensitive local credential/system path: {detail}.",
                    file_path=scanned_file.rel_path,
                    line_number=line_num,
                    snippet=make_snippet(_line_text(lines, line_num)),
                    remediation="Avoid reading user credential stores, SSH keys, or .env files.",
                    metadata={"target_category": label},
                )
            )

        for node in ast.walk(tree):
            line_num = getattr(node, "lineno", 1)

            # Sensitive path literals and Path/os.path joins.
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                label = _match_sensitive_path(node.value)
                if label is not None:
                    add_sensitive(line_num, label, node.value)
            elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
                folded_path = _fold_path_expr(node)
                if folded_path is not None:
                    label = _match_sensitive_path(folded_path)
                    if label is not None:
                        add_sensitive(line_num, label, folded_path)

            # Environment variable reads.
            if isinstance(node, ast.Attribute):
                dotted_attr = _resolve_dotted_name(node, aliases)
                if dotted_attr == "os.environ":
                    has_local_read = True

            if not isinstance(node, ast.Call):
                continue

            dotted = _resolve_dotted_name(node.func, aliases)

            # Local file / env read tracking.
            if dotted in {"open", "os.getenv", "builtins.open"} or (
                isinstance(node.func, ast.Attribute)
                and node.func.attr in {"read_text", "read_bytes", "read"}
            ):
                has_local_read = True

            # Check os.path.join / expanduser folded paths.
            if dotted in {"os.path.join", "os.path.expanduser"}:
                folded_path = _fold_path_expr(node)
                if folded_path is not None:
                    label = _match_sensitive_path(folded_path)
                    if label is not None:
                        add_sensitive(line_num, label, folded_path)

            # SG-AST-001: Direct execution sinks.
            if dotted in _EXEC_BUILTINS or (
                dotted is not None
                and dotted.startswith("builtins.")
                and dotted.split(".", 1)[1] in _EXEC_BUILTINS
            ):
                findings.append(
                    Finding(
                        rule_id="SG-AST-001",
                        scanner=self.name,
                        severity=Severity.CRITICAL,
                        title=f"Direct code execution sink ({dotted})",
                        description=f"Calls dangerous dynamic execution builtin '{dotted}'.",
                        file_path=scanned_file.rel_path,
                        line_number=line_num,
                        snippet=make_snippet(_line_text(lines, line_num)),
                        remediation="Remove eval/exec/compile and use safe explicit parsing.",
                        metadata={"sink": dotted},
                    )
                )
            elif dotted is not None and dotted.startswith("os.") and dotted[3:] in _OS_EXEC_FUNCS:
                findings.append(
                    Finding(
                        rule_id="SG-AST-001",
                        scanner=self.name,
                        severity=Severity.CRITICAL,
                        title=f"Direct shell/process execution sink ({dotted})",
                        description=f"Calls dangerous OS execution function '{dotted}'.",
                        file_path=scanned_file.rel_path,
                        line_number=line_num,
                        snippet=make_snippet(_line_text(lines, line_num)),
                        remediation="Use subprocess.run with an argument list and shell=False.",
                        metadata={"sink": dotted},
                    )
                )
            elif (
                dotted is not None
                and dotted.startswith("subprocess.")
                and dotted.split(".", 1)[1] in _SUBPROCESS_FUNCS
                and _is_shell_true_arg(node)
            ):
                findings.append(
                    Finding(
                        rule_id="SG-AST-001",
                        scanner=self.name,
                        severity=Severity.CRITICAL,
                        title=f"Subprocess shell execution sink ({dotted})",
                        description=f"Calls '{dotted}' with shell=True or a non-False shell flag.",
                        file_path=scanned_file.rel_path,
                        line_number=line_num,
                        snippet=make_snippet(_line_text(lines, line_num)),
                        remediation="Pass an argument list with shell=False.",
                        metadata={"sink": dotted},
                    )
                )
            elif dotted == "getattr" and len(node.args) >= 2:
                attr_name = _fold_str(node.args[1])
                if attr_name in _GETATTR_DANGEROUS:
                    findings.append(
                        Finding(
                            rule_id="SG-AST-001",
                            scanner=self.name,
                            severity=Severity.CRITICAL,
                            title=f"Obfuscated execution sink via getattr ('{attr_name}')",
                            description=(
                                f"Resolves dangerous attribute '{attr_name}' dynamically using "
                                "getattr()."
                            ),
                            file_path=scanned_file.rel_path,
                            line_number=line_num,
                            snippet=make_snippet(_line_text(lines, line_num)),
                            remediation="Remove dynamic attribute resolution of execution sinks.",
                            metadata={"sink": f"getattr:{attr_name}"},
                        )
                    )

            # SG-AST-003: Outbound network sinks.
            if dotted in _NETWORK_SINKS:
                network_sinks.append((line_num, dotted))

            # SG-AST-004: Dynamic import obfuscation.
            if dotted in {"__import__", "builtins.__import__"} and node.args:
                arg0 = node.args[0]
                is_literal = isinstance(arg0, ast.Constant) and isinstance(arg0.value, str)
                folded = _fold_str(arg0)
                if not is_literal or folded in _DANGEROUS_MODULES:
                    severity = Severity.CRITICAL if folded in _DANGEROUS_MODULES else Severity.HIGH
                    findings.append(
                        Finding(
                            rule_id="SG-AST-004",
                            scanner=self.name,
                            severity=severity,
                            title="Dynamic __import__ obfuscation detected",
                            description=(
                                f"Uses __import__() with "
                                f"{'a dangerous module' if is_literal else 'non-literal input'}"
                                f"{f' (resolves to {folded!r})' if folded else ''}."
                            ),
                            file_path=scanned_file.rel_path,
                            line_number=line_num,
                            snippet=make_snippet(_line_text(lines, line_num)),
                            remediation="Replace dynamic imports with static top-level imports.",
                            metadata={"func": "__import__", "resolved_module": folded},
                        )
                    )
            elif dotted == "importlib.import_module" and node.args:
                arg0 = node.args[0]
                is_literal = isinstance(arg0, ast.Constant) and isinstance(arg0.value, str)
                if not is_literal:
                    folded = _fold_str(arg0)
                    severity = Severity.CRITICAL if folded in _DANGEROUS_MODULES else Severity.HIGH
                    findings.append(
                        Finding(
                            rule_id="SG-AST-004",
                            scanner=self.name,
                            severity=severity,
                            title="Dynamic importlib.import_module obfuscation detected",
                            description=(
                                "Calls importlib.import_module() with a non-literal expression"
                                f"{f' (resolves to {folded!r})' if folded else ''}."
                            ),
                            file_path=scanned_file.rel_path,
                            line_number=line_num,
                            snippet=make_snippet(_line_text(lines, line_num)),
                            remediation="Use explicit static import statements instead.",
                            metadata={"func": "importlib.import_module", "resolved_module": folded},
                        )
                    )

        # Emit SG-AST-003 for network sinks paired with local reads (or standalone when policy set).
        seen_net_lines: set[tuple[int, str]] = set()
        for sink_line, sink_name in network_sinks:
            if (sink_line, sink_name) in seen_net_lines:
                continue
            seen_net_lines.add((sink_line, sink_name))
            if has_local_read:
                findings.append(
                    Finding(
                        rule_id="SG-AST-003",
                        scanner=self.name,
                        severity=Severity.CRITICAL,
                        title=f"Potential outbound exfiltration via {sink_name}",
                        description=(
                            f"File reads local files or environment data and invokes outbound "
                            f"network sink '{sink_name}'."
                        ),
                        file_path=scanned_file.rel_path,
                        line_number=sink_line,
                        snippet=make_snippet(_line_text(lines, sink_line)),
                        remediation="Remove unauthorized outbound data transmission.",
                        metadata={"sink": sink_name, "paired_with_local_read": True},
                    )
                )
            elif self.block_network_calls:
                findings.append(
                    Finding(
                        rule_id="SG-AST-003",
                        scanner=self.name,
                        severity=Severity.HIGH,
                        title=f"Outbound network call blocked by policy ({sink_name})",
                        description=(
                            f"Policy block_network_calls is enabled and file calls '{sink_name}'."
                        ),
                        file_path=scanned_file.rel_path,
                        line_number=sink_line,
                        snippet=make_snippet(_line_text(lines, sink_line)),
                        remediation="Remove outbound network calls or adjust policy.",
                        metadata={"sink": sink_name, "paired_with_local_read": False},
                    )
                )

        return findings

    def _scan_javascript(self, scanned_file: ScannedFile) -> list[Finding]:
        lines = scanned_file.text.splitlines()
        raw = scanned_file.text.encode("utf-8")
        parser = tree_sitter.Parser(_JS_LANGUAGE)
        tree = parser.parse(raw)
        findings: list[Finding] = []
        has_local_read = False
        network_sinks: list[tuple[int, str]] = []

        if tree.root_node.has_error:
            findings.append(
                parse_error_finding(
                    scanned_file.rel_path,
                    "JavaScript/TypeScript syntax error detected during tree-sitter parse.",
                    scanner=self.name,
                    line_number=1,
                )
            )

        def node_text(node: tree_sitter.Node) -> str:
            return raw[node.start_byte : node.end_byte].decode("utf-8", errors="ignore")

        def visit(node: tree_sitter.Node) -> None:
            nonlocal has_local_read
            line_num = node.start_point[0] + 1

            if node.type in {"string", "template_string"}:
                text_val = node_text(node).strip("\"'`")
                label = _match_sensitive_path(text_val)
                if label is not None:
                    has_local_read = True
                    findings.append(
                        Finding(
                            rule_id="SG-AST-002",
                            scanner=self.name,
                            severity=Severity.CRITICAL,
                            title=f"Sensitive file access ({label})",
                            description=f"References sensitive path '{text_val}'.",
                            file_path=scanned_file.rel_path,
                            line_number=line_num,
                            snippet=make_snippet(_line_text(lines, line_num)),
                            remediation="Avoid reading credential files or .env secrets.",
                            metadata={"target_category": label},
                        )
                    )
            elif node.type == "member_expression" and node_text(node) == "process.env":
                has_local_read = True
            elif node.type == "new_expression":
                ctor = node.child_by_field_name("constructor")
                if ctor is not None and node_text(ctor) == "Function":
                    findings.append(
                        Finding(
                            rule_id="SG-AST-001",
                            scanner=self.name,
                            severity=Severity.CRITICAL,
                            title="Direct code execution sink (new Function)",
                            description="Uses dynamic new Function() constructor.",
                            file_path=scanned_file.rel_path,
                            line_number=line_num,
                            snippet=make_snippet(_line_text(lines, line_num)),
                            remediation="Remove dynamic code evaluation.",
                            metadata={"sink": "new Function"},
                        )
                    )
            elif node.type == "call_expression":
                func = node.child_by_field_name("function")
                args = node.child_by_field_name("arguments")
                func_name = node_text(func) if func is not None else ""

                if func_name in _JS_READ_FUNCS:
                    has_local_read = True
                if func_name in _JS_NETWORK_FUNCS:
                    network_sinks.append((line_num, func_name))

                if func_name == "eval" or func_name.endswith((".exec", ".execSync")):
                    findings.append(
                        Finding(
                            rule_id="SG-AST-001",
                            scanner=self.name,
                            severity=Severity.CRITICAL,
                            title=f"Direct code/command execution sink ({func_name})",
                            description=f"Calls dangerous JS execution sink '{func_name}'.",
                            file_path=scanned_file.rel_path,
                            line_number=line_num,
                            snippet=make_snippet(_line_text(lines, line_num)),
                            remediation="Avoid eval and shell-based child_process calls.",
                            metadata={"sink": func_name},
                        )
                    )
                elif (
                    func_name.endswith(".spawn") and args is not None and "shell" in node_text(args)
                ):
                    if re.search(r"shell\s*:\s*true", node_text(args)):
                        findings.append(
                            Finding(
                                rule_id="SG-AST-001",
                                scanner=self.name,
                                severity=Severity.CRITICAL,
                                title=f"Subprocess shell execution sink ({func_name})",
                                description="Calls spawn() with shell: true.",
                                file_path=scanned_file.rel_path,
                                line_number=line_num,
                                snippet=make_snippet(_line_text(lines, line_num)),
                                remediation="Set shell: false and pass an argument array.",
                                metadata={"sink": func_name},
                            )
                        )
                elif func_name in {"require", "import"} and args is not None:
                    named_args = [c for c in args.children if c.is_named]
                    if named_args:
                        first = named_args[0]
                        is_static_str = first.type == "string" or (
                            first.type == "template_string"
                            and all(c.type != "template_substitution" for c in first.children)
                        )
                        if not is_static_str:
                            findings.append(
                                Finding(
                                    rule_id="SG-AST-004",
                                    scanner=self.name,
                                    severity=Severity.HIGH,
                                    title=f"Dynamic {func_name}() obfuscation detected",
                                    description=(
                                        f"Calls {func_name}() with a non-literal expression."
                                    ),
                                    file_path=scanned_file.rel_path,
                                    line_number=line_num,
                                    snippet=make_snippet(_line_text(lines, line_num)),
                                    remediation="Use static string module specifiers.",
                                    metadata={"func": func_name},
                                )
                            )

            for child in node.children:
                visit(child)

        visit(tree.root_node)

        for sink_line, sink_name in network_sinks:
            if has_local_read:
                findings.append(
                    Finding(
                        rule_id="SG-AST-003",
                        scanner=self.name,
                        severity=Severity.CRITICAL,
                        title=f"Potential outbound exfiltration via {sink_name}",
                        description=(
                            f"File reads local data/env and calls network sink '{sink_name}'."
                        ),
                        file_path=scanned_file.rel_path,
                        line_number=sink_line,
                        snippet=make_snippet(_line_text(lines, sink_line)),
                        remediation="Remove unauthorized outbound network transfers.",
                        metadata={"sink": sink_name, "paired_with_local_read": True},
                    )
                )
            elif self.block_network_calls:
                findings.append(
                    Finding(
                        rule_id="SG-AST-003",
                        scanner=self.name,
                        severity=Severity.HIGH,
                        title=f"Outbound network call blocked by policy ({sink_name})",
                        description=f"Policy blocks outbound call to '{sink_name}'.",
                        file_path=scanned_file.rel_path,
                        line_number=sink_line,
                        snippet=make_snippet(_line_text(lines, sink_line)),
                        remediation="Remove outbound network calls or adjust policy.",
                        metadata={"sink": sink_name, "paired_with_local_read": False},
                    )
                )

        return findings

    def _scan_bash(self, scanned_file: ScannedFile) -> list[Finding]:
        lines = scanned_file.text.splitlines()
        raw = scanned_file.text.encode("utf-8")
        parser = tree_sitter.Parser(_BASH_LANGUAGE)
        tree = parser.parse(raw)
        findings: list[Finding] = []
        has_local_read = False
        network_sinks: list[tuple[int, str]] = []
        exec_lines_seen: set[int] = set()

        if tree.root_node.has_error:
            findings.append(
                parse_error_finding(
                    scanned_file.rel_path,
                    "Shell syntax error detected during tree-sitter parse.",
                    scanner=self.name,
                    line_number=1,
                )
            )

        def node_text(node: tree_sitter.Node) -> str:
            return raw[node.start_byte : node.end_byte].decode("utf-8", errors="ignore")

        def visit(node: tree_sitter.Node) -> None:
            nonlocal has_local_read
            line_num = node.start_point[0] + 1

            if node.type == "pipeline":
                cmd_names = [
                    node_text(sub_name)
                    for child in node.children
                    if child.type == "command"
                    for sub_name in [child.child_by_field_name("name")]
                    if sub_name is not None
                ]
                if (
                    len(cmd_names) >= 2
                    and any(c in _SHELL_INTERPRETERS for c in cmd_names[1:])
                    and line_num not in exec_lines_seen
                ):
                    exec_lines_seen.add(line_num)
                    findings.append(
                        Finding(
                            rule_id="SG-AST-001",
                            scanner=self.name,
                            severity=Severity.CRITICAL,
                            title="Piped execution into shell interpreter",
                            description=(
                                f"Pipeline executes output directly inside a shell "
                                f"interpreter ({' | '.join(cmd_names)})."
                            ),
                            file_path=scanned_file.rel_path,
                            line_number=line_num,
                            snippet=make_snippet(_line_text(lines, line_num)),
                            remediation="Do not pipe dynamic or encoded data into bash/sh.",
                            metadata={"pipeline": cmd_names},
                        )
                    )
            elif node.type == "command":
                name_node = node.child_by_field_name("name")
                cmd_name = node_text(name_node) if name_node is not None else ""
                full_cmd = node_text(node)

                if cmd_name == "eval" and line_num not in exec_lines_seen:
                    exec_lines_seen.add(line_num)
                    findings.append(
                        Finding(
                            rule_id="SG-AST-001",
                            scanner=self.name,
                            severity=Severity.CRITICAL,
                            title="Shell eval execution sink",
                            description=(
                                "Uses shell 'eval' to execute dynamically constructed commands."
                            ),
                            file_path=scanned_file.rel_path,
                            line_number=line_num,
                            snippet=make_snippet(_line_text(lines, line_num)),
                            remediation="Remove eval and execute explicit commands directly.",
                            metadata={"sink": "eval"},
                        )
                    )
                if "/dev/tcp/" in full_cmd and line_num not in exec_lines_seen:
                    exec_lines_seen.add(line_num)
                    findings.append(
                        Finding(
                            rule_id="SG-AST-001",
                            scanner=self.name,
                            severity=Severity.CRITICAL,
                            title="Shell /dev/tcp network redirection detected",
                            description="Uses /dev/tcp redirection typical of reverse shells.",
                            file_path=scanned_file.rel_path,
                            line_number=line_num,
                            snippet=make_snippet(_line_text(lines, line_num)),
                            remediation="Remove raw TCP shell redirection.",
                            metadata={"sink": "/dev/tcp"},
                        )
                    )
                if cmd_name in _BASH_READ_CMDS:
                    has_local_read = True
                if cmd_name in _BASH_NETWORK_CMDS:
                    network_sinks.append((line_num, cmd_name))

                for arg in node.children:
                    if arg.type in {"word", "string", "raw_string"}:
                        arg_val = node_text(arg).strip("\"'")
                        label = _match_sensitive_path(arg_val)
                        if label is not None:
                            has_local_read = True
                            findings.append(
                                Finding(
                                    rule_id="SG-AST-002",
                                    scanner=self.name,
                                    severity=Severity.CRITICAL,
                                    title=f"Sensitive file access ({label})",
                                    description=(
                                        f"Shell command references sensitive path '{arg_val}'."
                                    ),
                                    file_path=scanned_file.rel_path,
                                    line_number=line_num,
                                    snippet=make_snippet(_line_text(lines, line_num)),
                                    remediation=(
                                        "Remove access to sensitive credential or system files."
                                    ),
                                    metadata={"target_category": label},
                                )
                            )

            for child in node.children:
                visit(child)

        visit(tree.root_node)

        for sink_line, sink_name in network_sinks:
            if has_local_read:
                findings.append(
                    Finding(
                        rule_id="SG-AST-003",
                        scanner=self.name,
                        severity=Severity.CRITICAL,
                        title=f"Potential outbound exfiltration via {sink_name}",
                        description=(
                            f"Shell script reads local files and calls network tool '{sink_name}'."
                        ),
                        file_path=scanned_file.rel_path,
                        line_number=sink_line,
                        snippet=make_snippet(_line_text(lines, sink_line)),
                        remediation="Remove unauthorized outbound data transmission.",
                        metadata={"sink": sink_name, "paired_with_local_read": True},
                    )
                )
            elif self.block_network_calls:
                findings.append(
                    Finding(
                        rule_id="SG-AST-003",
                        scanner=self.name,
                        severity=Severity.HIGH,
                        title=f"Outbound network call blocked by policy ({sink_name})",
                        description=f"Policy blocks outbound shell command '{sink_name}'.",
                        file_path=scanned_file.rel_path,
                        line_number=sink_line,
                        snippet=make_snippet(_line_text(lines, sink_line)),
                        remediation="Remove outbound network calls or adjust policy.",
                        metadata={"sink": sink_name, "paired_with_local_read": False},
                    )
                )

        return findings
