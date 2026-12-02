"""Compatibility with the Artemis internals this package relies on (requirements R4.2).

cybercover_ops runs this suite against every upgrade candidate (./ops update), so a change in Artemis
that breaks the reports service is found before the upgrade is applied.

Generic part: every `from artemis... import name` and every `Config.<Section>.<SETTING>` in the package
must resolve. Imports inside `try: ... except ImportError:` are optional and skipped.
Explicit part: the stock functions the service calls, with the arguments it passes, and the
columns and report fields it reads.
"""

import ast
import importlib
import inspect
import re
from pathlib import Path
from typing import Iterator, List, Optional, Tuple

import pytest

PACKAGE = Path(__file__).resolve().parent.parent / "cybercover_reports"


def _guarded(node: ast.AST, parents: dict) -> bool:
    """In the body of a `try` whose handlers catch ImportError: an optional import. Imports in the
    handlers, `else` and `finally` (e.g. a fallback import) are required."""
    while node in parents:
        child, node = node, parents[node]
        if isinstance(node, (ast.Try, getattr(ast, "TryStar", ast.Try))) and child in node.body:
            for handler in node.handlers:
                names = [handler.type] if not isinstance(handler.type, ast.Tuple) else list(handler.type.elts)
                if any(isinstance(n, ast.Name) and n.id in ("ImportError", "ModuleNotFoundError") for n in names):
                    return True
    return False


def artemis_imports() -> Iterator[Tuple[str, str, Optional[str]]]:
    for file in sorted(PACKAGE.rglob("*.py")):
        tree = ast.parse(file.read_text(), str(file))
        parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
        for node in ast.walk(tree):
            if _guarded(node, parents):
                continue
            if isinstance(node, ast.ImportFrom) and node.module and node.module.split(".")[0] == "artemis":
                for alias in node.names:
                    yield file.name, node.module, alias.name
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.split(".")[0] == "artemis":
                        yield file.name, alias.name, None


def config_settings() -> List[str]:
    found = set()
    for file in PACKAGE.rglob("*.py"):
        found.update(re.findall(r"\bConfig((?:\.[A-Za-z_][A-Za-z0-9_]*){2,})", file.read_text()))
    return sorted(found)


IMPORTS = sorted(set(artemis_imports()), key=lambda item: (item[0], item[1], item[2] or ""))


def test_the_package_imports_something_from_artemis():
    assert len(IMPORTS) > 10, IMPORTS


@pytest.mark.parametrize("file,module,name", IMPORTS, ids=[f"{m}.{n or ''} ({f})" for f, m, n in IMPORTS])
def test_artemis_import_resolves(file, module, name):
    mod = importlib.import_module(module)
    if name is None or hasattr(mod, name):
        return
    try:
        importlib.import_module(f"{module}.{name}")  # a submodule, e.g. `from artemis import load_risk_class`
    except ImportError:
        pytest.fail(f"{file} imports {name} from {module}, which this Artemis no longer has")


@pytest.mark.parametrize("setting", config_settings())
def test_config_setting_exists(setting):
    from artemis.config import Config

    obj = Config
    for part in setting.strip(".").split("."):
        assert hasattr(obj, part), f"Config{setting}: no {part}"
        obj = getattr(obj, part)


def _bind(func, *args, **kwargs) -> None:
    """The stock function accepts the arguments our code passes (by count and keyword)."""
    inspect.signature(func).bind(*args, **kwargs)


def test_reporting_functions_we_call():
    from artemis.blocklist import blocklist_reports, load_blocklist
    from artemis.ip_utils import is_ip_address
    from artemis.reporting.base.reporters import get_all_reporters
    from artemis.reporting.export.db import _fill_missing_data
    from artemis.reporting.export.deduplication import deduplicate_reports
    from artemis.reporting.modules.nuclei.reporter import NucleiReporter
    from artemis.reporting.modules.port_scanner.reporter import PortScannerReporter
    from artemis.reporting.severity import get_severity
    from artemis.reporting.utils import get_top_level_target
    from artemis.task_utils import get_target_host

    _bind(_fill_missing_data, "existing", "new")
    _bind(deduplicate_reports, [], [])
    _bind(blocklist_reports, [], [])
    _bind(load_blocklist, "/blocklist")
    _bind(get_severity, "report")
    _bind(get_top_level_target, "task")
    _bind(is_ip_address, "1.2.3.4")
    _bind(get_target_host, "task")
    _bind(NucleiReporter.create_reports, "task_result", "language")
    _bind(PortScannerReporter.create_reports, "task_result", "language")
    reporters = get_all_reporters()
    assert reporters
    for reporter in reporters:
        for method in ("get_report_types", "get_assets", "get_alerts"):
            assert callable(getattr(reporter, method, None)), f"{reporter.__name__} has no {method}()"
        _bind(reporter.create_reports, {"task": "result"}, "language")  # reporting.py: create_reports(data, lang)
        _bind(reporter.get_assets, {"task": "result"})  # reporting.py: reporter.get_assets(data)
        _bind(reporter.get_alerts, [])  # reporting.py: reporter.get_alerts(deduplicated)


def test_enums_we_use():
    from artemis.reporting.base.asset_type import AssetType
    from artemis.reporting.base.language import Language

    assert Language.en_US and Language.pl_PL
    assert AssetType.DOMAIN


def _attributes(variable: str) -> List[str]:
    """Every `<variable>.<attribute>` the package's code reads or sets (e.g. report.severity); comments and
    strings do not count."""
    found = set()
    for file in PACKAGE.rglob("*.py"):
        for node in ast.walk(ast.parse(file.read_text(), str(file))):
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == variable:
                found.add(node.attr)
    return sorted(found)


@pytest.mark.parametrize("name", _attributes("report"))
def test_report_attribute_exists(name):
    """An attribute the package sets but Report no longer has would be created silently, and the
    deduplication and normal forms of Artemis would no longer see it."""
    from artemis.reporting.base.report import Report

    assert name in getattr(Report, "__dataclass_fields__", {}) or hasattr(Report, name), f"Report has no {name}"


@pytest.mark.parametrize("name", _attributes("asset"))
def test_asset_attribute_exists(name):
    from artemis.reporting.base.asset import Asset

    assert name in getattr(Asset, "__dataclass_fields__", {}) or hasattr(Asset, name), f"Asset has no {name}"


def test_report_fields_we_read():
    from artemis.reporting.base.report import Report

    fields = set(getattr(Report, "__dataclass_fields__", {}))
    for name in (
        "additional_data", "last_domain", "original_karton_name", "original_task_result_id",
        "original_task_result_root_uid", "original_task_target_string", "tag", "target_ip", "target_ip_checked",
    ):
        assert name in fields or hasattr(Report, name), f"Report has no {name}"
    for method in ("get_normal_form", "target_is_ip_address"):
        assert callable(getattr(Report, method, None)), f"Report has no {method}()"


def test_database_and_api():
    from artemis.api import verify_api_token
    from artemis.db import DB, Analysis, TaskResult
    from artemis.karton_utils import get_num_pending_tasks

    _bind(get_num_pending_tasks, "backend")
    assert callable(verify_api_token)
    analysis = set(Analysis.__table__.columns.keys())
    assert {"id", "target", "tag", "disabled_modules", "stopped", "created_at"} <= analysis, analysis
    task_result = set(TaskResult.__table__.columns.keys())
    used = {
        "id", "analysis_id", "created_at", "status", "status_reason", "task", "result", "target_string", "receiver", "tag"
    }
    assert used <= task_result, used - task_result
    # loader.py runs its queries on the private engine of Artemis' DB.
    assert re.search(r"self\._engine\s*=", inspect.getsource(DB.__init__)), "DB no longer sets self._engine"
