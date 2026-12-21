"""Check registry — auto-discovers check classes from the checks/ directory."""

import importlib
import inspect
import pkgutil
from pathlib import Path
from typing import ClassVar

from scanner.base_check import BaseCheck

PROVIDERS = ("aws", "azure", "gcp")


class CheckRegistry:
    """Discovers and registers all BaseCheck subclasses from checks/ packages."""

    # Modules that failed to import on the last discover(). The engine reports
    # them, so a check with a syntax error can't silently vanish from a scan.
    import_errors: ClassVar[list[str]] = []

    @classmethod
    def discover(cls) -> list[type[BaseCheck]]:
        """Scan checks/<provider>/ for concrete BaseCheck subclasses.

        Returns a list of check classes (not instances) — the engine
        instantiates them when needed.
        """
        checks: list[type[BaseCheck]] = []
        cls.import_errors = []
        checks_package_path = Path(__file__).parent / "checks"

        for provider_dir in PROVIDERS:
            package_path = checks_package_path / provider_dir
            if not package_path.exists():
                continue

            package_name = f"scanner.checks.{provider_dir}"

            for module_info in pkgutil.iter_modules([str(package_path)]):
                module_name = f"{package_name}.{module_info.name}"
                try:
                    module = importlib.import_module(module_name)
                except Exception as e:  # noqa: BLE001 - reported, never swallowed
                    cls.import_errors.append(f"Could not load {module_name}: {e}")
                    continue

                for _, attr in inspect.getmembers(module, inspect.isclass):
                    if (
                        issubclass(attr, BaseCheck)
                        and attr is not BaseCheck
                        and attr.__module__ == module.__name__
                        and not inspect.isabstract(attr)
                    ):
                        checks.append(attr)

        return checks
