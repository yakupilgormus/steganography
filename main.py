import importlib
import pkgutil
from pathlib import Path
from typing import Iterable

def load_cogs(cogs_dir: str = "cogs") -> None:
    package = importlib.import_module(cogs_dir)
    for module in pkgutil.iter_modules(
        path=[str(Path(package.__file__).parent)],
        prefix=f"{cogs_dir}.",
    ):
        importlib.import_module(module.name)

def main() -> None:
    load_cogs()

if __name__ == "__main__":
    main()
