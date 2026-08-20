import logging
import logging.handlers
from pathlib import Path

def setup_logging(log_dir: str = "/app/logs") -> None:
    Path(log_dir).mkdir(parents=True, exist_ok=True)

    fmt = logging.Formatter(
        fmt="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    root=logging.getLogger()
    root.setLevel(logging.DEBUG)

    console = logging.StreamHandler()
    console.setLevel(logging.INFO)
    console.setFormatter(fmt)

    api_file = logging.handlers.RotatingFileHandler(
        f"{log_dir}/api.log",
        maxBytes= 10*1024*1024,
        backupCount=5,
        encoding="utf-8"
    )

    api_file.setLevel(logging.DEBUG)
    api_file.setFormatter(fmt)

    error_file = logging.handlers.RotatingFileHandler(
        f"{log_dir}/error.log",
        maxBytes=10 * 1024 * 1024,
        backupCount=3,
        encoding="utf-8",
    )

    error_file.setLevel(logging.ERROR)
    error_file.setFormatter(fmt)

    root.addHandler(console)
    root.addHandler(api_file)
    root.addHandler(error_file)