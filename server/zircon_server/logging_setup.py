import logging
import time
from logging.handlers import TimedRotatingFileHandler
from pathlib import Path


DEFAULT_RETENTION_DAYS = 30
MIN_RETENTION_DAYS = 1
MAX_RETENTION_DAYS = 3650


class RetentionLogHandler(TimedRotatingFileHandler):
    def __init__(self, path: Path, retention_days: int):
        self.retention_days = retention_days
        super().__init__(
            path,
            when="midnight",
            interval=1,
            backupCount=0,
            encoding="utf-8",
            utc=True,
        )
        self.namer = self._rotated_filename
        self._zircon_log_handler = True

    def _rotated_filename(self, default_name: str) -> str:
        base_path = Path(self.baseFilename)
        date = Path(default_name).name[len(base_path.name) + 1 :]
        return str(base_path.with_name(f"{base_path.stem}-{date}{base_path.suffix}"))

    def doRollover(self) -> None:
        super().doRollover()
        self.prune_expired()

    def prune_expired(self) -> None:
        cutoff = time.time() - self.retention_days * 86400
        base_path = Path(self.baseFilename)
        for path in base_path.parent.glob(f"{base_path.stem}-*{base_path.suffix}"):
            if path.is_file() and path.stat().st_mtime < cutoff:
                path.unlink()


class LogManager:
    def __init__(self, database_path: str | Path):
        self.directory = Path(database_path).resolve().parent / "logs"
        self.directory.mkdir(parents=True, exist_ok=True)
        self.retention_path = (
            Path(database_path).resolve().parent / "log_retention_days.txt"
        )
        self.retention_days = self._read_retention()
        self.handler = RetentionLogHandler(
            self.directory / "zircon.txt", self.retention_days
        )
        self.handler.prune_expired()

    def _read_retention(self) -> int:
        try:
            value = int(self.retention_path.read_text(encoding="utf-8").strip())
        except FileNotFoundError:
            return DEFAULT_RETENTION_DAYS
        except ValueError as error:
            raise ValueError(
                f"Invalid log retention setting in {self.retention_path}."
            ) from error
        if not MIN_RETENTION_DAYS <= value <= MAX_RETENTION_DAYS:
            raise ValueError(
                f"Log retention in {self.retention_path} must be between "
                f"{MIN_RETENTION_DAYS} and {MAX_RETENTION_DAYS} days."
            )
        return value

    def set_retention(self, days: int) -> None:
        if not MIN_RETENTION_DAYS <= days <= MAX_RETENTION_DAYS:
            raise ValueError(
                f"Log retention must be between {MIN_RETENTION_DAYS} and "
                f"{MAX_RETENTION_DAYS} days."
            )
        previous_days = self.retention_days
        self.handler.acquire()
        try:
            self.handler.retention_days = days
            self.handler.prune_expired()
            self.retention_path.write_text(f"{days}\n", encoding="utf-8")
            self.retention_days = days
        except OSError:
            self.handler.retention_days = previous_days
            raise
        finally:
            self.handler.release()


def configure_logging(database_path: str | Path) -> LogManager:
    manager = LogManager(database_path)
    root_logger = logging.getLogger()
    for existing in list(root_logger.handlers):
        if getattr(existing, "_zircon_log_handler", False):
            root_logger.removeHandler(existing)
            existing.close()

    manager.handler.setFormatter(
        logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    )
    root_logger.handlers = [manager.handler]
    root_logger.setLevel(logging.INFO)

    for name in ("uvicorn.error", "uvicorn.access"):
        logger = logging.getLogger(name)
        logger.handlers = [manager.handler]
        logger.setLevel(logging.INFO)
        logger.propagate = False

    return manager


def close_logging() -> None:
    root_logger = logging.getLogger()
    for existing in list(root_logger.handlers):
        if getattr(existing, "_zircon_log_handler", False):
            root_logger.removeHandler(existing)
            existing.close()
    for name in ("uvicorn.error", "uvicorn.access"):
        logger = logging.getLogger(name)
        logger.handlers = [
            handler
            for handler in logger.handlers
            if not getattr(handler, "_zircon_log_handler", False)
        ]
        logger.propagate = True
