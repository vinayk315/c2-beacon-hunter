"""Opens whatever the person points at: one file, several, or a folder of Zeek logs."""

from collections.abc import Iterable
from pathlib import Path

from . import capture, zeek
from .records import Traffic

CAPTURE_STARTS = (
    b"\xa1\xb2\xc3\xd4", b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\x3c\x4d", b"\x4d\x3c\xb2\xa1", b"\x0a\x0d\x0d\x0a",
)  # fmt: skip


class Unreadable(ValueError):
    """The message is shown to the person."""


def is_capture(path: Path) -> bool:
    with path.open("rb") as file:
        return file.read(4) in CAPTURE_STARTS


def expand(paths: Iterable[Path]) -> list[Path]:
    found: list[Path] = []
    for path in paths:
        if path.is_dir():
            found += sorted(item for item in path.rglob("*") if item.is_file() and ".log" in item.name)
        elif path.is_file():
            found.append(path)
        else:
            raise Unreadable(f"{path} does not exist.")
    return found


def load(paths: Iterable[Path]) -> Traffic:
    """Raises Unreadable only when nothing useful was found. Files that were passed over are listed in `skipped`."""
    files = expand(paths)
    captures = [path for path in files if is_capture(path)]
    traffic = Traffic()
    reason = "No connections were found."
    for path in captures:
        try:
            traffic.add(capture.read_capture(path))
        except (capture.NotCapture, OSError) as error:
            reason = str(error)
            traffic.skipped.append(path.name)
    traffic.add(zeek.read_files(path for path in files if path not in captures))
    if not traffic.connections and not traffic.lookups:
        raise Unreadable(f"{reason} Use a packet capture, or Zeek logs such as conn.log and dns.log.")
    return traffic
