"""The export's ZIP, made chunk by chunk: the host's files under ``files/``, then ``export.json``.

``export.json`` is the last member and the ZIP's directory follows it, so a ZIP broken off on the
way holds no complete directory, and one broken off on a failure here no ``export.json`` either.
Nothing goes to a temporary file: a person's files may be larger than the disk, and the first byte
would wait for the last.
"""

from __future__ import annotations

import io
import zipfile
from typing import TYPE_CHECKING, Final

if TYPE_CHECKING:
    from collections.abc import Buffer, Generator, Sequence
    from datetime import datetime

    from webauth.ports import HeldFile

__all__ = ["archive_chunks", "member_path"]

_EXPORT_MEMBER: Final = "export.json"
_FILES_FOLDER: Final = "files"
_MEMBER_MODE: Final = 0o600
_BLOCK_BYTES: Final = 1 << 20
# Files are mostly compressed media already. Deflate at level 0 rather than a stored member, whose
# end a reader that works on the stream cannot find.
_FILE_COMPRESS_LEVEL: Final = 0


class _Written(io.RawIOBase):
    """The end ``zipfile`` writes into. It tells no position and seeks none, so the ZIP is written
    front to back and each part can leave at once."""

    def __init__(self) -> None:
        self._parts: list[bytes] = []

    def write(self, part: Buffer, /) -> int:
        self._parts.append(bytes(part))
        return len(self._parts[-1])

    def take(self) -> bytes:
        """What was written since the last call."""
        written = b"".join(self._parts)
        self._parts.clear()
        return written


def member_path(file: HeldFile) -> str:
    """Where ``file`` lies in the ZIP, relative to its root."""
    return f"{_FILES_FOLDER}/{file.path}"


def archive_chunks(
    export_json: bytes, files: Sequence[HeldFile], exported_at: datetime
) -> Generator[bytes]:
    """The ZIP of ``files`` and ``export_json``, one file open at a time and a block of it in
    memory.

    A reader that raises, or gives more or fewer bytes than its ``HeldFile`` declares, raises
    here, and nothing further is yielded. Closing the generator closes the reader it holds open.
    """
    written = _Written()
    with zipfile.ZipFile(written, "w") as zip_file:
        for file in files:
            yield from _file_chunks(zip_file, written, file, exported_at)
        member = _member(_EXPORT_MEMBER, exported_at)
        zip_file.writestr(member, export_json)
    yield written.take()


def _file_chunks(
    zip_file: zipfile.ZipFile, written: _Written, file: HeldFile, exported_at: datetime
) -> Generator[bytes]:
    member = _member(member_path(file), exported_at)
    member.compress_level = _FILE_COMPRESS_LEVEL
    # The size decides whether the member's header is a ZIP64 one, which a file over 4 GiB needs.
    member.file_size = file.bytes
    given = 0
    with zip_file.open(member, "w") as content, file.open() as reader:
        while block := reader.read(_BLOCK_BYTES):
            given += len(block)
            if given > file.bytes:
                break
            content.write(block)
            yield written.take()
    # After the exit, so a reader whose context swallows a failed read still counts as short.
    if given != file.bytes:
        raise ValueError("HeldFile.bytes is not the number of bytes its reader gave")


def _member(name: str, exported_at: datetime) -> zipfile.ZipInfo:
    member = zipfile.ZipInfo(name, date_time=exported_at.timetuple()[:6])
    member.external_attr = _MEMBER_MODE << 16
    member.compress_type = zipfile.ZIP_DEFLATED
    return member
