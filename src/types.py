"""Type annotations for Python 3.10 and earlier."""
from __future__ import annotations
import typing
if typing.TYPE_CHECKING:
    from collections.abc import Iterable, Callable
    WSGIEnvironment = typing.Dict[str, typing.Any]
    StartResponse = Callable[[str, typing.List[typing.Tuple[str, str]]], Callable[[bytes], object]]
    WSGIApplication = Callable[[WSGIEnvironment, StartResponse], Iterable[bytes]]
else:
    WSGIEnvironment = None
    StartResponse = None
    WSGIApplication = None
