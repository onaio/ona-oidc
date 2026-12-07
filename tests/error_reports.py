"""Helpers for checking what Django error reports show"""

import sys
import traceback
from collections.abc import Callable
from types import FrameType

from django.views.debug import SafeExceptionReporterFilter


def escaped_frames(
    call: Callable[[], object], exc_type: type[BaseException], from_function: str
) -> list[FrameType]:
    """
    Run ``call``, expect ``exc_type`` to escape it, and return the traceback's
    frames from the one running ``from_function`` down to the raise.

    Catches the exception itself because ``assertRaises`` clears the frames'
    locals, and those locals are what an error report shows.
    """
    try:
        call()
    except exc_type as exc:
        frames = [frame for frame, _ in traceback.walk_tb(exc.__traceback__)]
    else:
        raise AssertionError(f"{exc_type.__name__} should escape {from_function}")
    names = [frame.f_code.co_name for frame in frames]
    if from_function not in names:
        raise AssertionError(f"{from_function} is not in the traceback: {names}")
    return frames[names.index(from_function) :]


def reported_locals(frame: FrameType) -> dict:
    """A frame's locals as a Django error report shows them"""
    return dict(
        SafeExceptionReporterFilter().get_traceback_frame_variables(None, frame)
    )


def failing_hook(argument):
    raise RuntimeError("the application hook failed")


def rendered_report(request, reporter_class, hook_argument=None) -> str:
    """The text and HTML reports for an error that escapes a callback.

    Takes only the request, so that no local here holds the credentials.
    """
    try:
        failing_hook(request if hook_argument is None else hook_argument)
    except RuntimeError:
        reporter = reporter_class(request, *sys.exc_info())
        return reporter.get_traceback_text() + reporter.get_traceback_html()
    raise AssertionError("the hook should raise")
