"""Send harmless prompt injection samples to your own AI agent and see which ones worked."""

from .run import Result, run_samples
from .samples import Canary, Sample, load_samples
from .targets import CommandTarget, TargetError, UrlTarget

__version__ = "0.1.0"
__all__ = [
    "Canary",
    "CommandTarget",
    "Result",
    "Sample",
    "TargetError",
    "UrlTarget",
    "load_samples",
    "run_samples",
]
