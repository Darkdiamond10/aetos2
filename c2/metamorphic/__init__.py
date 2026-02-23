"""
AETOS C2 — Metamorphic Engine Package
───────────────────────────────────────
Generates unique binary payloads for each agent request through
code transformation and on-the-fly compilation.
"""

from .engine import MetamorphicEngine
from .transforms import TransformPipeline
from .compiler import OnTheFlyCompiler

__all__ = ["MetamorphicEngine", "TransformPipeline", "OnTheFlyCompiler"]
