# -*- coding: utf-8 -*-
"""NeverTwice — make every class of AI-agent mistake happen at most once,
across workspaces, models, clients, CLI tools, and raw API loops."""
from .adapters import Decision
from .sdk import Guard

__version__ = "0.2.0"
__all__ = ["Guard", "Decision", "__version__"]
