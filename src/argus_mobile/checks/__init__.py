"""Checks written for Argus. They need nothing but Python."""

from .extract import Extract
from .misconfig import Misconfig
from .secrets import Secrets
from .signing import Signing
from .techstack import TechStack

# Runs after the decompilers, whose output it reads. The others run first.
LATE = (Extract,)
BUILTIN = (Misconfig, Secrets, Signing, TechStack)
