"""Checks written for Argus. They need nothing but Python."""

from .misconfig import Misconfig
from .secrets import Secrets
from .signing import Signing
from .techstack import TechStack

BUILTIN = (Misconfig, Secrets, Signing, TechStack)
