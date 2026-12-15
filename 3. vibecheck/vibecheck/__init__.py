"""
vibecheck - a safe, non-destructive scanner for the mistakes people leave
behind in quickly built ("vibecoded") web apps.

The whole package is standard library only, so there is nothing to install.
Everything it does is a plain GET request, reading what the server already
hands out to anyone who asks. It never sends an exploit payload, never tries
to write anything, and never touches a target until you have confirmed, out
loud, that you are allowed to test it.
"""

__version__ = "0.1.0"
