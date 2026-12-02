from unittest.mock import MagicMock
class error(Exception): pass
def __getattr__(name):
    if name.startswith("__"): raise AttributeError(name)
    return MagicMock(name=name)
