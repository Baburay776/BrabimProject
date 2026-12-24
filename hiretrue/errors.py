"""One error type for every rejection."""


class HireTrueError(Exception):
    """A rejection with a fixed code (for tests) and a message (for people)."""

    def __init__(self, code: str, message: str):
        super().__init__(f"[{code}] {message}")
        self.code = code
        self.message = message
