class Outcome(Exception):
    """A classified provider outcome safe to include in evidence."""

    def __init__(self, status, detail):
        super().__init__(detail)
        self.status = status
