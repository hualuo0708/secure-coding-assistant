
"""Registry of developer-approved Python functions for fuzz testing.

Do not register arbitrary source code submitted through the API.
"""


def normalize_username(value: str) -> str:
    """Example function used to demonstrate fuzz testing."""
    if not isinstance(value, str):
        raise TypeError("Username must be a string")

    return value.strip().lower()


APPROVED_TARGETS = {
    "normalize_username": normalize_username,
}


def get_approved_target(target_id: str):
    """Return a registered target or reject unknown target IDs."""
    if not isinstance(target_id, str):
        raise ValueError("Invalid target ID.")

    target = APPROVED_TARGETS.get(target_id)

    if target is None:
        raise ValueError("This fuzz-testing target is not registered.")

    return target
