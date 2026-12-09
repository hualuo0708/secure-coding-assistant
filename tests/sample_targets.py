def normalize_username(value: str) -> str:
    """Normalize a username safely."""
    if not isinstance(value, str):
        raise TypeError("Username must be a string")

    return value.strip().lower()