import os


def process_age(user_input):
    """
    Intentionally vulnerable test function.
    Empty and invalid inputs cause runtime exceptions.
    """

    if user_input == "":
        raise ValueError("Empty input is not handled!")

    age = int(user_input)

    if age < 0:
        raise ValueError("Negative age is not allowed!")

    return age

