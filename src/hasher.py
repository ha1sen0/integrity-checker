import hashlib
from pathlib import Path


def calculate_hash(file_path, algorithm="sha256"):
    try:
        hasher = hashlib.new(algorithm)
        file_path = Path(file_path)

        with file_path.open("rb") as file:
            while chunk := file.read(4096):
                hasher.update(chunk)

        return hasher.hexdigest()

    except (OSError, ValueError) as error:
        print(f"Error hashing {file_path}: {error}")
        return None