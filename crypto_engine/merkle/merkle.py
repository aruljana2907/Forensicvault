import hashlib


def hash_data(data: str) -> str:
    """Return SHA-256 hash of a string."""
    return hashlib.sha256(
        data.encode("utf-8")
    ).hexdigest()


def build_merkle_root(hashes: list[str]) -> str:
    """
    Build a Merkle tree from a list of hashes
    and return the Merkle root.
    """

    if not hashes:
        raise ValueError("Cannot build Merkle tree from empty list")

    # Work on a copy so the original list isn't modified
    level = hashes.copy()

    while len(level) > 1:

        next_level = []

        # Process hashes in pairs
        for i in range(0, len(level), 2):

            left = level[i]

            # If there is no right hash,
            # duplicate the left hash.
            if i + 1 < len(level):
                right = level[i + 1]
            else:
                right = left

            combined = left + right

            parent_hash = hash_data(combined)

            next_level.append(parent_hash)

        level = next_level

    return level[0]