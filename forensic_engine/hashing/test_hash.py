from hashing import calculate_sha256


file_path = "../../storage/evidence/sample_evidence.txt"

file_hash = calculate_sha256(file_path)

print("SHA-256 Hash:")
print(file_hash)