#pragma once
#include <string>

namespace argus::evidence {
struct HashResult {
    bool ok{false};
    std::string sha256;
    std::string error;
    explicit operator bool() const noexcept { return ok; }
};

// Hashes a regular evidence file using OpenSSL EVP SHA-256.
// Symbolic links and non-regular files are rejected to avoid ambiguous inputs.
HashResult sha256File(const std::string& path);

// Recomputes the digest and compares it in constant time with the expected
// 64-character hexadecimal SHA-256 value.
HashResult verifyFile(const std::string& path, const std::string& expectedSha256);
}
