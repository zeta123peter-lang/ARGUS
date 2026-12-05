#include <argus/evidence/EvidenceIntegrity.h>
#include <openssl/evp.h>
#include <array>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <memory>
#include <sstream>

namespace argus::evidence {
namespace {
using MdContext = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;
bool isHexDigest(const std::string& value) {
    if (value.size() != 64) return false;
    for (unsigned char c : value) if (!std::isxdigit(c)) return false;
    return true;
}
std::string lower(std::string value) {
    for (char& c : value) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return value;
}
}

HashResult sha256File(const std::string& path) {
    if (path.empty()) return {false, {}, "Chemin de preuve vide"};
    std::error_code ec;
    const std::filesystem::path p(path);
    const auto status = std::filesystem::symlink_status(p, ec);
    if (ec) return {false, {}, "Impossible d'inspecter le fichier: " + ec.message()};
    if (std::filesystem::is_symlink(status)) return {false, {}, "Les liens symboliques ne sont pas acceptés"};
    if (!std::filesystem::is_regular_file(status)) return {false, {}, "La preuve doit être un fichier régulier"};

    std::ifstream input(p, std::ios::binary);
    if (!input) return {false, {}, "Impossible d'ouvrir le fichier de preuve"};
    MdContext ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!ctx || EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) != 1)
        return {false, {}, "Initialisation SHA-256 impossible"};

    std::array<char, 64 * 1024> buffer{};
    while (input) {
        input.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
        const auto count = input.gcount();
        if (count > 0 && EVP_DigestUpdate(ctx.get(), buffer.data(), static_cast<std::size_t>(count)) != 1)
            return {false, {}, "Calcul SHA-256 interrompu"};
    }
    if (!input.eof()) return {false, {}, "Erreur de lecture du fichier de preuve"};

    std::array<unsigned char, EVP_MAX_MD_SIZE> digest{};
    unsigned int length = 0;
    if (EVP_DigestFinal_ex(ctx.get(), digest.data(), &length) != 1 || length != 32)
        return {false, {}, "Finalisation SHA-256 impossible"};
    static constexpr char hex[] = "0123456789abcdef";
    std::string result; result.reserve(64);
    for (unsigned int i = 0; i < length; ++i) {
        result.push_back(hex[digest[i] >> 4]);
        result.push_back(hex[digest[i] & 0x0f]);
    }
    return {true, std::move(result), {}};
}

HashResult verifyFile(const std::string& path, const std::string& expectedSha256) {
    if (!isHexDigest(expectedSha256)) return {false, {}, "Empreinte SHA-256 attendue invalide"};
    auto actual = sha256File(path);
    if (!actual) return actual;
    const auto expected = lower(expectedSha256);
    unsigned char difference = 0;
    for (std::size_t i = 0; i < expected.size(); ++i)
        difference |= static_cast<unsigned char>(expected[i] ^ actual.sha256[i]);
    if (difference != 0) return {false, actual.sha256, "L'empreinte ne correspond plus au fichier"};
    return actual;
}
}
