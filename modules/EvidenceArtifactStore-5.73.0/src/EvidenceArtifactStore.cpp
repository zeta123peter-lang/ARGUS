#include <argus/evidence/EvidenceArtifactStore.h>
#include <argus/evidence/EvidenceIntegrity.h>
#include <array>
#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <random>

namespace fs = std::filesystem;
namespace argus::evidence {
namespace {
std::string safeExtension(const fs::path& p) {
    auto ext = p.extension().string();
    if (ext.size() > 12) return ".bin";
    for (char& c : ext) {
        const auto u = static_cast<unsigned char>(c);
        if (!((u >= 'a' && u <= 'z') || (u >= 'A' && u <= 'Z') ||
              (u >= '0' && u <= '9') || c == '.')) return ".bin";
    }
    return ext.empty() ? ".bin" : ext;
}
bool copyBounded(const fs::path& from, const fs::path& to, std::uint64_t limit,
                 std::uint64_t& copied, std::string& error) {
    std::ifstream in(from, std::ios::binary);
    std::ofstream out(to, std::ios::binary | std::ios::trunc);
    if (!in || !out) { error = "Ouverture de la preuve impossible"; return false; }
    std::array<char, 64 * 1024> buf{};
    copied = 0;
    while (in) {
        in.read(buf.data(), static_cast<std::streamsize>(buf.size()));
        const auto n = in.gcount();
        if (n > 0) {
            const auto amount = static_cast<std::uint64_t>(n);
            if (amount > limit - copied) { error = "Taille de preuve supérieure à la limite autorisée"; out.close(); fs::remove(to); return false; }
            out.write(buf.data(), n);
            if (!out) { error = "Écriture de la preuve interrompue"; out.close(); fs::remove(to); return false; }
            copied += amount;
        }
    }
    if (!in.eof()) { error = "Lecture de la preuve source interrompue"; out.close(); fs::remove(to); return false; }
    out.flush();
    if (!out) { error = "Vidage du fichier de preuve impossible"; out.close(); fs::remove(to); return false; }
    return true;
}
}

EvidenceArtifactStore::EvidenceArtifactStore(std::string evidenceRoot, std::uint64_t maxBytes)
    : root_(std::move(evidenceRoot)), maxBytes_(maxBytes) {}

ArtifactResult EvidenceArtifactStore::captureText(argus::persistence::UnifiedFindingRepository& repository,
                                                   const std::string& findingId,
                                                   std::string_view content,
                                                   std::string kind,
                                                   std::string summary) const {
    if (root_.empty() || findingId.empty()) return {false, {}, {}, 0, "Paramètre obligatoire manquant"};
    if (content.empty()) return {false, {}, {}, 0, "Le contenu de preuve est vide"};
    if (content.size() > maxBytes_) return {false, {}, {}, 0, "Taille de preuve supérieure à la limite autorisée"};
    std::error_code ec;
    const fs::path root(root_);
    fs::create_directories(root, ec);
    if (ec) return {false, {}, {}, 0, "Création du répertoire de preuves impossible: " + ec.message()};
    const auto rootStatus = fs::symlink_status(root, ec);
    if (ec || fs::is_symlink(rootStatus) || !fs::is_directory(rootStatus))
        return {false, {}, {}, 0, "Le répertoire de preuves doit être un dossier réel"};

    static std::atomic<std::uint64_t> sequence{0};
    fs::path stagingDirectory;
    bool created = false;
    for (int attempt = 0; attempt < 32 && !created; ++attempt) {
        const auto tick = std::chrono::steady_clock::now().time_since_epoch().count();
        stagingDirectory = root / (".text-capture-" + std::to_string(tick) + "-" +
                                   std::to_string(sequence.fetch_add(1, std::memory_order_relaxed)));
        created = fs::create_directory(stagingDirectory, ec);
        if (ec && ec != std::errc::file_exists)
            return {false, {}, {}, 0, "Création du fichier temporaire impossible: " + ec.message()};
        ec.clear();
    }
    if (!created) return {false, {}, {}, 0, "Impossible de réserver un espace temporaire unique"};

    const fs::path stagedFile = stagingDirectory / "scanner-evidence.txt";
    {
        std::ofstream out(stagedFile, std::ios::binary | std::ios::out);
        if (!out) { fs::remove_all(stagingDirectory, ec); return {false, {}, {}, 0, "Écriture de la preuve temporaire impossible"}; }
        out.write(content.data(), static_cast<std::streamsize>(content.size()));
        out.flush();
        if (!out) { out.close(); fs::remove_all(stagingDirectory, ec); return {false, {}, {}, 0, "Écriture de la preuve temporaire incomplète"}; }
    }
    auto result = capture(repository, findingId, stagedFile.string(), std::move(kind), std::move(summary));
    fs::remove_all(stagingDirectory, ec);
    if (ec && result.ok) return {false, {}, {}, 0, "Preuve archivée mais nettoyage temporaire impossible: " + ec.message()};
    return result;
}

ArtifactResult EvidenceArtifactStore::capture(argus::persistence::UnifiedFindingRepository& repository,
                                               const std::string& findingId,
                                               const std::string& sourcePath,
                                               std::string kind,
                                               std::string summary) const {
    if (root_.empty() || findingId.empty() || sourcePath.empty()) return {false, {}, {}, 0, "Paramètre obligatoire manquant"};
    if (maxBytes_ == 0) return {false, {}, {}, 0, "Limite de taille invalide"};
    const fs::path source(sourcePath);
    std::error_code ec;
    const auto sourceStatus = fs::symlink_status(source, ec);
    if (ec || fs::is_symlink(sourceStatus) || !fs::is_regular_file(sourceStatus))
        return {false, {}, {}, 0, "La source doit être un fichier régulier sans lien symbolique"};
    const auto size = fs::file_size(source, ec);
    if (ec || size > maxBytes_) return {false, {}, {}, 0, "Fichier inaccessible ou supérieur à la limite autorisée"};

    auto finding = repository.findById(findingId);
    if (!finding) return {false, {}, {}, 0, "Constat introuvable dans le dépôt central"};
    const auto before = sha256File(source.string());
    if (!before) return {false, {}, {}, 0, before.error};

    const fs::path root(root_);
    fs::create_directories(root, ec);
    if (ec) return {false, {}, {}, 0, "Création du répertoire de preuves impossible: " + ec.message()};
    const auto rootStatus = fs::symlink_status(root, ec);
    if (ec || fs::is_symlink(rootStatus) || !fs::is_directory(rootStatus))
        return {false, {}, {}, 0, "Le répertoire de preuves doit être un dossier réel"};

    const std::string filename = before.sha256 + safeExtension(source);
    const fs::path destination = root / filename;
    bool created = false;
    if (!fs::exists(destination, ec)) {
        const auto nonce = std::chrono::steady_clock::now().time_since_epoch().count();
        const fs::path temporary = root / (".capture-" + std::to_string(nonce) + ".tmp");
        std::uint64_t copied = 0;
        std::string copyError;
        if (!copyBounded(source, temporary, maxBytes_, copied, copyError)) return {false, {}, {}, 0, copyError};
        const auto copiedHash = sha256File(temporary.string());
        if (!copiedHash || copiedHash.sha256 != before.sha256) {
            fs::remove(temporary, ec);
            return {false, {}, {}, 0, "La preuve source a changé pendant la copie ou la copie est altérée"};
        }
        fs::rename(temporary, destination, ec);
        if (ec) {
            fs::remove(temporary, ec);
            if (!fs::exists(destination)) return {false, {}, {}, 0, "Publication atomique de la preuve impossible"};
        } else created = true;
    }
    const auto storedHash = sha256File(destination.string());
    if (!storedHash || storedHash.sha256 != before.sha256) {
        if (created) fs::remove(destination, ec);
        return {false, {}, {}, 0, "Vérification du fichier archivé impossible"};
    }

    argus::core::Evidence evidence;
    evidence.kind = std::move(kind);
    evidence.summary = std::move(summary);
    evidence.artifactPath = destination.string();
    evidence.sha256 = storedHash.sha256;
    finding->evidence.push_back(std::move(evidence));
    const auto saved = repository.save(*finding);
    if (!saved) {
        if (created) fs::remove(destination, ec);
        return {false, {}, {}, 0, "Preuve copiée mais liaison au constat impossible: " + saved.error};
    }
    return {true, destination.string(), storedHash.sha256, size, {}};
}

HashResult EvidenceArtifactStore::verify(const std::string& storedPath, const std::string& expectedSha256) const {
    const fs::path root = fs::weakly_canonical(fs::path(root_));
    const fs::path candidate = fs::weakly_canonical(fs::path(storedPath));
    auto relative = candidate.lexically_relative(root);
    if (relative.empty() || relative.is_absolute() || *relative.begin() == "..")
        return {false, {}, "Le fichier demandé est hors du répertoire de preuves"};
    return verifyFile(candidate.string(), expectedSha256);
}
}
