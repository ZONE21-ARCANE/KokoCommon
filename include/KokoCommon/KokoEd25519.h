#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace KokoCommon
{
// Vérificateur Ed25519 (RFC 8032) & hachage SHA-512 / SHA-256 autonomes (C++20 pur, zéro dépendance externe).
// Utilisé pour vérifier localement et hors-ligne les licences signées côté serveur (Site + Stripe).
struct Ed25519
{
    static constexpr size_t kPublicKeyBytes = 32;
    static constexpr size_t kSignatureBytes = 64;

    using PublicKey = std::array<uint8_t, kPublicKeyBytes>;
    using Signature = std::array<uint8_t, kSignatureBytes>;

    static bool verify (const PublicKey& publicKey,
                        const uint8_t* message, size_t messageLen,
                        const Signature& signature) noexcept;

    static bool verify (const PublicKey& publicKey,
                        std::string_view message,
                        const Signature& signature) noexcept
    {
        return verify (publicKey,
                       reinterpret_cast<const uint8_t*> (message.data()),
                       message.size(),
                       signature);
    }

    static bool hexToBytes (std::string_view hex, uint8_t* out, size_t expectedBytes) noexcept;
    static std::string bytesToHex (const uint8_t* data, size_t len);
    static std::string sha256Hex (std::string_view data);
};
} // namespace KokoCommon
