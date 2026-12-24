#pragma once

#include "KokoEd25519.h"
#include "KokoUpdateManifest.h"
#include <cstdint>
#include <string>
#include <string_view>

namespace KokoCommon
{
enum class LicenseStatus
{
    Valid = 0,
    DemoMissingFile,
    PlaceholderKeyUnconfigured,
    InvalidFormat,
    WrongProduct,
    WrongMachine,
    Expired,
    InvalidSignature
};

// Contrat de fichier de licence signé localement (license.koko JSON).
// La clé privée Ed25519 reste exclusivement sur le serveur (Site + Stripe).
struct LicenseFile
{
    std::string product;
    std::string licenseKey;
    std::string email;
    std::string machineHash;
    int64_t issuedAt  = 0;
    int64_t expiresAt = 0; // 0 = licence perpétuelle
    std::string signatureHex;

    static bool isPlaceholderPublicKey (const Ed25519::PublicKey& key) noexcept
    {
        for (uint8_t b : key)
            if (b != 0)
                return false;
        return true;
    }

    // Message canonique exact signé côté serveur en Ed25519.
    std::string canonicalPayload() const
    {
        return "KokoLicenseV1\n" + product + "\n" + licenseKey + "\n" + email + "\n"
             + machineHash + "\n" + std::to_string (issuedAt) + "\n" + std::to_string (expiresAt);
    }

    static bool extractInt64Field (std::string_view json, std::string_view key, int64_t& out)
    {
        const std::string quotedKey = "\"" + std::string (key) + "\"";
        size_t pos = json.find (quotedKey);
        if (pos == std::string_view::npos)
            return false;
        pos += quotedKey.size();
        while (pos < json.size() && (json[pos] == ' ' || json[pos] == '\t' || json[pos] == '\r' || json[pos] == '\n'))
            ++pos;
        if (pos >= json.size() || json[pos] != ':')
            return false;
        ++pos;
        while (pos < json.size() && (json[pos] == ' ' || json[pos] == '\t' || json[pos] == '\r' || json[pos] == '\n'))
            ++pos;
        if (pos >= json.size())
            return false;
        size_t end = pos;
        if (json[end] == '-')
            ++end;
        const size_t digitsStart = end;
        while (end < json.size() && json[end] >= '0' && json[end] <= '9')
            ++end;
        if (end == digitsStart)
            return false;
        int64_t val = 0;
        const auto res = std::from_chars (json.data() + pos, json.data() + end, val);
        if (res.ec != std::errc() || res.ptr != json.data() + end)
            return false;
        out = val;
        return true;
    }

    static LicenseStatus verifyJson (std::string_view json,
                                     std::string_view expectedProduct,
                                     std::string_view expectedMachineHash,
                                     const Ed25519::PublicKey& publicKey,
                                     int64_t nowEpochSec,
                                     LicenseFile* parsedOut = nullptr)
    {
        if (isPlaceholderPublicKey (publicKey))
            return LicenseStatus::PlaceholderKeyUnconfigured;

        LicenseFile f;
        if (! UpdateManifest::extractJsonStringField (json, "product", f.product)
            || ! UpdateManifest::extractJsonStringField (json, "licenseKey", f.licenseKey)
            || ! UpdateManifest::extractJsonStringField (json, "email", f.email)
            || ! UpdateManifest::extractJsonStringField (json, "machineHash", f.machineHash)
            || ! UpdateManifest::extractJsonStringField (json, "signature", f.signatureHex)
            || ! extractInt64Field (json, "issuedAt", f.issuedAt)
            || ! extractInt64Field (json, "expiresAt", f.expiresAt))
            return LicenseStatus::InvalidFormat;

        if (f.product != expectedProduct)
            return LicenseStatus::WrongProduct;

        if (f.machineHash.empty() || f.machineHash != expectedMachineHash)
            return LicenseStatus::WrongMachine;

        if (f.expiresAt > 0 && nowEpochSec > f.expiresAt)
            return LicenseStatus::Expired;

        Ed25519::Signature sig {};
        if (! Ed25519::hexToBytes (f.signatureHex, sig.data(), sig.size()))
            return LicenseStatus::InvalidSignature;

        const auto payload = f.canonicalPayload();
        if (! Ed25519::verify (publicKey, payload, sig))
            return LicenseStatus::InvalidSignature;

        if (parsedOut != nullptr)
            *parsedOut = std::move (f);
        return LicenseStatus::Valid;
    }
};
} // namespace KokoCommon
