#pragma once

#include "KokoSemVer.h"
#include <cstdint>
#include <string>
#include <string_view>

namespace KokoCommon
{
// Contrat JSON canonique hébergé sur le site officiel (1 fichier statique par plugin) :
// {
//   "product": "KokoKit",
//   "latestVersion": "1.7.0",
//   "downloadUrl": "https://parkrowrecords.example/downloads/kokokit",
//   "releaseNotes": "Résumé court des nouveautés"
// }
struct UpdateManifest
{
    std::string product;
    std::string latestVersion;
    std::string downloadUrl;
    std::string releaseNotes;
    bool valid = false;

    static bool isPlaceholderUrl (std::string_view url) noexcept
    {
        return url.empty()
            || url.find (".example") != std::string_view::npos
            || url.find ("example.com") != std::string_view::npos
            || url.find ("localhost") != std::string_view::npos;
    }

    static bool isSecureHttpsUrl (std::string_view url) noexcept
    {
        if (url.size() <= 8 || url.substr (0, 8) != "https://")
            return false;
        const auto rest = url.substr (8);
        if (rest.empty() || rest.front() == '/' || rest.find (' ') != std::string_view::npos)
            return false;
        return rest.find ('.') != std::string_view::npos;
    }

    // Extraction JSON minimale, déterministe et sans dépendance externe (supporte les champs string simples).
    static bool extractJsonStringField (std::string_view json, std::string_view key, std::string& out)
    {
        out.clear();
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
        if (pos >= json.size() || json[pos] != '"')
            return false;
        ++pos;

        std::string result;
        while (pos < json.size())
        {
            const char c = json[pos++];
            if (c == '\\')
            {
                if (pos >= json.size())
                    return false;
                const char esc = json[pos++];
                switch (esc)
                {
                    case '"':  result.push_back ('"'); break;
                    case '\\': result.push_back ('\\'); break;
                    case '/':  result.push_back ('/'); break;
                    case 'n':  result.push_back ('\n'); break;
                    case 'r':  result.push_back ('\r'); break;
                    case 't':  result.push_back ('\t'); break;
                    default:   result.push_back (esc); break;
                }
            }
            else if (c == '"')
            {
                out = std::move (result);
                return true;
            }
            else
            {
                result.push_back (c);
            }
        }
        return false;
    }

    static UpdateManifest parse (std::string_view json, std::string_view expectedProduct)
    {
        UpdateManifest m;
        if (! extractJsonStringField (json, "product", m.product)
            || ! extractJsonStringField (json, "latestVersion", m.latestVersion)
            || ! extractJsonStringField (json, "downloadUrl", m.downloadUrl))
            return {};

        (void) extractJsonStringField (json, "releaseNotes", m.releaseNotes);

        if (m.product != expectedProduct)
            return {};
        if (! SemVer::parse (m.latestVersion).valid)
            return {};
        if (! isSecureHttpsUrl (m.downloadUrl))
            return {};

        m.valid = true;
        return m;
    }

    static bool isUpdateAvailable (std::string_view currentVersion, const UpdateManifest& manifest) noexcept
    {
        if (! manifest.valid)
            return false;
        const auto cur = SemVer::parse (currentVersion);
        const auto lat = SemVer::parse (manifest.latestVersion);
        return cur.valid && lat.valid && (lat > cur);
    }

    static bool shouldCheckNow (int64_t lastCheckEpochSec, int64_t nowEpochSec,
                                int64_t intervalSec = 7 * 24 * 3600) noexcept
    {
        if (nowEpochSec <= 0 || intervalSec <= 0)
            return false;
        if (lastCheckEpochSec <= 0)
            return true;
        return (nowEpochSec - lastCheckEpochSec) >= intervalSec;
    }
};
} // namespace KokoCommon
