#pragma once

#include <charconv>
#include <string>
#include <string_view>

namespace KokoCommon
{
struct SemVer
{
    int major = 0;
    int minor = 0;
    int patch = 0;
    std::string prerelease; // vide = version finale (toujours > prerelease pour même X.Y.Z)
    bool valid = false;

    static SemVer parse (std::string_view raw)
    {
        SemVer out;
        while (! raw.empty() && (raw.front() == ' ' || raw.front() == '\t' || raw.front() == 'v' || raw.front() == 'V'))
            raw.remove_prefix (1);
        while (! raw.empty() && (raw.back() == ' ' || raw.back() == '\t' || raw.back() == '\r' || raw.back() == '\n'))
            raw.remove_suffix (1);

        // Retire l'éventuelle métadonnée de build (+...)
        if (const auto plus = raw.find ('+'); plus != std::string_view::npos)
            raw = raw.substr (0, plus);

        std::string_view core = raw;
        if (const auto dash = raw.find ('-'); dash != std::string_view::npos)
        {
            core = raw.substr (0, dash);
            out.prerelease = std::string (raw.substr (dash + 1));
        }

        const auto dot1 = core.find ('.');
        if (dot1 == std::string_view::npos)
            return {};
        const auto dot2 = core.find ('.', dot1 + 1);
        if (dot2 == std::string_view::npos)
            return {};
        if (core.find ('.', dot2 + 1) != std::string_view::npos)
            return {};

        auto parsePart = [] (std::string_view sv, int& dst) -> bool
        {
            if (sv.empty())
                return false;
            int val = 0;
            const auto res = std::from_chars (sv.data(), sv.data() + sv.size(), val);
            if (res.ec != std::errc() || res.ptr != sv.data() + sv.size() || val < 0)
                return false;
            dst = val;
            return true;
        };

        if (! parsePart (core.substr (0, dot1), out.major)
            || ! parsePart (core.substr (dot1 + 1, dot2 - dot1 - 1), out.minor)
            || ! parsePart (core.substr (dot2 + 1), out.patch))
            return {};

        out.valid = true;
        return out;
    }

    static int compare (const SemVer& a, const SemVer& b) noexcept
    {
        if (a.major != b.major) return a.major < b.major ? -1 : 1;
        if (a.minor != b.minor) return a.minor < b.minor ? -1 : 1;
        if (a.patch != b.patch) return a.patch < b.patch ? -1 : 1;
        if (a.prerelease.empty() && b.prerelease.empty()) return 0;
        if (a.prerelease.empty()) return 1;  // finale > prerelease
        if (b.prerelease.empty()) return -1; // prerelease < finale
        if (a.prerelease == b.prerelease) return 0;
        return a.prerelease < b.prerelease ? -1 : 1;
    }

    bool operator> (const SemVer& other) const noexcept { return valid && other.valid && compare (*this, other) > 0; }
    bool operator< (const SemVer& other) const noexcept { return valid && other.valid && compare (*this, other) < 0; }
    bool operator== (const SemVer& other) const noexcept { return valid && other.valid && compare (*this, other) == 0; }
};
} // namespace KokoCommon
