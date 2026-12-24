# KokoCommon — Bibliothèque partagée Suite Koko (Park Row Records)

Socle C++20 partagé entre `KokoKit`, `KokoKeys`, `KokoMix`, `KokoKomp`, `KokoDrive` et `KokoVerb` pour éliminer tout doublon sur :
- `KokoThemeTokens.h` : palette châssis commune de la gamme Park Row Records.
- `KokoSemVer.h` : parsing et comparaison stricte de versions sémantiques (`MAJOR.MINOR.PATCH[-prerelease]`).
- *(A2)* `KokoUpdateChecker` : vérification asynchrone non bloquante des mises à jour via JSON statique.
- *(A3)* `KokoLicenseManager` : licences Ed25519 + empreinte machine + mode Démo (Site + Stripe).

## Intégration CMake

```cmake
set(KOKO_COMMON_DIR "/Users/21production/Developer/Shared/KokoCommon" CACHE PATH "Chemin local KokoCommon")
if(EXISTS "${KOKO_COMMON_DIR}/CMakeLists.txt")
    add_subdirectory("${KOKO_COMMON_DIR}" "${CMAKE_BINARY_DIR}/koko_common" EXCLUDE_FROM_ALL)
endif()
target_link_libraries(<Target> PRIVATE KokoCommon)
```
