#pragma once

#include <cstdint>

namespace KokoCommon::Theme
{
// Palette châssis commune à toute la gamme Park Row Records — Studio Tools Division.
// Chaque plugin définit uniquement sa couleur d'accent identitaire (ex. Rouge Néon pour KokoKit).
inline constexpr uint32_t kBackground   = 0xff0b0e13u;
inline constexpr uint32_t kSurface      = 0xff0f151du;
inline constexpr uint32_t kPanel        = 0xff141d28u;
inline constexpr uint32_t kPanelTop     = 0xff192330u;
inline constexpr uint32_t kControlBg    = 0xff1b2532u;
inline constexpr uint32_t kEdge         = 0xff303c47u;
inline constexpr uint32_t kText         = 0xffe5edf6u;
inline constexpr uint32_t kTextDim      = 0xff8fa1b3u;
inline constexpr uint32_t kAmber        = 0xffffbf62u;
inline constexpr uint32_t kGreen        = 0xff38d98au;

inline constexpr int kHeaderHeightPx    = 66;
inline constexpr int kFooterHeightPx    = 22;
inline constexpr float kPanelRadiusPx   = 8.0f;
inline constexpr float kControlRadiusPx = 4.0f;
} // namespace KokoCommon::Theme
