cmake_minimum_required(VERSION 3.22)

project(KokoCommon VERSION 1.1.0 LANGUAGES C CXX)

add_library(KokoCommon STATIC
    src/KokoEd25519.cpp
)
target_include_directories(KokoCommon PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/include")
target_compile_features(KokoCommon PUBLIC cxx_std_20)
set_target_properties(KokoCommon PROPERTIES POSITION_INDEPENDENT_CODE ON)
