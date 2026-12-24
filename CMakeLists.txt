cmake_minimum_required(VERSION 3.22)

project(KokoCommon VERSION 1.0.0 LANGUAGES C CXX)

add_library(KokoCommon INTERFACE)
target_include_directories(KokoCommon INTERFACE "${CMAKE_CURRENT_SOURCE_DIR}/include")
target_compile_features(KokoCommon INTERFACE cxx_std_20)
