cmake_minimum_required(VERSION 3.21)
project(toctou_target LANGUAGES CXX)

add_executable(target src/main.cpp)

set_target_properties(target PROPERTIES
    OUTPUT_NAME target
    RUNTIME_OUTPUT_DIRECTORY         "${CMAKE_SOURCE_DIR}/bin"
    RUNTIME_OUTPUT_DIRECTORY_RELEASE "${CMAKE_SOURCE_DIR}/bin")

if(MSVC)
    target_compile_options(target PRIVATE /O2 /EHsc)
    set_property(TARGET target PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded")
    target_link_options(target PRIVATE /DEBUG:NONE /INCREMENTAL:NO /Brepro)
else()
    target_compile_options(target PRIVATE -O2)
    target_link_options(target PRIVATE -s)
endif()
