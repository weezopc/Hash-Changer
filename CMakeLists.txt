cmake_minimum_required(VERSION 3.20)
project(drvhash LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_executable(drvhash
    src/main.cpp
)

target_compile_definitions(drvhash PRIVATE UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX)

if(MSVC)
    target_compile_options(drvhash PRIVATE /W4 /O2 /EHsc /utf-8)
    set_property(TARGET drvhash PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()

target_link_libraries(drvhash PRIVATE
    wintrust
    crypt32
    bcrypt
    imagehlp
    comdlg32
)
