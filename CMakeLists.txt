cmake_minimum_required(VERSION 3.24)
project(CrystalOptimizer LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

include(FetchContent)
FetchContent_Declare(minhook
    GIT_REPOSITORY https://github.com/TsudaKageyu/minhook.git
    GIT_TAG        v1.3.4)
FetchContent_MakeAvailable(minhook)

add_library(CrystalOptimizer SHARED
    dllmain.cpp
    Config.cpp
    Memory.cpp
    Log.cpp)
target_include_directories(CrystalOptimizer PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_compile_definitions(CrystalOptimizer PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX UNICODE _UNICODE)
target_link_libraries(CrystalOptimizer PRIVATE minhook)
if(MSVC)
    target_compile_options(CrystalOptimizer PRIVATE /W4 /permissive- /EHsc)
endif()
set_target_properties(CrystalOptimizer PROPERTIES OUTPUT_NAME "CrystalOptimizer")

add_executable(Injector injector.cpp)
target_compile_definitions(Injector PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX UNICODE _UNICODE)
if(MSVC)
    target_compile_options(Injector PRIVATE /W4 /permissive- /EHsc)
endif()

# Copy the config template next to the DLL.
add_custom_command(TARGET CrystalOptimizer POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
            ${CMAKE_SOURCE_DIR}/crystal_optimizer.ini $<TARGET_FILE_DIR:CrystalOptimizer>)
