cmake_minimum_required(VERSION 3.14)
project(indirect-syscall LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_library(indirect_syscall INTERFACE)
target_include_directories(indirect_syscall INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>
)

if(CMAKE_PROJECT_NAME STREQUAL PROJECT_NAME)
    add_executable(syscall_demo example/main.cpp)
    target_link_libraries(syscall_demo PRIVATE indirect_syscall)
endif()
