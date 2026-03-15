cmake_minimum_required(VERSION 3.16)
project(KursachKrypta LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if (WIN32 AND CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
    add_compile_options(-finput-charset=UTF-8 -fexec-charset=CP866)
endif()

add_executable(kursach_krypta
    src/main.cpp
    src/common.cpp
    src/des.cpp
    src/triple_des.cpp
    src/deal.cpp
    src/rc6.cpp
    src/rsa.cpp
    src/rc4.cpp
    src/diffie_hellman.cpp
    src/padding.cpp
    src/modes.cpp
    src/file_processor.cpp
)

target_include_directories(kursach_krypta PRIVATE include)
