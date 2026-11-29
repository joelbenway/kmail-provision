cmake_minimum_required(VERSION 3.18)
project(kmail-keychain-set LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(Qt6 REQUIRED COMPONENTS Core)
find_package(Qt6Keychain REQUIRED)

add_executable(kmail-keychain-set kmail-keychain-set.cpp)
target_compile_options(kmail-keychain-set PRIVATE -Wall -Wextra)
target_link_libraries(kmail-keychain-set PRIVATE Qt6::Core Qt6Keychain::Qt6Keychain)

include(GNUInstallDirs)
install(TARGETS kmail-keychain-set RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}")
