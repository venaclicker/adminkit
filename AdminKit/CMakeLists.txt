cmake_minimum_required(VERSION 3.16)

project(AdminKit VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTORCC ON)

find_package(Qt6 6.2 REQUIRED COMPONENTS Widgets Network)

qt_standard_project_setup()

qt_add_executable(AdminKit WIN32
    main.cpp
    mainwindow.cpp
    mainwindow.h
    elevator.cpp
    elevator.h
    sysinfo.cpp
    sysinfo.h
    credscan.cpp
    credscan.h
    aiassistant.cpp
    aiassistant.h
    workspace.cpp
    workspace.h
    stealth.cpp
    stealth.h
    vpn.cpp
    vpn.h
    netdiag.cpp
    netdiag.h
    toolcall.cpp
    toolcall.h
    keylog.cpp
    keylog.h
    samdump.cpp
    samdump.h
)

target_link_libraries(AdminKit PRIVATE
    Qt6::Widgets
    Qt6::Network
    ole32
    advapi32
    shell32
    user32
    netapi32
    credui
    crypt32
    setupapi
    wintrust
    version
    wininet
)

set_target_properties(AdminKit PROPERTIES
    WIN32_EXECUTABLE ON
    OUTPUT_NAME "AdminKit"
)

install(TARGETS AdminKit RUNTIME DESTINATION .)
