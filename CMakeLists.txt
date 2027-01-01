cmake_minimum_required(VERSION 3.16)
project(pmpro C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
if(MSVC)
    add_compile_options(/W3 /O2 /D_CRT_SECURE_NO_WARNINGS)
else()
    add_compile_options(-Wall -Wextra -O2)
endif()

find_package(Threads REQUIRED)

# ---- platform HID transport libraries ----
set(PMPRO_HID_LIBS "")
if(WIN32)
    list(APPEND PMPRO_HID_LIBS setupapi hid)
endif()

# ---- GUI backend selection: auto | gtk4 | win32 | none ----
set(PMPRO_GUI "auto" CACHE STRING "GUI backend to build: auto, gtk4, win32, or none")
set_property(CACHE PMPRO_GUI PROPERTY STRINGS auto gtk4 win32 none)

if(PMPRO_GUI STREQUAL "none")
    set(PMPRO_SELECTED_GUI "none")
elseif(PMPRO_GUI STREQUAL "gtk4")
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(ADW REQUIRED libadwaita-1 gtk4)
    set(PMPRO_SELECTED_GUI "gtk4")
elseif(PMPRO_GUI STREQUAL "win32")
    if(NOT WIN32)
        message(FATAL_ERROR "PMPRO_GUI=win32 is only supported on Windows")
    endif()
    set(PMPRO_SELECTED_GUI "win32")
else() # auto
    find_package(PkgConfig QUIET)
    if(PkgConfig_FOUND)
        if(WIN32)
            pkg_check_modules(ADW QUIET libadwaita-1 gtk4)
        else()
            pkg_check_modules(ADW REQUIRED libadwaita-1 gtk4)
        endif()
    endif()
    if(ADW_FOUND)
        set(PMPRO_SELECTED_GUI "gtk4")
    elseif(WIN32)
        set(PMPRO_SELECTED_GUI "win32")
    else()
        message(FATAL_ERROR "GTK4 + libadwaita-1 not found (pass -DPMPRO_GUI=none for CLI-only build)")
    endif()
endif()
message(STATUS "PM-Pro GUI backend: ${PMPRO_SELECTED_GUI}")

# ---- vendored mfoc-hardnested Crypto-1 hardnested solver (GPLv3) ----
set(HN ${CMAKE_SOURCE_DIR}/src/hardnested)
add_library(hardnested STATIC
    ${HN}/cmdhfmfhard.c ${HN}/crapto1.c ${HN}/crypto1.c ${HN}/parity.c
    ${HN}/ui.c ${HN}/util.c ${HN}/util_posix.c
    ${HN}/hardnested/hardnested_bruteforce.c
    ${HN}/hardnested/hardnested_cpu_dispatch.c
    ${HN}/hardnested/tables.c
    ${HN}/hardnested/hardnested_bf_core_SSE2.c
    ${HN}/hardnested/hardnested_bf_core_AVX.c
    ${HN}/hardnested/hardnested_bf_core_AVX2.c
    ${HN}/hardnested/hardnested_bf_core_AVX512.c
    ${HN}/hardnested/hardnested_bitarray_core_SSE2.c
    ${HN}/hardnested/hardnested_bitarray_core_AVX.c
    ${HN}/hardnested/hardnested_bitarray_core_AVX2.c
    ${HN}/hardnested/hardnested_bitarray_core_AVX512.c)
target_include_directories(hardnested PUBLIC ${HN} ${HN}/hardnested)
target_compile_definitions(hardnested PRIVATE X86_SIMD)

if(MSVC)
    target_compile_options(hardnested PRIVATE /w /O2)
else()
    target_compile_options(hardnested PRIVATE -w -O2)
    if(MINGW)
        # Prevent Win64 SEH unwind tables from blocking 32/64-byte stack alignment
        # of bitslice_t vectors in AVX/AVX2/AVX512 cores (GCC bug #54412).
        target_compile_options(hardnested PRIVATE -fno-asynchronous-unwind-tables)
    endif()
    set_source_files_properties(
        ${HN}/hardnested/hardnested_bf_core_SSE2.c ${HN}/hardnested/hardnested_bitarray_core_SSE2.c
        PROPERTIES COMPILE_OPTIONS "-mmmx;-msse2")
    set_source_files_properties(
        ${HN}/hardnested/hardnested_bf_core_AVX.c ${HN}/hardnested/hardnested_bitarray_core_AVX.c
        PROPERTIES COMPILE_OPTIONS "-mmmx;-msse2;-mavx")
    set_source_files_properties(
        ${HN}/hardnested/hardnested_bf_core_AVX2.c ${HN}/hardnested/hardnested_bitarray_core_AVX2.c
        PROPERTIES COMPILE_OPTIONS "-mmmx;-msse2;-mavx;-mavx2")
    set_source_files_properties(
        ${HN}/hardnested/hardnested_bf_core_AVX512.c ${HN}/hardnested/hardnested_bitarray_core_AVX512.c
        PROPERTIES COMPILE_OPTIONS "-mmmx;-msse2;-mavx;-mavx2;-mavx512f")
endif()

find_package(LibLZMA QUIET)
if(LibLZMA_FOUND)
    target_link_libraries(hardnested PUBLIC Threads::Threads LibLZMA::LibLZMA)
else()
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(LZMA REQUIRED IMPORTED_TARGET liblzma)
    target_link_libraries(hardnested PUBLIC Threads::Threads PkgConfig::LZMA)
endif()
if(UNIX)
    target_link_libraries(hardnested PUBLIC m)
endif()

# ---- shared core sources ----
set(PMPRO_CORE_SRCS
    src/hidraw.c
    src/protocol.c
    src/furui.c
    src/session.c
    src/crypto1.c
    src/crack.c
    src/hardnested_glue.c
    src/nested.c
    src/dump.c
    src/ndef.c)

# ---- GUI executable (pmpro) ----
if(PMPRO_SELECTED_GUI STREQUAL "gtk4")
    find_program(GLIB_COMPILE_RESOURCES glib-compile-resources REQUIRED)
    set(ICON_GRESOURCE ${CMAKE_BINARY_DIR}/icon_resources.c)
    add_custom_command(
        OUTPUT ${ICON_GRESOURCE}
        COMMAND ${GLIB_COMPILE_RESOURCES}
                --target=${ICON_GRESOURCE} --generate-source
                --sourcedir=${CMAKE_SOURCE_DIR}/data
                ${CMAKE_SOURCE_DIR}/data/icons.gresource.xml
        DEPENDS ${CMAKE_SOURCE_DIR}/data/icons.gresource.xml
                ${CMAKE_SOURCE_DIR}/data/com.furui.pmpro.svg
        COMMENT "Compiling icon GResource")

    set(PMPRO_WIN_RES "")
    if(WIN32)
        set(PMPRO_WIN_RES data/pmpro.rc)
    endif()
    add_executable(pmpro src/app.c src/controller.c ${PMPRO_CORE_SRCS} ${ICON_GRESOURCE} ${PMPRO_WIN_RES})
    target_include_directories(pmpro PRIVATE ${ADW_INCLUDE_DIRS} src)
    target_link_directories(pmpro PRIVATE ${ADW_LIBRARY_DIRS})
    target_link_libraries(pmpro PRIVATE ${ADW_LIBRARIES} hardnested ${PMPRO_HID_LIBS})
    target_compile_options(pmpro PRIVATE ${ADW_CFLAGS_OTHER})
    if(WIN32)
        set_target_properties(pmpro PROPERTIES WIN32_EXECUTABLE TRUE)
        if(MSVC)
            target_link_options(pmpro PRIVATE /ENTRY:mainCRTStartup)
        endif()
    endif()
elseif(PMPRO_SELECTED_GUI STREQUAL "win32")
    add_executable(pmpro WIN32 src/app_win32.c src/controller.c ${PMPRO_CORE_SRCS} data/pmpro.rc)
    target_include_directories(pmpro PRIVATE src)
    target_link_libraries(pmpro PRIVATE hardnested ${PMPRO_HID_LIBS}
                          comctl32 comdlg32 gdi32 user32 shell32)
    if(MSVC)
        target_link_options(pmpro PRIVATE /ENTRY:mainCRTStartup)
    endif()
endif()

# ---- CLI tools (no GTK) — protocol control + RE probe ----
add_executable(pmctl src/pmctl.c ${PMPRO_CORE_SRCS})
target_include_directories(pmctl PRIVATE src)
target_link_libraries(pmctl PRIVATE hardnested ${PMPRO_HID_LIBS})

add_executable(pmprobe src/probe.c src/hidraw.c src/protocol.c)
target_include_directories(pmprobe PRIVATE src)
target_link_libraries(pmprobe PRIVATE ${PMPRO_HID_LIBS})

# ---- Bundle MinGW runtime DLLs next to executables for standalone runs ----
if(MINGW)
    get_filename_component(MINGW_BIN_DIR "${CMAKE_C_COMPILER}" DIRECTORY)
    foreach(DLL_NAME liblzma-5.dll libwinpthread-1.dll libgcc_s_seh-1.dll)
        if(EXISTS "${MINGW_BIN_DIR}/${DLL_NAME}")
            add_custom_command(TARGET pmctl POST_BUILD
                COMMAND ${CMAKE_COMMAND} -E copy_if_different
                        "${MINGW_BIN_DIR}/${DLL_NAME}" "${CMAKE_BINARY_DIR}/${DLL_NAME}"
                COMMENT "Copying runtime ${DLL_NAME}")
        endif()
    endforeach()
endif()

# ---- Self-tests (cipher, recovery, dump, NDEF, protocol, SIMD hardnested) ----
add_executable(test_cipher     tests/test_cipher.c     src/crypto1.c)
add_executable(test_recovery   tests/test_recovery.c   src/crypto1.c)
add_executable(test_dump       tests/test_dump.c       src/dump.c src/protocol.c)
add_executable(test_ndef       tests/test_ndef.c       src/ndef.c)
add_executable(test_protocol   tests/test_protocol.c   src/furui.c)
add_executable(test_hardnested tests/test_hardnested.c)
target_include_directories(test_cipher     PRIVATE src)
target_include_directories(test_recovery   PRIVATE src)
target_include_directories(test_dump       PRIVATE src)
target_include_directories(test_ndef       PRIVATE src)
target_include_directories(test_protocol   PRIVATE src)
target_include_directories(test_hardnested PRIVATE src)
target_link_libraries(test_hardnested PRIVATE hardnested)

enable_testing()
add_test(NAME cipher     COMMAND test_cipher)
add_test(NAME recovery   COMMAND test_recovery)
add_test(NAME dump       COMMAND test_dump)
add_test(NAME ndef       COMMAND test_ndef)
add_test(NAME protocol   COMMAND test_protocol)
add_test(NAME hardnested COMMAND test_hardnested)

# ---- Install rules ----
if(TARGET pmpro)
    install(TARGETS pmpro RUNTIME DESTINATION bin)
endif()
install(TARGETS pmctl pmprobe RUNTIME DESTINATION bin)

if(UNIX AND NOT APPLE)
    install(FILES data/com.furui.pmpro.desktop DESTINATION share/applications)
    install(FILES data/com.furui.pmpro.svg
            DESTINATION share/icons/hicolor/scalable/apps)

    # Refresh the desktop + icon caches after a system install (best-effort).
    install(CODE "
      execute_process(COMMAND update-desktop-database \"\$ENV{DESTDIR}${CMAKE_INSTALL_PREFIX}/share/applications\" ERROR_QUIET)
      execute_process(COMMAND gtk-update-icon-cache -f -t \"\$ENV{DESTDIR}${CMAKE_INSTALL_PREFIX}/share/icons/hicolor\" ERROR_QUIET)
    ")
endif()
