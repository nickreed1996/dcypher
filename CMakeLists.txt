cmake_minimum_required(VERSION 3.16)
project(DCypher LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE RelWithDebInfo)
endif()

add_compile_options(-Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wno-sign-conversion
                    -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE)
add_link_options(-pie -Wl,-z,relro,-z,now)

# Dependencies. Debian/Ubuntu packages:
#   libsodium-dev libsqlcipher-dev libssl-dev libtss2-dev
# For libraries in another place, set CMAKE_PREFIX_PATH.
find_path(SODIUM_INCLUDE sodium.h REQUIRED)
find_library(SODIUM_LIB sodium REQUIRED)
find_path(SQLCIPHER_INCLUDE sqlcipher/sqlite3.h REQUIRED)
find_library(SQLCIPHER_LIB sqlcipher REQUIRED)
find_package(OpenSSL 3.0 REQUIRED)
find_package(Threads REQUIRED)

find_path(TSS2_INCLUDE tss2/tss2_esys.h)
find_library(TSS2_ESYS_LIB tss2-esys)
find_library(TSS2_TCTILDR_LIB tss2-tctildr)
find_library(TSS2_RC_LIB tss2-rc)
option(DCYPHER_TPM "Build the TPM 2.0 sealer (needs tpm2-tss)" ON)
if(DCYPHER_TPM AND TSS2_INCLUDE AND TSS2_ESYS_LIB AND TSS2_TCTILDR_LIB AND TSS2_RC_LIB)
  set(HAVE_TPM TRUE)
  message(STATUS "TPM 2.0 sealer: ON")
else()
  set(HAVE_TPM FALSE)
  message(WARNING "TPM 2.0 sealer: OFF (tpm2-tss not found). A desktop build must have it.")
endif()

add_library(dcypher_core STATIC
  core/util.cpp core/pad_format.cpp core/media.cpp core/sealer.cpp core/vault.cpp
  core/pad_store.cpp core/payload.cpp core/db.cpp core/messenger.cpp)
target_include_directories(dcypher_core PUBLIC core ${SODIUM_INCLUDE} ${SQLCIPHER_INCLUDE})
target_compile_definitions(dcypher_core PUBLIC SQLITE_HAS_CODEC)
target_link_libraries(dcypher_core PUBLIC ${SODIUM_LIB} ${SQLCIPHER_LIB} Threads::Threads)
if(HAVE_TPM)
  target_compile_definitions(dcypher_core PRIVATE DCYPHER_TPM)
  target_include_directories(dcypher_core PRIVATE ${TSS2_INCLUDE})
  target_link_libraries(dcypher_core PUBLIC ${TSS2_ESYS_LIB} ${TSS2_TCTILDR_LIB} ${TSS2_RC_LIB})
endif()

add_library(dcypher_net STATIC net/ws.cpp net/relay_client.cpp)
target_include_directories(dcypher_net PUBLIC net)
target_link_libraries(dcypher_net PUBLIC dcypher_core OpenSSL::SSL OpenSSL::Crypto)

add_executable(dcypher-server server/main.cpp server/server.cpp)
target_link_libraries(dcypher-server PRIVATE dcypher_net)

add_library(dcypher_app STATIC app/session.cpp)
target_include_directories(dcypher_app PUBLIC app)
target_link_libraries(dcypher_app PUBLIC dcypher_net)

add_executable(dcypher client/main.cpp)
target_link_libraries(dcypher PRIVATE dcypher_app)

# Desktop GUI (spec Section 9). Built only when Qt 6 is found.
option(DCYPHER_GUI "Build the Qt 6 desktop GUI" ON)
if(DCYPHER_GUI)
  find_package(Qt6 6.2 COMPONENTS Widgets Test QUIET)
  if(Qt6_FOUND)
    message(STATUS "Desktop GUI: ON (Qt ${Qt6_VERSION})")
    set(CMAKE_AUTOMOC ON)
    add_library(dcypher_gui STATIC
      gui/common.cpp gui/engine_host.cpp gui/unlock_dialog.cpp gui/main_window.cpp
      gui/conversation_view.cpp gui/import_dialog.cpp gui/settings_dialog.cpp gui/clipboard_guard.cpp)
    target_include_directories(dcypher_gui PUBLIC gui)
    target_link_libraries(dcypher_gui PUBLIC dcypher_app Qt6::Widgets)
    # Qt headers are not clean with -Wconversion and -Wshadow.
    target_compile_options(dcypher_gui PUBLIC -Wno-conversion -Wno-shadow)
    # The engine uses the names "slots" and "emit".
    target_compile_definitions(dcypher_gui PUBLIC QT_NO_KEYWORDS)

    add_executable(dcypher-gui gui/main.cpp)
    target_link_libraries(dcypher-gui PRIVATE dcypher_gui)

    # GUI smoke test: two clients and a relay server in one process.
    add_executable(dcypher-gui-smoke gui/smoke_test.cpp server/server.cpp)
    target_include_directories(dcypher-gui-smoke PRIVATE server)
    target_link_libraries(dcypher-gui-smoke PRIVATE dcypher_gui Qt6::Test)
    add_dependencies(dcypher-gui-smoke dcypher-mkpad)
    add_test(NAME gui-smoke COMMAND dcypher-gui-smoke)
    set_tests_properties(gui-smoke PROPERTIES ENVIRONMENT QT_QPA_PLATFORM=offscreen)
    set(CMAKE_AUTOMOC OFF)
  else()
    message(WARNING "Desktop GUI: OFF (Qt 6 Widgets not found; install qt6-base-dev)")
  endif()
endif()

# Test tool only. Real pads come from the user's dedicated hardware.
add_executable(dcypher-mkpad tools/mkpad.cpp)
target_link_libraries(dcypher-mkpad PRIVATE dcypher_core)
add_executable(dcypher-padcheck tools/padcheck.cpp)
target_link_libraries(dcypher-padcheck PRIVATE dcypher_core)
# Headless client for multi-machine tests.
add_executable(dcypher-bot tools/bot.cpp)
target_link_libraries(dcypher-bot PRIVATE dcypher_app)

enable_testing()
add_executable(dcypher-tests tests/main.cpp tests/test_core.cpp tests/test_engine.cpp tests/test_net.cpp
               server/server.cpp)
target_include_directories(dcypher-tests PRIVATE server tools)
target_link_libraries(dcypher-tests PRIVATE dcypher_app)
add_test(NAME all COMMAND dcypher-tests)
