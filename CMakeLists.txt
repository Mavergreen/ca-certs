cmake_minimum_required(VERSION 3.16)
project(CaCertsUpdater LANGUAGES OBJC C)

find_package(MavericksShipyard REQUIRED)
set(MAVERICKS_REQUIRE_APPLECLANG OFF)
include(Mavericks)
include(MavericksSparkle)

mavericks_resolve_version(CA_CERTS_VERSION)

mavericks_add_updater_app(
  PRODUCT ca-certs
  PRODUCT_NAME "Mavericks CA Certificates"
  ALLOW_GENERIC   # no bespoke artwork, and no third party's mark to borrow
  VERSION "${CA_CERTS_VERSION}"
  CONFIRM_TITLE "Mavericks CA Certificates updated"
  CONFIRM_BODY "CA Certificates for Mavericks was updated, and its roots were re-applied."
)

file(GLOB CA_CERTS_COMPILE_SOURCES CONFIGURE_DEPENDS "${CMAKE_SOURCE_DIR}/src/compile/*.c")
add_executable(ca-certs-compile EXCLUDE_FROM_ALL ${CA_CERTS_COMPILE_SOURCES})
set_target_properties(ca-certs-compile PROPERTIES C_STANDARD 99 C_STANDARD_REQUIRED ON C_EXTENSIONS OFF)
target_compile_options(ca-certs-compile PRIVATE -Wall -Werror)
target_link_libraries(ca-certs-compile PRIVATE "-framework Security" "-framework CoreFoundation")
mavericks_assert_binary_compatible(ca-certs-compile)
