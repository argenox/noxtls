# SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
# Test: application executables are written below the build directory that built them.
# Usage: cmake -DAPP_DIR=<dir> -DBUILD_DIR=<dir> -P NoxtlsCheckAppOutputDir.cmake
file(TO_CMAKE_PATH "${APP_DIR}/" _app)
file(TO_CMAKE_PATH "${BUILD_DIR}/" _build)
string(FIND "${_app}" "${_build}" _at)
if(NOT _at EQUAL 0)
  message(FATAL_ERROR "Application output ${APP_DIR} is outside the build directory ${BUILD_DIR}")
endif()
