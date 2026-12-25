cmake_minimum_required(VERSION 3.16)
project(NetactViewQt VERSION 0.5.0 LANGUAGES C CXX)
file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/version.txt" "${PROJECT_VERSION}\n")

include(GNUInstallDirs)
find_package(PkgConfig REQUIRED)
pkg_check_modules(GLIB REQUIRED IMPORTED_TARGET glib-2.0)
pkg_check_modules(GTOP REQUIRED IMPORTED_TARGET libgtop-2.0)
find_package(Qt6 6.2 REQUIRED COMPONENTS Widgets Concurrent Network DBus)
find_program(MSGFMT_EXECUTABLE msgfmt REQUIRED)
find_package(Python3 REQUIRED COMPONENTS Interpreter)
find_program(CLANG_EXECUTABLE clang REQUIRED)
pkg_check_modules(LIBBPF REQUIRED libbpf>=1.0 libelf)

set(TRANSLATION_FILES)
foreach(language et it pt ro ru)
    set(mo "${CMAKE_CURRENT_BINARY_DIR}/locale/${language}/LC_MESSAGES/netactview.mo")
    add_custom_command(OUTPUT "${mo}"
        COMMAND ${CMAKE_COMMAND} -E make_directory "${CMAKE_CURRENT_BINARY_DIR}/locale/${language}/LC_MESSAGES"
        COMMAND ${MSGFMT_EXECUTABLE} -o "${mo}" "${CMAKE_CURRENT_SOURCE_DIR}/legacy/po/${language}.po"
        DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/legacy/po/${language}.po")
    list(APPEND TRANSLATION_FILES "${mo}")
    install(FILES "${mo}" DESTINATION "${CMAKE_INSTALL_DATADIR}/locale/${language}/LC_MESSAGES")
endforeach()
add_custom_target(translations ALL DEPENDS ${TRANSLATION_FILES})

option(NETACTVIEW_INSTALL_HELPER "Install privileged helpers and polkit policies" OFF)
set(NETACTVIEW_HELPER_PATH "${CMAKE_INSTALL_FULL_LIBEXECDIR}/netactview-helper")
set(NETACTVIEW_DNS_CAPTURE_PATH "${CMAKE_INSTALL_FULL_LIBEXECDIR}/netactview-dns-history")
set(NETACTVIEW_OLD_DNS_CAPTURE_PATH "${CMAKE_INSTALL_FULL_LIBEXECDIR}/netactview-dns-capture")
set(NETACTVIEW_OLD_DNS_ATTRIBUTION_PATH "${CMAKE_INSTALL_FULL_LIBEXECDIR}/netactview-dns-attribution")
set(NETACTVIEW_BANDWIDTH_PATH "${CMAKE_INSTALL_FULL_LIBEXECDIR}/netactview-bandwidth")
set(NETACTVIEW_ACTIVITY_PATH "${CMAKE_INSTALL_FULL_LIBEXECDIR}/netactview-activity")
set(NETACTVIEW_POLKIT_ACTIONS_DIR "/usr/share/polkit-1/actions" CACHE PATH "System polkit action directory")
set(NETACTVIEW_POLICY_PATH "${NETACTVIEW_POLKIT_ACTIONS_DIR}/org.netactview.inspect.policy")
set(NETACTVIEW_DNS_POLICY_PATH "${NETACTVIEW_POLKIT_ACTIONS_DIR}/org.netactview.dns-capture.policy")
set(NETACTVIEW_BANDWIDTH_POLICY_PATH "${NETACTVIEW_POLKIT_ACTIONS_DIR}/org.netactview.bandwidth.policy")
set(NETACTVIEW_ACTIVITY_POLICY_PATH "${NETACTVIEW_POLKIT_ACTIONS_DIR}/org.netactview.activity.policy")
set(NETACTVIEW_OLD_DNS_ATTRIBUTION_POLICY_PATH
    "${NETACTVIEW_POLKIT_ACTIONS_DIR}/org.netactview.dns-attribution.policy")
foreach(path NETACTVIEW_HELPER_PATH NETACTVIEW_POLICY_PATH NETACTVIEW_DNS_CAPTURE_PATH NETACTVIEW_DNS_POLICY_PATH
             NETACTVIEW_OLD_DNS_CAPTURE_PATH NETACTVIEW_OLD_DNS_ATTRIBUTION_PATH
             NETACTVIEW_OLD_DNS_ATTRIBUTION_POLICY_PATH NETACTVIEW_BANDWIDTH_PATH
             NETACTVIEW_BANDWIDTH_POLICY_PATH NETACTVIEW_ACTIVITY_PATH NETACTVIEW_ACTIVITY_POLICY_PATH)
    if(NOT "${${path}}" MATCHES "^/[a-zA-Z0-9_./-]+$" OR "${${path}}" MATCHES "(^|/)\\.\\.(/|$)")
        message(FATAL_ERROR "Unsafe installation path: ${${path}}")
    endif()
endforeach()
configure_file(data/org.netactview.inspect.policy.in org.netactview.inspect.policy @ONLY)
configure_file(data/org.netactview.dns-capture.policy.in org.netactview.dns-capture.policy @ONLY)
file(READ "${CMAKE_CURRENT_BINARY_DIR}/org.netactview.inspect.policy" NETACTVIEW_POLICY_XML)
configure_file(helper/policy.h.in policy.h @ONLY)
file(READ "${CMAKE_CURRENT_BINARY_DIR}/org.netactview.dns-capture.policy" NETACTVIEW_DNS_POLICY_XML)
configure_file(helper/dns_policy.h.in dns_policy.h @ONLY)
configure_file(data/org.netactview.bandwidth.policy.in org.netactview.bandwidth.policy @ONLY)
file(READ "${CMAKE_CURRENT_BINARY_DIR}/org.netactview.bandwidth.policy" NETACTVIEW_BANDWIDTH_POLICY_XML)
configure_file(helper/bandwidth_policy.h.in bandwidth_policy.h @ONLY)
configure_file(data/org.netactview.activity.policy.in org.netactview.activity.policy @ONLY)
file(READ "${CMAKE_CURRENT_BINARY_DIR}/org.netactview.activity.policy" NETACTVIEW_ACTIVITY_POLICY_XML)
configure_file(helper/activity_policy.h.in activity_policy.h @ONLY)

add_library(netactview_backend STATIC
    legacy/src/filter.c legacy/src/net.c legacy/src/process.c legacy/src/utils.c)
target_include_directories(netactview_backend PUBLIC legacy/src)
target_link_libraries(netactview_backend PUBLIC PkgConfig::GLIB PkgConfig::GTOP)

add_executable(netactview-qt src/main.cpp src/mainwindow.cpp src/helpdialog.cpp src/bandwidth.cpp src/csv.cpp src/theme.cpp src/installer.cpp src/registration.cpp src/security.cpp src/privileged_process.cpp data/icons.qrc)
set_target_properties(netactview-qt PROPERTIES AUTOMOC ON AUTORCC ON)
target_compile_features(netactview-qt PRIVATE cxx_std_17)
target_compile_definitions(netactview-qt PRIVATE
    NETACTVIEW_HELPER_PATH="${NETACTVIEW_HELPER_PATH}"
    NETACTVIEW_POLICY_PATH="${NETACTVIEW_POLICY_PATH}"
    NETACTVIEW_DNS_CAPTURE_PATH="${NETACTVIEW_DNS_CAPTURE_PATH}"
    NETACTVIEW_DNS_POLICY_PATH="${NETACTVIEW_DNS_POLICY_PATH}"
    NETACTVIEW_BANDWIDTH_PATH="${NETACTVIEW_BANDWIDTH_PATH}"
    NETACTVIEW_BANDWIDTH_POLICY_PATH="${NETACTVIEW_BANDWIDTH_POLICY_PATH}"
    NETACTVIEW_ACTIVITY_PATH="${NETACTVIEW_ACTIVITY_PATH}"
    NETACTVIEW_ACTIVITY_POLICY_PATH="${NETACTVIEW_ACTIVITY_POLICY_PATH}"
    NETACTVIEW_VERSION="${PROJECT_VERSION}"
    NETACTVIEW_LOCALE_DIR="${CMAKE_INSTALL_FULL_DATADIR}/locale")
add_dependencies(netactview-qt translations)
target_link_libraries(netactview-qt PRIVATE netactview_backend Qt6::Widgets Qt6::Concurrent Qt6::Network Qt6::DBus)

add_executable(netactview-helper helper/main.cpp helper/install.cpp)
target_compile_features(netactview-helper PRIVATE cxx_std_17)
target_include_directories(netactview-helper PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
target_compile_definitions(netactview-helper PRIVATE
    NETACTVIEW_HELPER_PATH="${NETACTVIEW_HELPER_PATH}"
    NETACTVIEW_POLICY_PATH="${NETACTVIEW_POLICY_PATH}")
target_compile_options(netactview-helper PRIVATE -fstack-protector-strong)
target_link_options(netactview-helper PRIVATE -static-pie -Wl,-z,noexecstack)

# Process Bandwidth: eBPF socket counters (helper/bandwidth.bpf.c) loaded by a static helper.
set(BANDWIDTH_BPF_OBJECT "${CMAKE_CURRENT_BINARY_DIR}/bandwidth.bpf.o")
set(BANDWIDTH_BPF_HEADER "${CMAKE_CURRENT_BINARY_DIR}/bandwidth_blob.h")
add_custom_command(OUTPUT "${BANDWIDTH_BPF_OBJECT}"
    COMMAND "${CLANG_EXECUTABLE}" -O2 -g -target bpf "-I/usr/include/${CMAKE_LIBRARY_ARCHITECTURE}" -c
            "${CMAKE_CURRENT_SOURCE_DIR}/helper/bandwidth.bpf.c" -o "${BANDWIDTH_BPF_OBJECT}"
    DEPENDS helper/bandwidth.bpf.c
    VERBATIM)
add_custom_command(OUTPUT "${BANDWIDTH_BPF_HEADER}"
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tools/embed-bpf.py"
            "${BANDWIDTH_BPF_OBJECT}" "${BANDWIDTH_BPF_HEADER}" bandwidthBpfObject
    DEPENDS "${BANDWIDTH_BPF_OBJECT}" tools/embed-bpf.py
    VERBATIM)
add_executable(netactview-bandwidth helper/bandwidth.cpp "${BANDWIDTH_BPF_HEADER}")
target_compile_features(netactview-bandwidth PRIVATE cxx_std_17)
target_include_directories(netactview-bandwidth PRIVATE "${CMAKE_CURRENT_BINARY_DIR}" ${LIBBPF_INCLUDE_DIRS})
target_compile_options(netactview-bandwidth PRIVATE -fstack-protector-strong ${LIBBPF_CFLAGS_OTHER})
target_link_directories(netactview-bandwidth PRIVATE ${LIBBPF_STATIC_LIBRARY_DIRS})
target_link_libraries(netactview-bandwidth PRIVATE ${LIBBPF_STATIC_LIBRARIES})
target_link_options(netactview-bandwidth PRIVATE -static-pie -Wl,-z,noexecstack)

set(ACTIVITY_BPF_OBJECT "${CMAKE_CURRENT_BINARY_DIR}/activity.bpf.o")
set(ACTIVITY_BPF_HEADER "${CMAKE_CURRENT_BINARY_DIR}/activity_blob.h")
add_custom_command(OUTPUT "${ACTIVITY_BPF_OBJECT}"
    COMMAND "${CLANG_EXECUTABLE}" -O2 -g -target bpf "-I/usr/include/${CMAKE_LIBRARY_ARCHITECTURE}" -c
            "${CMAKE_CURRENT_SOURCE_DIR}/helper/activity.bpf.c" -o "${ACTIVITY_BPF_OBJECT}"
    DEPENDS helper/activity.bpf.c helper/activity_event.h VERBATIM)
add_custom_command(OUTPUT "${ACTIVITY_BPF_HEADER}"
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tools/embed-bpf.py"
            "${ACTIVITY_BPF_OBJECT}" "${ACTIVITY_BPF_HEADER}" activityBpfObject
    DEPENDS "${ACTIVITY_BPF_OBJECT}" tools/embed-bpf.py VERBATIM)
add_executable(netactview-activity helper/activity.cpp helper/activity_tracker.cpp "${ACTIVITY_BPF_HEADER}")
target_compile_features(netactview-activity PRIVATE cxx_std_17)
target_include_directories(netactview-activity PRIVATE "${CMAKE_CURRENT_BINARY_DIR}" ${LIBBPF_INCLUDE_DIRS})
target_compile_options(netactview-activity PRIVATE -fstack-protector-strong ${LIBBPF_CFLAGS_OTHER})
target_link_directories(netactview-activity PRIVATE ${LIBBPF_STATIC_LIBRARY_DIRS})
target_link_libraries(netactview-activity PRIVATE ${LIBBPF_STATIC_LIBRARIES})
target_link_options(netactview-activity PRIVATE -static-pie -Wl,-z,noexecstack)

set(DNS_ACTIVITY_HELPER_HEADER "${CMAKE_CURRENT_BINARY_DIR}/netactview_activity_helper.h")
add_custom_command(OUTPUT "${DNS_ACTIVITY_HELPER_HEADER}"
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tools/embed-helper.py"
            "$<TARGET_FILE:netactview-activity>" "${DNS_ACTIVITY_HELPER_HEADER}" netactviewActivityHelper
    DEPENDS netactview-activity tools/embed-helper.py VERBATIM)

set(DNS_BANDWIDTH_HELPER_HEADER "${CMAKE_CURRENT_BINARY_DIR}/netactview_bandwidth_helper.h")
add_custom_command(OUTPUT "${DNS_BANDWIDTH_HELPER_HEADER}"
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tools/embed-helper.py"
            "$<TARGET_FILE:netactview-bandwidth>" "${DNS_BANDWIDTH_HELPER_HEADER}" netactviewBandwidthHelper
    DEPENDS netactview-bandwidth tools/embed-helper.py
    VERBATIM)

set(DNS_CONNECTION_HELPER_HEADER "${CMAKE_CURRENT_BINARY_DIR}/netactview_connection_helper.h")
add_custom_command(OUTPUT "${DNS_CONNECTION_HELPER_HEADER}"
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tools/embed-helper.py"
            "$<TARGET_FILE:netactview-helper>" "${DNS_CONNECTION_HELPER_HEADER}"
    DEPENDS netactview-helper tools/embed-helper.py
    VERBATIM)

add_executable(netactview-dns-history helper/dns_capture.cpp helper/dns_attribution.cpp helper/install.cpp
    src/dns_pipeline.cpp src/dns_packet.cpp src/dns_tcp.cpp src/dns_message.cpp src/dns_tracker.cpp)
target_compile_features(netactview-dns-history PRIVATE cxx_std_17)
target_include_directories(netactview-dns-history PRIVATE src "${CMAKE_CURRENT_BINARY_DIR}")
target_compile_definitions(netactview-dns-history PRIVATE
    DNS_CAPTURE_BUILD=1
    NETACTVIEW_HELPER_PATH="${NETACTVIEW_DNS_CAPTURE_PATH}"
    NETACTVIEW_POLICY_PATH="${NETACTVIEW_DNS_POLICY_PATH}"
    NETACTVIEW_CONNECTION_HELPER_PATH="${NETACTVIEW_HELPER_PATH}"
    NETACTVIEW_CONNECTION_POLICY_PATH="${NETACTVIEW_POLICY_PATH}"
    NETACTVIEW_BANDWIDTH_PATH="${NETACTVIEW_BANDWIDTH_PATH}"
    NETACTVIEW_BANDWIDTH_POLICY_PATH="${NETACTVIEW_BANDWIDTH_POLICY_PATH}"
    NETACTVIEW_ACTIVITY_PATH="${NETACTVIEW_ACTIVITY_PATH}"
    NETACTVIEW_ACTIVITY_POLICY_PATH="${NETACTVIEW_ACTIVITY_POLICY_PATH}"
    NETACTVIEW_OLD_DNS_CAPTURE_PATH="${NETACTVIEW_OLD_DNS_CAPTURE_PATH}"
    NETACTVIEW_OLD_DNS_ATTRIBUTION_PATH="${NETACTVIEW_OLD_DNS_ATTRIBUTION_PATH}"
    NETACTVIEW_OLD_DNS_ATTRIBUTION_POLICY_PATH="${NETACTVIEW_OLD_DNS_ATTRIBUTION_POLICY_PATH}")
target_compile_options(netactview-dns-history PRIVATE -fstack-protector-strong)
target_link_options(netactview-dns-history PRIVATE -static-pie -Wl,-z,noexecstack)

set(DNS_BPF_OBJECT "${CMAKE_CURRENT_BINARY_DIR}/dns_attribution.bpf.o")
set(DNS_BPF_HEADER "${CMAKE_CURRENT_BINARY_DIR}/dns_attribution_blob.h")
add_custom_command(OUTPUT "${DNS_BPF_OBJECT}"
    COMMAND "${CLANG_EXECUTABLE}" -O2 -g -target bpf "-I/usr/include/${CMAKE_LIBRARY_ARCHITECTURE}" -c
            "${CMAKE_CURRENT_SOURCE_DIR}/helper/dns_attribution.bpf.c" -o "${DNS_BPF_OBJECT}"
    DEPENDS helper/dns_attribution.bpf.c
    VERBATIM)
add_custom_command(OUTPUT "${DNS_BPF_HEADER}"
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tools/embed-bpf.py"
            "${DNS_BPF_OBJECT}" "${DNS_BPF_HEADER}"
    DEPENDS "${DNS_BPF_OBJECT}" tools/embed-bpf.py
    VERBATIM)
target_sources(netactview-dns-history PRIVATE "${DNS_BPF_HEADER}")
target_sources(netactview-dns-history PRIVATE "${DNS_CONNECTION_HELPER_HEADER}" "${DNS_BANDWIDTH_HELPER_HEADER}"
    "${DNS_ACTIVITY_HELPER_HEADER}")
target_include_directories(netactview-dns-history PRIVATE ${LIBBPF_INCLUDE_DIRS})
target_link_directories(netactview-dns-history PRIVATE ${LIBBPF_STATIC_LIBRARY_DIRS})
target_compile_options(netactview-dns-history PRIVATE ${LIBBPF_CFLAGS_OTHER})
target_link_libraries(netactview-dns-history PRIVATE ${LIBBPF_STATIC_LIBRARIES})
if(NETACTVIEW_INSTALL_HELPER)
    install(TARGETS netactview-helper RUNTIME DESTINATION ${CMAKE_INSTALL_LIBEXECDIR})
    install(TARGETS netactview-dns-history RUNTIME DESTINATION ${CMAKE_INSTALL_LIBEXECDIR})
    install(TARGETS netactview-bandwidth RUNTIME DESTINATION ${CMAKE_INSTALL_LIBEXECDIR})
    install(TARGETS netactview-activity RUNTIME DESTINATION ${CMAKE_INSTALL_LIBEXECDIR})
    install(FILES "${CMAKE_CURRENT_BINARY_DIR}/org.netactview.activity.policy"
            DESTINATION "${NETACTVIEW_POLKIT_ACTIONS_DIR}")
    install(FILES "${CMAKE_CURRENT_BINARY_DIR}/org.netactview.bandwidth.policy"
            DESTINATION "${NETACTVIEW_POLKIT_ACTIONS_DIR}")
    install(FILES "${CMAKE_CURRENT_BINARY_DIR}/org.netactview.inspect.policy"
            DESTINATION "${NETACTVIEW_POLKIT_ACTIONS_DIR}")
    install(FILES "${CMAKE_CURRENT_BINARY_DIR}/org.netactview.dns-capture.policy"
            DESTINATION "${NETACTVIEW_POLKIT_ACTIONS_DIR}")
endif()

install(TARGETS netactview-qt RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(FILES data/netactview-qt.desktop DESTINATION ${CMAKE_INSTALL_DATADIR}/applications)
install(FILES data/icons/netactview-qt.png DESTINATION ${CMAKE_INSTALL_DATADIR}/pixmaps)

include(CTest)
if(BUILD_TESTING)
    add_executable(activity-tracker-test tests/activity_tracker_test.cpp helper/activity_tracker.cpp)
    target_compile_features(activity-tracker-test PRIVATE cxx_std_17)
    target_include_directories(activity-tracker-test PRIVATE helper)
    add_test(NAME activity-tracker COMMAND activity-tracker-test)
    add_executable(dns-message-test tests/dns_message_test.cpp src/dns_message.cpp)
    target_compile_features(dns-message-test PRIVATE cxx_std_17)
    target_include_directories(dns-message-test PRIVATE src)
    add_test(NAME dns-message COMMAND dns-message-test)
    add_executable(dns-tracker-test tests/dns_tracker_test.cpp src/dns_tracker.cpp)
    target_compile_features(dns-tracker-test PRIVATE cxx_std_17)
    target_include_directories(dns-tracker-test PRIVATE src)
    add_test(NAME dns-tracker COMMAND dns-tracker-test)
    add_executable(dns-tcp-test tests/dns_tcp_test.cpp src/dns_tcp.cpp)
    target_compile_features(dns-tcp-test PRIVATE cxx_std_17)
    target_include_directories(dns-tcp-test PRIVATE src)
    add_test(NAME dns-tcp COMMAND dns-tcp-test)
    add_executable(dns-packet-test tests/dns_packet_test.cpp src/dns_packet.cpp)
    target_compile_features(dns-packet-test PRIVATE cxx_std_17)
    target_include_directories(dns-packet-test PRIVATE src)
    add_test(NAME dns-packet COMMAND dns-packet-test)
    add_executable(dns-pipeline-test tests/dns_pipeline_test.cpp
        src/dns_pipeline.cpp src/dns_packet.cpp src/dns_tcp.cpp src/dns_message.cpp src/dns_tracker.cpp)
    target_compile_features(dns-pipeline-test PRIVATE cxx_std_17)
    target_include_directories(dns-pipeline-test PRIVATE src)
    add_test(NAME dns-pipeline COMMAND dns-pipeline-test)
    add_executable(bandwidth-test tests/bandwidth_test.cpp src/bandwidth.cpp)
    target_compile_features(bandwidth-test PRIVATE cxx_std_17)
    target_include_directories(bandwidth-test PRIVATE src helper)
    target_link_libraries(bandwidth-test PRIVATE Qt6::Core Qt6::Network)
    add_test(NAME bandwidth-parser COMMAND bandwidth-test)
    add_test(NAME version COMMAND netactview-qt --version)
    set_tests_properties(version PROPERTIES PASS_REGULAR_EXPRESSION "Net Activity Viewer ${PROJECT_VERSION}")
    find_package(Qt6 6.2 REQUIRED COMPONENTS Test)
    add_executable(qt-ui-test tests/qt_ui.cpp src/mainwindow.cpp src/helpdialog.cpp src/bandwidth.cpp src/csv.cpp src/theme.cpp src/installer.cpp src/registration.cpp src/security.cpp src/privileged_process.cpp)
    set_target_properties(qt-ui-test PROPERTIES AUTOMOC ON)
    target_compile_features(qt-ui-test PRIVATE cxx_std_17)
    target_compile_definitions(qt-ui-test PRIVATE
        NETACTVIEW_HELPER_PATH="${NETACTVIEW_HELPER_PATH}"
        NETACTVIEW_POLICY_PATH="${NETACTVIEW_POLICY_PATH}"
        NETACTVIEW_DNS_CAPTURE_PATH="${NETACTVIEW_DNS_CAPTURE_PATH}"
        NETACTVIEW_DNS_POLICY_PATH="${NETACTVIEW_DNS_POLICY_PATH}"
        NETACTVIEW_BANDWIDTH_PATH="${NETACTVIEW_BANDWIDTH_PATH}"
        NETACTVIEW_BANDWIDTH_POLICY_PATH="${NETACTVIEW_BANDWIDTH_POLICY_PATH}"
        NETACTVIEW_ACTIVITY_PATH="${NETACTVIEW_ACTIVITY_PATH}"
        NETACTVIEW_ACTIVITY_POLICY_PATH="${NETACTVIEW_ACTIVITY_POLICY_PATH}")
    target_include_directories(qt-ui-test PRIVATE src)
    target_link_libraries(qt-ui-test PRIVATE netactview_backend Qt6::Widgets Qt6::Concurrent Qt6::Network Qt6::Test Qt6::DBus)
    find_program(DBUS_RUN_SESSION_EXECUTABLE dbus-run-session)
    if(DBUS_RUN_SESSION_EXECUTABLE)
        add_test(NAME qt-ui COMMAND ${DBUS_RUN_SESSION_EXECUTABLE} -- $<TARGET_FILE:qt-ui-test>)
    else()
        add_test(NAME qt-ui COMMAND qt-ui-test)
    endif()
    set_tests_properties(qt-ui PROPERTIES ENVIRONMENT "QT_QPA_PLATFORM=offscreen")
    find_package(Python3 COMPONENTS Interpreter)
    if(Python3_Interpreter_FOUND)
        add_test(NAME helper-protocol
                 COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/helper_test.py $<TARGET_FILE:netactview-helper>)
        add_test(NAME dns-capture
                 COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/dns_capture_test.py $<TARGET_FILE:netactview-dns-history>)
        add_test(NAME dns-attribution-live
                 COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/dns_attribution_live_test.py
                         $<TARGET_FILE:netactview-dns-history>)
        set_tests_properties(dns-attribution-live PROPERTIES SKIP_RETURN_CODE 77)
        add_test(NAME dns-attribution-tcp-live
                 COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/dns_attribution_tcp_live_test.py
                         $<TARGET_FILE:netactview-dns-history>)
        set_tests_properties(dns-attribution-tcp-live PROPERTIES SKIP_RETURN_CODE 77)
        add_test(NAME bandwidth-helper
                 COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/bandwidth_helper_test.py
                         $<TARGET_FILE:netactview-bandwidth>)
        add_test(NAME activity-helper
                 COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/activity_helper_test.py
                         $<TARGET_FILE:netactview-activity>)
        add_test(NAME session-broker
                 COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/session_broker_test.py
                         $<TARGET_FILE:netactview-dns-history>)
        set_tests_properties(session-broker PROPERTIES SKIP_RETURN_CODE 77)
        add_test(NAME third-party-updater
                 COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/update_third_party_test.py)
    endif()
endif()
