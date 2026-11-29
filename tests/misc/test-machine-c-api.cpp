// Copyright Cartesi and individual authors (see AUTHORS)
// SPDX-License-Identifier: LGPL-3.0-or-later
//
// This program is free software: you can redistribute it and/or modify it under
// the terms of the GNU Lesser General Public License as published by the Free
// Software Foundation, either version 3 of the License, or (at your option) any
// later version.
//
// This program is distributed in the hope that it will be useful, but WITHOUT ANY
// WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A
// PARTICULAR PURPOSE. See the GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License along
// with this program (see COPYING). If not, see <https://www.gnu.org/licenses/>.
//

#if defined(__clang__) && defined(__APPLE__)
#if !defined(__ENVIRONMENT_OS_VERSION_MIN_REQUIRED__) && defined(__ENVIRONMENT_MAC_OS_X_VERSION_MIN_REQUIRED__)
#define __ENVIRONMENT_OS_VERSION_MIN_REQUIRED__ __ENVIRONMENT_MAC_OS_X_VERSION_MIN_REQUIRED__
#endif
#endif

#define BOOST_TEST_MODULE Machine C API test // NOLINT(cppcoreguidelines-macro-usage)
#define BOOST_TEST_NO_OLD_TOOLS

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-parameter"
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
#include <boost/endian/conversion.hpp>
#include <boost/test/included/unit_test.hpp>
#pragma GCC diagnostic pop

#define JSON_HAS_FILESYSTEM 0
#include <json.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <limits>
#include <memory>
#include <new>
#include <optional>
#include <stdexcept>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

#include <base64.hpp>
#include <cm-filesystem.h>
#include <cm-jsonrpc.h>
#include <cm.h>
#include <keccak-256-hasher.hpp>
#include <page-hash-tree-cache.hpp>
#include <riscv-constants.hpp>
#include <scope-exit.hpp>
#include <uarch-constants.hpp>
#include <uarch-pristine.hpp>

#include "test-utils.h"
#include "uarch-solidity-compat.hpp"

// Returns a path (under a per-process temp directory created once via mkdtemp), so concurrent
// runs of this binary (test-c-api and test-c-api-remote) do not collide on shared files.
// The directory and everything in it are removed when the process exits.
static std::string unique_temp_path(const std::string &name) {
    static const std::filesystem::path base = [] {
        std::string tmpl = (std::filesystem::temp_directory_path() / "cartesi-c-api-XXXXXX").string();
        if (mkdtemp(tmpl.data()) == nullptr) {
            throw std::runtime_error("mkdtemp failed");
        }
        return std::filesystem::path(tmpl);
    }();
    static const auto remove_base = cartesi::scope_exit([] {
        std::error_code ec;
        std::filesystem::remove_all(base, ec);
    });
    return (base / name).string();
}

// Number of allocations that succeed before one fails with std::bad_alloc, or a negative number if none fails.
// The counter keeps decreasing past the failure, so it is negative after an allocation failed.
// NOLINTNEXTLINE(cppcoreguidelines-avoid-non-const-global-variables)
static std::atomic<int64_t> g_allocations_before_failure{-1};

static void *allocate(std::size_t size, std::size_t alignment) {
    if (g_allocations_before_failure.load(std::memory_order_relaxed) >= 0 &&
        g_allocations_before_failure.fetch_sub(1, std::memory_order_relaxed) == 0) {
        throw std::bad_alloc{};
    }
    void *ptr = nullptr;
    // NOLINTNEXTLINE(cppcoreguidelines-no-malloc,hicpp-no-malloc)
    if (posix_memalign(&ptr, std::max(alignment, sizeof(void *)), std::max<std::size_t>(size, 1)) != 0) {
        throw std::bad_alloc{};
    }
    return ptr;
}

// The test binary links the emulator statically, so these replace the allocations of the emulator as well
void *operator new(std::size_t size) {
    return allocate(size, __STDCPP_DEFAULT_NEW_ALIGNMENT__);
}
void *operator new[](std::size_t size) {
    return allocate(size, __STDCPP_DEFAULT_NEW_ALIGNMENT__);
}
void *operator new(std::size_t size, std::align_val_t alignment) {
    return allocate(size, static_cast<std::size_t>(alignment));
}
void *operator new[](std::size_t size, std::align_val_t alignment) {
    return allocate(size, static_cast<std::size_t>(alignment));
}
// NOLINTBEGIN(cppcoreguidelines-no-malloc,hicpp-no-malloc)
void operator delete(void *ptr) noexcept {
    std::free(ptr);
}
void operator delete[](void *ptr) noexcept {
    std::free(ptr);
}
void operator delete(void *ptr, std::size_t /*size*/) noexcept {
    std::free(ptr);
}
void operator delete[](void *ptr, std::size_t /*size*/) noexcept {
    std::free(ptr);
}
void operator delete(void *ptr, std::align_val_t /*alignment*/) noexcept {
    std::free(ptr);
}
void operator delete[](void *ptr, std::align_val_t /*alignment*/) noexcept {
    std::free(ptr);
}
void operator delete(void *ptr, std::size_t /*size*/, std::align_val_t /*alignment*/) noexcept {
    std::free(ptr);
}
void operator delete[](void *ptr, std::size_t /*size*/, std::align_val_t /*alignment*/) noexcept {
    std::free(ptr);
}
// NOLINTEND(cppcoreguidelines-no-malloc,hicpp-no-malloc)

// NOLINTBEGIN(cppcoreguidelines-avoid-do-while,cppcoreguidelines-non-private-member-variables-in-classes)

// Boost uses __COUNTER__ which Clang flags as a C2y extension
#ifdef __clang__
#pragma clang diagnostic ignored "-Wc2y-extensions"
#endif

// NOLINTNEXTLINE
#define BOOST_AUTO_TEST_CASE_NOLINT(...) BOOST_AUTO_TEST_CASE(__VA_ARGS__)
// NOLINTNEXTLINE
#define BOOST_FIXTURE_TEST_CASE_NOLINT(...) BOOST_FIXTURE_TEST_CASE(__VA_ARGS__)

// When CARTESI_JSONRPC_TEST_REMOTE is set to the cartesi-jsonrpc-machine binary,
// a single server is spawned once and all tests run against it over the network.
// The server can hold at most one machine, so every wrapper destroys any existing
// machine before creating or loading a new one.
static cm_machine *g_server = nullptr; // NOLINT(cppcoreguidelines-avoid-non-const-global-variables)

struct remote_server_global_fixture {
    remote_server_global_fixture() {
        const char *server_bin = std::getenv("CARTESI_JSONRPC_TEST_REMOTE");
        if (server_bin == nullptr || server_bin[0] == '\0') {
            return;
        }
        // cm_jsonrpc_spawn_server() locates the binary via CARTESI_JSONRPC_MACHINE.
        // NOLINTNEXTLINE(cert-env33-c)
        setenv("CARTESI_JSONRPC_MACHINE", server_bin, 1);
        const char *bound = nullptr;
        if (cm_jsonrpc_spawn_server("127.0.0.1:0", 15000, &g_server, &bound, nullptr) != CM_ERROR_OK) {
            std::cerr << "WARNING: cm_jsonrpc_spawn_server: " << cm_get_last_error_message() << "\n";
            g_server = nullptr;
        }
    }
    ~remote_server_global_fixture() {
        if (g_server == nullptr) {
            return;
        }
        cm_jsonrpc_set_cleanup_call(g_server, CM_JSONRPC_SHUTDOWN);
        cm_delete(g_server);
        g_server = nullptr;
    }
    remote_server_global_fixture(const remote_server_global_fixture &) = delete;
    remote_server_global_fixture(remote_server_global_fixture &&) = delete;
    remote_server_global_fixture &operator=(const remote_server_global_fixture &) = delete;
    remote_server_global_fixture &operator=(remote_server_global_fixture &&) = delete;
};
BOOST_GLOBAL_FIXTURE(remote_server_global_fixture);

namespace {

// Creates a machine: remotely on g_server when active, locally otherwise.
// Any existing machine on the server is destroyed first (the server holds at most one).
// Falls back to cm_create_new when out is null (local-only null-output tests).
cm_error test_create_new(const char *config, const char *runtime, const char *dir, cm_machine **out) {
    if (g_server != nullptr && out != nullptr) {
        cm_destroy(g_server); // defensive: evict any leftover machine
        *out = g_server;
        return cm_create(g_server, config, runtime, dir, CM_SHARING_ALL);
    }
    return cm_create_new(config, runtime, dir, CM_SHARING_ALL, out);
}

// Loads a machine from disk: remotely on g_server when active, locally otherwise.
// Falls back to cm_load_new when out is null (local-only null-output tests).
cm_error test_load_new(const char *dir, const char *runtime, cm_sharing_mode sharing, cm_machine **out) {
    if (g_server != nullptr && out != nullptr) {
        cm_destroy(g_server);
        *out = g_server;
        return cm_load(g_server, dir, runtime, sharing);
    }
    return cm_load_new(dir, runtime, sharing, out);
}

// Deletes a machine handle: for the shared server handle, destroys the machine
// but keeps the server alive; for a local handle, calls cm_delete as usual.
void test_delete(cm_machine **m) {
    if (*m == nullptr) {
        return;
    }
    if (*m == g_server) {
        cm_destroy(*m); // wipe machine state on server, keep handle alive
    } else {
        cm_delete(*m); // local handle: free it
    }
    *m = nullptr;
}

} // namespace

BOOST_AUTO_TEST_CASE_NOLINT(rollup_constants_test) {
    BOOST_CHECK_EQUAL(CM_ROLLUP_LOG2_MAX_MCYCLES_PER_ADVANCE_STATE, 48);
    BOOST_CHECK_EQUAL(CM_ROLLUP_LOG2_MAX_UARCH_CYCLES_PER_MCYCLE, 20);
    BOOST_CHECK_EQUAL(CM_ROLLUP_LOG2_MAX_OUTPUT_COUNT, 63);
    BOOST_CHECK_EQUAL(CM_ROLLUP_LOG2_MAX_ADVANCE_STATES_PER_EPOCH, 24);
    BOOST_CHECK_EQUAL(CM_UARCH_CYCLE_MAX, (UINT64_C(1) << CM_ROLLUP_LOG2_MAX_UARCH_CYCLES_PER_MCYCLE) - 1);
}

BOOST_AUTO_TEST_CASE_NOLINT(delete_machine_null_test) {
    BOOST_CHECK_NO_THROW(cm_delete(nullptr));
}

BOOST_AUTO_TEST_CASE_NOLINT(json_uint64_float_boundary_test) {
    const std::string key = "value";
    for (const std::string literal : {"18446744073709551616", "18446744073709551616.0", "18446744073709552000"}) {
        const auto json = nlohmann::json::parse("{\"value\":" + literal + "}");
        uint64_t value = 42;
        BOOST_CHECK_THROW(cartesi::ju_get_opt_field(json, key, value), std::invalid_argument);
        BOOST_CHECK_EQUAL(value, 42);
    }
    uint64_t value = 0;
    cartesi::ju_get_opt_field(nlohmann::json::parse(R"({"value":18446744073709551615})"), key, value);
    BOOST_CHECK_EQUAL(value, UINT64_MAX);
    cartesi::ju_get_opt_field(nlohmann::json::parse(R"({"value":18446744073709549568.0})"), key, value);
    BOOST_CHECK_EQUAL(value, UINT64_C(18446744073709549568));
}

BOOST_AUTO_TEST_CASE_NOLINT(json_int64_float_boundary_test) {
    const std::string key = "value";
    for (const std::string literal : {"9223372036854775808.0", "9.223372036854776e18"}) {
        const auto json = nlohmann::json::parse("{\"value\":" + literal + "}");
        int64_t value = 42;
        BOOST_CHECK_THROW(cartesi::ju_get_opt_field(json, key, value), std::invalid_argument);
        BOOST_CHECK_EQUAL(value, 42);
    }
    int64_t value = 0;
    cartesi::ju_get_opt_field(nlohmann::json::parse(R"({"value":9223372036854775807})"), key, value);
    BOOST_CHECK_EQUAL(value, INT64_MAX);
    cartesi::ju_get_opt_field(nlohmann::json::parse(R"({"value":9223372036854774784.0})"), key, value);
    BOOST_CHECK_EQUAL(value, INT64_C(9223372036854774784));
    cartesi::ju_get_opt_field(nlohmann::json::parse(R"({"value":-9223372036854775808.0})"), key, value);
    BOOST_CHECK_EQUAL(value, INT64_MIN);
}

BOOST_AUTO_TEST_CASE_NOLINT(back_merkle_tree_size_validation_test) {
    const auto hash_function = cartesi::hash_function_type::keccak256;
    for (const int log2_max_leaves : {-1, 64, std::numeric_limits<int>::max()}) {
        BOOST_CHECK_THROW(cartesi::back_merkle_tree(log2_max_leaves, hash_function), std::out_of_range);
    }
    const std::string key = "partial_bundle";
    nlohmann::json json = {{key,
        {{"log2_max_leaves", 0}, {"hash_function", "keccak256"}, {"leaf_count", 0},
            {"context", nlohmann::json::array()}}}};
    for (const int log2_max_leaves : {0, 63}) {
        cartesi::back_merkle_tree tree{log2_max_leaves, hash_function};
        BOOST_CHECK_EQUAL(tree.get_log2_max_leaves(), log2_max_leaves);
        BOOST_CHECK_EQUAL(tree.get_max_leaves(), UINT64_C(1) << log2_max_leaves);
        json[key]["log2_max_leaves"] = log2_max_leaves;
        std::optional<cartesi::back_merkle_tree> parsed;
        BOOST_REQUIRE_NO_THROW(cartesi::ju_get_opt_field(json, key, parsed));
        BOOST_REQUIRE(parsed.has_value());
        BOOST_CHECK_EQUAL(parsed->get_log2_max_leaves(), log2_max_leaves);
    }
    json[key]["log2_max_leaves"] = 64;
    std::optional<cartesi::back_merkle_tree> parsed;
    BOOST_CHECK_THROW(cartesi::ju_get_opt_field(json, key, parsed), std::out_of_range);
    for (const uint64_t log2_max_leaves :
        {uint64_t{std::numeric_limits<int>::max()} + 1, UINT64_C(1) << 32, (UINT64_C(1) << 32) + 63, UINT64_MAX}) {
        json[key]["log2_max_leaves"] = log2_max_leaves;
        BOOST_CHECK_THROW(cartesi::ju_get_opt_field(json, key, parsed), std::domain_error);
    }
}

BOOST_AUTO_TEST_CASE_NOLINT(clone_empty_remote_cleanup_test) {
    using machine_ptr = std::unique_ptr<cm_machine, decltype(&cm_delete)>;
    const char *config = R"({"ram":{"length":4096},"hash_tree":{"phtc_size":32}})";
    for (const auto policy : {CM_JSONRPC_NOTHING, CM_JSONRPC_DESTROY, CM_JSONRPC_SHUTDOWN}) {
        for (const bool source_empty : {false, true}) {
            for (const std::string operation : {"create", "failed_create", "failed_load"}) {
                BOOST_TEST_CONTEXT("cleanup=" << policy << ", empty=" << source_empty << ", operation=" << operation) {
                    cm_machine *raw_parent = nullptr;
                    const char *address = nullptr;
                    BOOST_REQUIRE_EQUAL(cm_jsonrpc_spawn_server("127.0.0.1:0", 5000, &raw_parent, &address, nullptr),
                        CM_ERROR_OK);
                    machine_ptr parent{raw_parent, &cm_delete};
                    const std::string parent_address = address;
                    if (!source_empty) {
                        BOOST_REQUIRE_EQUAL(cm_create(parent.get(), config, nullptr, nullptr, CM_SHARING_ALL),
                            CM_ERROR_OK);
                    }

                    cm_machine *raw_source = nullptr;
                    BOOST_REQUIRE_EQUAL(cm_jsonrpc_connect_server(parent_address.c_str(), 5000, &raw_source),
                        CM_ERROR_OK);
                    machine_ptr source{raw_source, &cm_delete};
                    BOOST_REQUIRE_EQUAL(cm_jsonrpc_set_cleanup_call(source.get(), policy), CM_ERROR_OK);
                    BOOST_REQUIRE_EQUAL(cm_jsonrpc_set_timeout(source.get(), 1234), CM_ERROR_OK);

                    cm_machine *raw_clone = nullptr;
                    BOOST_REQUIRE_EQUAL(cm_clone_empty(source.get(), &raw_clone), CM_ERROR_OK);
                    machine_ptr clone{raw_clone, &cm_delete};
                    BOOST_REQUIRE_EQUAL(cm_jsonrpc_get_server_address(clone.get(), &address), CM_ERROR_OK);
                    const std::string clone_address = address;
                    BOOST_CHECK_NE(clone_address, parent_address);

                    // Ensure a regression cannot leave the clone's server running after the test.
                    cm_machine *raw_observer = nullptr;
                    BOOST_REQUIRE_EQUAL(cm_jsonrpc_connect_server(clone_address.c_str(), 5000, &raw_observer),
                        CM_ERROR_OK);
                    machine_ptr observer{raw_observer, &cm_delete};
                    BOOST_REQUIRE_EQUAL(cm_jsonrpc_set_cleanup_call(observer.get(), CM_JSONRPC_SHUTDOWN), CM_ERROR_OK);
                    BOOST_REQUIRE_EQUAL(cm_jsonrpc_set_timeout(observer.get(), 1234), CM_ERROR_OK);

                    int64_t timeout = -1;
                    cm_jsonrpc_cleanup_call cleanup = CM_JSONRPC_NOTHING;
                    BOOST_REQUIRE_EQUAL(cm_jsonrpc_get_timeout(clone.get(), &timeout), CM_ERROR_OK);
                    BOOST_REQUIRE_EQUAL(cm_jsonrpc_get_cleanup_call(clone.get(), &cleanup), CM_ERROR_OK);
                    BOOST_CHECK_EQUAL(timeout, 1234);
                    BOOST_CHECK_EQUAL(cleanup, CM_JSONRPC_SHUTDOWN);
                    bool empty = false;
                    BOOST_REQUIRE_EQUAL(cm_is_empty(clone.get(), &empty), CM_ERROR_OK);
                    BOOST_CHECK(empty);
                    if (operation == "create") {
                        BOOST_REQUIRE_EQUAL(cm_create(clone.get(), config, nullptr, nullptr, CM_SHARING_ALL),
                            CM_ERROR_OK);
                    } else if (operation == "failed_create") {
                        BOOST_CHECK_EQUAL(
                            cm_create(clone.get(), R"({"ram":{"length":0}})", nullptr, nullptr, CM_SHARING_ALL),
                            CM_ERROR_INVALID_ARGUMENT);
                    } else {
                        BOOST_CHECK_EQUAL(cm_load(clone.get(), "/unknown_dir", nullptr, CM_SHARING_NONE),
                            CM_ERROR_RUNTIME_ERROR);
                    }
                    clone.reset();
                    BOOST_CHECK_NE(cm_is_empty(observer.get(), &empty), CM_ERROR_OK);
                    BOOST_REQUIRE_EQUAL(cm_is_empty(parent.get(), &empty), CM_ERROR_OK);
                    BOOST_CHECK_EQUAL(empty, source_empty);
                }
            }
        }
    }
}

BOOST_AUTO_TEST_CASE_NOLINT(get_default_machine_config_basic_test) {
    const char *config{};
    cm_error error_code = cm_get_default_config(nullptr, &config);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::string(""), std::string(cm_get_last_error_message()));
    BOOST_TEST_CHECK(config != nullptr);
}

class default_machine_fixture {
public:
    default_machine_fixture() {
        const char *config{};
        cm_get_default_config(nullptr, &config);
        _default_machine_config = config;
    }

    ~default_machine_fixture() {
        test_delete(&_machine);
    }

    default_machine_fixture(const default_machine_fixture &other) = delete;
    default_machine_fixture(default_machine_fixture &&other) noexcept = delete;
    default_machine_fixture &operator=(const default_machine_fixture &other) = delete;
    default_machine_fixture &operator=(default_machine_fixture &&other) noexcept = delete;

protected:
    cm_machine *_machine{};
    std::string _default_machine_config;
};

BOOST_FIXTURE_TEST_CASE_NOLINT(load_machine_unknown_dir_test, default_machine_fixture) {
    cm_error error_code = test_load_new("/unknown_dir", nullptr, CM_SHARING_NONE, &_machine);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_RUNTIME_ERROR);

    std::string result = cm_get_last_error_message();
    BOOST_REQUIRE(result.find("unable to read file '/unknown_dir/config.json'") == 0);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(load_machine_null_path_test, default_machine_fixture) {
    cm_error error_code = test_load_new(nullptr, nullptr, CM_SHARING_NONE, &_machine);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);

    std::string result = cm_get_last_error_message();
    BOOST_REQUIRE(result.find("invalid dir") == 0);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(create_machine_null_config_test, default_machine_fixture) {
    cm_error error_code = test_create_new(nullptr, nullptr, nullptr, &_machine);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);
    std::string result = cm_get_last_error_message();
    std::string origin("invalid machine configuration");
    BOOST_CHECK_EQUAL(origin, result);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(create_machine_default_machine_test, default_machine_fixture) {
    cm_error error_code = test_create_new(_default_machine_config.c_str(), nullptr, nullptr, &_machine);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);
    BOOST_REQUIRE_EQUAL(std::string(cm_get_last_error_message()), std::string("RAM length cannot be zero"));
}

// NOLINTNEXTLINE(cppcoreguidelines-special-member-functions)
class incomplete_machine_fixture : public default_machine_fixture {
public:
    incomplete_machine_fixture() {
        const char *config{};
        cm_get_default_config(nullptr, &config);
        _machine_config = nlohmann::json::parse(config);
        _machine_config["ram"]["length"] = 1 << 20;
    }
    ~incomplete_machine_fixture() = default;

    incomplete_machine_fixture(const incomplete_machine_fixture &other) = delete;
    incomplete_machine_fixture(incomplete_machine_fixture &&other) noexcept = delete;
    incomplete_machine_fixture &operator=(const incomplete_machine_fixture &other) = delete;
    incomplete_machine_fixture &operator=(incomplete_machine_fixture &&other) noexcept = delete;

protected:
    nlohmann::json _machine_config;
};

BOOST_FIXTURE_TEST_CASE_NOLINT(create_machine_null_machine_test, incomplete_machine_fixture) {
    const auto dumped_config = _machine_config.dump();
    cm_error error_code = test_create_new(dumped_config.c_str(), nullptr, nullptr, nullptr);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);

    std::string result = cm_get_last_error_message();
    std::string origin("invalid new machine output");
    BOOST_CHECK_EQUAL(origin, result);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(replace_memory_range_pma_overlapping_test, incomplete_machine_fixture) {
    _machine_config["flash_drive"] =
        nlohmann::json{{{"label", "flash0"}, {"start", 0x80000000000000}, {"length", 0x3c00000}},
            {{"label", "flash1"}, {"start", 0x7ffffffffff000}, {"length", 0x2000}}};
    const auto dumped_config = _machine_config.dump();

    cm_error error_code = test_create_new(dumped_config.c_str(), nullptr, nullptr, &_machine);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);

    std::string result = cm_get_last_error_message();
    std::string origin("address range of flash drive 1 overlaps with address range of existing flash drive 0");
    BOOST_CHECK_EQUAL(origin, result);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(flash_drive_in_uarch_state_gap_test, incomplete_machine_fixture) {
    _machine_config["flash_drive"] = nlohmann::json{{{"label", "flash0"}, {"start", 0x500000}, {"length", 0x1000}}};
    const auto dumped_config = _machine_config.dump();

    cm_error error_code = test_create_new(dumped_config.c_str(), nullptr, nullptr, &_machine);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);

    std::string result = cm_get_last_error_message();
    std::string origin("address range of flash drive 0 overlaps with reserved uarch state address range");
    BOOST_CHECK_EQUAL(origin, result);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(nvram_in_uarch_state_gap_test, incomplete_machine_fixture) {
    _machine_config["nvram"] = {{{"start", 0x401000}, {"length", 0x1000}}};
    const auto dumped_config = _machine_config.dump();

    cm_error error_code = test_create_new(dumped_config.c_str(), nullptr, nullptr, &_machine);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);

    std::string result = cm_get_last_error_message();
    std::string origin("address range of nvram 0 overlaps with reserved uarch state address range");
    BOOST_CHECK_EQUAL(origin, result);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(flash_drive_overlapping_uarch_ram_test, incomplete_machine_fixture) {
    _machine_config["flash_drive"] = nlohmann::json{{{"label", "flash0"}, {"start", 0x7ff000}, {"length", 0x1000}}};
    const auto dumped_config = _machine_config.dump();

    cm_error error_code = test_create_new(dumped_config.c_str(), nullptr, nullptr, &_machine);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);

    std::string result = cm_get_last_error_message();
    std::string origin("address range of flash drive 0 overlaps with address range of existing uarch RAM");
    BOOST_CHECK_EQUAL(origin, result);
}

class machine_flash_simple_fixture : public incomplete_machine_fixture {
public:
    machine_flash_simple_fixture() {
        _machine_config["flash_drive"] = {
            {{"label", "mydrive"}, {"start", 0x80000000000000}, {"length", 0x3c00000}, {"read_only", false},
                {"backing_store",
                    {{"shared", false}, {"create", false}, {"truncate", false}, {"mark_pages_dirty", false},
                        {"data_filename", ""}, {"dht_filename", ""}, {"dpt_filename", ""}}}}};
    }
    ~machine_flash_simple_fixture() = default;

    machine_flash_simple_fixture(const machine_flash_simple_fixture &other) = delete;
    machine_flash_simple_fixture(machine_flash_simple_fixture &&other) noexcept = delete;
    machine_flash_simple_fixture &operator=(const machine_flash_simple_fixture &other) = delete;
    machine_flash_simple_fixture &operator=(machine_flash_simple_fixture &&other) noexcept = delete;
};

BOOST_FIXTURE_TEST_CASE_NOLINT(replace_memory_range_invalid_alignment_test, machine_flash_simple_fixture) {
    _machine_config["flash_drive"][0]["start"] = 0x80000000000000 - 1;
    const auto dumped_config = _machine_config.dump();

    cm_error error_code = test_create_new(dumped_config.c_str(), nullptr, nullptr, &_machine);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);

    std::string result = cm_get_last_error_message();
    std::string origin("start of flash drive 0 (0x7fffffffffffff) must be aligned to page boundary (every 4096 bytes) "
                       "when initializing flash drive 0");
    BOOST_CHECK_EQUAL(origin, result);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(replace_memory_range_not_addressable_test, machine_flash_simple_fixture) {
    _machine_config["flash_drive"][0]["start"] = 0x100000000000000 - 0x3c00000 + 4096;
    _machine_config["flash_drive"][0]["length"] = 0x3c00000;
    const auto dumped_config = _machine_config.dump();

    cm_error error_code = test_create_new(dumped_config.c_str(), nullptr, nullptr, &_machine);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);

    std::string result = cm_get_last_error_message();
    std::string origin("address range of flash drive 0 must use at most 56 bits to be addressable");
    BOOST_CHECK_EQUAL(origin, result);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(flash_drive_empty_label_success_test, incomplete_machine_fixture) {
    _machine_config["flash_drive"] = {{{"label", ""}, {"start", 0x80000000000000}, {"length", 0x1000}}};
    const auto dumped_config = _machine_config.dump();
    cm_error error_code = test_create_new(dumped_config.c_str(), nullptr, nullptr, &_machine);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::string(""), std::string(cm_get_last_error_message()));
    test_delete(&_machine);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(flash_drive_underscore_label_test, incomplete_machine_fixture) {
    _machine_config["flash_drive"] = {{{"label", "_reserved"}, {"start", 0x80000000000000}, {"length", 0x1000}}};
    const auto dumped_config = _machine_config.dump();
    cm_error error_code = test_create_new(dumped_config.c_str(), nullptr, nullptr, &_machine);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);
    std::string result = cm_get_last_error_message();
    std::string origin("flash drive 0 label must start with a lowercase letter");
    BOOST_CHECK_EQUAL(origin, result);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(flash_drive_invalid_char_label_test, incomplete_machine_fixture) {
    _machine_config["flash_drive"] = {{{"label", "foo@bar"}, {"start", 0x80000000000000}, {"length", 0x1000}}};
    const auto dumped_config = _machine_config.dump();
    cm_error error_code = test_create_new(dumped_config.c_str(), nullptr, nullptr, &_machine);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);
    std::string result = cm_get_last_error_message();
    std::string origin("flash drive 0 label contains invalid character '@'");
    BOOST_CHECK_EQUAL(origin, result);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(flash_drive_too_long_label_test, incomplete_machine_fixture) {
    _machine_config["flash_drive"] = {
        {{"label", std::string(CM_MEMORY_RANGE_LABEL_MAX + 1, 'a')}, {"start", 0x80000000000000}, {"length", 0x1000}}};
    const auto dumped_config = _machine_config.dump();
    cm_error error_code = test_create_new(dumped_config.c_str(), nullptr, nullptr, &_machine);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);
    std::string result = cm_get_last_error_message();
    std::string origin(
        "flash drive 0 label is too long (max " + std::to_string(CM_MEMORY_RANGE_LABEL_MAX) + " characters)");
    BOOST_CHECK_EQUAL(origin, result);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(flash_drive_duplicate_label_test, incomplete_machine_fixture) {
    _machine_config["flash_drive"] = {{{"label", "same"}, {"start", 0x80000000000000}, {"length", 0x1000}},
        {{"label", "same"}, {"start", 0x90000000000000}, {"length", 0x1000}}};
    const auto dumped_config = _machine_config.dump();
    cm_error error_code = test_create_new(dumped_config.c_str(), nullptr, nullptr, &_machine);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);
    std::string result = cm_get_last_error_message();
    std::string origin("flash drive 1 has duplicate label \"same\"");
    BOOST_CHECK_EQUAL(origin, result);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(flash_drive_label_at_max_length_test, incomplete_machine_fixture) {
    _machine_config["flash_drive"] = {
        {{"label", std::string(CM_MEMORY_RANGE_LABEL_MAX, 'a')}, {"start", 0x80000000000000}, {"length", 0x1000}}};
    const auto dumped_config = _machine_config.dump();
    cm_error error_code = test_create_new(dumped_config.c_str(), nullptr, nullptr, &_machine);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::string(""), std::string(cm_get_last_error_message()));
    test_delete(&_machine);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(flash_drive_valid_label_chars_test, incomplete_machine_fixture) {
    _machine_config["flash_drive"] = {{{"label", "my-drive0"}, {"start", 0x80000000000000}, {"length", 0x1000}}};
    const auto dumped_config = _machine_config.dump();
    cm_error error_code = test_create_new(dumped_config.c_str(), nullptr, nullptr, &_machine);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::string(""), std::string(cm_get_last_error_message()));
    test_delete(&_machine);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(flash_drive_too_many_test, incomplete_machine_fixture) {
    _machine_config["flash_drive"] = nlohmann::json::array();
    for (int i = 0; i <= CM_FLASH_DRIVE_MAX; ++i) {
        _machine_config["flash_drive"].push_back({{"label", "fd" + std::to_string(i)},
            {"start", 0x80000000000000 + static_cast<uint64_t>(i) * 0x1000}, {"length", 0x1000}});
    }
    const auto dumped_config = _machine_config.dump();
    cm_error error_code = test_create_new(dumped_config.c_str(), nullptr, nullptr, &_machine);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);
    std::string result = cm_get_last_error_message();
    BOOST_CHECK_EQUAL(std::string("too many flash drives"), result);
}

// Exercises the flash-drive length auto-detect branch in
// machine_config::adjust_image_filenames: when a flash drive is configured
// with a data_filename but no explicit length, the emulator sizes the range
// from the file on disk. The readback confirms the file's contents landed
// in memory.
BOOST_FIXTURE_TEST_CASE_NOLINT(flash_drive_length_auto_detect_from_file_test, incomplete_machine_fixture) {
    const auto flash_file = unique_temp_path("flash_autolen.bin");
    const std::string flash_data(0x1000, 'F');
    {
        std::ofstream s(flash_file, std::ios::binary);
        s.write(flash_data.c_str(), static_cast<std::streamsize>(flash_data.size()));
    }
    _machine_config["flash_drive"] = {
        {{"start", 0x80000000000000}, {"backing_store", {{"data_filename", flash_file}}}}};
    const auto dumped_config = _machine_config.dump();
    cm_error error_code = test_create_new(dumped_config.c_str(), nullptr, nullptr, &_machine);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::string(""), std::string(cm_get_last_error_message()));
    std::array<uint8_t, 4> read_data{};
    error_code = cm_read_memory(_machine, 0x80000000000000, read_data.data(), read_data.size());
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
    std::string read_string{reinterpret_cast<char *>(read_data.data()), read_data.size()};
    BOOST_CHECK_EQUAL(std::string(4, 'F'), read_string);
    test_delete(&_machine);
    std::filesystem::remove(flash_file);
}

// Exercises the flash-drive branch of prepare_ar_backing_stores_for_share:
// passing a non-null dir to cm_create_new triggers the fully-on-disk
// constructor, which copies each flash drive's backing store into the
// target directory. The readback proves the file-backed content was
// propagated through the share path.
BOOST_FIXTURE_TEST_CASE_NOLINT(flash_drive_on_disk_share_test, incomplete_machine_fixture) {
    const auto flash_file = unique_temp_path("flash_on_disk_share.bin");
    const std::string flash_data(0x1000, 'D');
    {
        std::ofstream s(flash_file, std::ios::binary);
        s.write(flash_data.c_str(), static_cast<std::streamsize>(flash_data.size()));
    }
    _machine_config["flash_drive"] = {{{"label", "shared-fd"}, {"start", 0x80000000000000}, {"length", 0x1000},
        {"backing_store", {{"shared", false}, {"data_filename", flash_file}}}}};
    const auto dumped_config = _machine_config.dump();
    const auto dir = unique_temp_path("flash_on_disk_share");
    std::filesystem::remove_all(dir);
    cm_error error_code = test_create_new(dumped_config.c_str(), nullptr, dir.c_str(), &_machine);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::string(""), std::string(cm_get_last_error_message()));
    std::array<uint8_t, 4> read_data{};
    error_code = cm_read_memory(_machine, 0x80000000000000, read_data.data(), read_data.size());
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
    std::string read_string{reinterpret_cast<char *>(read_data.data()), read_data.size()};
    BOOST_CHECK_EQUAL(std::string(4, 'D'), read_string);
    test_delete(&_machine);
    std::filesystem::remove_all(dir);
    std::filesystem::remove(flash_file);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(nvram_no_start_test, incomplete_machine_fixture) {
    _machine_config["nvram"] = {{{"length", 0x1000}}};
    const auto dumped_config = _machine_config.dump();
    cm_error error_code = test_create_new(dumped_config.c_str(), nullptr, nullptr, &_machine);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    std::array<uint8_t, 4> read_data{};
    // A drive without an explicit start is auto-placed past the end of RAM, at
    // CM_AR_RAM_START plus the RAM length rounded up to the next power of two.
    // The fixture's RAM length (1 << 20) is already a power of two.
    error_code = cm_read_memory(_machine, CM_AR_RAM_START + (1 << 20), read_data.data(), read_data.size());
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(nvram_no_length_no_file_test, incomplete_machine_fixture) {
    _machine_config["nvram"] = {{{"start", 0x70000000}}};
    const auto dumped_config = _machine_config.dump();
    cm_error error_code = test_create_new(dumped_config.c_str(), nullptr, nullptr, &_machine);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_RUNTIME_ERROR);
    std::string result = cm_get_last_error_message();
    std::string origin("unable to auto-detect length of nvram 0 with empty image file");
    BOOST_CHECK_EQUAL(origin, result);
}

// A length whose next power of two, once aligned, leaves no address space past
// its own end overflows during start auto-detection and must be rejected.
BOOST_FIXTURE_TEST_CASE_NOLINT(nvram_no_start_space_test, incomplete_machine_fixture) {
    _machine_config["nvram"] = {{{"length", 0x8000000000000000}}};
    const auto dumped_config = _machine_config.dump();
    cm_error error_code = test_create_new(dumped_config.c_str(), nullptr, nullptr, &_machine);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_RUNTIME_ERROR);
    std::string result = cm_get_last_error_message();
    std::string origin("no address space to auto-detect start of nvram 0");
    BOOST_CHECK_EQUAL(origin, result);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(nvram_too_many_test, incomplete_machine_fixture) {
    _machine_config["nvram"] = nlohmann::json::array();
    for (int i = 0; i < CM_NVRAM_MAX + 1; ++i) {
        _machine_config["nvram"].push_back({{"start", 0x70000000 + i * 0x1000}, {"length", 0x1000}});
    }
    const auto dumped_config = _machine_config.dump();
    cm_error error_code = test_create_new(dumped_config.c_str(), nullptr, nullptr, &_machine);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);
    std::string result = cm_get_last_error_message();
    std::string origin("too many NVRAMs");
    BOOST_CHECK_EQUAL(origin, result);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(nvram_underscore_label_test, incomplete_machine_fixture) {
    _machine_config["nvram"] = {{{"label", "_reserved"}, {"start", 0x70000000}, {"length", 0x1000}}};
    const auto dumped_config = _machine_config.dump();
    cm_error error_code = test_create_new(dumped_config.c_str(), nullptr, nullptr, &_machine);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);
    std::string result = cm_get_last_error_message();
    std::string origin("nvram 0 label must start with a lowercase letter");
    BOOST_CHECK_EQUAL(origin, result);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(nvram_invalid_char_label_test, incomplete_machine_fixture) {
    _machine_config["nvram"] = {{{"label", "nv@ram"}, {"start", 0x70000000}, {"length", 0x1000}}};
    const auto dumped_config = _machine_config.dump();
    cm_error error_code = test_create_new(dumped_config.c_str(), nullptr, nullptr, &_machine);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);
    std::string result = cm_get_last_error_message();
    std::string origin("nvram 0 label contains invalid character '@'");
    BOOST_CHECK_EQUAL(origin, result);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(nvram_too_long_label_test, incomplete_machine_fixture) {
    _machine_config["nvram"] = {
        {{"label", std::string(CM_MEMORY_RANGE_LABEL_MAX + 1, 'x')}, {"start", 0x70000000}, {"length", 0x1000}}};
    const auto dumped_config = _machine_config.dump();
    cm_error error_code = test_create_new(dumped_config.c_str(), nullptr, nullptr, &_machine);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);
    std::string result = cm_get_last_error_message();
    std::string origin("nvram 0 label is too long (max " + std::to_string(CM_MEMORY_RANGE_LABEL_MAX) + " characters)");
    BOOST_CHECK_EQUAL(origin, result);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(nvram_duplicate_label_test, incomplete_machine_fixture) {
    _machine_config["nvram"] = {{{"label", "samenvram"}, {"start", 0x70000000}, {"length", 0x1000}},
        {{"label", "samenvram"}, {"start", 0x71000000}, {"length", 0x1000}}};
    const auto dumped_config = _machine_config.dump();
    cm_error error_code = test_create_new(dumped_config.c_str(), nullptr, nullptr, &_machine);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);
    std::string result = cm_get_last_error_message();
    std::string origin("nvram 1 has duplicate label \"samenvram\"");
    BOOST_CHECK_EQUAL(origin, result);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(nvram_duplicate_label_with_flash_drive_test, incomplete_machine_fixture) {
    _machine_config["flash_drive"] = {{{"label", "shared-label"}, {"start", 0x80000000000000}, {"length", 0x1000}}};
    _machine_config["nvram"] = {{{"label", "shared-label"}, {"start", 0x70000000}, {"length", 0x1000}}};
    const auto dumped_config = _machine_config.dump();
    cm_error error_code = test_create_new(dumped_config.c_str(), nullptr, nullptr, &_machine);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);
    std::string result = cm_get_last_error_message();
    std::string origin("nvram 0 has duplicate label \"shared-label\"");
    BOOST_CHECK_EQUAL(origin, result);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(nvram_create_success_test, incomplete_machine_fixture) {
    _machine_config["nvram"] = {{{"label", "myram"}, {"start", 0x70000000}, {"length", 0x1000}}};
    const auto dumped_config = _machine_config.dump();
    cm_error error_code = test_create_new(dumped_config.c_str(), nullptr, nullptr, &_machine);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::string(""), std::string(cm_get_last_error_message()));
    test_delete(&_machine);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(nvram_label_at_max_length_test, incomplete_machine_fixture) {
    _machine_config["nvram"] = {
        {{"label", std::string(CM_MEMORY_RANGE_LABEL_MAX, 'a')}, {"start", 0x70000000}, {"length", 0x1000}}};
    const auto dumped_config = _machine_config.dump();
    cm_error error_code = test_create_new(dumped_config.c_str(), nullptr, nullptr, &_machine);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::string(""), std::string(cm_get_last_error_message()));
    test_delete(&_machine);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(nvram_valid_label_chars_test, incomplete_machine_fixture) {
    _machine_config["nvram"] = {{{"label", "my-ram0"}, {"start", 0x70000000}, {"length", 0x1000}}};
    const auto dumped_config = _machine_config.dump();
    cm_error error_code = test_create_new(dumped_config.c_str(), nullptr, nullptr, &_machine);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::string(""), std::string(cm_get_last_error_message()));
    test_delete(&_machine);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(nvram_read_only_test, incomplete_machine_fixture) {
    _machine_config["nvram"] = {{{"label", "roram"}, {"start", 0x70000000}, {"length", 0x1000}, {"read_only", true}}};
    const auto dumped_config = _machine_config.dump();
    cm_error error_code = test_create_new(dumped_config.c_str(), nullptr, nullptr, &_machine);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::string(""), std::string(cm_get_last_error_message()));
    test_delete(&_machine);
}

// Exercises the nvram length auto-detect branch in
// machine_config::adjust_image_filenames: when an nvram is configured with
// a data_filename but no explicit length, the emulator sizes the range from
// the file on disk. The readback confirms the file's contents landed in
// memory.
BOOST_FIXTURE_TEST_CASE_NOLINT(nvram_length_auto_detect_from_file_test, incomplete_machine_fixture) {
    const auto nvram_file = unique_temp_path("nvram_autolen.bin");
    const std::string nvram_data(0x1000, 'A');
    {
        std::ofstream s(nvram_file, std::ios::binary);
        s.write(nvram_data.c_str(), static_cast<std::streamsize>(nvram_data.size()));
    }
    _machine_config["nvram"] = {{{"start", 0x70000000}, {"backing_store", {{"data_filename", nvram_file}}}}};
    const auto dumped_config = _machine_config.dump();
    cm_error error_code = test_create_new(dumped_config.c_str(), nullptr, nullptr, &_machine);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::string(""), std::string(cm_get_last_error_message()));
    std::array<uint8_t, 4> read_data{};
    error_code = cm_read_memory(_machine, 0x70000000, read_data.data(), read_data.size());
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
    std::string read_string{reinterpret_cast<char *>(read_data.data()), read_data.size()};
    BOOST_CHECK_EQUAL(std::string(4, 'A'), read_string);
    test_delete(&_machine);
    std::filesystem::remove(nvram_file);
}

// Exercises the iunrep guard in the fully-on-disk machine constructor:
// when a non-null dir is passed to cm_create_new but the processor has
// iunrep set, the constructor must reject the configuration before touching
// the filesystem.
BOOST_FIXTURE_TEST_CASE_NOLINT(on_disk_unreproducible_rejected_test, incomplete_machine_fixture) {
    _machine_config["processor"]["registers"]["iunrep"] = 1;
    const auto dumped_config = _machine_config.dump();
    const auto dir = unique_temp_path("on_disk_unrep");
    std::filesystem::remove_all(dir);
    cm_error error_code = test_create_new(dumped_config.c_str(), nullptr, dir.c_str(), &_machine);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);
    std::string result = cm_get_last_error_message();
    BOOST_CHECK_EQUAL(std::string("fully on-disk machines must not be unreproducible"), result);
    std::filesystem::remove_all(dir);
}

// Exercises the nvram branch of prepare_ar_backing_stores_for_share:
// passing a non-null dir to cm_create_new triggers the fully-on-disk
// constructor, which copies each nvram's backing store into the target
// directory. The readback proves the file-backed content was propagated
// through the share path.
BOOST_FIXTURE_TEST_CASE_NOLINT(nvram_on_disk_share_test, incomplete_machine_fixture) {
    const auto nvram_file = unique_temp_path("nvram_on_disk_share.bin");
    const std::string nvram_data(0x1000, 'S');
    {
        std::ofstream s(nvram_file, std::ios::binary);
        s.write(nvram_data.c_str(), static_cast<std::streamsize>(nvram_data.size()));
    }
    _machine_config["nvram"] = {{{"label", "shared-nv"}, {"start", 0x70000000}, {"length", 0x1000},
        {"backing_store", {{"shared", false}, {"data_filename", nvram_file}}}}};
    const auto dumped_config = _machine_config.dump();
    const auto dir = unique_temp_path("nvram_on_disk_share");
    std::filesystem::remove_all(dir);
    cm_error error_code = test_create_new(dumped_config.c_str(), nullptr, dir.c_str(), &_machine);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::string(""), std::string(cm_get_last_error_message()));
    std::array<uint8_t, 4> read_data{};
    error_code = cm_read_memory(_machine, 0x70000000, read_data.data(), read_data.size());
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
    std::string read_string{reinterpret_cast<char *>(read_data.data()), read_data.size()};
    BOOST_CHECK_EQUAL(std::string(4, 'S'), read_string);
    test_delete(&_machine);
    std::filesystem::remove_all(dir);
    std::filesystem::remove(nvram_file);
}

class ordinary_machine_fixture : public incomplete_machine_fixture {
public:
    ordinary_machine_fixture() {
        _machine_dir_path = unique_temp_path("661b6096c377cdc07756df488059f4407c8f4");
        const auto dumped_config = _machine_config.dump();
        test_create_new(dumped_config.c_str(), nullptr, nullptr, &_machine);
    }
    ~ordinary_machine_fixture() {
        std::filesystem::remove_all(_machine_dir_path);
        test_delete(&_machine);
    }

    ordinary_machine_fixture(const ordinary_machine_fixture &other) = delete;
    ordinary_machine_fixture(ordinary_machine_fixture &&other) noexcept = delete;
    ordinary_machine_fixture &operator=(const ordinary_machine_fixture &other) = delete;
    ordinary_machine_fixture &operator=(ordinary_machine_fixture &&other) noexcept = delete;

protected:
    std::string _machine_dir_path;
};

// NOLINTNEXTLINE(cppcoreguidelines-special-member-functions)
class serialized_machine_fixture : public ordinary_machine_fixture {
public:
    serialized_machine_fixture() : _machine_config_path{unique_temp_path("machine")} {
        cm_error error_code = cm_store(_machine, _machine_config_path.string().c_str(), CM_SHARING_ALL);
        BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
        BOOST_CHECK_EQUAL(std::string(""), std::string(cm_get_last_error_message()));
    }

    ~serialized_machine_fixture() {
        std::filesystem::remove_all(_machine_config_path.string());
    }

    serialized_machine_fixture(const serialized_machine_fixture &other) = delete;
    serialized_machine_fixture(serialized_machine_fixture &&other) noexcept = delete;
    serialized_machine_fixture &operator=(const serialized_machine_fixture &other) = delete;
    serialized_machine_fixture &operator=(serialized_machine_fixture &&other) noexcept = delete;

protected:
    std::filesystem::path _machine_config_path;

    auto _load_config() const {
        std::ifstream ifs(_config_dir(), std::ios::binary);
        BOOST_TEST((bool) ifs);
        auto j = nlohmann::json::parse(ifs);
        return std::make_pair(j["archive_version"], j["config"]);
    }

    void _store_config(const nlohmann::json &version, const nlohmann::json &config) const {
        std::ofstream ofs(_config_dir(), std::ios::binary);
        BOOST_TEST((bool) ofs);
        nlohmann::json j;
        j["archive_version"] = version;
        j["config"] = config;
        ofs << j;
    }

    std::string _config_dir() const {
        return (_machine_config_path / "config.json").string();
    }
};

// check that we process config version mismatch correctly
BOOST_FIXTURE_TEST_CASE_NOLINT(load_machine_invalid_config_version_test, serialized_machine_fixture) {
    auto [version, config] = _load_config();
    auto v = version.get<int>();
    _store_config(v + 1, config);

    std::stringstream expected_err;
    expected_err << "expected \"archive_version\" " << v << " (got " << v + 1 << ")";

    cm_machine *restored_machine{};
    cm_error error_code = test_load_new(_machine_config_path.c_str(), nullptr, CM_SHARING_NONE, &restored_machine);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_RUNTIME_ERROR);
    BOOST_CHECK_EQUAL(std::string(cm_get_last_error_message()), expected_err.str());

    test_delete(&restored_machine);
}

class store_file_fixture : public ordinary_machine_fixture {
public:
    store_file_fixture() : _broken_machine_path{unique_temp_path("machine")} {}

    ~store_file_fixture() {
        std::filesystem::remove_all(_broken_machine_path);
    }

    store_file_fixture(const store_file_fixture &other) = delete;
    store_file_fixture(store_file_fixture &&other) noexcept = delete;
    store_file_fixture &operator=(const store_file_fixture &other) = delete;
    store_file_fixture &operator=(store_file_fixture &&other) noexcept = delete;

protected:
    std::string _broken_machine_path;
};

BOOST_FIXTURE_TEST_CASE_NOLINT(store_file_creation_test, store_file_fixture) {
    BOOST_REQUIRE(!std::filesystem::exists(_broken_machine_path));
    cm_error error_code = cm_store(_machine, _broken_machine_path.c_str(), CM_SHARING_ALL);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::string(""), std::string(cm_get_last_error_message()));
    BOOST_CHECK(std::filesystem::exists(_broken_machine_path));
}

// check that test config version is consistent with the generated config version
BOOST_FIXTURE_TEST_CASE_NOLINT(store_machine_config_version_test, store_file_fixture) {
    // store machine
    BOOST_REQUIRE(!std::filesystem::exists(_broken_machine_path));
    cm_error error_code = cm_store(_machine, _broken_machine_path.c_str(), CM_SHARING_ALL);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    BOOST_REQUIRE_EQUAL(std::string(cm_get_last_error_message()), std::string(""));
    BOOST_REQUIRE(std::filesystem::exists(_broken_machine_path));

    // read stored config binary data
    std::ifstream ifs(_broken_machine_path + "/config.json", std::ios::out | std::fstream::binary);

    // check stored config version
    auto j = nlohmann::json::parse(ifs);
    BOOST_REQUIRE(j.contains("archive_version"));
    BOOST_REQUIRE(j["archive_version"].is_number_integer());
    BOOST_CHECK_EQUAL(j["archive_version"].get<int>(), 9);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(store_null_machine_test, ordinary_machine_fixture) {
    cm_error error_code = cm_store(nullptr, _machine_dir_path.c_str(), CM_SHARING_ALL);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);
    BOOST_CHECK_EQUAL(std::string("invalid machine"), std::string(cm_get_last_error_message()));
}

BOOST_FIXTURE_TEST_CASE_NOLINT(store_empty_dir_path_test, ordinary_machine_fixture) {
    cm_error error_code = cm_store(_machine, "", CM_SHARING_ALL);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);
    std::string result = cm_get_last_error_message();
    BOOST_REQUIRE(result.find("directory name cannot be empty") == 0);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(store_current_dir_path_test, ordinary_machine_fixture) {
    cm_error error_code = cm_store(_machine, ".", CM_SHARING_ALL);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_RUNTIME_ERROR);
    std::string result = cm_get_last_error_message();
    BOOST_REQUIRE(result.find("unable to create directory") == 0);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(sync_stored_test, ordinary_machine_fixture) {
    cm_error error_code = cm_store(_machine, _machine_dir_path.c_str(), CM_SHARING_ALL);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);

    error_code = cm_sync_stored(_machine, _machine_dir_path.c_str());
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::string(""), std::string(cm_get_last_error_message()));
}

BOOST_FIXTURE_TEST_CASE_NOLINT(sync_stored_null_dir_test, ordinary_machine_fixture) {
    cm_error error_code = cm_sync_stored(_machine, nullptr);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);
    BOOST_CHECK_EQUAL(std::string("invalid dir"), std::string(cm_get_last_error_message()));
}

BOOST_FIXTURE_TEST_CASE_NOLINT(sync_stored_nonexistent_dir_test, ordinary_machine_fixture) {
    cm_error error_code = cm_sync_stored(_machine, _machine_dir_path.c_str());
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_RUNTIME_ERROR);
    std::string result = cm_get_last_error_message();
    BOOST_REQUIRE(result.find("unable to read file") == 0);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(clone_stored_null_machine_test, ordinary_machine_fixture) {
    cm_error error_code = cm_store(_machine, _machine_dir_path.c_str(), CM_SHARING_ALL);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);

    const std::string clone_dir_path = _machine_dir_path + "-clone";
    error_code = cm_clone_stored(nullptr, _machine_dir_path.c_str(), clone_dir_path.c_str());
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::string(""), std::string(cm_get_last_error_message()));
    std::filesystem::remove_all(clone_dir_path);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(rename_stored_test, ordinary_machine_fixture) {
    cm_error error_code = cm_store(_machine, _machine_dir_path.c_str(), CM_SHARING_ALL);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);

    const std::string renamed_dir_path = _machine_dir_path + "-renamed";
    error_code = cm_rename_stored(_machine, _machine_dir_path.c_str(), renamed_dir_path.c_str());
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK(!std::filesystem::exists(_machine_dir_path));
    BOOST_CHECK(std::filesystem::exists(renamed_dir_path));

    error_code = cm_remove_stored(_machine, renamed_dir_path.c_str(), CM_REMOVE_STORED);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(rename_stored_null_arguments_test, ordinary_machine_fixture) {
    BOOST_CHECK_EQUAL(cm_rename_stored(_machine, nullptr, _machine_dir_path.c_str()), CM_ERROR_INVALID_ARGUMENT);
    BOOST_CHECK_EQUAL(cm_rename_stored(_machine, _machine_dir_path.c_str(), nullptr), CM_ERROR_INVALID_ARGUMENT);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(remove_stored_null_machine_test, ordinary_machine_fixture) {
    cm_error error_code = cm_store(_machine, _machine_dir_path.c_str(), CM_SHARING_ALL);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);

    error_code = cm_remove_stored(nullptr, _machine_dir_path.c_str(), CM_REMOVE_STORED);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::string(""), std::string(cm_get_last_error_message()));
    BOOST_CHECK(!std::filesystem::exists(_machine_dir_path));
}

#ifndef _WIN32
// What: renaming or removing a symbolic link to a stored machine fails and leaves that machine in place.
// How:  rename and remove through the link, with and without a trailing separator, then load the target and compare
//       hashes.
BOOST_FIXTURE_TEST_CASE_NOLINT(stored_symlink_test, ordinary_machine_fixture) {
    BOOST_REQUIRE_EQUAL(cm_store(_machine, _machine_dir_path.c_str(), CM_SHARING_ALL), CM_ERROR_OK);
    cm_hash root_hash{};
    BOOST_REQUIRE_EQUAL(cm_get_root_hash(_machine, &root_hash), CM_ERROR_OK);
    const std::string link_path = _machine_dir_path + "-link";
    const std::string renamed_path = _machine_dir_path + "-renamed";
    std::filesystem::create_directory_symlink(_machine_dir_path, link_path);
    for (const auto &dir : {link_path, link_path + "/"}) {
        BOOST_CHECK_EQUAL(cm_rename_stored(nullptr, dir.c_str(), renamed_path.c_str()), CM_ERROR_RUNTIME_ERROR);
        BOOST_CHECK_EQUAL(std::string(cm_get_last_error_message()),
            "unable to rename stored machine: '" + dir + "' is a symbolic link");
        BOOST_CHECK(!std::filesystem::exists(std::filesystem::symlink_status(renamed_path)));
        BOOST_CHECK_EQUAL(cm_remove_stored(nullptr, dir.c_str(), CM_REMOVE_FORCED), CM_ERROR_RUNTIME_ERROR);
        BOOST_CHECK_EQUAL(std::string(cm_get_last_error_message()),
            "unable to remove stored machine: '" + dir + "' is a symbolic link");
    }
    BOOST_CHECK(std::filesystem::is_symlink(link_path));
    std::filesystem::remove(link_path);
    cm_machine *loaded = nullptr;
    BOOST_REQUIRE_EQUAL(cm_load_new(_machine_dir_path.c_str(), nullptr, CM_SHARING_NONE, &loaded), CM_ERROR_OK);
    cm_hash loaded_root_hash{};
    BOOST_CHECK_EQUAL(cm_get_root_hash(loaded, &loaded_root_hash), CM_ERROR_OK);
    cm_delete(loaded);
    BOOST_CHECK(std::ranges::equal(root_hash, loaded_root_hash));
}
#endif

BOOST_FIXTURE_TEST_CASE_NOLINT(sync_stored_null_machine_test, ordinary_machine_fixture) {
    cm_error error_code = cm_store(_machine, _machine_dir_path.c_str(), CM_SHARING_ALL);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);

    error_code = cm_sync_stored(nullptr, _machine_dir_path.c_str());
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::string(""), std::string(cm_get_last_error_message()));
}

BOOST_FIXTURE_TEST_CASE_NOLINT(load_machine_null_machine_test, ordinary_machine_fixture) {
    cm_error error_code = cm_store(_machine, _machine_dir_path.c_str(), CM_SHARING_ALL);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);

    error_code = test_load_new(_machine_dir_path.c_str(), nullptr, CM_SHARING_NONE, nullptr);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(serde_complex_test, ordinary_machine_fixture) {
    BOOST_REQUIRE_EQUAL(cm_write_reg(_machine, CM_REG_IMCYCLEMAX, 123), CM_ERROR_OK);

    cm_error error_code = cm_store(_machine, _machine_dir_path.c_str(), CM_SHARING_ALL);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::string(""), std::string(cm_get_last_error_message()));

    cm_machine *restored_machine{};
    error_code = test_load_new(_machine_dir_path.c_str(), nullptr, CM_SHARING_NONE, &restored_machine);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::string(""), std::string(cm_get_last_error_message()));

    cm_hash origin_hash{};
    error_code = cm_get_root_hash(_machine, &origin_hash);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    BOOST_REQUIRE_EQUAL(std::string(cm_get_last_error_message()), std::string(""));
    cm_hash restored_hash{};
    error_code = cm_get_root_hash(restored_machine, &restored_hash);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    BOOST_REQUIRE_EQUAL(std::string(cm_get_last_error_message()), std::string(""));
    BOOST_CHECK_EQUAL(0, memcmp(origin_hash, restored_hash, sizeof(cm_hash)));

    uint64_t restored_imcyclemax{};
    BOOST_REQUIRE_EQUAL(cm_read_reg(restored_machine, CM_REG_IMCYCLEMAX, &restored_imcyclemax), CM_ERROR_OK);
    BOOST_CHECK_EQUAL(restored_imcyclemax, 123);

    test_delete(&restored_machine);
}

BOOST_AUTO_TEST_CASE_NOLINT(get_root_hash_null_machine_test) {
    cm_hash restored_hash;
    cm_error error_code = cm_get_root_hash(nullptr, &restored_hash);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(translate_virtual_address_null_output_test, ordinary_machine_fixture) {
    BOOST_CHECK_EQUAL(cm_translate_virtual_address(_machine, 0, nullptr), CM_ERROR_INVALID_ARGUMENT);
    BOOST_CHECK_EQUAL(std::string(cm_get_last_error_message()), std::string("invalid paddr output"));
}

BOOST_AUTO_TEST_CASE_NOLINT(get_uarch_pristine_hash_null_machine_test) {
    cm_hash hash{};
    BOOST_REQUIRE_EQUAL(cm_get_uarch_pristine_hash(nullptr, &hash), CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::string(cm_get_last_error_message()), std::string(""));
    BOOST_CHECK_EQUAL_COLLECTIONS(hash, hash + sizeof(cm_hash), uarch_pristine_hash,
        uarch_pristine_hash + uarch_pristine_hash_len);
}

BOOST_AUTO_TEST_CASE_NOLINT(get_uarch_pristine_hash_empty_machine_test) {
    cm_machine *m{};
    BOOST_REQUIRE_EQUAL(cm_new(&m), CM_ERROR_OK);
    cm_hash hash{};
    BOOST_CHECK_EQUAL(cm_get_uarch_pristine_hash(m, &hash), CM_ERROR_OK);
    BOOST_CHECK_EQUAL_COLLECTIONS(hash, hash + sizeof(cm_hash), uarch_pristine_hash,
        uarch_pristine_hash + uarch_pristine_hash_len);
    cm_delete(m);
}

BOOST_AUTO_TEST_CASE_NOLINT(get_uarch_pristine_hash_null_hash_test) {
    BOOST_CHECK_EQUAL(cm_get_uarch_pristine_hash(nullptr, nullptr), CM_ERROR_INVALID_ARGUMENT);
    BOOST_CHECK_EQUAL(std::string(cm_get_last_error_message()), std::string("invalid hash output"));
}

BOOST_FIXTURE_TEST_CASE_NOLINT(get_uarch_pristine_hash_reset_test, ordinary_machine_fixture) {
    cm_hash pristine_hash{};
    BOOST_REQUIRE_EQUAL(cm_get_uarch_pristine_hash(_machine, &pristine_hash), CM_ERROR_OK);
    BOOST_REQUIRE_EQUAL(cm_write_reg(_machine, CM_REG_UARCH_X1, 123), CM_ERROR_OK);
    cm_hash state_hash{};
    BOOST_REQUIRE_EQUAL(cm_get_node_hash(_machine, CM_UARCH_STATE_START_ADDRESS, CM_UARCH_STATE_LOG2_SIZE, &state_hash),
        CM_ERROR_OK);
    BOOST_CHECK_NE(memcmp(pristine_hash, state_hash, sizeof(cm_hash)), 0);
    cm_hash hash{};
    BOOST_REQUIRE_EQUAL(cm_get_uarch_pristine_hash(_machine, &hash), CM_ERROR_OK);
    BOOST_CHECK_EQUAL_COLLECTIONS(hash, hash + sizeof(cm_hash), pristine_hash, pristine_hash + sizeof(cm_hash));
    BOOST_REQUIRE_EQUAL(cm_reset_uarch(_machine), CM_ERROR_OK);
    BOOST_REQUIRE_EQUAL(cm_get_node_hash(_machine, CM_UARCH_STATE_START_ADDRESS, CM_UARCH_STATE_LOG2_SIZE, &state_hash),
        CM_ERROR_OK);
    BOOST_CHECK_EQUAL_COLLECTIONS(state_hash, state_hash + sizeof(cm_hash), pristine_hash,
        pristine_hash + sizeof(cm_hash));
    BOOST_CHECK_EQUAL(cm_get_uarch_pristine_hash(_machine, nullptr), CM_ERROR_INVALID_ARGUMENT);
}

BOOST_AUTO_TEST_CASE_NOLINT(delete_null_test) {
    cm_delete(nullptr);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(get_root_hash_null_hash_test, ordinary_machine_fixture) {
    cm_error error_code = cm_get_root_hash(_machine, nullptr);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(get_root_hash_machine_hash_test, ordinary_machine_fixture) {
    cm_hash result_hash;
    cm_error error_code = cm_get_root_hash(_machine, &result_hash);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    BOOST_REQUIRE_EQUAL(std::string(cm_get_last_error_message()), std::string(""));

    auto verification = calculate_emulator_hash(_machine);
    BOOST_CHECK_EQUAL_COLLECTIONS(verification.begin(), verification.end(), result_hash, result_hash + sizeof(cm_hash));
}

// Makes each allocation of an operation fail in turn, on a new local machine whose hash tree was already updated,
// and checks that the root hash obtained afterwards matches the machine contents
template <typename OPERATION>
static void check_root_hash_after_allocation_failures(const nlohmann::json &config, OPERATION operation) {
    const auto dumped_config = config.dump();
    // The hash tree keeps the memory of its earlier updates. Raising its concurrency after the first update enlarges
    // its batches, so the next update needs new memory.
    const auto *low_concurrency = R"({"concurrency": {"update_hash_tree": 1}})";
    const auto *high_concurrency = R"({"concurrency": {"update_hash_tree": 0}})";
    for (int64_t allocation = 0;; ++allocation) {
        BOOST_TEST_CONTEXT("allocation " << allocation) {
            cm_machine *machine{};
            BOOST_REQUIRE_EQUAL(
                cm_create_new(dumped_config.c_str(), low_concurrency, nullptr, CM_SHARING_ALL, &machine), CM_ERROR_OK);
            auto delete_machine = cartesi::scope_exit([machine] { cm_delete(machine); });
            cm_hash root_hash{};
            BOOST_REQUIRE_EQUAL(cm_get_root_hash(machine, &root_hash), CM_ERROR_OK);
            BOOST_REQUIRE_EQUAL(cm_set_runtime_config(machine, high_concurrency), CM_ERROR_OK);
            g_allocations_before_failure = allocation;
            const auto error_code = operation(machine);
            const bool allocation_failed = g_allocations_before_failure.exchange(-1) < 0;
            if (!allocation_failed) {
                BOOST_REQUIRE_MESSAGE(error_code == CM_ERROR_OK, cm_get_last_error_message());
            }
            BOOST_REQUIRE_EQUAL(cm_get_root_hash(machine, &root_hash), CM_ERROR_OK);
            const auto expected_root_hash = calculate_emulator_hash(machine);
            BOOST_REQUIRE(std::ranges::equal(expected_root_hash, root_hash));
            if (!allocation_failed) {
                break;
            }
        }
    }
}

BOOST_FIXTURE_TEST_CASE_NOLINT(get_root_hash_after_allocation_failure_test, incomplete_machine_fixture) {
    check_root_hash_after_allocation_failures(_machine_config, [](cm_machine *machine) {
        // Dirty pages far enough apart to have different ancestors in the RAM hash tree
        const std::array<uint8_t, 8> data{1, 2, 3, 4, 5, 6, 7, 8};
        for (uint64_t offset = 0; offset < (1 << 20); offset += (1 << 18)) {
            if (const auto error_code = cm_write_memory(machine, CM_AR_RAM_START + offset, data.data(), data.size());
                error_code != CM_ERROR_OK) {
                return error_code;
            }
        }
        cm_hash root_hash{};
        return cm_get_root_hash(machine, &root_hash);
    });
}

BOOST_AUTO_TEST_CASE_NOLINT(read_revert_root_hash_null_machine_test) {
    cm_hash result_hash;
    cm_error error_code = cm_read_revert_root_hash(nullptr, &result_hash);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(read_revert_root_hash_null_hash_test, ordinary_machine_fixture) {
    cm_error error_code = cm_read_revert_root_hash(_machine, nullptr);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);
}

BOOST_AUTO_TEST_CASE_NOLINT(write_revert_root_hash_null_machine_test) {
    cm_hash hash{};
    cm_error error_code = cm_write_revert_root_hash(nullptr, &hash);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(write_revert_root_hash_null_hash_test, ordinary_machine_fixture) {
    cm_error error_code = cm_write_revert_root_hash(_machine, nullptr);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(revert_root_hash_round_trip_test, ordinary_machine_fixture) {
    cm_hash original_hash;
    cm_error error_code = cm_get_root_hash(_machine, &original_hash);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);

    error_code = cm_write_revert_root_hash(_machine, &original_hash);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);

    cm_hash result_hash;
    error_code = cm_read_revert_root_hash(_machine, &result_hash);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL_COLLECTIONS(original_hash, original_hash + sizeof(cm_hash), result_hash,
        result_hash + sizeof(cm_hash));
}

BOOST_AUTO_TEST_CASE_NOLINT(get_proof_null_machine_test) {
    const char *proof{};
    cm_error error_code = cm_get_proof(nullptr, 0, CM_HASH_TREE_LOG2_PAGE_SIZE, CM_HASH_TREE_LOG2_ROOT_SIZE, &proof);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(get_proof_invalid_address_test, ordinary_machine_fixture) {
    const char *proof{};
    cm_error error_code = cm_get_proof(_machine, 1, CM_HASH_TREE_LOG2_PAGE_SIZE, CM_HASH_TREE_LOG2_ROOT_SIZE, &proof);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_DOMAIN_ERROR);

    std::string result = cm_get_last_error_message();
    std::string origin("address not aligned to log2_target_size");
    BOOST_CHECK_EQUAL(origin, result);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(get_proof_invalid_log2_test, ordinary_machine_fixture) {
    const char *proof{};

    // log2_root_size = 64
    cm_error error_code =
        cm_get_proof(_machine, 0, CM_HASH_TREE_LOG2_ROOT_SIZE + 1, CM_HASH_TREE_LOG2_ROOT_SIZE, &proof);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_DOMAIN_ERROR);
    std::string result = cm_get_last_error_message();
    BOOST_CHECK_EQUAL(std::string("log2_target_size is larger than log2_root_size"), result);

    error_code = cm_get_proof(_machine, 0, CM_HASH_TREE_LOG2_WORD_SIZE + 1, CM_HASH_TREE_LOG2_WORD_SIZE, &proof);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_DOMAIN_ERROR);
    result = cm_get_last_error_message();
    BOOST_CHECK_EQUAL(std::string("log2_target_size is larger than log2_root_size"), result);

    // log2_word_size = 5
    error_code = cm_get_proof(_machine, 0, CM_HASH_TREE_LOG2_WORD_SIZE - 1, CM_HASH_TREE_LOG2_ROOT_SIZE, &proof);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_DOMAIN_ERROR);
    result = cm_get_last_error_message();
    BOOST_CHECK_EQUAL(std::string("log2_target_size is too small"), result);

    error_code = cm_get_proof(_machine, 0, CM_HASH_TREE_LOG2_WORD_SIZE, CM_HASH_TREE_LOG2_ROOT_SIZE + 1, &proof);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_DOMAIN_ERROR);
    result = cm_get_last_error_message();
    BOOST_CHECK_EQUAL(std::string("log2_root_size is too large"), result);

    error_code = cm_get_proof(_machine, 0, CM_HASH_TREE_LOG2_WORD_SIZE, CM_HASH_TREE_LOG2_WORD_SIZE - 1, &proof);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_DOMAIN_ERROR);
    result = cm_get_last_error_message();
    BOOST_CHECK_EQUAL(std::string("log2_root_size is too small"), result);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(get_proof_inconsistent_tree_test, ordinary_machine_fixture) {
    const char *proof{};
    cm_error error_code = cm_get_proof(_machine, 0, CM_HASH_TREE_LOG2_ROOT_SIZE, CM_HASH_TREE_LOG2_ROOT_SIZE, &proof);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);

    // Hash tree is always consistent now as it updates on access
    error_code = cm_get_proof(_machine, 0, CM_HASH_TREE_LOG2_PAGE_SIZE, CM_HASH_TREE_LOG2_ROOT_SIZE, &proof);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(get_proof_null_proof_test, ordinary_machine_fixture) {
    cm_error error_code = cm_get_proof(_machine, 0, CM_HASH_TREE_LOG2_PAGE_SIZE, CM_HASH_TREE_LOG2_ROOT_SIZE, nullptr);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(get_proof_machine_hash_test, ordinary_machine_fixture) {
    const char *proof_str{};
    cm_error error_code =
        cm_get_proof(_machine, 0, CM_HASH_TREE_LOG2_PAGE_SIZE, CM_HASH_TREE_LOG2_ROOT_SIZE, &proof_str);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::string(""), std::string(cm_get_last_error_message()));

    const auto proof =
        cartesi::from_json<cartesi::not_default_constructible<cartesi::hash_tree_proof>>(proof_str, "proof").value();
    auto proof_root_hash = proof.get_root_hash();
    cartesi::variant_hasher h(get_machine_hash_function(_machine));
    auto verification = calculate_proof_root_hash(h, proof);
    BOOST_CHECK_EQUAL_COLLECTIONS(verification.begin(), verification.end(), proof_root_hash.begin(),
        proof_root_hash.end());
    verification = calculate_emulator_hash(_machine);
    BOOST_CHECK_EQUAL_COLLECTIONS(verification.begin(), verification.end(), proof_root_hash.begin(),
        proof_root_hash.end());

    BOOST_REQUIRE(proof.get_log2_root_size() == 64);
    BOOST_REQUIRE(proof.get_sibling_hashes().size() == 52);
}

BOOST_AUTO_TEST_CASE_NOLINT(read_word_null_machine_test) {
    uint64_t word_value = 0;
    cm_error error_code = cm_read_word(nullptr, 0x100, &word_value);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);
}

BOOST_AUTO_TEST_CASE_NOLINT(write_word_null_machine_test) {
    cm_error error_code = cm_write_word(nullptr, 0x100, 0);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(read_word_invalid_address_test, ordinary_machine_fixture) {
    uint64_t word_value = 0;
    cm_error error_code = cm_read_word(_machine, 0xffffffff, &word_value);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_DOMAIN_ERROR);

    std::string result = cm_get_last_error_message();
    std::string origin("attempted misaligned read from word");
    BOOST_CHECK_EQUAL(origin, result);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(write_word_invalid_address_test, ordinary_machine_fixture) {
    cm_error error_code = cm_write_word(_machine, 0xffffffff, 0);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_DOMAIN_ERROR);

    std::string result = cm_get_last_error_message();
    std::string origin("attempted misaligned write to word");
    BOOST_CHECK_EQUAL(origin, result);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(read_word_null_output_test, default_machine_fixture) {
    cm_error error_code = cm_read_word(_machine, 0x100, nullptr);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(read_word_basic_test, ordinary_machine_fixture) {
    uint64_t word_value = 0;
    uint64_t pc_addr{};
    BOOST_CHECK_EQUAL(cm_get_reg_address(_machine, CM_REG_PC, &pc_addr), CM_ERROR_OK);
    cm_error error_code = cm_read_word(_machine, pc_addr, &word_value);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::string(""), std::string(cm_get_last_error_message()));
    BOOST_CHECK_EQUAL(word_value, static_cast<uint64_t>(0x80000000));
}

BOOST_AUTO_TEST_CASE_NOLINT(read_memory_null_machine_test) {
    std::array<uint8_t, sizeof(uint64_t)> rd{};
    cm_error error_code = cm_read_memory(nullptr, 0x100, rd.data(), rd.size());
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(read_memory_zero_data_size_test, ordinary_machine_fixture) {
    std::array<uint8_t, sizeof(uint64_t)> rd_origin{0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef};
    std::array<uint8_t, sizeof(uint64_t)> rd{0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef};
    cm_error error_code = cm_read_memory(_machine, 0x100, rd.data(), 0);

    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::string(""), std::string(cm_get_last_error_message()));
    BOOST_CHECK_EQUAL_COLLECTIONS(rd.begin(), rd.end(), rd_origin.begin(), rd_origin.end());
}

BOOST_FIXTURE_TEST_CASE_NOLINT(read_write_memory_null_data_test, ordinary_machine_fixture) {
    cm_error error_code = cm_read_memory(_machine, 0x80000000, nullptr, 1);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);
    error_code = cm_write_memory(_machine, 0x80000000, nullptr, 1);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);
}

BOOST_AUTO_TEST_CASE_NOLINT(write_memory_null_machine_test) {
    std::array<uint8_t, sizeof(uint64_t)> wd{};
    cm_error error_code = cm_write_memory(nullptr, 0x100, wd.data(), wd.size());
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(write_memory_zero_data_test, ordinary_machine_fixture) {
    cm_error error_code = cm_write_memory(_machine, 0x80000000, nullptr, 0);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::string(""), std::string(cm_get_last_error_message()));
}

BOOST_FIXTURE_TEST_CASE_NOLINT(write_memory_null_data_size_mismatch_test, ordinary_machine_fixture) {
    cm_error error_code = cm_write_memory(_machine, 0x80000000, nullptr, 1);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(read_write_virtual_memory_null_data_test, ordinary_machine_fixture) {
    cm_error error_code = cm_read_virtual_memory(_machine, 0x80000000, nullptr, 1);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);
    error_code = cm_write_virtual_memory(_machine, 0x80000000, nullptr, 1);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(write_memory_invalid_address_range_test, ordinary_machine_fixture) {
    uint64_t write_value = 0x1234;
    uint64_t address = 0x40008000; // HTIF
    std::array<uint8_t, sizeof(uint64_t)> write_data{};
    memcpy(write_data.data(), &write_value, write_data.size());

    cm_error error_code = cm_write_memory(_machine, address, write_data.data(), write_data.size());
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);
    std::string result = cm_get_last_error_message();
    std::string origin("attempted write to device memory range HTIF device");
    BOOST_CHECK_EQUAL(origin, result);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(read_write_word_basic_test, ordinary_machine_fixture) {
    uint64_t read_value = 0;
    uint64_t write_value = 0x1234;
    uint64_t address = 0x80000000;

    cm_error error_code = cm_write_word(_machine, address, write_value);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::string(""), std::string(cm_get_last_error_message()));

    error_code = cm_read_word(_machine, address, &read_value);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    BOOST_REQUIRE_EQUAL(std::string(cm_get_last_error_message()), std::string(""));
    BOOST_CHECK_EQUAL(read_value, write_value);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(read_write_memory_basic_test, ordinary_machine_fixture) {
    uint64_t read_value = 0;
    uint64_t write_value = 0x1234;
    uint64_t address = 0x80000000;
    std::array<uint8_t, sizeof(uint64_t)> write_data{};
    std::array<uint8_t, sizeof(uint64_t)> read_data{};
    memcpy(write_data.data(), &write_value, write_data.size());

    cm_error error_code = cm_write_memory(_machine, address, write_data.data(), write_data.size());
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    BOOST_REQUIRE_EQUAL(std::string(cm_get_last_error_message()), std::string(""));

    error_code = cm_read_memory(_machine, address, read_data.data(), read_data.size());
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    BOOST_REQUIRE_EQUAL(std::string(cm_get_last_error_message()), std::string(""));
    memcpy(&read_value, read_data.data(), read_data.size());
    BOOST_CHECK_EQUAL(read_value, write_value);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(read_write_memory_scattered_data, ordinary_machine_fixture) {
    uint16_t read_value = 0;
    uint16_t write_value = 0xdead;

    // we are going to write data on a page junction:
    // one byte at the end of the third page and one byte
    // at the beginning of the fourth
    uint64_t address = 0x80004000 - (sizeof(write_value) / 2);

    std::array<uint8_t, sizeof(uint16_t)> write_data{};
    std::array<uint8_t, sizeof(uint16_t)> read_data{};
    memcpy(write_data.data(), &write_value, write_data.size());

    cm_error error_code = cm_write_memory(_machine, address, write_data.data(), write_data.size());
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    BOOST_REQUIRE_EQUAL(std::string(cm_get_last_error_message()), std::string(""));

    error_code = cm_read_memory(_machine, address, read_data.data(), read_data.size());
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    BOOST_REQUIRE_EQUAL(std::string(cm_get_last_error_message()), std::string(""));
    memcpy(&read_value, read_data.data(), read_data.size());
    BOOST_CHECK_EQUAL(read_value, write_value);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(read_write_memory_massive_test, ordinary_machine_fixture) {
    // writing somewhere in the middle of a page
    uint64_t address = 0x8000000F;
    // data occupies several pages and ends somewhere in the middle of a page
    constexpr size_t data_size = 12404;

    std::array<uint8_t, data_size> write_data{};
    std::array<uint8_t, data_size> read_data{};
    memset(write_data.data(), 0xda, data_size);

    cm_error error_code = cm_write_memory(_machine, address, write_data.data(), write_data.size());
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    BOOST_REQUIRE_EQUAL(std::string(cm_get_last_error_message()), std::string(""));

    error_code = cm_read_memory(_machine, address, read_data.data(), read_data.size());
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    BOOST_REQUIRE_EQUAL(std::string(cm_get_last_error_message()), std::string(""));
    BOOST_CHECK_EQUAL_COLLECTIONS(write_data.begin(), write_data.end(), read_data.begin(), read_data.end());
}

BOOST_FIXTURE_TEST_CASE_NOLINT(write_virtual_memory_invalid_address_range_test, ordinary_machine_fixture) {
    uint64_t write_value = 0x1234;
    uint64_t address = 0x40008000; // HTIF
    std::array<uint8_t, sizeof(uint64_t)> write_data{};
    memcpy(write_data.data(), &write_value, write_data.size());

    cm_error error_code = cm_write_virtual_memory(_machine, address, write_data.data(), write_data.size());
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);
    std::string result = cm_get_last_error_message();
    std::string origin("attempted write to device memory range HTIF device");
    BOOST_CHECK_EQUAL(origin, result);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(read_write_virtual_memory_basic_test, ordinary_machine_fixture) {
    uint64_t read_value = 0;
    uint64_t write_value = 0x1234;
    uint64_t address = 0x80000000;
    std::array<uint8_t, sizeof(uint64_t)> write_data{};
    std::array<uint8_t, sizeof(uint64_t)> read_data{};
    memcpy(write_data.data(), &write_value, write_data.size());

    cm_error error_code = cm_write_virtual_memory(_machine, address, write_data.data(), write_data.size());
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    BOOST_REQUIRE_EQUAL(std::string(cm_get_last_error_message()), std::string(""));

    error_code = cm_read_virtual_memory(_machine, address, read_data.data(), read_data.size());
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    BOOST_REQUIRE_EQUAL(std::string(cm_get_last_error_message()), std::string(""));
    memcpy(&read_value, read_data.data(), read_data.size());
    BOOST_CHECK_EQUAL(read_value, write_value);

    uint64_t paddr = 0;
    error_code = cm_translate_virtual_address(_machine, address, &paddr);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    BOOST_REQUIRE_EQUAL(std::string(cm_get_last_error_message()), std::string(""));
    BOOST_REQUIRE_EQUAL(paddr, address);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(read_write_virtual_memory_scattered_data, ordinary_machine_fixture) {
    uint16_t read_value = 0;
    uint16_t write_value = 0xdead;

    // we are going to write data on a page junction:
    // one byte at the end of the third page and one byte
    // at the beginning of the fourth
    uint64_t address = 0x80004000 - (sizeof(write_value) / 2);

    std::array<uint8_t, sizeof(uint16_t)> write_data{};
    std::array<uint8_t, sizeof(uint16_t)> read_data{};
    memcpy(write_data.data(), &write_value, write_data.size());

    cm_error error_code = cm_write_virtual_memory(_machine, address, write_data.data(), write_data.size());
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    BOOST_REQUIRE_EQUAL(std::string(cm_get_last_error_message()), std::string(""));

    error_code = cm_read_virtual_memory(_machine, address, read_data.data(), read_data.size());
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    BOOST_REQUIRE_EQUAL(std::string(cm_get_last_error_message()), std::string(""));
    memcpy(&read_value, read_data.data(), read_data.size());
    BOOST_CHECK_EQUAL(read_value, write_value);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(read_write_virtual_memory_massive_test, ordinary_machine_fixture) {
    // writing somewhere in the middle of a page
    uint64_t address = 0x8000000F;
    // data occupies several pages and ends somewhere in the middle of a page
    constexpr size_t data_size = 12404;

    std::array<uint8_t, data_size> write_data{};
    std::array<uint8_t, data_size> read_data{};
    memset(write_data.data(), 0xda, data_size);

    cm_error error_code = cm_write_virtual_memory(_machine, address, write_data.data(), write_data.size());
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    BOOST_REQUIRE_EQUAL(std::string(cm_get_last_error_message()), std::string(""));

    error_code = cm_read_virtual_memory(_machine, address, read_data.data(), read_data.size());
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    BOOST_REQUIRE_EQUAL(std::string(cm_get_last_error_message()), std::string(""));
    BOOST_CHECK_EQUAL_COLLECTIONS(write_data.begin(), write_data.end(), read_data.begin(), read_data.end());
}

// NOLINTNEXTLINE
#define CHECK_READER_FAILS_ON_nullptr_MACHINE(T, reader_f)                                                             \
    BOOST_FIXTURE_TEST_CASE_NOLINT(read_##reader_f##_null_machine_test, ordinary_machine_fixture) {                    \
        T out{};                                                                                                       \
        cm_error error_code = cm_read_##reader_f(nullptr, &out);                                                       \
        BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);                                                    \
        error_code = cm_read_##reader_f(_machine, nullptr);                                                            \
        BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);                                                    \
    }

BOOST_FIXTURE_TEST_CASE_NOLINT(ids_read_test, ordinary_machine_fixture) {
    uint64_t vendorid{};
    uint64_t archid{};
    uint64_t impid{};

    cm_error error_code = cm_read_reg(_machine, CM_REG_MVENDORID, &vendorid);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::string(""), std::string(cm_get_last_error_message()));
    BOOST_CHECK_EQUAL(vendorid, static_cast<uint64_t>(cartesi::MVENDORID_INIT));

    error_code = cm_read_reg(_machine, CM_REG_MARCHID, &archid);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::string(""), std::string(cm_get_last_error_message()));
    BOOST_CHECK_EQUAL(archid, static_cast<uint64_t>(cartesi::MARCHID_INIT));

    error_code = cm_read_reg(_machine, CM_REG_MIMPID, &impid);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::string(""), std::string(cm_get_last_error_message()));
    BOOST_CHECK_EQUAL(impid, static_cast<uint64_t>(cartesi::MIMPID_INIT));
}

BOOST_FIXTURE_TEST_CASE_NOLINT(imcyclemax_read_write_test, ordinary_machine_fixture) {
    uint64_t imcyclemax{};
    BOOST_CHECK_EQUAL(cm_read_reg(_machine, CM_REG_IMCYCLEMAX, &imcyclemax), CM_ERROR_OK);
    BOOST_CHECK_EQUAL(imcyclemax, UINT64_MAX);
    BOOST_CHECK_EQUAL(cm_write_reg(_machine, CM_REG_IMCYCLEMAX, 123), CM_ERROR_OK);
    BOOST_CHECK_EQUAL(cm_read_reg(_machine, CM_REG_IMCYCLEMAX, &imcyclemax), CM_ERROR_OK);
    BOOST_CHECK_EQUAL(imcyclemax, 123);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(read_htif_tohost_read_complex_test, ordinary_machine_fixture) {
    cm_error error_code = cm_write_reg(_machine, CM_REG_HTIF_TOHOST, 0x1111111111111111);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::string(""), std::string(cm_get_last_error_message()));

    uint64_t htif_dev{};
    uint64_t htif_cmd{};
    uint64_t htif_data{};
    error_code = cm_read_reg(_machine, CM_REG_HTIF_TOHOST_DEV, &htif_dev);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::string(""), std::string(cm_get_last_error_message()));
    BOOST_CHECK_EQUAL(htif_dev, static_cast<uint64_t>(0x11));

    error_code = cm_read_reg(_machine, CM_REG_HTIF_TOHOST_CMD, &htif_cmd);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::string(""), std::string(cm_get_last_error_message()));
    BOOST_CHECK_EQUAL(htif_cmd, static_cast<uint64_t>(0x11));

    error_code = cm_read_reg(_machine, CM_REG_HTIF_TOHOST_REASON, &htif_data);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::string(""), std::string(cm_get_last_error_message()));
    BOOST_CHECK_EQUAL(htif_data, static_cast<uint64_t>(0x1111));

    error_code = cm_read_reg(_machine, CM_REG_HTIF_TOHOST_DATA, &htif_data);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::string(""), std::string(cm_get_last_error_message()));
    BOOST_CHECK_EQUAL(htif_data, static_cast<uint64_t>(0x11111111));
}

BOOST_FIXTURE_TEST_CASE_NOLINT(is_jsonrpc_machine_test, ordinary_machine_fixture) {
    bool yes{};
    BOOST_REQUIRE_EQUAL(cm_is_jsonrpc_machine(_machine, &yes), CM_ERROR_OK);
    BOOST_CHECK_EQUAL(yes, (g_server != nullptr));
}

class cmio_request_machine_fixture : public ordinary_machine_fixture {
public:
    cmio_request_machine_fixture() {
        BOOST_REQUIRE_EQUAL(cm_write_reg(_machine, CM_REG_IFLAGS_Y, 1), CM_ERROR_OK);
        BOOST_REQUIRE_EQUAL(cm_write_reg(_machine, CM_REG_HTIF_TOHOST_DEV, CM_HTIF_DEV_YIELD), CM_ERROR_OK);
        BOOST_REQUIRE_EQUAL(cm_write_reg(_machine, CM_REG_HTIF_TOHOST_CMD, CM_HTIF_YIELD_CMD_MANUAL), CM_ERROR_OK);
        BOOST_REQUIRE_EQUAL(cm_write_reg(_machine, CM_REG_HTIF_TOHOST_REASON, CM_HTIF_YIELD_MANUAL_REASON_RX_ACCEPTED),
            CM_ERROR_OK);
        BOOST_REQUIRE_EQUAL(cm_write_reg(_machine, CM_REG_HTIF_TOHOST_DATA, _expected_data.size()), CM_ERROR_OK);
        BOOST_REQUIRE_EQUAL(
            cm_write_memory(_machine, CM_AR_CMIO_TX_BUFFER_START, _expected_data.data(), _expected_data.size()),
            CM_ERROR_OK);
    }

protected:
    const std::array<uint8_t, 8> _expected_data{{0x00, 0x11, 0x22, 0x33, 0xaa, 0xbb, 0xcc, 0xff}};
};

BOOST_FIXTURE_TEST_CASE_NOLINT(send_cmio_response_oversized_length_test, cmio_request_machine_fixture) {
    if (g_server != nullptr) {
        BOOST_TEST_MESSAGE("Oversized lengths without backing data can only be tested locally");
        return;
    }
    cm_hash before{};
    BOOST_REQUIRE_EQUAL(cm_get_root_hash(_machine, &before), CM_ERROR_OK);
    for (const uint32_t length : {uint32_t{CM_AR_CMIO_RX_BUFFER_LENGTH} + 1, UINT32_MAX}) {
        // Oversized responses, including the largest representable length, must not read or allocate data.
        BOOST_REQUIRE_EQUAL(
            cm_send_cmio_response(_machine, CM_HTIF_YIELD_REASON_ADVANCE_STATE, nullptr, length, &before), CM_ERROR_OK);
        cm_hash after{};
        BOOST_REQUIRE_EQUAL(cm_get_root_hash(_machine, &after), CM_ERROR_OK);
        BOOST_CHECK_EQUAL(0, memcmp(before, after, sizeof(cm_hash)));
        const char *log{};
        BOOST_REQUIRE_EQUAL(cm_log_send_cmio_response(_machine, CM_HTIF_YIELD_REASON_ADVANCE_STATE, nullptr, length,
                                &before, CM_ACCESS_LOG_TYPE_ANNOTATIONS, &log),
            CM_ERROR_OK);
        const std::string saved_log(log);
        BOOST_REQUIRE_EQUAL(cm_get_root_hash(_machine, &after), CM_ERROR_OK);
        BOOST_CHECK_EQUAL(0, memcmp(before, after, sizeof(cm_hash)));
        BOOST_REQUIRE_EQUAL(cm_verify_send_cmio_response(nullptr, CM_HTIF_YIELD_REASON_ADVANCE_STATE, nullptr, length,
                                &before, saved_log.c_str(), &before, &after),
            CM_ERROR_OK);
        BOOST_CHECK_EQUAL(0, memcmp(before, after, sizeof(cm_hash)));
    }
}

BOOST_FIXTURE_TEST_CASE_NOLINT(send_cmio_response_null_data_test, cmio_request_machine_fixture) {
    if (g_server != nullptr) {
        BOOST_TEST_MESSAGE("Null response buffers can only be tested locally");
        return;
    }
    for (const bool logged : {false, true}) {
        for (const uint32_t length : {uint32_t{1}, uint32_t{CM_AR_CMIO_RX_BUFFER_LENGTH}}) {
            cm_hash before{};
            BOOST_REQUIRE_EQUAL(cm_get_root_hash(_machine, &before), CM_ERROR_OK);
            const char *log{};
            const auto error = logged ?
                cm_log_send_cmio_response(_machine, CM_HTIF_YIELD_REASON_ADVANCE_STATE, nullptr, length, &before,
                    CM_ACCESS_LOG_TYPE_ANNOTATIONS, &log) :
                cm_send_cmio_response(_machine, CM_HTIF_YIELD_REASON_ADVANCE_STATE, nullptr, length, &before);
            BOOST_CHECK_EQUAL(error, CM_ERROR_INVALID_ARGUMENT);
            BOOST_CHECK_EQUAL(std::string(cm_get_last_error_message()), "invalid data buffer");
            BOOST_CHECK(log == nullptr);
            cm_hash after{};
            BOOST_REQUIRE_EQUAL(cm_get_root_hash(_machine, &after), CM_ERROR_OK);
            BOOST_CHECK_EQUAL(0, memcmp(before, after, sizeof(cm_hash)));
        }
    }
    for (const bool logged : {false, true}) {
        BOOST_REQUIRE_EQUAL(cm_write_reg(_machine, CM_REG_IFLAGS_Y, 1), CM_ERROR_OK);
        cm_hash before{};
        BOOST_REQUIRE_EQUAL(cm_get_root_hash(_machine, &before), CM_ERROR_OK);
        const char *log{};
        const auto error = logged ?
            cm_log_send_cmio_response(_machine, CM_HTIF_YIELD_REASON_ADVANCE_STATE, nullptr, 0, &before,
                CM_ACCESS_LOG_TYPE_ANNOTATIONS, &log) :
            cm_send_cmio_response(_machine, CM_HTIF_YIELD_REASON_ADVANCE_STATE, nullptr, 0, &before);
        BOOST_CHECK_EQUAL(error, CM_ERROR_OK);
    }
}

BOOST_FIXTURE_TEST_CASE_NOLINT(receive_cmio_request_length_query_test, cmio_request_machine_fixture) {
    uint8_t cmd{};
    uint16_t reason{};
    uint64_t length{};
    const cm_error error_code = cm_receive_cmio_request(_machine, &cmd, &reason, nullptr, &length);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::string(cm_get_last_error_message()), std::string(""));
    BOOST_CHECK_EQUAL(cmd, CM_HTIF_YIELD_CMD_MANUAL);
    BOOST_CHECK_EQUAL(reason, CM_HTIF_YIELD_MANUAL_REASON_RX_ACCEPTED);
    BOOST_CHECK_EQUAL(length, _expected_data.size());
}

BOOST_FIXTURE_TEST_CASE_NOLINT(receive_cmio_request_zero_length_buffer_query_test, cmio_request_machine_fixture) {
    uint8_t cmd{};
    uint16_t reason{};
    std::array<uint8_t, 1> data{{0x5a}};
    uint64_t length{};
    const cm_error error_code = cm_receive_cmio_request(_machine, &cmd, &reason, data.data(), &length);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::string(cm_get_last_error_message()), std::string(""));
    BOOST_CHECK_EQUAL(cmd, CM_HTIF_YIELD_CMD_MANUAL);
    BOOST_CHECK_EQUAL(reason, CM_HTIF_YIELD_MANUAL_REASON_RX_ACCEPTED);
    BOOST_CHECK_EQUAL(length, _expected_data.size());
    BOOST_CHECK_EQUAL(data.front(), 0x5a);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(receive_cmio_request_exact_buffer_test, cmio_request_machine_fixture) {
    uint8_t cmd{};
    uint16_t reason{};
    std::array<uint8_t, 8> data{};
    uint64_t length{data.size()};
    const cm_error error_code = cm_receive_cmio_request(_machine, &cmd, &reason, data.data(), &length);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::string(cm_get_last_error_message()), std::string(""));
    BOOST_CHECK_EQUAL(cmd, CM_HTIF_YIELD_CMD_MANUAL);
    BOOST_CHECK_EQUAL(reason, CM_HTIF_YIELD_MANUAL_REASON_RX_ACCEPTED);
    BOOST_CHECK_EQUAL(length, _expected_data.size());
    BOOST_CHECK_EQUAL_COLLECTIONS(data.begin(), data.end(), _expected_data.begin(), _expected_data.end());
}

BOOST_FIXTURE_TEST_CASE_NOLINT(receive_cmio_request_small_buffer_test, cmio_request_machine_fixture) {
    uint8_t cmd{UINT8_MAX};
    uint16_t reason{UINT16_MAX};
    std::array<uint8_t, 7> data{};
    data.fill(0x5a);
    const auto original_data = data;
    uint64_t length{data.size()};
    const cm_error error_code = cm_receive_cmio_request(_machine, &cmd, &reason, data.data(), &length);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);
    BOOST_CHECK_EQUAL(std::string(cm_get_last_error_message()), std::string("data buffer length is too small"));
    BOOST_CHECK_EQUAL(cmd, 0);
    BOOST_CHECK_EQUAL(reason, 0);
    BOOST_CHECK_EQUAL(length, 0);
    BOOST_CHECK_EQUAL_COLLECTIONS(data.begin(), data.end(), original_data.begin(), original_data.end());
}

BOOST_FIXTURE_TEST_CASE_NOLINT(read_htif_fromhost_read_complex_test, ordinary_machine_fixture) {
    uint64_t write_data = 0x0;
    cm_error error_code = cm_write_reg(_machine, CM_REG_HTIF_FROMHOST, write_data);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::string(""), std::string(cm_get_last_error_message()));

    write_data = 0x11111111;
    error_code = cm_write_reg(_machine, CM_REG_HTIF_FROMHOST_DATA, write_data);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::string(""), std::string(cm_get_last_error_message()));

    uint64_t htif_data{};
    error_code = cm_read_reg(_machine, CM_REG_HTIF_FROMHOST_DATA, &htif_data);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::string(""), std::string(cm_get_last_error_message()));
    BOOST_CHECK_EQUAL(htif_data, static_cast<uint64_t>(0x11111111));
}

BOOST_AUTO_TEST_CASE_NOLINT(get_initial_config_null_machine_test) {
    const char *cfg{};
    cm_error error_code = cm_get_initial_config(nullptr, &cfg);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(get_initial_config_null_output_test, ordinary_machine_fixture) {
    cm_error error_code = cm_get_initial_config(_machine, nullptr);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(get_initial_config_basic_test, ordinary_machine_fixture) {
    const char *cfg{};
    cm_error error_code = cm_get_initial_config(_machine, &cfg);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::string(""), std::string(cm_get_last_error_message()));

    // flash_drive comparison is not performed here
    // 'cause it's not a part of the initial config
    BOOST_CHECK_EQUAL(std::string(cfg), _machine_config.dump());
}

BOOST_FIXTURE_TEST_CASE_NOLINT(replace_memory_range_null_flash_config_test, ordinary_machine_fixture) {
    const auto dumped_range =
        nlohmann::json{{"start", 0}, {"length", 0}, {"backing_store", {{"shared", false}}}}.dump();
    cm_error error_code = cm_replace_memory_range(_machine, dumped_range.c_str());
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);

    std::string result = cm_get_last_error_message();
    std::string origin("attempted replace of inexistent memory range");
    BOOST_CHECK_EQUAL(origin, result);
}

class flash_drive_machine_fixture : public machine_flash_simple_fixture {
public:
    flash_drive_machine_fixture() :
        _flash_size{0x3c00000},
        _flash_file{unique_temp_path("data.bin")},
        _flash_data{"test data 1234567890"} {
        _machine_dir_path = unique_temp_path("661b6096c377cdc07756df488059f4407c8f4");
        const auto dumped_config = _machine_config.dump();
        cm_error error_code = test_create_new(dumped_config.c_str(), nullptr, nullptr, &_machine);
        BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
        BOOST_CHECK_EQUAL(std::string(""), std::string(cm_get_last_error_message()));

        std::ofstream flash_stream(_flash_file);
        flash_stream << _flash_data;
        flash_stream.close();
        std::filesystem::resize_file(_flash_file, _flash_size);
    }

    ~flash_drive_machine_fixture() {
        test_delete(&_machine);
        std::filesystem::remove_all(_machine_dir_path);
        std::filesystem::remove(_flash_file);
    }

    flash_drive_machine_fixture(const flash_drive_machine_fixture &other) = delete;
    flash_drive_machine_fixture(flash_drive_machine_fixture &&other) noexcept = delete;
    flash_drive_machine_fixture &operator=(const flash_drive_machine_fixture &other) = delete;
    flash_drive_machine_fixture &operator=(flash_drive_machine_fixture &&other) noexcept = delete;

protected:
    size_t _flash_size{};
    std::string _flash_file;
    std::string _flash_data;
    std::string _machine_dir_path;
};

BOOST_FIXTURE_TEST_CASE_NOLINT(get_initial_config_flash_drive_test, flash_drive_machine_fixture) {
    const char *cfg{};
    cm_error error_code = cm_get_initial_config(_machine, &cfg);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::string(""), std::string(cm_get_last_error_message()));
    BOOST_CHECK_EQUAL(std::string(cfg), _machine_config.dump());
}

BOOST_FIXTURE_TEST_CASE_NOLINT(replace_null_memory_range_test, flash_drive_machine_fixture) {
    cm_error error_code = cm_replace_memory_range(_machine, nullptr);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);

    std::string result = cm_get_last_error_message();
    std::string origin = "invalid memory range configuration";
    BOOST_CHECK_EQUAL(origin, result);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(replace_memory_range_null_machine_test, flash_drive_machine_fixture) {
    const auto dumped_range =
        nlohmann::json{{{"start", 0}, {"length", 0}, {{"backing_store", {"shared", false}}}}}.dump();
    cm_error error_code = cm_replace_memory_range(nullptr, dumped_range.c_str());
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(replace_empty_memory_range_test, flash_drive_machine_fixture) {
    const auto dumped_range =
        nlohmann::json{{{"start", 0}, {"length", 0}, {{"backing_store", {"shared", false}}}}}.dump();
    cm_error error_code = cm_replace_memory_range(nullptr, dumped_range.c_str());
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(replace_memory_range_invalid_pma_test, flash_drive_machine_fixture) {
    const auto dumped_range = nlohmann::json{{"start", 0x9000000000000}, {"length", _flash_size},
        {"backing_store", {{"shared", true}, {"data_filename", _flash_file}}}}
                                  .dump();
    cm_error error_code = cm_replace_memory_range(_machine, dumped_range.c_str());
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);

    std::string result = cm_get_last_error_message();
    std::string origin = "attempted replace of inexistent memory range";
    BOOST_CHECK_EQUAL(origin, result);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(replace_memory_range_invalid_length_test, flash_drive_machine_fixture) {
    _flash_size = 0x3c00;
    std::filesystem::resize_file(_flash_file, _flash_size);
    const auto dumped_range = nlohmann::json{{"start", 0x80000000000000}, {"length", _flash_size},
        {"backing_store", {{"shared", true}, {"data_filename", _flash_file}}}}
                                  .dump();

    cm_error error_code = cm_replace_memory_range(_machine, dumped_range.c_str());
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);

    std::string result = cm_get_last_error_message();
    std::string origin = "attempted replace of inexistent memory range";
    BOOST_CHECK_EQUAL(origin, result);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(replace_memory_range_file_length_mismatch_test, flash_drive_machine_fixture) {
    _flash_size = 0x3c00;
    const auto dumped_range = nlohmann::json{{"start", 0x80000000000000}, {"length", _flash_size},
        {"backing_store", {{"shared", true}, {"data_filename", _flash_file}}}}
                                  .dump();
    cm_error error_code = cm_replace_memory_range(_machine, dumped_range.c_str());
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);

    std::string result = cm_get_last_error_message();
    std::string origin = "attempted replace of inexistent memory range";
    BOOST_CHECK_EQUAL(origin, result);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(replace_memory_range_zero_length_test, flash_drive_machine_fixture) {
    _flash_size = 0x0;
    const auto dumped_range = nlohmann::json{{"start", 0x80000000000000}, {"length", _flash_size},
        {"backing_store", {{"shared", true}, {"data_filename", _flash_file}}}}
                                  .dump();

    cm_error error_code = cm_replace_memory_range(_machine, dumped_range.c_str());
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);

    std::string result = cm_get_last_error_message();
    std::string origin = "attempted replace of inexistent memory range";
    BOOST_CHECK_EQUAL(origin, result);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(replace_memory_range_basic_test, flash_drive_machine_fixture) {
    const auto dumped_range = nlohmann::json{{"start", 0x80000000000000}, {"length", _flash_size},
        {"backing_store", {{"shared", true}, {"data_filename", _flash_file}}}}
                                  .dump();
    cm_error error_code = cm_replace_memory_range(_machine, dumped_range.c_str());
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::string(""), std::string(cm_get_last_error_message()));

    std::array<uint8_t, 20> read_data{};
    error_code = cm_read_memory(_machine, 0x80000000000000, read_data.data(), read_data.size());
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    BOOST_REQUIRE_EQUAL(std::string(cm_get_last_error_message()), std::string(""));

    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
    std::string read_string{reinterpret_cast<char *>(read_data.data()), read_data.size()};
    BOOST_CHECK_EQUAL(_flash_data, read_string);
}

// NOLINTNEXTLINE(cppcoreguidelines-special-member-functions)
class nvram_machine_fixture : public incomplete_machine_fixture {
public:
    nvram_machine_fixture() :
        _nvram_size{0x1000},
        _nvram_file{unique_temp_path("nvram_test.bin")},
        _nvram_data(0x1000, 'N') {
        _machine_config["nvram"] = {
            {{"label", "nvramtest"}, {"start", 0x70000000}, {"length", _nvram_size}, {"read_only", false},
                {"backing_store",
                    {{"shared", false}, {"create", false}, {"truncate", false}, {"mark_pages_dirty", false},
                        {"data_filename", ""}, {"dht_filename", ""}, {"dpt_filename", ""}}}}};
        const auto dumped_config = _machine_config.dump();
        cm_error error_code = test_create_new(dumped_config.c_str(), nullptr, nullptr, &_machine);
        BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
        BOOST_CHECK_EQUAL(std::string(""), std::string(cm_get_last_error_message()));

        std::ofstream nvram_stream(_nvram_file, std::ios::binary);
        nvram_stream.write(_nvram_data.c_str(), static_cast<std::streamsize>(_nvram_data.size()));
        nvram_stream.close();
    }

    ~nvram_machine_fixture() {
        test_delete(&_machine);
        std::filesystem::remove(_nvram_file);
    }

protected:
    size_t _nvram_size{};
    std::string _nvram_file;
    std::string _nvram_data;
};

BOOST_FIXTURE_TEST_CASE_NOLINT(replace_memory_range_by_nvram_label_test, nvram_machine_fixture) {
    const auto dumped_range =
        nlohmann::json{{"label", "nvramtest"}, {"backing_store", {{"shared", true}, {"data_filename", _nvram_file}}}}
            .dump();
    cm_error error_code = cm_replace_memory_range(_machine, dumped_range.c_str());
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::string(""), std::string(cm_get_last_error_message()));

    std::array<uint8_t, 4> read_data{};
    error_code = cm_read_memory(_machine, 0x70000000, read_data.data(), read_data.size());
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
    std::string read_string{reinterpret_cast<char *>(read_data.data()), read_data.size()};
    BOOST_CHECK_EQUAL(std::string(4, 'N'), read_string);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(replace_memory_range_unknown_label_test, nvram_machine_fixture) {
    const auto dumped_range =
        nlohmann::json{{"label", "nonexistent"}, {"backing_store", {{"shared", true}, {"data_filename", _nvram_file}}}}
            .dump();
    cm_error error_code = cm_replace_memory_range(_machine, dumped_range.c_str());
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);
    std::string result = cm_get_last_error_message();
    std::string origin("no memory range with label \"nonexistent\"");
    BOOST_CHECK_EQUAL(origin, result);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(replace_memory_range_no_label_no_start_no_length_test, nvram_machine_fixture) {
    const auto dumped_range = nlohmann::json{{"backing_store", {{"shared", false}}}}.dump();
    cm_error error_code = cm_replace_memory_range(_machine, dumped_range.c_str());
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);
    std::string result = cm_get_last_error_message();
    std::string origin("memory range replacement requires either a label or both start and length");
    BOOST_CHECK_EQUAL(origin, result);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(replace_memory_range_no_label_no_start_test, nvram_machine_fixture) {
    const auto dumped_range = nlohmann::json{{"length", 0x1000}, {"backing_store", {{"shared", false}}}}.dump();
    cm_error error_code = cm_replace_memory_range(_machine, dumped_range.c_str());
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);
    std::string result = cm_get_last_error_message();
    std::string origin("memory range replacement without a label requires start");
    BOOST_CHECK_EQUAL(origin, result);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(replace_memory_range_no_label_no_length_test, nvram_machine_fixture) {
    const auto dumped_range = nlohmann::json{{"start", 0x70000000}, {"backing_store", {{"shared", false}}}}.dump();
    cm_error error_code = cm_replace_memory_range(_machine, dumped_range.c_str());
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);
    std::string result = cm_get_last_error_message();
    std::string origin("memory range replacement without a label requires length");
    BOOST_CHECK_EQUAL(origin, result);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(replace_memory_range_nvram_label_start_mismatch_test, nvram_machine_fixture) {
    const auto dumped_range = nlohmann::json{{"label", "nvramtest"}, {"start", 0x70001000},
        {"backing_store", {{"shared", true}, {"data_filename", _nvram_file}}}}
                                  .dump();
    cm_error error_code = cm_replace_memory_range(_machine, dumped_range.c_str());
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);
    std::string result = cm_get_last_error_message();
    std::string origin("memory range label \"nvramtest\" start mismatch: expected " +
        std::to_string(UINT64_C(0x70000000)) + ", got " + std::to_string(UINT64_C(0x70001000)));
    BOOST_CHECK_EQUAL(origin, result);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(replace_memory_range_nvram_label_length_mismatch_test, nvram_machine_fixture) {
    const auto dumped_range = nlohmann::json{{"label", "nvramtest"}, {"length", 0x2000},
        {"backing_store", {{"shared", true}, {"data_filename", _nvram_file}}}}
                                  .dump();
    cm_error error_code = cm_replace_memory_range(_machine, dumped_range.c_str());
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);
    std::string result = cm_get_last_error_message();
    std::string origin("memory range label \"nvramtest\" length mismatch: expected " +
        std::to_string(UINT64_C(0x1000)) + ", got " + std::to_string(UINT64_C(0x2000)));
    BOOST_CHECK_EQUAL(origin, result);
}

// NOLINTNEXTLINE(cppcoreguidelines-special-member-functions)
class serde_nvram_fixture : public nvram_machine_fixture {
public:
    serde_nvram_fixture() : _machine_dir_path{unique_temp_path("serde_nvram_test")} {}
    ~serde_nvram_fixture() {
        std::filesystem::remove_all(_machine_dir_path);
    }
    serde_nvram_fixture(const serde_nvram_fixture &other) = delete;
    serde_nvram_fixture(serde_nvram_fixture &&other) noexcept = delete;
    serde_nvram_fixture &operator=(const serde_nvram_fixture &other) = delete;
    serde_nvram_fixture &operator=(serde_nvram_fixture &&other) noexcept = delete;

protected:
    std::string _machine_dir_path;
};

BOOST_FIXTURE_TEST_CASE_NOLINT(serde_nvram_test, serde_nvram_fixture) {
    cm_error error_code = cm_store(_machine, _machine_dir_path.c_str(), CM_SHARING_ALL);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);

    cm_machine *restored_machine{};
    error_code = test_load_new(_machine_dir_path.c_str(), nullptr, CM_SHARING_NONE, &restored_machine);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);

    const char *cfg{};
    error_code = cm_get_initial_config(restored_machine, &cfg);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);

    const auto config = nlohmann::json::parse(cfg);
    BOOST_REQUIRE(config.contains("nvram"));
    BOOST_REQUIRE(!config["nvram"].empty());
    const auto &nvram0 = config["nvram"][0];
    BOOST_CHECK_EQUAL(nvram0["label"].get<std::string>(), "nvramtest");
    BOOST_CHECK_EQUAL(nvram0["start"].get<uint64_t>(), UINT64_C(0x70000000));
    BOOST_CHECK_EQUAL(nvram0["length"].get<uint64_t>(), UINT64_C(0x1000));

    test_delete(&restored_machine);
}

BOOST_AUTO_TEST_CASE_NOLINT(delete_null_machine_test) {
    cm_delete(nullptr);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(delete_basic_test, ordinary_machine_fixture) {
    test_delete(&_machine);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(read_write_x_basic_test, ordinary_machine_fixture) {
    uint64_t x_origin = 42;
    uint64_t x_read{};
    cm_error error_code = cm_write_reg(_machine, CM_REG_X2, x_origin);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::string(""), std::string(cm_get_last_error_message()));

    error_code = cm_read_reg(_machine, CM_REG_X2, &x_read);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::string(""), std::string(cm_get_last_error_message()));
    BOOST_CHECK_EQUAL(x_origin, x_read);

    uint64_t x2_addr{};
    BOOST_CHECK_EQUAL(cm_get_reg_address(_machine, CM_REG_X2, &x2_addr), CM_ERROR_OK);
    BOOST_CHECK_EQUAL(static_cast<uint64_t>(0x10), x2_addr);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(read_write_f_basic_test, ordinary_machine_fixture) {
    uint64_t f_origin = 42;
    uint64_t f_read{};
    cm_error error_code = cm_write_reg(_machine, CM_REG_F2, f_origin);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::string(""), std::string(cm_get_last_error_message()));

    error_code = cm_read_reg(_machine, CM_REG_F2, &f_read);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::string(""), std::string(cm_get_last_error_message()));
    BOOST_CHECK_EQUAL(f_origin, f_read);

    uint64_t f2_addr{};
    BOOST_CHECK_EQUAL(cm_get_reg_address(_machine, CM_REG_F2, &f2_addr), CM_ERROR_OK);
    BOOST_CHECK_EQUAL(static_cast<uint64_t>(0x128), f2_addr);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(read_write_uarch_x_basic_test, ordinary_machine_fixture) {
    uint64_t uarch_x_origin = 42;
    uint64_t uarch_x_read{};
    cm_error error_code = cm_write_reg(_machine, CM_REG_UARCH_X2, uarch_x_origin);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::string(""), std::string(cm_get_last_error_message()));

    error_code = cm_read_reg(_machine, CM_REG_UARCH_X2, &uarch_x_read);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::string(""), std::string(cm_get_last_error_message()));
    BOOST_CHECK_EQUAL(uarch_x_origin, uarch_x_read);

    uint64_t uarch_x2_addr{};
    BOOST_CHECK_EQUAL(cm_get_reg_address(_machine, CM_REG_UARCH_X2, &uarch_x2_addr), CM_ERROR_OK);
    BOOST_CHECK_EQUAL(static_cast<uint64_t>(cartesi::AR_SHADOW_UARCH_STATE_START + 40), uarch_x2_addr);
}

BOOST_AUTO_TEST_CASE_NOLINT(read_reg_null_machine_test) {
    uint64_t val{};
    cm_error error_code = cm_read_reg(nullptr, CM_REG_MCYCLE, &val);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(read_reg_null_output_test, ordinary_machine_fixture) {
    cm_error error_code = cm_read_reg(_machine, CM_REG_MCYCLE, nullptr);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);
}

BOOST_AUTO_TEST_CASE_NOLINT(write_reg_null_machine_test) {
    cm_error error_code = cm_write_reg(nullptr, CM_REG_MCYCLE, 3);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);
}

BOOST_AUTO_TEST_CASE_NOLINT(page_hash_tree_cache_payload_alignment_test) {
    constexpr std::array<std::pair<size_t, size_t>, 5> layouts{
        {{1, 4096}, {127, 4096}, {128, 8192}, {255, 8192}, {256, 12288}}};
    for (const auto &[capacity, payloads_offset] : layouts) {
        cartesi::page_hash_tree_cache cache{cartesi::keccak_256_hasher{}, capacity, "", false, false};
        const auto storage = cache.get_storage_data();
        const auto storage_address = reinterpret_cast<uintptr_t>(storage.data());
        BOOST_CHECK_EQUAL(storage.size(), payloads_offset + (capacity * 12288));
        for (size_t i = 0; i < capacity; ++i) {
            bool hit = false;
            auto borrowed = cache.borrow_entry(i * cartesi::HASH_TREE_PAGE_SIZE, hit);
            BOOST_REQUIRE(borrowed.has_value());
            BOOST_CHECK(!hit);
            auto &metadata = borrowed->get();
            const auto &payload = cache.get_payload(metadata);
            const auto page_address = reinterpret_cast<uintptr_t>(payload.get_page().data());
            const auto tree_address = reinterpret_cast<uintptr_t>(payload.get_page_hash_tree().data());
            BOOST_CHECK_EQUAL(page_address % cartesi::HASH_TREE_PAGE_SIZE, 0);
            BOOST_CHECK_EQUAL(tree_address % cartesi::HASH_TREE_PAGE_SIZE, 0);
            BOOST_CHECK_EQUAL(page_address - storage_address, payloads_offset + (i * 12288));
            BOOST_CHECK(cache.return_entry(metadata));
        }
    }
}

BOOST_FIXTURE_TEST_CASE_NOLINT(read_write_reg_basic_test, ordinary_machine_fixture) {
    uint64_t reg_origin = 42;
    uint64_t reg_read{};

    cm_error error_code = cm_write_reg(_machine, CM_REG_MCYCLE, reg_origin);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::string(""), std::string(cm_get_last_error_message()));

    error_code = cm_read_reg(_machine, CM_REG_MCYCLE, &reg_read);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::string(""), std::string(cm_get_last_error_message()));
    BOOST_CHECK_EQUAL(reg_origin, reg_read);

    uint64_t pc_addr{};
    BOOST_CHECK_EQUAL(cm_get_reg_address(_machine, CM_REG_PC, &pc_addr), CM_ERROR_OK);
    BOOST_CHECK_EQUAL(static_cast<uint64_t>(0x108), pc_addr);
}

BOOST_AUTO_TEST_CASE_NOLINT(clear_hash_tree_null_machine_test) {
    BOOST_CHECK_EQUAL(cm_clear_hash_tree(nullptr), CM_ERROR_INVALID_ARGUMENT);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(clear_hash_tree_basic_test, ordinary_machine_fixture) {
    cm_hash before{};
    BOOST_REQUIRE_EQUAL(cm_get_root_hash(_machine, &before), CM_ERROR_OK);
    BOOST_REQUIRE_EQUAL(cm_clear_hash_tree(_machine), CM_ERROR_OK);
    BOOST_REQUIRE_EQUAL(cm_clear_hash_tree(_machine), CM_ERROR_OK);
    cm_hash after{};
    BOOST_REQUIRE_EQUAL(cm_get_root_hash(_machine, &after), CM_ERROR_OK);
    BOOST_CHECK_EQUAL_COLLECTIONS(std::begin(before), std::end(before), std::begin(after), std::end(after));
    bool valid = false;
    BOOST_REQUIRE_EQUAL(cm_verify_hash_tree(_machine, &valid), CM_ERROR_OK);
    BOOST_CHECK(valid);
}

BOOST_AUTO_TEST_CASE_NOLINT(verify_hash_tree_null_machine_test) {
    bool ret{};
    cm_error error_code = cm_verify_hash_tree(nullptr, &ret);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(verify_hash_tree_null_output_test, ordinary_machine_fixture) {
    cm_error error_code = cm_verify_hash_tree(_machine, nullptr);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(verify_hash_tree_basic_test, ordinary_machine_fixture) {
    bool ret{};
    cm_error error_code = cm_verify_hash_tree(_machine, &ret);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::string(""), std::string(cm_get_last_error_message()));
    BOOST_CHECK(ret);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(verify_step_uarch_log_null_log_test, default_machine_fixture) {
    cm_error error_code = cm_verify_step_uarch(nullptr, nullptr, nullptr, nullptr);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);

    std::string result = cm_get_last_error_message();
    std::string origin("invalid access log");
    BOOST_CHECK_EQUAL(origin, result);
}

class access_log_machine_fixture : public incomplete_machine_fixture {
public:
    access_log_machine_fixture() : _log_type(CM_ACCESS_LOG_TYPE_ANNOTATIONS) {
        _machine_dir_path = unique_temp_path("661b6096c377cdc07756df488059f4407c8f4");

        uint32_t test_uarch_ram[] = {
            0x07b00513,                                                            //  li	a0,123
            (cartesi::uarch_ecall_functions::UARCH_ECALL_FN_HALT << 20) | 0x00893, // li a7,halt
            0x00000073,                                                            // ecall
        };
        std::ofstream of(_uarch_ram_path, std::ios::binary);
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
        of.write(reinterpret_cast<char *>(&test_uarch_ram), sizeof(test_uarch_ram));
        of.close();
        _machine_config["uarch"]["ram"] = {{"backing_store", {{"data_filename", _uarch_ram_path}}}};
        const auto dumped_config = _machine_config.dump();

        test_create_new(dumped_config.c_str(), nullptr, nullptr, &_machine);
    }
    ~access_log_machine_fixture() {
        test_delete(&_machine);
        std::filesystem::remove_all(_machine_dir_path);
        std::filesystem::remove_all(_uarch_ram_path);
    }

    access_log_machine_fixture(const access_log_machine_fixture &other) = delete;
    access_log_machine_fixture(access_log_machine_fixture &&other) noexcept = delete;
    access_log_machine_fixture &operator=(const access_log_machine_fixture &other) = delete;
    access_log_machine_fixture &operator=(access_log_machine_fixture &&other) noexcept = delete;

protected:
    std::string _machine_dir_path;
    const std::string _uarch_ram_path = unique_temp_path("test-uarch-ram.bin");
    const char *_access_log{};
    int _log_type{};
};

BOOST_FIXTURE_TEST_CASE_NOLINT(step_null_machine_test, access_log_machine_fixture) {
    cm_error error_code = cm_log_step_uarch(nullptr, _log_type, &_access_log);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(step_null_access_log_test, access_log_machine_fixture) {
    cm_error error_code = cm_log_step_uarch(_machine, _log_type, nullptr);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(verify_step_uarch_null_hash0_test, access_log_machine_fixture) {
    cm_error error_code = cm_log_step_uarch(_machine, _log_type, &_access_log);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::string(""), std::string(cm_get_last_error_message()));

    cm_hash hash1;
    error_code = cm_verify_step_uarch(nullptr, nullptr, _access_log, &hash1);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);

    std::string result = cm_get_last_error_message();
    std::string origin("invalid hash");
    BOOST_CHECK_EQUAL(origin, result);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(verify_step_uarch_obtained_hash_test, access_log_machine_fixture) {
    cm_hash hash0;
    cm_error error_code = cm_get_root_hash(_machine, &hash0);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);

    error_code = cm_log_step_uarch(_machine, _log_type, &_access_log);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::string(""), std::string(cm_get_last_error_message()));

    cm_hash hash1;
    error_code = cm_get_root_hash(_machine, &hash1);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);

    // the obtained hash is returned for the caller to check
    cm_hash obtained_root_hash;
    error_code = cm_verify_step_uarch(nullptr, &hash0, _access_log, &obtained_root_hash);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(0, memcmp(obtained_root_hash, hash1, sizeof(cm_hash)));
}

BOOST_FIXTURE_TEST_CASE_NOLINT(verify_step_uarch_null_access_log_test, access_log_machine_fixture) {
    cm_hash hash0;
    cm_hash hash1;
    cm_error error_code = cm_verify_step_uarch(nullptr, &hash0, nullptr, &hash1);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);

    std::string result = cm_get_last_error_message();
    std::string origin("invalid access log");
    BOOST_CHECK_EQUAL(origin, result);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(log_step_uarch_until_halt, access_log_machine_fixture) {
    cm_hash hash0{};
    cm_hash hash1{};
    cm_hash hash2{};
    cm_hash hash3{};
    cm_hash hash4{};
    cm_hash obtained{};

    cm_error error_code{};
    uint64_t cycle{};
    uint64_t halt{1};

    // at micro cycle 0
    error_code = cm_read_reg(_machine, CM_REG_UARCH_CYCLE, &cycle);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    BOOST_REQUIRE_EQUAL(cycle, 0);

    // not halted
    error_code = cm_read_reg(_machine, CM_REG_UARCH_HALT, &halt);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    BOOST_REQUIRE_EQUAL(halt, 0);

    // get initial hash
    error_code = cm_get_root_hash(_machine, &hash0);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);

    // step 1
    error_code = cm_log_step_uarch(_machine, _log_type, &_access_log);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    // get hash after step
    error_code = cm_get_root_hash(_machine, &hash1);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    // verify
    error_code = cm_verify_step_uarch(nullptr, &hash0, _access_log, &obtained);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(0, memcmp(obtained, hash1, sizeof(cm_hash)));

    // step 2
    error_code = cm_log_step_uarch(_machine, _log_type, &_access_log);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    // get hash after step
    error_code = cm_get_root_hash(_machine, &hash2);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    // verify
    error_code = cm_verify_step_uarch(nullptr, &hash1, _access_log, &obtained);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(0, memcmp(obtained, hash2, sizeof(cm_hash)));

    // step 3
    error_code = cm_log_step_uarch(_machine, _log_type, &_access_log);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    // get hash after step
    error_code = cm_get_root_hash(_machine, &hash3);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    // verify
    error_code = cm_verify_step_uarch(nullptr, &hash2, _access_log, &obtained);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(0, memcmp(obtained, hash3, sizeof(cm_hash)));
    // step 4
    error_code = cm_log_step_uarch(_machine, _log_type, &_access_log);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    // get hash after step
    error_code = cm_get_root_hash(_machine, &hash4);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    // verify
    error_code = cm_verify_step_uarch(_machine, &hash3, _access_log, &obtained);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(0, memcmp(obtained, hash4, sizeof(cm_hash)));

    // at micro cycle 4
    error_code = cm_read_reg(_machine, CM_REG_UARCH_CYCLE, &cycle);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    BOOST_REQUIRE_EQUAL(cycle, 3);

    // halted
    error_code = cm_read_reg(_machine, CM_REG_UARCH_HALT, &halt);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    BOOST_REQUIRE_EQUAL(halt, 1);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(step_complex_test, access_log_machine_fixture) {
    cm_hash hash0;
    cm_hash hash1;

    cm_error error_code = cm_get_root_hash(_machine, &hash0);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    BOOST_REQUIRE_EQUAL(std::string(cm_get_last_error_message()), std::string(""));

    error_code = cm_log_step_uarch(_machine, _log_type, &_access_log);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::string(""), std::string(cm_get_last_error_message()));

    error_code = cm_get_root_hash(_machine, &hash1);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    BOOST_REQUIRE_EQUAL(std::string(cm_get_last_error_message()), std::string(""));

    cm_hash obtained;
    error_code = cm_verify_step_uarch(_machine, &hash0, _access_log, &obtained);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::string(""), std::string(cm_get_last_error_message()));
    BOOST_CHECK_EQUAL(0, memcmp(obtained, hash1, sizeof(cm_hash)));
}

BOOST_FIXTURE_TEST_CASE_NOLINT(step_hash_test, access_log_machine_fixture) {

    cm_error error_code = cm_log_step_uarch(_machine, _log_type, &_access_log);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::string(""), std::string(cm_get_last_error_message()));

    cm_hash hash1;
    error_code = cm_get_root_hash(_machine, &hash1);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    BOOST_REQUIRE_EQUAL(std::string(cm_get_last_error_message()), std::string(""));

    auto verification = calculate_emulator_hash(_machine);
    BOOST_CHECK_EQUAL_COLLECTIONS(verification.begin(), verification.end(), hash1, hash1 + sizeof(cm_hash));
}

BOOST_AUTO_TEST_CASE_NOLINT(machine_run_null_machine_test) {
    cm_break_reason break_reason{};
    cm_error error_code = cm_run(nullptr, 1000, &break_reason);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);
    BOOST_CHECK_EQUAL(break_reason, CM_BREAK_REASON_FAILED);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(machine_run_1000_cycle_test, ordinary_machine_fixture) {
    cm_error error_code = cm_run(_machine, 1000, nullptr);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::string(""), std::string(cm_get_last_error_message()));

    uint64_t read_mcycle{};
    error_code = cm_read_reg(_machine, CM_REG_MCYCLE, &read_mcycle);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    BOOST_REQUIRE_EQUAL(std::string(cm_get_last_error_message()), std::string(""));
    BOOST_CHECK_EQUAL(read_mcycle, static_cast<uint64_t>(1000));

    cm_hash hash_1000;
    error_code = cm_get_root_hash(_machine, &hash_1000);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    BOOST_REQUIRE_EQUAL(std::string(cm_get_last_error_message()), std::string(""));

    auto verification = calculate_emulator_hash(_machine);
    BOOST_CHECK_EQUAL_COLLECTIONS(verification.begin(), verification.end(), hash_1000, hash_1000 + sizeof(cm_hash));
}

BOOST_FIXTURE_TEST_CASE_NOLINT(machine_run_to_past_test, ordinary_machine_fixture) {
    uint64_t cycle_num = 1000;
    uint64_t cycle_num_to_past = 100;

    cm_error error_code = cm_run(_machine, cycle_num, nullptr);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::string(""), std::string(cm_get_last_error_message()));

    uint64_t read_mcycle{};
    error_code = cm_read_reg(_machine, CM_REG_MCYCLE, &read_mcycle);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    BOOST_REQUIRE_EQUAL(std::string(cm_get_last_error_message()), std::string(""));
    BOOST_CHECK_EQUAL(read_mcycle, cycle_num);

    error_code = cm_run(_machine, cycle_num_to_past, nullptr);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);

    std::string result = cm_get_last_error_message();
    std::string origin("mcycle is past");
    BOOST_CHECK_EQUAL(origin, result);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(machine_run_long_cycle_test, ordinary_machine_fixture) {
    cm_error error_code = cm_run(_machine, 600000, nullptr);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::string(""), std::string(cm_get_last_error_message()));

    uint64_t read_mcycle{};
    error_code = cm_read_reg(_machine, CM_REG_MCYCLE, &read_mcycle);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    BOOST_REQUIRE_EQUAL(std::string(cm_get_last_error_message()), std::string(""));
    BOOST_CHECK_EQUAL(read_mcycle, static_cast<uint64_t>(600000));

    cm_hash hash_end;
    error_code = cm_get_root_hash(_machine, &hash_end);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    BOOST_REQUIRE_EQUAL(std::string(cm_get_last_error_message()), std::string(""));

    auto verification = calculate_emulator_hash(_machine);
    BOOST_CHECK_EQUAL_COLLECTIONS(verification.begin(), verification.end(), hash_end, hash_end + sizeof(cm_hash));
}

BOOST_AUTO_TEST_CASE_NOLINT(machine_run_uarch_null_machine_test) {
    auto status{CM_UARCH_BREAK_REASON_REACHED_TARGET_UARCH_CYCLE};
    cm_error error_code = cm_run_uarch(nullptr, 1000, &status);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_INVALID_ARGUMENT);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(machine_run_uarch_advance_one_cycle, access_log_machine_fixture) {

    // ensure that uarch cycle is 0
    uint64_t cycle{};
    cm_error error_code = cm_read_reg(_machine, CM_REG_UARCH_CYCLE, &cycle);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    BOOST_REQUIRE_EQUAL(std::string(cm_get_last_error_message()), std::string(""));
    BOOST_REQUIRE_EQUAL(cycle, 0);

    // advance one uarch cycle
    auto status{CM_UARCH_BREAK_REASON_UARCH_HALTED};
    error_code = cm_run_uarch(_machine, 1, &status);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    BOOST_REQUIRE_EQUAL(std::string(cm_get_last_error_message()), std::string(""));
    BOOST_REQUIRE_EQUAL(status, CM_UARCH_BREAK_REASON_REACHED_TARGET_UARCH_CYCLE);

    // confirm uarch cycle was incremented
    error_code = cm_read_reg(_machine, CM_REG_UARCH_CYCLE, &cycle);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    BOOST_REQUIRE_EQUAL(std::string(cm_get_last_error_message()), std::string(""));
    BOOST_REQUIRE_EQUAL(cycle, 1);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(machine_run_uarch_advance_until_halt, access_log_machine_fixture) {
    // ensure that uarch cycle is 0
    uint64_t cycle{};
    cm_error error_code = cm_read_reg(_machine, CM_REG_UARCH_CYCLE, &cycle);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    BOOST_REQUIRE_EQUAL(std::string(cm_get_last_error_message()), std::string(""));
    BOOST_REQUIRE_EQUAL(cycle, 0);

    // ensure not halted
    uint64_t halt{1};
    error_code = cm_read_reg(_machine, CM_REG_UARCH_HALT, &halt);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    BOOST_REQUIRE_EQUAL(std::string(cm_get_last_error_message()), std::string(""));
    BOOST_REQUIRE_EQUAL(halt, 0);

    // save initial hash
    cm_hash initial_hash{};
    cm_get_root_hash(_machine, &initial_hash);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);

    // advance one micro cycle
    auto status{CM_UARCH_BREAK_REASON_UARCH_HALTED};
    error_code = cm_run_uarch(_machine, 1, &status);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    BOOST_REQUIRE_EQUAL(std::string(cm_get_last_error_message()), std::string(""));
    BOOST_REQUIRE_EQUAL(status, CM_UARCH_BREAK_REASON_REACHED_TARGET_UARCH_CYCLE);

    error_code = cm_read_reg(_machine, CM_REG_UARCH_CYCLE, &cycle);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    BOOST_REQUIRE_EQUAL(cycle, 1);

    // hash after one step should be different from the initial hash
    cm_hash one_cycle_hash{};
    cm_get_root_hash(_machine, &one_cycle_hash);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK(0 != memcmp(initial_hash, one_cycle_hash, sizeof(cm_hash)));

    // advance more micro cycles past the point where the program halts (see hard-coded micro code in test fixture )
    error_code = cm_run_uarch(_machine, 100, &status);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    BOOST_REQUIRE_EQUAL(std::string(cm_get_last_error_message()), std::string(""));
    // assert result status reports
    BOOST_REQUIRE_EQUAL(status, CM_UARCH_BREAK_REASON_UARCH_HALTED);

    // confirm uarch cycle advanced
    error_code = cm_read_reg(_machine, CM_REG_UARCH_CYCLE, &cycle);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    BOOST_REQUIRE_EQUAL(std::string(cm_get_last_error_message()), std::string(""));
    BOOST_REQUIRE_EQUAL(cycle, 3);

    // assert halt flag is set
    error_code = cm_read_reg(_machine, CM_REG_UARCH_HALT, &halt);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    BOOST_REQUIRE_EQUAL(std::string(cm_get_last_error_message()), std::string(""));
    BOOST_REQUIRE_EQUAL(halt, 1);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(machine_reset_uarch, ordinary_machine_fixture) {
    // ensure that uarch cycle is 0
    uint64_t halt_cycle{};
    uint64_t cycle{};
    cm_error error_code = cm_read_reg(_machine, CM_REG_UARCH_CYCLE, &cycle);
    BOOST_REQUIRE_EQUAL(std::string(cm_get_last_error_message()), std::string(""));
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    BOOST_REQUIRE_EQUAL(std::string(cm_get_last_error_message()), std::string(""));
    BOOST_REQUIRE_EQUAL(cycle, 0);

    // ensure not halted
    uint64_t halt{1};
    error_code = cm_read_reg(_machine, CM_REG_UARCH_HALT, &halt);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    BOOST_REQUIRE_EQUAL(std::string(cm_get_last_error_message()), std::string(""));
    BOOST_REQUIRE_EQUAL(halt, 0);

    // save initial uarch ram
    std::vector<unsigned char> initial_uarch_ram(cartesi::UARCH_RAM_LENGTH);
    error_code =
        cm_read_memory(_machine, cartesi::UARCH_RAM_START_ADDRESS, initial_uarch_ram.data(), initial_uarch_ram.size());
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    BOOST_REQUIRE_EQUAL(std::string(cm_get_last_error_message()), std::string(""));

    // run until halt
    auto status{CM_UARCH_BREAK_REASON_UARCH_HALTED};
    error_code = cm_run_uarch(_machine, -1, &status);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    BOOST_REQUIRE_EQUAL(std::string(cm_get_last_error_message()), std::string(""));
    BOOST_REQUIRE_EQUAL(status, CM_UARCH_BREAK_REASON_UARCH_HALTED);

    // confirm if halt flag is set
    error_code = cm_read_reg(_machine, CM_REG_UARCH_HALT, &halt);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    BOOST_REQUIRE_EQUAL(std::string(cm_get_last_error_message()), std::string(""));
    BOOST_REQUIRE_EQUAL(halt, 1);

    // save halt cycle
    error_code = cm_read_reg(_machine, CM_REG_UARCH_CYCLE, &halt_cycle);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    BOOST_REQUIRE(halt_cycle > 0);

    // try run_uarch past the halted cycle
    error_code = cm_run_uarch(_machine, halt_cycle + 1, &status);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    BOOST_REQUIRE_EQUAL(status, CM_UARCH_BREAK_REASON_UARCH_HALTED);

    // should stay at halt cycle
    error_code = cm_read_reg(_machine, CM_REG_UARCH_CYCLE, &cycle);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    BOOST_REQUIRE_EQUAL(cycle, halt_cycle);

    // change the uarch ram in order to confirm if reset will restore it to the initial value
    std::array<uint8_t, 8> random_bytes{1, 2, 3, 4, 5, 6, 7, 8};
    error_code = cm_write_memory(_machine, cartesi::AR_UARCH_RAM_START, random_bytes.data(), random_bytes.size());
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);

    // grab the modified ram bytes
    std::vector<unsigned char> modified_uarch_ram(cartesi::AR_UARCH_RAM_LENGTH);
    error_code = cm_read_memory(_machine, cartesi::UARCH_RAM_START_ADDRESS, modified_uarch_ram.data(),
        modified_uarch_ram.size());
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);

    // ensure that modified ram is different from the one initially saved
    BOOST_REQUIRE(initial_uarch_ram != modified_uarch_ram);

    // reset state
    error_code = cm_reset_uarch(_machine);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    BOOST_REQUIRE_EQUAL(std::string(cm_get_last_error_message()), std::string(""));

    // halt flag should be cleared
    error_code = cm_read_reg(_machine, CM_REG_UARCH_HALT, &halt);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    BOOST_REQUIRE_EQUAL(std::string(cm_get_last_error_message()), std::string(""));
    BOOST_REQUIRE_EQUAL(halt, 0);

    // grab the ram after reset
    std::vector<unsigned char> reset_uarch_ram(cartesi::UARCH_RAM_LENGTH);
    error_code =
        cm_read_memory(_machine, cartesi::UARCH_RAM_START_ADDRESS, reset_uarch_ram.data(), reset_uarch_ram.size());
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    BOOST_REQUIRE_EQUAL(std::string(cm_get_last_error_message()), std::string(""));

    // confirm ram was restored to initial state
    BOOST_REQUIRE(initial_uarch_ram == reset_uarch_ram);
}

BOOST_FIXTURE_TEST_CASE_NOLINT(machine_verify_hash_tree_root_updates_test, ordinary_machine_fixture) {

    cm_hash start_hash;
    cm_error error_code = cm_get_root_hash(_machine, &start_hash);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    BOOST_REQUIRE_EQUAL(std::string(cm_get_last_error_message()), std::string(""));
    auto verification = calculate_emulator_hash(_machine);
    BOOST_CHECK_EQUAL_COLLECTIONS(verification.begin(), verification.end(), start_hash, start_hash + sizeof(cm_hash));

    error_code = cm_run(_machine, 1000, nullptr);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::string(""), std::string(cm_get_last_error_message()));

    cm_hash end_hash;
    error_code = cm_get_root_hash(_machine, &end_hash);
    BOOST_REQUIRE_EQUAL(error_code, CM_ERROR_OK);
    BOOST_REQUIRE_EQUAL(std::string(cm_get_last_error_message()), std::string(""));
    verification = calculate_emulator_hash(_machine);
    BOOST_CHECK_EQUAL_COLLECTIONS(verification.begin(), verification.end(), end_hash, end_hash + sizeof(cm_hash));
}

BOOST_FIXTURE_TEST_CASE_NOLINT(machine_verify_hash_tree_proof_updates_test, ordinary_machine_fixture) {
    const char *proof_str{};
    cm_error error_code =
        cm_get_proof(_machine, 0, CM_HASH_TREE_LOG2_PAGE_SIZE, CM_HASH_TREE_LOG2_ROOT_SIZE, &proof_str);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::string(""), std::string(cm_get_last_error_message()));
    auto proof =
        cartesi::from_json<cartesi::not_default_constructible<cartesi::hash_tree_proof>>(proof_str, "proof").value();
    auto proof_root_hash = proof.get_root_hash();
    cartesi::variant_hasher h(get_machine_hash_function(_machine));
    auto verification = calculate_proof_root_hash(h, proof);
    BOOST_CHECK_EQUAL_COLLECTIONS(verification.begin(), verification.end(), proof_root_hash.begin(),
        proof_root_hash.end());
    verification = calculate_emulator_hash(_machine);
    BOOST_CHECK_EQUAL_COLLECTIONS(verification.begin(), verification.end(), proof_root_hash.begin(),
        proof_root_hash.end());

    error_code = cm_run(_machine, 1000, nullptr);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::string(""), std::string(cm_get_last_error_message()));

    error_code = cm_get_proof(_machine, 0, CM_HASH_TREE_LOG2_PAGE_SIZE, CM_HASH_TREE_LOG2_ROOT_SIZE, &proof_str);
    BOOST_CHECK_EQUAL(error_code, CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::string(""), std::string(cm_get_last_error_message()));
    proof =
        cartesi::from_json<cartesi::not_default_constructible<cartesi::hash_tree_proof>>(proof_str, "proof").value();
    proof_root_hash = proof.get_root_hash();
    verification = calculate_proof_root_hash(h, proof);
    BOOST_CHECK_EQUAL_COLLECTIONS(verification.begin(), verification.end(), proof_root_hash.begin(),
        proof_root_hash.end());
    verification = calculate_emulator_hash(_machine);
    BOOST_CHECK_EQUAL_COLLECTIONS(verification.begin(), verification.end(), proof_root_hash.begin(),
        proof_root_hash.end());
}

BOOST_AUTO_TEST_CASE_NOLINT(uarch_solidity_compatibility_layer) {
    using namespace cartesi;
    BOOST_CHECK_EQUAL(UINT16_MAX, 65535);
    BOOST_CHECK_EQUAL(UINT32_MAX, 4294967295U);
    BOOST_CHECK_EQUAL(UINT64_MAX, 18446744073709551615ULL);
    BOOST_CHECK_EQUAL(INT16_MAX, 32767);
    BOOST_CHECK_EQUAL(INT32_MAX, 2147483647);
    BOOST_CHECK_EQUAL(INT64_MAX, 9223372036854775807LL);
    BOOST_CHECK_EQUAL(INT16_MIN, -32768);
    BOOST_CHECK_EQUAL(INT32_MIN, -INT32_MAX - 1);
    BOOST_CHECK_EQUAL(INT64_MIN, -INT64_MAX - 1);

    BOOST_CHECK_EQUAL(uint64ToInt32(1), 1);
    BOOST_CHECK_EQUAL(uint64ToInt32(0xffffffffULL), -1);
    BOOST_CHECK_EQUAL(uint64ToInt32(0xffffffffULL << 31), INT32_MIN);
    BOOST_CHECK_EQUAL(uint64ToInt32(0xffffffffULL << 32), 0);

    BOOST_CHECK_EQUAL(uint64AddInt32(2, -1), 1);
    BOOST_CHECK_EQUAL(uint64AddInt32(0, -1), UINT64_MAX);
    BOOST_CHECK_EQUAL(uint64AddInt32(UINT64_MAX, 1), 0);

    BOOST_CHECK_EQUAL(uint64SubUint64(1, 1), 0);
    BOOST_CHECK_EQUAL(uint64SubUint64(0, 1), UINT64_MAX);

    BOOST_CHECK_EQUAL(uint64AddUint64(0, 1), 1);
    BOOST_CHECK_EQUAL(uint64AddUint64(UINT64_MAX, 1), 0);

    BOOST_CHECK_EQUAL(uint64ShiftRight(0, 0), 0);
    BOOST_CHECK_EQUAL(uint64ShiftRight(0, 1), 0);
    BOOST_CHECK_EQUAL(uint64ShiftRight(4, 1), 2);
    BOOST_CHECK_EQUAL(uint64ShiftRight(4, 2), 1);
    BOOST_CHECK_EQUAL(uint64ShiftRight(4, 3), 0);
    BOOST_CHECK_EQUAL(uint64ShiftRight(UINT64_MAX, 63), 1);

    BOOST_CHECK_EQUAL(uint64ShiftLeft(0, 0), 0);
    BOOST_CHECK_EQUAL(uint64ShiftLeft(0, 1), 0);
    BOOST_CHECK_EQUAL(uint64ShiftLeft(4, 1), 8);
    BOOST_CHECK_EQUAL(uint64ShiftLeft(4, 2), 16);
    BOOST_CHECK_EQUAL(uint64ShiftLeft(UINT64_MAX, 63), 1ULL << 63);

    BOOST_CHECK_EQUAL(int64ShiftRight(0, 0), 0);
    BOOST_CHECK_EQUAL(int64ShiftRight(0, 1), 0);
    BOOST_CHECK_EQUAL(int64ShiftRight(4, 1), 2);
    BOOST_CHECK_EQUAL(int64ShiftRight(4, 2), 1);
    BOOST_CHECK_EQUAL(int64ShiftRight(4, 3), 0);
    BOOST_CHECK_EQUAL(int64ShiftRight(INT64_MAX, 62), 1);
    BOOST_CHECK_EQUAL(int64ShiftRight(INT64_MAX, 63), 0);
    BOOST_CHECK_EQUAL(int64ShiftRight(-1, 1), -1);
    BOOST_CHECK_EQUAL(int64ShiftRight(-4, 1), -2);
    BOOST_CHECK_EQUAL(int64ShiftRight(INT64_MIN, 62), -2);
    BOOST_CHECK_EQUAL(int64ShiftRight(INT64_MIN, 63), -1);

    BOOST_CHECK_EQUAL(int64AddInt64(0, 0), 0);
    BOOST_CHECK_EQUAL(int64AddInt64(0, 1), 1);
    BOOST_CHECK_EQUAL(int64AddInt64(0, -1), -1);
    BOOST_CHECK_EQUAL(int64AddInt64(-1, 0), -1);
    BOOST_CHECK_EQUAL(int64AddInt64(INT64_MAX, 1), INT64_MIN);
    BOOST_CHECK_EQUAL(int64AddInt64(INT64_MAX, INT64_MAX), -2);

    BOOST_CHECK_EQUAL(uint32ShiftRight(0, 0), 0);
    BOOST_CHECK_EQUAL(uint32ShiftRight(0, 1), 0);
    BOOST_CHECK_EQUAL(uint32ShiftRight(4, 1), 2);
    BOOST_CHECK_EQUAL(uint32ShiftRight(4, 2), 1);
    BOOST_CHECK_EQUAL(uint32ShiftRight(4, 3), 0);
    BOOST_CHECK_EQUAL(uint32ShiftRight(UINT32_MAX, 31), 1);

    BOOST_CHECK_EQUAL(uint32ShiftLeft(0, 0), 0);
    BOOST_CHECK_EQUAL(uint32ShiftLeft(0, 1), 0);
    BOOST_CHECK_EQUAL(uint32ShiftLeft(4, 1), 8);
    BOOST_CHECK_EQUAL(uint32ShiftLeft(4, 2), 16);
    BOOST_CHECK_EQUAL(uint32ShiftLeft(4, 3), 32);
    BOOST_CHECK_EQUAL(uint32ShiftLeft(UINT32_MAX, 31), 0x80000000UL);

    BOOST_CHECK_EQUAL(int32ToUint64(1), 1);
    BOOST_CHECK_EQUAL(int32ToUint64(INT32_MAX), INT32_MAX);
    BOOST_CHECK_EQUAL(int32ToUint64(INT32_MIN), 0xffffffff80000000ULL);

    BOOST_CHECK_EQUAL(int32ShiftRight(0, 0), 0);
    BOOST_CHECK_EQUAL(int32ShiftRight(0, 1), 0);
    BOOST_CHECK_EQUAL(int32ShiftRight(4, 1), 2);
    BOOST_CHECK_EQUAL(int32ShiftRight(4, 2), 1);
    BOOST_CHECK_EQUAL(int32ShiftRight(4, 3), 0);
    BOOST_CHECK_EQUAL(int32ShiftRight(INT32_MAX, 30), 1);
    BOOST_CHECK_EQUAL(int32ShiftRight(INT32_MAX, 31), 0);
    BOOST_CHECK_EQUAL(int32ShiftRight(-1, 1), -1);
    BOOST_CHECK_EQUAL(int32ShiftRight(-4, 1), -2);
    BOOST_CHECK_EQUAL(int32ShiftRight(INT32_MIN, 30), -2);
    BOOST_CHECK_EQUAL(int32ShiftRight(INT32_MIN, 31), -1);

    BOOST_CHECK_EQUAL(int32AddInt32(0, 0), 0);
    BOOST_CHECK_EQUAL(int32AddInt32(0, 1), 1);
    BOOST_CHECK_EQUAL(int32AddInt32(0, -1), -1);
    BOOST_CHECK_EQUAL(int32AddInt32(-1, 0), -1);
    BOOST_CHECK_EQUAL(int32AddInt32(INT32_MAX, 1), INT32_MIN);
    BOOST_CHECK_EQUAL(int32AddInt32(INT32_MAX, INT32_MAX), -2);

    BOOST_CHECK_EQUAL(int32SubInt32(1, 1), 0);
    BOOST_CHECK_EQUAL(int32SubInt32(1, 0), 1);
    BOOST_CHECK_EQUAL(int32SubInt32(0, 1), -1);
    BOOST_CHECK_EQUAL(int32SubInt32(-1, -1), 0);
    BOOST_CHECK_EQUAL(int32SubInt32(INT32_MIN, INT32_MAX), 1);
    BOOST_CHECK_EQUAL(int32SubInt32(INT32_MAX, INT32_MIN), -1);

    BOOST_CHECK_EQUAL(int16ToUint64(1), 1);
    BOOST_CHECK_EQUAL(int16ToUint64(INT16_MAX), INT16_MAX);
    BOOST_CHECK_EQUAL(int16ToUint64(INT16_MIN), 0xffffffffffff8000ULL);

    BOOST_CHECK_EQUAL(int8ToUint64(int8(1)), 1);
    BOOST_CHECK_EQUAL(int8ToUint64(int8(127)), 127);
    BOOST_CHECK_EQUAL(int8ToUint64(int8(-128)), 0xffffffffffffff80ULL);
}

BOOST_AUTO_TEST_CASE_NOLINT(cm_filesystem_validates_arguments_and_clears_outputs) {
    bool exists = true;
    const char *names = "unchanged";
    const char *path = "unchanged";
    FILE *file = stdout;
    BOOST_CHECK_EQUAL(cm_filesystem_exists(nullptr, &exists), CM_ERROR_INVALID_ARGUMENT);
    BOOST_CHECK(!exists);
    BOOST_CHECK_EQUAL(cm_filesystem_exists(".", nullptr), CM_ERROR_INVALID_ARGUMENT);
    BOOST_CHECK_EQUAL(cm_filesystem_create_directory(nullptr), CM_ERROR_INVALID_ARGUMENT);
    BOOST_CHECK_EQUAL(cm_filesystem_list_directory(nullptr, &names), CM_ERROR_INVALID_ARGUMENT);
    BOOST_CHECK(names == nullptr);
    BOOST_CHECK_EQUAL(cm_filesystem_list_directory(".", nullptr), CM_ERROR_INVALID_ARGUMENT);
    BOOST_CHECK_EQUAL(cm_filesystem_clone_file(nullptr, "unused"), CM_ERROR_INVALID_ARGUMENT);
    BOOST_CHECK_EQUAL(cm_filesystem_clone_file("unused", nullptr), CM_ERROR_INVALID_ARGUMENT);
    BOOST_CHECK_EQUAL(cm_filesystem_truncate_file(nullptr, 0), CM_ERROR_INVALID_ARGUMENT);
    BOOST_CHECK_EQUAL(cm_filesystem_create_temporary_directory(nullptr, "unused", &path), CM_ERROR_INVALID_ARGUMENT);
    BOOST_CHECK(path == nullptr);
    path = "unchanged";
    BOOST_CHECK_EQUAL(cm_filesystem_create_temporary_directory(".", nullptr, &path), CM_ERROR_INVALID_ARGUMENT);
    BOOST_CHECK(path == nullptr);
    BOOST_CHECK_EQUAL(cm_filesystem_create_temporary_directory(".", "unused", nullptr), CM_ERROR_INVALID_ARGUMENT);
    BOOST_CHECK_EQUAL(cm_filesystem_create_temporary_file(nullptr, "unused", &file, &path), CM_ERROR_INVALID_ARGUMENT);
    BOOST_CHECK(file == nullptr);
    BOOST_CHECK(path == nullptr);
    BOOST_CHECK_EQUAL(cm_filesystem_create_temporary_file(".", nullptr, &file, &path), CM_ERROR_INVALID_ARGUMENT);
    BOOST_CHECK_EQUAL(cm_filesystem_create_temporary_file(".", "unused", nullptr, &path), CM_ERROR_INVALID_ARGUMENT);
    BOOST_CHECK_EQUAL(cm_filesystem_create_temporary_file(".", "unused", &file, nullptr), CM_ERROR_INVALID_ARGUMENT);
    BOOST_CHECK_EQUAL(cm_filesystem_sync_file(nullptr), CM_ERROR_INVALID_ARGUMENT);
    BOOST_CHECK_EQUAL(cm_filesystem_sync_file_descriptor(-1, "unused"), CM_ERROR_INVALID_ARGUMENT);
    BOOST_CHECK_EQUAL(cm_filesystem_sync_file_descriptor(0, nullptr), CM_ERROR_INVALID_ARGUMENT);
    BOOST_CHECK_EQUAL(cm_filesystem_sync_directory(nullptr), CM_ERROR_INVALID_ARGUMENT);
    BOOST_CHECK_EQUAL(cm_get_last_error_message(), "invalid path");
    BOOST_REQUIRE_EQUAL(cm_filesystem_exists(".", &exists), CM_ERROR_OK);
    BOOST_CHECK(exists);
    BOOST_CHECK_EQUAL(cm_get_last_error_message(), "");
}

BOOST_AUTO_TEST_CASE_NOLINT(cm_filesystem_reports_os_errors_and_resets_outputs) {
    const auto missing = unique_temp_path("fs-missing");
    const auto child = missing + "/child";
    const char *names = "unchanged";
    const char *path = "unchanged";
    FILE *file = stdout;
    bool exists = true;
    BOOST_REQUIRE_EQUAL(cm_filesystem_exists(missing.c_str(), &exists), CM_ERROR_OK);
    BOOST_CHECK(!exists);
    BOOST_CHECK_NE(cm_filesystem_create_directory(child.c_str()), CM_ERROR_OK);
    BOOST_CHECK_NE(cm_filesystem_list_directory(missing.c_str(), &names), CM_ERROR_OK);
    BOOST_CHECK(names == nullptr);
    BOOST_CHECK_NE(cm_filesystem_clone_file(missing.c_str(), child.c_str()), CM_ERROR_OK);
    BOOST_CHECK_NE(cm_filesystem_truncate_file(missing.c_str(), 0), CM_ERROR_OK);
    BOOST_CHECK_NE(cm_filesystem_create_temporary_directory(missing.c_str(), "test", &path), CM_ERROR_OK);
    BOOST_CHECK(path == nullptr);
    BOOST_CHECK_NE(cm_filesystem_create_temporary_file(missing.c_str(), "test", &file, &path), CM_ERROR_OK);
    BOOST_CHECK(file == nullptr);
    BOOST_CHECK(path == nullptr);
    BOOST_CHECK_NE(cm_filesystem_sync_file(missing.c_str()), CM_ERROR_OK);
#ifndef _WIN32
    BOOST_CHECK_NE(cm_filesystem_sync_directory(missing.c_str()), CM_ERROR_OK);
#endif
}

BOOST_AUTO_TEST_CASE_NOLINT(cm_filesystem_temporary_directory_ownership_and_permissions) {
    const auto parent = std::filesystem::temp_directory_path().string();
    const char *path = nullptr;
    BOOST_REQUIRE_EQUAL(cm_filesystem_create_temporary_directory(parent.c_str(), "fs-api-", &path), CM_ERROR_OK);
    BOOST_REQUIRE(path != nullptr);
    const std::string first(path);
    BOOST_REQUIRE_EQUAL(cm_filesystem_create_temporary_directory(parent.c_str(), "fs-api-", &path), CM_ERROR_OK);
    BOOST_REQUIRE(path != nullptr);
    const std::string second(path);
    BOOST_CHECK_NE(first, second);
    BOOST_CHECK(std::filesystem::is_directory(first));
    BOOST_CHECK(std::filesystem::is_empty(first));
    BOOST_CHECK(std::filesystem::is_directory(second));
#ifndef _WIN32
    const auto permissions = std::filesystem::status(first).permissions();
    BOOST_CHECK(((permissions & (std::filesystem::perms::group_all | std::filesystem::perms::others_all)) ==
        std::filesystem::perms::none));
#endif
    BOOST_CHECK_NE(cm_filesystem_create_directory(first.c_str()), CM_ERROR_OK);
    BOOST_CHECK(std::filesystem::remove(first));
    BOOST_CHECK(std::filesystem::remove(second));
}

BOOST_AUTO_TEST_CASE_NOLINT(cm_filesystem_file_ownership_and_directory_results) {
    const auto dirname = unique_temp_path("fs-api");
    BOOST_REQUIRE_EQUAL(cm_filesystem_create_directory(dirname.c_str()), CM_ERROR_OK);
    const char *names = nullptr;
    BOOST_REQUIRE_EQUAL(cm_filesystem_list_directory(dirname.c_str(), &names), CM_ERROR_OK);
    BOOST_CHECK_EQUAL(names, "[]");

    FILE *file = nullptr;
    const char *path = nullptr;
    BOOST_REQUIRE_EQUAL(cm_filesystem_create_temporary_file(dirname.c_str(), "state-", &file, &path), CM_ERROR_OK);
    std::unique_ptr<FILE, decltype(&fclose)> stream(file, &fclose);
    BOOST_REQUIRE(stream != nullptr);
    BOOST_REQUIRE(path != nullptr);
    // C API strings are borrowed, so keep the path before making another API call.
    const std::string filename(path);
    BOOST_REQUIRE_NE(fputs("contents", stream.get()), EOF);
    BOOST_REQUIRE_EQUAL(fflush(stream.get()), 0);
    BOOST_REQUIRE_EQUAL(cm_filesystem_sync_file_descriptor(fileno(stream.get()), filename.c_str()), CM_ERROR_OK);
    BOOST_REQUIRE_EQUAL(cm_filesystem_truncate_file(filename.c_str(), 3), CM_ERROR_OK);
    BOOST_REQUIRE_EQUAL(cm_filesystem_sync_file(filename.c_str()), CM_ERROR_OK);
    const auto clone = dirname + "/clone";
    BOOST_REQUIRE_EQUAL(cm_filesystem_clone_file(filename.c_str(), clone.c_str()), CM_ERROR_OK);
    BOOST_CHECK_EQUAL(std::filesystem::file_size(clone), 3);
    BOOST_REQUIRE_EQUAL(cm_filesystem_sync_directory(dirname.c_str()), CM_ERROR_OK);

    BOOST_REQUIRE_EQUAL(cm_filesystem_list_directory(dirname.c_str(), &names), CM_ERROR_OK);
    const auto entries = nlohmann::json::parse(names).get<std::vector<std::string>>();
    BOOST_REQUIRE_EQUAL(entries.size(), 2);
    BOOST_CHECK_EQUAL(cartesi::decode_base64(entries[0]), "clone");
    BOOST_CHECK_EQUAL(cartesi::decode_base64(entries[1]), std::filesystem::path(filename).filename().string());
    BOOST_REQUIRE_EQUAL(fseek(stream.get(), 0, SEEK_SET), 0);
    BOOST_CHECK_EQUAL(fgetc(stream.get()), 'c');
    stream.reset();
    std::filesystem::remove_all(dirname);
}

// NOLINTEND(cppcoreguidelines-avoid-do-while,cppcoreguidelines-non-private-member-variables-in-classes)
