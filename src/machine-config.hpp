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

#ifndef MACHINE_CONFIG_HPP
#define MACHINE_CONFIG_HPP

#include <cstdint>
#include <string>
#include <variant>
#include <vector>

#include "address-range-constants.hpp"
#include "shadow-registers.hpp"
#include "shadow-uarch-state.hpp"
#include "variant-hasher.hpp"

namespace cartesi {

/// \brief Sharing modes
enum class sharing_mode {
    none,   ///< No sharing, all machine changes will be in-memory
    config, ///< Share backing stores marked as shared in the machine configuration
    all,    ///< Share all backing stores, all machine changes will be on-disk
};

/// \brief Stored machine removal modes
enum class remove_mode {
    stored, ///< Remove an empty directory, or a loadable stored machine with no other files
    forced, ///< Remove a directory holding any regular files
};

/// \brief Machine config constants
enum machine_config_constants {
    FLASH_DRIVE_MAX = 8,         ///< Maximum number of flash drives
    NVRAM_MAX = 8,               ///< Maximum number of NVRAMs
    VIRTIO_DEVICE_MAX = 16,      ///< Maximum number of virtio devices
    VIRTIO_HOSTFWD_MAX = 16,     ///< Maximum number of virtio net user host forward ports
    MEMORY_RANGE_LABEL_MAX = 31, ///< Maximum length of a memory range user label (DT alias constraint)
    PHTC_SIZE = 4096             ///< Default size of the page hash-tree cache
};

/// \brief Backing store config
struct backing_store_config final {
    bool shared{false};           ///< Should changes be reflected in backing store?
    bool create{false};           ///< Should backing store be created?
    bool truncate{false};         ///< Should backing store be truncated to correct size?
    bool mark_pages_dirty{false}; ///< Should all dirty-page tree leaves be marked dirty on initialization?
    std::string data_filename;    ///< Backing store for associated memory address range
    std::string dht_filename;     ///< Backing store for corresponding dense hash-tree
    std::string dpt_filename;     ///< Backing store for corresponding dirty-page tree

    /// \brief Returns true if the backing store was just created.
    /// Indicates the backing store is zero-initialized and may require further initialization.
    bool newly_created() const {
        return create || data_filename.empty();
    }
};

/// \brief Processor state config
struct processor_config final {
    registers_state registers;
    backing_store_config backing_store;
};

/// \brief Config with only backing store config field
struct backing_store_config_only final {
    backing_store_config backing_store;
};

/// \brief RAM state config
struct ram_config final {
    uint64_t length{0};                 ///< RAM length
    backing_store_config backing_store; ///< Backing store
};

// NOLINTBEGIN(cppcoreguidelines-macro-usage)
/// \brief Build default DTB bootargs from its parts
#define DTB_BOOTARGS_CONSOLE_PART "quiet earlycon=sbi console=hvc0 "
#define DTB_BOOTARGS_UIO_PART "uio_pdrv_genirq.of_id=generic-uio "
#define DTB_BOOTARGS_ROOT_PART "root=/dev/pmem0 rw "
#define DTB_BOOTARGS_INIT_PART "init=/usr/sbin/cartesi-init"
#define DTB_BOOTARGS_INIT                                                                                              \
    (DTB_BOOTARGS_CONSOLE_PART DTB_BOOTARGS_UIO_PART DTB_BOOTARGS_ROOT_PART DTB_BOOTARGS_INIT_PART)
// NOLINTEND(cppcoreguidelines-macro-usage)

/// \brief DTB state config
struct dtb_config final {
    std::string bootargs{DTB_BOOTARGS_INIT}; ///< Bootargs to pass to kernel
    std::string init;                        ///< Initialization commands to be executed as root on boot
    std::string entrypoint;                  ///< Commands to execute the main application
    backing_store_config backing_store;      ///< Backing store
};

/// \brief Automatic detection of start or length
constexpr auto MEMORY_RANGE_AUTO = 0xffffffffffffffffUL;

/// \brief Memory range config
struct memory_range_config final {
    std::string label;                  ///< Label for identification
    uint64_t start{MEMORY_RANGE_AUTO};  ///< Memory range start position, default is to auto detect
    uint64_t length{MEMORY_RANGE_AUTO}; ///< Memory range length, default is to auto detect
    bool read_only{false};              ///< Make memory range read-only to host
    backing_store_config backing_store; ///< Backing store
};

/// \brief List of memory ranges
using memory_range_configs = std::vector<memory_range_config>;

/// \brief List of flash drives
using flash_drive_configs = memory_range_configs;

/// \brief List of NVRAMs
using nvram_configs = memory_range_configs;

/// \brief VirtIO console device state config
struct virtio_console_config final {};

/// \brief VirtIO Plan 9 filesystem device state config
struct virtio_p9fs_config final {
    std::string tag;            ///< Guest mount tag
    std::string host_directory; ///< Path to the host shared directory
};

/// \brief VirtIO host forward state config
struct virtio_hostfwd_config final {
    bool is_udp{false};
    uint64_t host_ip{0};
    uint64_t guest_ip{0};
    uint16_t host_port{0};
    uint16_t guest_port{0};
};

/// \brief List of VirtIO host forwards
using virtio_hostfwd_configs = std::vector<virtio_hostfwd_config>;

/// \brief VirtIO user network device state config
struct virtio_net_user_config final {
    virtio_hostfwd_configs hostfwd;
};

/// \brief VirtIO TUN/TAP network device state config
struct virtio_net_tuntap_config final {
    std::string iface; ///< Host's tap network interface (e.g "tap0")
};

/// \brief VirtIO device state config
using virtio_device_config = std::variant<virtio_console_config, ///< Console
    virtio_p9fs_config,                                          ///< Plan 9 filesystem
    virtio_net_user_config,                                      ///< User-mode networking
    virtio_net_tuntap_config                                     ///< TUN/TAP networking
    >;

/// \brief List of VirtIO devices
using virtio_configs = std::vector<virtio_device_config>;

/// \brief CMIO config
struct cmio_config final {
    backing_store_config_only rx_buffer{}; ///< RX buffer config
    backing_store_config_only tx_buffer{}; ///< TX buffer config
};

/// \brief PMAS config
using pmas_config = backing_store_config_only;

/// \brief Uarch RAM config
using uarch_ram_config = backing_store_config_only;

/// \brief Uarch processor state config
struct uarch_processor_config final {
    uarch_registers_state registers; ///< Uarch registers
    backing_store_config backing_store;
};

/// \brief Uarch config
struct uarch_config final {
    uarch_processor_config processor{}; ///< Uarch processor
    uarch_ram_config ram{};             ///< Uarch RAM
};

/// \brief Hash tree config
struct hash_tree_config final {
    bool shared{false};                                              ///< Should changes be reflected in backing store?
    bool create{false};                                              ///< Should backing store be created?
    std::string sht_filename;                                        ///< Backing storage for sparse hash-tree
    std::string phtc_filename;                                       ///< Backing storage for page hash-tree cache
    uint64_t phtc_size{PHTC_SIZE};                                   ///< Max number of pages in page hash-tree cache
    hash_function_type hash_function{hash_function_type::keccak256}; ///< Hash function type to use in the hash-tree
};

/// \brief Machine state config
struct machine_config final {
    processor_config processor{};    ///< Processor config
    ram_config ram{};                ///< RAM config
    dtb_config dtb{};                ///< Device Tree config
    flash_drive_configs flash_drive; ///< Flash drives config
    nvram_configs nvram;             ///< NVRAMs config
    virtio_configs virtio;           ///< VirtIO devices config
    cmio_config cmio{};              ///< Cartesi Machine IO config
    pmas_config pmas{};              ///< Physical Memory Attributes config
    uarch_config uarch{};            ///< Microarchitecture config
    hash_tree_config hash_tree{};    ///< Hash-tree config

    /// \brief Get the name where config will be stored in a directory
    static std::string get_config_filename(const std::string &dir);

    /// \brief Get the name where the data for an address range will be stored in a directory
    static std::string get_data_filename(const std::string &dir, uint64_t start, uint64_t length);

    /// \brief Get the name where dense hash-tree for an address range will be stored in a directory
    static std::string get_dht_filename(const std::string &dir, uint64_t start, uint64_t length);

    /// \brief Get the name where dirty page-tree for an address range will be stored in a directory
    static std::string get_dpt_filename(const std::string &dir, uint64_t start, uint64_t length);

    /// \brief Get the name where global sparse hash-tree will be stored in a directory
    static std::string get_sht_filename(const std::string &dir);

    /// \brief Get the name where global page hash-tree cache will be stored in a directory
    static std::string get_phtc_filename(const std::string &dir);

    static void adjust_ar_backing_store_config(uint64_t start, uint64_t length, const std::string &dir,
        sharing_mode sharing, backing_store_config &c);

    static void adjust_ht_backing_store_config(const std::string &dir, sharing_mode sharing, hash_tree_config &c);

    /// \brief Adjusts the machine config filling in default values
    machine_config &adjust_defaults();

    /// \brief Calls a function for each address range with a backing store
    /// \param f Called as f(label, auto_label, start, length, backing_store). A flash drive or NVRAM passes
    /// its user label, possibly empty, and its auto label ("flashdriveN" or "nvramN"). Other ranges pass a
    /// fixed label starting with a dot, which no user label can match, and an empty auto label.
    template <typename F>
    void for_each_backing_store(const F &f) {
        for_each_backing_store_impl(*this, f);
    }

    /// \brief Calls a function for each address range with a backing store, without allowing changes
    template <typename F>
    void for_each_backing_store(const F &f) const {
        for_each_backing_store_impl(*this, f);
    }

    /// \brief Implements for_each_backing_store for const and non-const configs
    template <typename C, typename F>
    static void for_each_backing_store_impl(C &c, const F &f) {
        f(".ram", "", AR_RAM_START, c.ram.length, c.ram.backing_store);
        f(".dtb", "", AR_DTB_START, AR_DTB_LENGTH, c.dtb.backing_store);
        for (size_t i = 0; i < c.flash_drive.size(); ++i) {
            auto &d = c.flash_drive[i];
            f(d.label, "flashdrive" + std::to_string(i), d.start, d.length, d.backing_store);
        }
        for (size_t i = 0; i < c.nvram.size(); ++i) {
            auto &n = c.nvram[i];
            f(n.label, "nvram" + std::to_string(i), n.start, n.length, n.backing_store);
        }
        f(".shadow-state", "", AR_SHADOW_STATE_START, AR_SHADOW_STATE_LENGTH, c.processor.backing_store);
        f(".cmio-rx-buffer", "", AR_CMIO_RX_BUFFER_START, AR_CMIO_RX_BUFFER_LENGTH, c.cmio.rx_buffer.backing_store);
        f(".cmio-tx-buffer", "", AR_CMIO_TX_BUFFER_START, AR_CMIO_TX_BUFFER_LENGTH, c.cmio.tx_buffer.backing_store);
        f(".pmas", "", AR_PMAS_START, AR_PMAS_LENGTH, c.pmas.backing_store);
        f(".uarch-shadow-state", "", AR_SHADOW_UARCH_STATE_START, AR_SHADOW_UARCH_STATE_LENGTH,
            c.uarch.processor.backing_store);
        f(".uarch-ram", "", AR_UARCH_RAM_START, AR_UARCH_RAM_LENGTH, c.uarch.ram.backing_store);
    }

    /// \brief Returns whether the hash tree or any address range has a shared backing store
    bool has_shared_backing_store() const;

    /// \brief Adjust backing stores to point to the directory
    /// \param dir Directory where "config" is stored
    /// \param sharing Sharing mode conversion policy to use for backing stores
    machine_config &adjust_backing_stores(const std::string &dir, sharing_mode sharing = sharing_mode::config);

    /// \brief Loads a machine config from a directory
    /// \param dir Directory from whence "config" will be loaded
    /// \param sharing Sharing mode conversion policy to use for backing stores
    /// \returns The config loaded
    static machine_config load(const std::string &dir, sharing_mode sharing = sharing_mode::config);

    /// \brief Stores the machine config to a directory
    /// \param dir Directory where "config" will be stored
    /// \param sharing Sharing mode conversion policy to use for backing stores
    /// \returns The filename where the config was stored.
    std::string store(const std::string &dir, sharing_mode sharing = sharing_mode::config) const;
};

} // namespace cartesi

#endif
