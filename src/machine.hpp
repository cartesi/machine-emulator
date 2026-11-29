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

#ifndef MACHINE_HPP
#define MACHINE_HPP

/// \file
/// \brief Cartesi machine interface

#include <algorithm>
#include <cstdint>
#include <optional>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <utility>

#include "access-log.hpp"
#include "address-range.hpp"
#include "back-merkle-tree.hpp"
#include "hash-tree-constants.hpp"
#include "hash-tree-stats.hpp"
#include "hash-tree.hpp"
#include "host-addr.hpp"
#include "i-device-state-access-fwd.hpp"
#include "interpret.hpp"
#include "machine-address-ranges.hpp"
#include "machine-cmio-request.hpp"
#include "machine-config.hpp"
#include "machine-console.hpp"
#include "machine-hash.hpp"
#include "machine-reg.hpp"
#include "machine-runtime-config.hpp"
#include "mcycle-root-hashes.hpp"
#include "os.hpp"
#include "processor-state.hpp"
#include "scope-remove.hpp"
#include "shadow-tlb.hpp"
#include "uarch-cycle-root-hashes.hpp"
#include "uarch-interpret.hpp"
#include "uarch-processor-state.hpp"
#include "variant-hasher.hpp"

namespace cartesi {

/// \brief Tag type used to indicate that hash-tree updates should be skipped.
struct skip_hash_tree_update_t {
    explicit skip_hash_tree_update_t() = default;
};

/// \brief Tag indicating that hash-tree updates should be skipped.
constexpr skip_hash_tree_update_t skip_hash_tree_update;

/// \class machine
/// \brief Cartesi Machine implementation
class machine final {
private:
    machine_config m_c;                   ///< Current config, which replace_memory_range updates
    const machine_config m_initial_c;     ///< Copy of initialization config
    machine_runtime_config m_r;           ///< Copy of initialization runtime config
    machine_console m_console;            ///< Console instance
    mutable machine_address_ranges m_ars; ///< Address ranges
    mutable hash_tree m_ht;               ///< Top level hash tree
    bool m_hash_tree_cleared{false};      ///< True once clear_hash_tree() has discarded the cached hash-tree data
    processor_state *const m_s;           ///< Big machine processor state
    uarch_processor_state *const m_us;    ///< Microarchitecture processor state

    std::unordered_map<std::string, uint64_t> m_counters; ///< Counters used for statistics collection

    /// \brief Returns offset that converts between machine host addresses and target physical addresses
    /// \param pma_index Index of the memory PMA for the desired offset
    host_addr get_hp_offset(uint64_t pma_index) const {
        const auto &ar = m_ars.read_pma(pma_index);
        if (!ar.is_memory()) [[unlikely]] {
            throw std::domain_error{"attempt to get host to physical offset of PMA that is not a memory range"};
        }
        auto haddr = cast_ptr_to_host_addr(ar.get_host_memory());
        auto paddr = ar.get_start();
        return paddr - haddr;
    }

    /// \brief Initializes processor
    /// \param p Processor configuration
    /// \param r Machine runtime configuration
    void init_processor(const processor_config &p, const machine_runtime_config &r);

    /// \brief Initializes microarchitecture processor
    /// \param c Microarchitecture processor configuration
    void init_uarch_processor(const uarch_processor_config &p);

    /// \brief Initializes console if needed
    void init_console();

    /// \brief Initializes contents of the shadow PMAs memory
    /// \param pmas_config PMAs configuration
    /// \detail This can only be called after all PMAs have been added
    void init_pmas_contents(const pmas_config &config);

    /// \brief Initialize hot TLB contents
    /// \detail This can only be called after all PMAs have been added
    void init_hot_tlb_contents();

    /// \brief Initializes contents of machine DTB, if image was not available
    /// \param config Machine configuration
    void init_dtb_contents(const machine_config &config);

    /// \brief Constructor from machine configuration, keeping the files it creates in a remover
    /// \param config Machine config to use instantiating machine
    /// \param runtime Runtime config to use with machine
    /// \param dir Directory to store the machine into and load it from with sharing all. Can be empty.
    /// \param remover Object that removes created files and directories unless they are retained
    machine(machine_config config, machine_runtime_config runtime, const std::string &dir, scope_remove &remover);

    /// \brief Creates a machine in memory, stores it to a directory, and loads its configuration back
    /// \param config Machine config to use instantiating machine
    /// \param runtime Runtime config to use with machine
    /// \param dir Directory to store the machine into
    /// \param sharing Sharing mode to load the configuration with
    /// \param remover Object that removes the stored files and directory unless they are retained
    /// \returns Configuration of the machine loaded from the directory
    static machine_config create_stored(machine_config config, const machine_runtime_config &runtime,
        const std::string &dir, sharing_mode sharing, scope_remove &remover);

    /// \brief Dumps statistics
    void dump_stats();

    /// \brief Dumps instruction histogram
    void dump_insn_hist();

    /// \brief Returns key to counter
    /// \param name Counter name.
    /// \param domain Counter domain. Can be nullptr. Otherwise, should end with a dot '.'
    /// \details The counter is key is the concatenation of \p domain with \p name.
    static std::string get_counter_key(const char *name, const char *domain = nullptr);

    /// \brief Checks the revert root hash argument of a cmio response.
    /// \param reason Reason for sending the response.
    /// \param revert_root_hash Machine root hash to revert to in case the response is eventually rejected.
    /// \details Advance-state responses require a matching hash only when an rx-accepted manual yield
    /// is pending. All other response reasons refuse the hash. Called before any state changes.
    void check_cmio_response_revert_root_hash(uint16_t reason,
        const std::optional<const_machine_hash_view> &revert_root_hash) const;

    /// \brief Checks that the microarchitecture is reset, neither halted nor partway through an mcycle.
    void check_uarch_reset() const;

    /// \brief Checks if the machine has VirtIO devices.
    /// \returns True if at least one VirtIO device is present.
    bool has_virtio_devices() const;

    /// \brief Checks if the machine has VirtIO console device.
    /// \returns True if at least one VirtIO console is present.
    bool has_virtio_console() const;

    /// \brief Checks if the machine has HTIF console device.
    /// \returns True if HTIF console is present.
    bool has_htif_console() const;

    /// \brief Returns the break reason implied by the current machine state, or \p fallback otherwise.
    interpreter_break_reason get_state_break_reason(interpreter_break_reason fallback) const;

public:
    /// \brief Shorthand for the proof type
    using proof_type = hash_tree::proof_type;

    /// \brief Shorthand for machine register type
    using reg = machine_reg;

    /// \brief Constructor from machine configuration
    /// \param config Machine config to use instantiating machine
    /// \param runtime Runtime config to use with machine
    /// \param dir Directory to store the machine into and load it from. If empty, the machine is created in-memory.
    /// \param sharing Sharing mode to load the machine from the directory with
    /// \param remover Object that may remove created files and directories if construction fails
    explicit machine(machine_config config, machine_runtime_config runtime = {}, const std::string &dir = {},
        sharing_mode sharing = sharing_mode::all, scope_remove remover = {});

    /// \brief Constructor from previously serialized directory
    /// \param directory Directory to load stored machine from
    /// \param runtime Runtime config to use with machine
    explicit machine(const std::string &directory, machine_runtime_config runtime = {},
        sharing_mode sharing = sharing_mode::none);

    /// \brief Serialize entire state to directory
    /// \param directory Directory to store machine into
    void store(const std::string &directory, sharing_mode sharing = sharing_mode::all) const;

    /// \brief Clones a machine stored from source directory to destination directory.
    /// \param from_dir Path to the source directory where the machine is stored.
    /// \param to_dir Path to the destination directory where the cloned machine will be stored.
    static void clone_stored(const std::string &from_dir, const std::string &to_dir);

    /// \brief Renames a previously stored machine and makes the rename durable.
    /// \param from_dir Path to the source directory where the machine is stored.
    /// \param to_dir Path to the destination directory, which must not exist.
    static void rename_stored(const std::string &from_dir, const std::string &to_dir);

    /// \brief Removes all files and the directory of a previously stored machine.
    /// \param dir Path to the directory containing the stored machine to be removed.
    /// \param mode Removal mode.
    /// \details The directory must hold only regular files.
    /// On success, the removed parent directory entry is durable on disk.
    static void remove_stored(const std::string &dir, remove_mode mode = remove_mode::stored);

    /// \brief Flushes all files of a previously stored machine to permanent storage.
    /// \param dir Path to the directory containing the stored machine to be synced.
    /// \details Fails if a running machine maps any of its files for writing, where file locks are available.
    static void sync_stored(const std::string &dir);

    /// \brief Returns address range that covers a given physical memory region
    /// \param paddr Target physical address of start of region.
    /// \param length Length of region, in bytes.
    /// \returns Corresponding address range if found, or an empty sentinel otherwise.
    const address_range &find_address_range(uint64_t paddr, uint64_t length) const noexcept {
        return m_ars.find(paddr, length);
    }

    /// \brief Returns address range that covers a given physical memory region
    /// \param paddr Target physical address of start of region.
    /// \param length Length of region, in bytes.
    /// \returns Corresponding address range if found, or an empty sentinel otherwise.
    address_range &find_address_range(uint64_t paddr, uint64_t length) noexcept {
        return m_ars.find(paddr, length);
    }

    /// \brief No default constructor
    machine() = delete;
    /// \brief No copy constructor
    machine(const machine &other) = delete;
    /// \brief No move constructor
    machine(machine &&other) = delete;
    /// \brief No copy assignment
    machine &operator=(const machine &other) = delete;
    /// \brief No move assignment
    machine &operator=(machine &&other) = delete;

    /// \brief Destructor.
    ~machine();

    /// \brief Returns hash-tree statistics
    /// \param clear Clear all statistics after collecting them
    /// \returns Structure containing all statistics
    hash_tree_stats get_hash_tree_stats(bool clear = false) noexcept {
        return m_ht.get_stats(clear);
    }

    /// \brief Runs the machine until mcycle reaches mcycle_end, the machine halts or yields.
    /// \param mcycle_end Maximum value of mcycle before function returns.
    /// \returns The reason the machine was interrupted.
    /// \details Several conditions can cause the function to break before mcycle reaches mcycle_end. The most
    ///  frequent scenario is when the program executes a WFI instruction. Another example is when the machine
    ///  halts. The break reason precedence is halt, manual yield, cycle overflow, then reaching the target mcycle.
    interpreter_break_reason run(uint64_t mcycle_end);

    /// \brief Collects state root hashes after every 2^\p log2_mcycle_period machine cycles until mcycle reaches
    /// \p mcycle_end or the machine reaches a fixed point.
    /// \param mcycle_end Maximum value of mcycle before function returns.
    /// \param log2_mcycle_period Log base 2 of the number of machine cycles between sampling points.
    /// \param mcycle_phase Number of machine cycles elapsed in the current sampling period.
    /// \param log2_bundle_mcycle_count Log base 2 of the number of state root hashes covered by each bundle root hash.
    /// \param previous_partial_bundle Optional partial bundle returned by a previous call.
    /// \returns The collected mcycle root hashes.
    /// Each entry in result.hashes is a state root hash when \p log2_bundle_mcycle_count is zero, or a bundle root
    /// hash when it is greater than zero.
    /// Stores into result.mcycle_phase the number of machine cycles elapsed in the current sampling period.
    /// Stores into result.break_reason the reason the function returned.
    /// Stores into result.partial_bundle the partial bundle needed to continue the collection.
    /// \detail The next periodic sampling point is reached after
    /// (2^\p log2_mcycle_period - \p mcycle_phase) machine cycles. If execution reaches a fixed point before that
    /// sampling point, the state root hash at the fixed point is collected as the final state root hash. When
    /// bundling, that state root hash is added to the current partial bundle, whose remaining positions are filled
    /// with copies of it, and the resulting bundle root hash is returned. One additional bundle root hash covering
    /// only copies of the fixed-point state root hash is returned afterward and can be used for padding. Without
    /// bundling, the fixed-point state root hash itself can be used for padding. For an rx-rejected manual yield, the
    /// recorded revert root hash is used instead of the current state root hash.
    /// If \p mcycle_end equals the current mcycle and the machine is not at a fixed point, no transition is requested
    /// and result.hashes is empty. At a fixed point, the fixed-point entries described above are always returned.
    /// result.break_reason is the same reason that run() would return.
    mcycle_root_hashes collect_mcycle_root_hashes(uint64_t mcycle_end, uint64_t log2_mcycle_period,
        uint64_t mcycle_phase, int32_t log2_bundle_mcycle_count,
        const std::optional<back_merkle_tree> &previous_partial_bundle = {});

    /// \brief Collects the state root hashes covered by one bundle of periodic samples taken from the current
    /// mcycle.
    /// \param bundle_offset Zero-based offset of the bundle among the consecutive bundles starting at the current
    /// mcycle.
    /// \param log2_mcycle_period Log base 2 of the number of machine cycles between sampling points.
    /// \param log2_bundle_mcycle_count Log base 2 of the number of state root hashes covered by each bundle.
    /// \returns The 2^\p log2_bundle_mcycle_count state root hashes covered by the bundle.
    /// \details Each bundle spans 2^(\p log2_mcycle_period + \p log2_bundle_mcycle_count) machine cycles.
    /// Execution first advances to the start of the bundle, then collects a state root hash after every
    /// 2^\p log2_mcycle_period machine cycles. If execution reaches a fixed point before the bundle is complete, the
    /// remaining positions are filled with copies of the fixed-point state root hash, as in
    /// collect_mcycle_root_hashes(). A machine already at a fixed point returns copies of its state root hash and
    /// remains unchanged. Execution continues through automatic yields and ignores console I/O errors.
    machine_hashes collect_mcycle_bundle(uint64_t bundle_offset, uint64_t log2_mcycle_period,
        int32_t log2_bundle_mcycle_count);

    /// \brief Runs the machine for the given mcycle count and generates a log of accessed pages and proof data.
    /// \param mcycle_count Number of mcycles to run the machine for.
    /// \param filename Name of the file to store the log.
    /// \returns The reason the machine was interrupted.
    interpreter_break_reason log_step(uint64_t mcycle_count, const std::string &filename);

    /// \brief Checks the validity of a step log file.
    /// \param root_hash_before Hash of the state before the step.
    /// \param log_filename Name of the file containing the log.
    /// \param mcycle_count Number of mcycles the machine was run for.
    /// \returns Hash of the state after the step, for the caller to check.
    static machine_hash verify_step(const_machine_hash_view root_hash_before, const std::string &log_filename,
        uint64_t mcycle_count);

    /// \brief Runs the machine in the microarchitecture until the mcycles advances by one unit or the micro cycle
    /// counter (uarch_cycle) reaches uarch_cycle_end
    /// \param uarch_cycle_end uarch_cycle limit
    uarch_interpreter_break_reason run_uarch(uint64_t uarch_cycle_end);

    /// \brief Collects state root hashes after every uarch cycle until mcycle reaches \p mcycle_end,
    /// the machine yields, or halts. Implicitly resetting the uarch between mcycles.
    /// \param mcycle_end End machine cycle value to execute, uarch cycle by uarch cycle.
    /// \param log2_bundle_uarch_cycle_count Log base 2 of the number of state root hashes covered by each bundle root
    /// hash.
    /// \param revert_uarch_tail State root hashes after each uarch cycle of the period of the machine the recorded
    /// revert root hash reverts to. Its final two entries are the state root hash after the uarch halted and the
    /// state root hash after reset, which equals the revert root hash. It is obtained by calling this function with
    /// no bundling on that machine, while it waits for a response.
    /// It is required when the machine starts at a rejected manual yield, or when the call may execute a
    /// non-fixed-point mcycle. Otherwise the call cannot consume it and ignores it.
    /// \returns The collected uarch cycle root hashes.
    /// Each entry in result.hashes is a state root hash when \p log2_bundle_uarch_cycle_count is zero, or a bundle
    /// root hash when it is greater than zero.
    /// Stores into result.mcycle_hash_offsets half-open offsets delimiting the entries for each mcycle in
    /// result.hashes. The first offset is zero and each subsequent offset immediately follows an implicit uarch reset.
    /// Stores into result.break_reason the reason why the function returned.
    /// If \p mcycle_end equals the current mcycle and the machine is not at a fixed point, no transition is requested
    /// and result.hashes is empty. At a fixed point, one complete, reset-delimited mcycle is always represented.
    /// result.break_reason is the same reason that run() would return.
    /// \detail Without bundling, the final two entries in each mcycle range are the state root hash after the uarch
    /// halted and the state root hash after reset. With bundling, the next-to-last entry is the bundle root hash of
    /// copies of the halted state root hash and can be used for padding. The last entry is the final bundle root hash.
    /// It may cover state root hashes collected during execution, followed by copies of the halted state root hash,
    /// and ends with the state root hash after reset. When the machine ends in an rx-rejected manual yield, the state
    /// root hash after reset is replaced by the recorded revert root hash, and one extra period from
    /// \p revert_uarch_tail is collected after it.
    uarch_cycle_root_hashes collect_uarch_cycle_root_hashes(uint64_t mcycle_end, int32_t log2_bundle_uarch_cycle_count,
        const machine_hashes &revert_uarch_tail = {});

    /// \brief Collects the state root hashes covered by one bundle of uarch cycles of the current mcycle.
    /// \param bundle_offset Zero-based offset of the bundle among the 2^(ROLLUP_LOG2_MAX_UARCH_CYCLES_PER_MCYCLE -
    /// \p log2_bundle_uarch_cycle_count) bundles of the mcycle.
    /// \param log2_bundle_uarch_cycle_count Log base 2 of the number of state root hashes covered by the bundle.
    /// \param revert_uarch_tail Same as in collect_uarch_cycle_root_hashes().
    /// \returns The 2^\p log2_bundle_uarch_cycle_count state root hashes covered by the bundle.
    /// \details The mcycle expands to 2^ROLLUP_LOG2_MAX_UARCH_CYCLES_PER_MCYCLE state root hashes, one after each
    /// uarch cycle. Once the uarch halts, its state root hash repeats up to the final position, which holds the
    /// state root hash after the uarch reset, as in collect_uarch_cycle_root_hashes() without bundling. The
    /// bundle covers the positions starting at \p bundle_offset * 2^\p log2_bundle_uarch_cycle_count.
    /// The machine is left as collect_uarch_cycle_root_hashes() leaves it with \p mcycle_end set to the mcycle
    /// following the current one.
    machine_hashes collect_uarch_cycle_bundle(uint64_t bundle_offset, int32_t log2_bundle_uarch_cycle_count,
        const machine_hashes &revert_uarch_tail = {});

    /// \brief Advances one micro step and returns a state access log.
    /// \param log_type Type of access log to generate.
    /// \returns The state access log.
    access_log log_step_uarch(const access_log::type &log_type);

    /// \brief Resets the entire uarch state to pristine values.
    void reset_uarch();

    /// \brief Gets the Keccak-256 hash of the pristine uarch state (shadow and RAM).
    static machine_hash get_uarch_pristine_hash();

    /// \brief Resets the microarchitecture state and returns an access log
    /// \param log_type Type of access log to generate.
    /// \param log_data If true, access data is recorded in the log, otherwise only hashes. The default is false.
    /// \returns The state access log.
    /// \details When the machine has rejected an input (a manual yield with reason rx-rejected is pending),
    /// the canonical state after the logged operation is the one recorded in the revert root hash, even
    /// though the physical machine only has its uarch reset.
    access_log log_reset_uarch(const access_log::type &log_type);

    /// \brief Checks the validity of a state transition caused by log_step_uarch.
    /// \param root_hash_before State hash before step.
    /// \param log Step state access log.
    /// \returns State hash after step, for the caller to check.
    static machine_hash verify_step_uarch(const_machine_hash_view root_hash_before, const access_log &log);

    /// \brief Checks the validity of a state transition caused by log_reset_uarch.
    /// \param root_hash_before State hash before uarch reset
    /// \param log Step state access log.
    /// \returns State hash after uarch reset, for the caller to check. When the machine
    /// has rejected an input, this is the recorded revert root hash.
    static machine_hash verify_reset_uarch(const_machine_hash_view root_hash_before, const access_log &log);

    /// \brief Returns copy of default machine config
    static machine_config get_default_config();

    /// \brief Returns a list of descriptions for all PMA entries registered in the machine, sorted by start
    const auto &get_address_ranges() const {
        return m_ars.descriptions_view();
    }

    /// \brief Returns machine state for direct access.
    processor_state &get_state() {
        return *m_s;
    }

    /// \brief Returns machine state for direct read-only access.
    const processor_state &get_state() const {
        return *m_s;
    }

    /// \brief Returns uarch state for direct access.
    uarch_processor_state &get_uarch_state() {
        return *m_us;
    }

    /// \brief Returns uarch state for direct read-only access.
    const uarch_processor_state &get_uarch_state() const {
        return *m_us;
    }

    /// \brief Wait for external interrupts requests.
    /// \param mcycle Current value of mcycle.
    /// \param mcycle_max Maximum mcycle after wait.
    /// \returns A pair {new_mcycle, status}, where new_mcycle gives new value for mcycle after wait,
    /// and status will be execute_status::success_and_serve_interrupts if wait was stopped by an
    /// external interrupt request.
    /// \details When mcycle_max is greater than mcycle, this function will sleep until an external interrupt
    /// is triggered or until the amount of time estimated for mcycle to reach mcycle_max has elapsed.
    std::pair<uint64_t, execute_status> poll_external_interrupts(uint64_t mcycle, uint64_t mcycle_max);

    /// \brief Fill file descriptors to be polled by select() for all VirtIO devices.
    /// \param fds Pointer to sets of read, write and except file descriptors to be updated.
    /// \param timeout_us Maximum amount of time to wait in microseconds, this may be updated (always to lower
    /// values).
    void prepare_virtio_devices_select(os::select_fd_sets *fds, uint64_t *timeout_us);

    /// \brief Poll file descriptors that were marked as ready by select() for all VirtIO devices.
    /// \param select_ret Return value from the most recent select() call.
    /// \param fds Pointer to sets of read, write and except file descriptors to be checked.
    /// \returns True if an interrupt was requested, false otherwise.
    /// \details This function process pending events and trigger interrupt requests (if any).
    bool poll_selected_virtio_devices(int select_ret, os::select_fd_sets *fds, i_device_state_access *da);

    /// \brief Poll file descriptors through select() for all VirtIO devices.
    /// \details Basically call prepare_virtio_devices_select(), select() and poll_selected_virtio_devices().
    /// \param timeout_us Maximum amount of time to wait in microseconds, this may be updated (always to lower
    /// values).
    /// \returns True if an interrupt was requested, false otherwise.
    bool poll_virtio_devices(uint64_t *timeout_us, i_device_state_access *da);

    /// \brief Clears all cached hash-tree data without changing machine state.
    /// \details Resets tree storage to freshly initialized values, updating shared backing stores in place.
    /// Hashes are rebuilt lazily from machine state on the next hash or proof request. Statistics are kept.
    void clear_hash_tree() noexcept {
        m_hash_tree_cleared = true;
        m_ht.clear(m_ars);
    }

    /// \brief Update the hash-tree so it matches the contents of the machine state.
    /// \returns True if successful, false otherwise.
    bool update_hash_tree() const;

    /// \brief Update a single page in the hash-tree after it is modified in the machine state.
    /// \param address Any address inside modified page.
    /// \returns true if succeeded, false otherwise.
    bool update_hash_tree_page(uint64_t address) {
        return m_ht.update_page(m_ars, address);
    }

    /// \brief Obtains the proof for a node in the hash-tree.
    /// \param address Address of target node. Must be aligned to a 2<sup>log2_target_size</sup> boundary.
    /// \param log2_target_size log<sub>2</sub> of size subintended by target node.
    /// Must be between 5 (for a 32-byte word) and log2_root_size, inclusive.
    /// \param log2_root_Size log<sub>2</sub> of size subintended by root node.
    /// Must be between 5 (for a 32-byte word) and 64 (for the entire address space).
    /// \param proof Receives the proof.
    /// \details If the node is smaller than a page size, then it must lie entirely inside the same PMA range.
    /// \note The target_address in the returned proof is the absolute machine address, even when
    /// log2_root_size is smaller than HASH_TREE_LOG2_ROOT_SIZE. To obtain the offset relative to
    /// the subtree root, compute target_address % (1 << log2_root_size).
    proof_type get_proof(uint64_t address, int log2_target_size, int log2_root_size = HASH_TREE_LOG2_ROOT_SIZE) const;

    /// \brief Obtains the proof for a node in the hash-tree without making any modifications to the tree.
    /// \param address Address of target node. Must be aligned to a 2<sup>log2_target_size</sup> boundary.
    /// \param log2_target_size log<sub>2</sub> of size subintended by target node.
    /// Must be between 5 (for a 32-byte word) and log2_root_size, inclusive.
    /// \param log2_root_Size log<sub>2</sub> of size subintended by root node.
    /// Must be between 5 (for a 32-byte word) and 64 (for the entire address space).
    /// \param proof Receives the proof.
    /// \details If the node is smaller than a page size, then it must lie entirely inside the same PMA range.
    /// This overload is used to optimize proof generation when the caller knows that the tree is already up to
    /// date.
    /// \note The target_address in the returned proof is the absolute machine address, even when
    /// log2_root_size is smaller than HASH_TREE_LOG2_ROOT_SIZE. To obtain the offset relative to
    /// the subtree root, compute target_address % (1 << log2_root_size).
    proof_type get_proof(skip_hash_tree_update_t /*unused*/, uint64_t address, int log2_target_size,
        int log2_root_size = HASH_TREE_LOG2_ROOT_SIZE) const;

    /// \brief Obtains the root hash of the hash-tree.
    /// \returns The hash.
    machine_hash get_root_hash() const;

    /// \brief Reads the revert root hash from the shadow state.
    /// \returns The hash.
    machine_hash read_revert_root_hash() const;

    /// \brief Writes the revert root hash to the shadow state.
    /// \param hash Hash to store.
    void write_revert_root_hash(const_machine_hash_view hash);

    /// \brief Obtains the hash of a node in the hash-tree.
    /// \param address Address of target node. Must be aligned to a 2<sup>log2_size</sup> boundary.
    /// \param log2_size log<sub>2</sub> of size subintended by target node.
    /// \returns The hash.
    machine_hash get_node_hash(uint64_t address, int log2_size) const;

    /// \brief Obtains the hash of a node in the hash-tree without making any modifications to it.
    /// \param address Address of target node. Must be aligned to a 2<sup>log2_size</sup> boundary.
    /// \param log2_size log<sub>2</sub> of size subintended by target node.
    /// \returns The hash.
    machine_hash get_node_hash(uint64_t address, int log2_size, skip_hash_tree_update_t /*unused*/) const {
        return m_ht.get_node_hash(m_ars, address, log2_size);
    }

    /// \brief Checks page hashes and dirty page tracking against memory, without modifying the hash tree.
    /// \returns True if every page is either marked dirty or has the hash of its contents, false otherwise.
    /// \details It does not check inner nodes or the root hash. For tests and debugging only.
    bool verify_hash_tree() const;

    /// \brief Validate integrity of a processor shadow.
    /// \param shadow Processor shadow to validate.
    /// \param skip_version_check Whether to skip checking the emulator version registers.
    void validate_processor_shadow(const shadow_state &shadow, bool skip_version_check) const;

    /// \brief Read the value of any register
    /// \param r Register to read
    /// \returns The value of the register
    uint64_t read_reg(reg r) const;

    /// \brief Write the value of any register
    /// \param w Register to write
    /// \param value Value to write
    void write_reg(reg w, uint64_t value);

    /// \brief Gets the address of any register
    /// \param reg The register to obtain address
    /// \returns The address of the register
    static uint64_t get_reg_address(reg r);

    /// \brief Read the value of a word from the machine state.
    /// \param paddr Word address (aligned to 64-bit boundary).
    /// \returns The value of word at address.
    /// \details The word can be anywhere in the entire address space.
    uint64_t read_word(uint64_t paddr) const;

    /// \brief Writes the value of a word to the machine state.
    /// \param paddr Word address (aligned to 64-bit boundary).
    /// \details The word can be in a writeable area of the address space.
    /// This includes the shadow state and the shadow uarch state.
    /// (But does NOT include memory-mapped devices, shadow PMAs, or unnocupied memory regions.)
    void write_word(uint64_t paddr, uint64_t val);

    /// \brief Reads a chunk of data, by its target physical address and length.
    /// \param paddr Target physical address to start reading from.
    /// \param data Buffer that receives data to read. Must be at least \p length bytes long.
    /// \param length Number of bytes to read from \p paddr to \p data.
    /// \details The data can be anywhere in the entire address space.
    void read_memory(uint64_t paddr, unsigned char *data, uint64_t length) const;

    /// \brief Writes a chunk of data to machine memory, by its target physical address and length.
    /// \param paddr Target physical address to start writing to.
    /// \param data Buffer that contains data to write. Must be at least \p length bytes long.
    /// \param length Number of bytes to write from \p data to \p paddr.
    /// \details Unlike read_memory(), the entire chunk of data, from \p paddr to \p paddr + \p length,
    /// must reside entirely in the same address range. Moreover, it cannot be mapped to a device.
    void write_memory(uint64_t paddr, const unsigned char *data, uint64_t length);

    /// \brief Fills a memory range with a single byte.
    /// \param paddr Target physical address to start filling.
    /// \param val Byte to fill memory with.
    /// \param length Number of bytes to write starting at \p paddr.
    /// \details Unlike read_memory(), the entire chunk of data, from \p paddr to \p paddr + \p length,
    /// must reside entirely in the same address range. Moreover, it cannot be mapped to a device.
    void fill_memory(uint64_t paddr, uint8_t val, uint64_t length);

    /// \brief Reads a chunk of data from the machine virtual memory.
    /// \param vaddr_start Virtual address to start reading.
    /// \param data Receives chunk of memory.
    /// \param length Size of chunk.
    void read_virtual_memory(uint64_t vaddr_start, unsigned char *data, uint64_t length);

    /// \brief Writes a chunk of data to the machine virtual memory.
    /// \param vaddr_start Virtual address to start writing.
    /// \param data Source for chunk of data.
    /// \param length Size of chunk.
    void write_virtual_memory(uint64_t vaddr_start, const unsigned char *data, uint64_t length);

    /// \brief Translates a virtual memory address to its corresponding physical memory address.
    /// \param vaddr Virtual address to translate.
    /// \returns The corresponding physical address.
    uint64_t translate_virtual_address(uint64_t vaddr);

    /// \brief Reads console output buffer data.
    /// \param data Pointer to buffer receiving the console output data.
    /// \param max_length Maximum number of bytes to read.
    /// If 0, no data is read, only the available size is returned.
    /// \returns Number of bytes actually read from the buffer.
    /// \details Reads up to max_length bytes from the console output buffer and removes the read data.
    uint64_t read_console_output(uint8_t *data, uint64_t max_length);

    /// \brief Writes console input buffer data.
    /// \param data Pointer to data to write to the console input buffer.
    /// \param length Number of bytes to write.
    /// If 0, no data is written, only the available space size is returned.
    /// \returns Number of bytes actually written to the buffer.
    /// \details Writes up to length bytes to the console input buffer.
    uint64_t write_console_input(const uint8_t *data, uint64_t length);

    /// \brief Returns the address range associated to the PMA at a given index
    /// \param index Index of desired address range
    /// \returns Desired address range, or an empty sentinel if index is out of bounds
    const address_range &read_pma(uint64_t index) const noexcept {
        return m_ars.read_pma(index);
    }

    /// \brief Returns the address range associated to the PMA at a given index
    /// \param index Index of desired address range
    /// \returns Desired address range, or an empty sentinel if index is out of bounds
    address_range &read_pma(uint64_t index) noexcept {
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-const-cast)
        return const_cast<address_range &>(std::as_const(*this).read_pma(index));
    }

    /// \brief Mark as dirty the page currently mapped by a write TLB slot, if any.
    /// \param slot_index Index of the write TLB slot to inspect.
    void mark_write_tlb_dirty_page(uint64_t slot_index) const;

    /// \brief Go over the write TLB and mark as dirty all pages currently there.
    void mark_write_tlb_dirty_pages() const;

    /// \brief Returns copy of initialization config.
    const machine_config &get_initial_config() const;

    /// \brief Returns the machine runtime config.
    const machine_runtime_config &get_runtime_config() const;

    /// \brief Changes the machine runtime config.
    /// \param range Configuration of the new memory range.
    /// \details Some runtime options cannot be changed.
    void set_runtime_config(machine_runtime_config r);

    /// \brief Replaces a memory address range.
    /// \param config Configuration of the new memory address range.
    /// \details The range can be identified by label, by start and length, or both.
    /// When both label and start/length are given, they must be consistent.
    void replace_memory_range(const memory_range_config &config);

    /// \brief Receives a cmio request.
    /// \param data Buffer that receives the yield data. If empty, only the data length is returned.
    /// \returns Yield command, reason, available data length, and a view into the portion of \p data that was
    /// filled.
    /// \details May fail if the machine is not in a valid yield state or the data buffer is too small.
    machine_cmio_request receive_cmio_request(std::span<uint8_t> data = {}) const;

    /// \brief Sends cmio response
    /// \param reason Reason for sending response.
    /// \param data Response data.
    /// \param length Length of response data.
    /// \param revert_root_hash Machine root hash to revert to in case the response is eventually rejected.
    /// For advance-state responses, required to match the machine root hash when an rx-accepted manual
    /// yield is pending, and ignored otherwise. Other responses (inspect-state queries and GIO responses)
    /// refuse it. Validation happens before delivery, including when data exceeds the rx buffer;
    /// validation errors leave the machine unchanged. Recorded only for advance-state delivery.
    /// After validation, a response is a no-op if no manual yield is pending, its data exceeds the rx buffer, or an
    /// advance-state response finds a yield other than rx-accepted, matching the logged transition.
    void send_cmio_response(uint16_t reason, const unsigned char *data, uint32_t length,
        std::optional<const_machine_hash_view> revert_root_hash = {});

    /// \brief Converts from machine host address to target physical address
    /// \param haddr Machine host address to convert
    /// \param pma_index Index of PMA where address falls
    /// \returns Corresponding target physical address
    /// \details This method also converts from vh_offset to vp_offset
    uint64_t get_paddr(host_addr haddr, uint64_t pma_index) const {
        return static_cast<uint64_t>(haddr + get_hp_offset(pma_index));
    }

    /// \brief Converts from target physical address to machine host address
    /// \param paddr Target physical address to convert
    /// \param pma_index Index of PMA where address falls
    /// \returns Corresponding machine host address
    /// \details This method also converts from vp_offset to vh_offset
    host_addr get_host_addr(uint64_t paddr, uint64_t pma_index) const {
        return host_addr{paddr} - get_hp_offset(pma_index);
    }

    /// \brief Marks a page as dirty
    /// \param paddr Target physical address within page
    /// \param pma_index Index of PMA where address falls
    void mark_dirty_page(uint64_t paddr, uint64_t pma_index) {
        auto &ar = read_pma(pma_index);
        ar.get_dirty_page_tree().mark_dirty_page_and_up(paddr - ar.get_start());
    }

    /// \brief Updates a TLB slot in the shadow and populates the hot entry
    /// \param set_index TLB_CODE, TLB_READ, or TLB_WRITE
    /// \param slot_index Index of slot to update
    /// \param vaddr_page Virtual address of page to map
    /// \param vh_offset Offset from target virtual address to host address within page
    /// \param pma_index Index of PMA where address falls
    void write_verified_tlb(TLB_set_index set_index, uint64_t slot_index, uint64_t vaddr_page, host_addr vh_offset,
        uint64_t pma_index) {
        // Mark the page currently mapped here dirty before we overwrite the slot
        if (set_index == TLB_WRITE) {
            mark_write_tlb_dirty_page(slot_index);
        }
        m_s->penumbra.tlb[set_index][slot_index].vaddr_page = vaddr_page;
        m_s->penumbra.tlb[set_index][slot_index].vh_offset = vh_offset;
        m_s->shadow.tlb[set_index][slot_index].vaddr_page = vaddr_page;
        if (vaddr_page != TLB_INVALID_PAGE) [[likely]] {
            m_s->shadow.tlb[set_index][slot_index].vp_offset = get_paddr(vh_offset, pma_index);
        } else {
            m_s->shadow.tlb[set_index][slot_index].vp_offset = static_cast<uint64_t>(vh_offset);
        }
        m_s->shadow.tlb[set_index][slot_index].pma_index = pma_index;
        m_s->shadow.tlb[set_index][slot_index].zero_padding_ = 0;
    }

    /// \brief Updates a TLB slot in the shadow and marks the hot entry as unverified
    /// \param set_index TLB_CODE, TLB_READ, or TLB_WRITE
    /// \param slot_index Index of slot to update
    /// \param vaddr_page Virtual address of page to map
    /// \param vp_offset Offset from target virtual addresses to target physical addresses within page
    /// \param pma_index Index of PMA where address falls
    void write_unverified_tlb(TLB_set_index set_index, uint64_t slot_index, uint64_t vaddr_page, uint64_t vp_offset,
        uint64_t pma_index) {
        if (set_index >= TLB_NUM_SETS) {
            throw std::out_of_range{"TLB set index out of bounds"};
        }
        if (slot_index >= TLB_SET_SIZE) {
            throw std::out_of_range{"TLB slot index out of bounds"};
        }
        // Mark the page currently mapped here dirty before we overwrite the slot
        if (set_index == TLB_WRITE) {
            mark_write_tlb_dirty_page(slot_index);
        }
        m_s->penumbra.tlb[set_index][slot_index].vaddr_page = TLB_UNVERIFIED_PAGE;
        m_s->penumbra.tlb[set_index][slot_index].vh_offset = host_addr{0};
        m_s->shadow.tlb[set_index][slot_index].vaddr_page = vaddr_page;
        m_s->shadow.tlb[set_index][slot_index].vp_offset = vp_offset;
        m_s->shadow.tlb[set_index][slot_index].pma_index = pma_index;
        m_s->shadow.tlb[set_index][slot_index].zero_padding_ = 0;
    }

    /// \brief Validates a shadow TLB slot and promotes it to a hot entry
    /// \param set_index TLB_CODE, TLB_READ, or TLB_WRITE
    /// \param slot_index Index of slot to validate
    /// \returns Slot's vaddr_page if valid. TLB_INVALID_PAGE otherwise (forces a miss).
    uint64_t init_hot_tlb_slot(TLB_set_index set_index, uint64_t slot_index) const;

    /// \brief Reads a TLB register
    /// \param set_index TLB_CODE, TLB_READ, or TLB_WRITE
    /// \param slot_index Index of slot to read
    /// \param reg Register to read from slot
    /// \returns Value of register
    uint64_t read_shadow_tlb(TLB_set_index set_index, uint64_t slot_index, shadow_tlb_what reg) const {
        switch (reg) {
            case shadow_tlb_what::vaddr_page:
                return m_s->shadow.tlb[set_index][slot_index].vaddr_page;
            case shadow_tlb_what::vp_offset:
                return m_s->shadow.tlb[set_index][slot_index].vp_offset;
            case shadow_tlb_what::pma_index:
                return m_s->shadow.tlb[set_index][slot_index].pma_index;
            case shadow_tlb_what::zero_padding_:
                return m_s->shadow.tlb[set_index][slot_index].zero_padding_;
            default:
                throw std::domain_error{"unknown shadow TLB register"};
        }
    }

    /// \brief Sends cmio response and returns an access log
    /// \param reason Reason for sending response.
    /// \param data Response data.
    /// \param length Length of response data.
    /// \param revert_root_hash Machine root hash to revert to in case the response is eventually rejected.
    /// Unlike send_cmio_response, it is not checked against the machine root hash.
    /// \param log_type Type of access log to generate.
    /// \return The state access log.
    /// \details Only advance-state responses make sense here, since they are the responses whose state
    /// transitions are proved. The logged operation cannot fail, so the honest party can always prove
    /// the resulting state transition. It is a no-op that leaves the state unchanged when the machine
    /// is not waiting on a manual yield, when an advance-state response finds the machine yielded with
    /// a reason other than rx-accepted (e.g., it rejected an input or threw an exception), or when the
    /// response data does not fit in the rx buffer.
    access_log log_send_cmio_response(uint16_t reason, const unsigned char *data, uint32_t length,
        const_machine_hash_view revert_root_hash, const access_log::type &log_type);

    /// \brief Checks the validity of state transitions caused by log_send_cmio_response.
    /// \param reason Reason for sending response.
    /// \param data The response sent when the log was generated.
    /// \param length Length of response
    /// \param root_hash_before State hash before response was sent.
    /// \param log Log containing the state accesses performed by the load operation
    /// \param revert_root_hash The revert root hash recorded when the log was generated.
    /// \returns State hash after response was sent, for the caller to check.
    static machine_hash verify_send_cmio_response(uint16_t reason, const unsigned char *data, uint32_t length,
        const_machine_hash_view root_hash_before, const access_log &log, const_machine_hash_view revert_root_hash);

    /// \brief Returns a description of what is at a given target physical address
    /// \param paddr Target physical address of interest
    /// \returns Description of what is at that address
    /// \note The function will return the reg name if the address is that of a register.
    /// It can also resolve TLB registers, uarch registers, and PMA registers, and other
    /// static ranges in the address space, such as "uarch.ram", "htif", "plic",
    /// "virtio", "cmio.tx_buffer" etc. It will but not identify "ram", any flash drives
    /// or nvram , since these are not statically defined. It will report them as "memory".
    static std::string get_address_name(uint64_t paddr);

    /// \brief Increments a counter
    /// \param name Counter name.
    /// \param domain Counter domain. Can be nullptr. Otherwise, should end with a dot '.'
    /// \details The counter is identified by the concatenation of \p domain with \p name.
    void increment_counter(const char *name, const char *domain = nullptr);

    /// \brief Writes value to counter
    /// \param val Value to write.
    /// \param name Counter name.
    /// \param domain Counter domain. Can be nullptr. Otherwise, should end with a dot '.'
    /// \details The counter is identified by the concatenation of \p domain with \p name.
    void write_counter(uint64_t val, const char *name, const char *domain = nullptr);

    /// \brief Returns value in counter
    /// \param name Counter name.
    /// \param domain Counter domain. Can be nullptr. Otherwise, should end with a dot '.'
    /// \details The counter is identified by the concatenation of \p domain with \p name.
    uint64_t read_counter(const char *name, const char *domain = nullptr);

    /// \brief Returns all counters
    const auto &get_counters() {
        return m_counters;
    }

    /// \brief Returns whether the machine is in unreproducible mode.
    /// \details Determined at construction from the config, never changes at runtime.
    bool is_unreproducible() const {
        return m_c.processor.registers.iunrep != 0;
    }

    /// \brief Returns whether runtime soft yields are enabled
    bool get_soft_yield() const {
        return m_r.soft_yield;
    }

    /// \brief Returns hash tree hash function
    hash_function_type get_hash_function() const {
        return m_c.hash_tree.hash_function;
    }

    /// \brief Returns whether the machine contains a shared backing store
    bool has_shared_backing_store() const {
        return m_ht.has_shared_backing_store() ||
            std::ranges::any_of(m_ars.all(), [](const auto &ar) { return ar.has_shared_backing_store(); });
    }

    /// \brief Writes a character to console output.
    /// \param ch Character to write.
    /// \returns True if console output should be flushed externally.
    bool putchar(uint8_t ch) noexcept {
        return m_console.putchar(ch);
    }

    /// \brief Reads a character from console input.
    /// \returns The character read as an unsigned 8-bit integer (0-255),
    /// or -1 if no character is available (input is idle),
    /// or END_OF_TRANSMISSION_CHAR (value 4) if the input has been closed (EOF).
    /// Followed by a bool indicating if the input needs refilling.
    std::pair<int, bool> getchar() noexcept {
        return m_console.getchar();
    }
};

} // namespace cartesi

#endif
