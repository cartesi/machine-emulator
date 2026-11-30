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

#ifndef HASH_TREE_HPP
#define HASH_TREE_HPP

#include <array>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <iosfwd>
#include <iterator>
#include <memory_resource>
#include <ranges>
#include <type_traits>
#include <vector>

#include "os-mapped-memory.hpp"
#include "unordered_dense.h"

#include "address-range.hpp"
#include "hash-tree-constants.hpp"
#include "hash-tree-proof.hpp"
#include "hash-tree-stats.hpp"
#include "i-dense-hash-tree.hpp"
#include "machine-address-ranges.hpp"
#include "machine-hash.hpp"
#include "page-hash-tree-cache-stats.hpp"
#include "page-hash-tree-cache.hpp"
#include "variant-hasher.hpp"

namespace cartesi {

class hash_tree {

    struct dirty_page {
        int ar_index; ///< Source address range
        // NOLINTNEXTLINE(cppcoreguidelines-avoid-const-or-ref-data-members)
        page_hash_tree_cache::entry_metadata &br; ///< Borrowed page hash-tree cache entry
        bool changed;                             ///< Whether the update operation really changed the page
    };

    using dirty_pages = std::pmr::vector<dirty_page>;
    struct dense_node_entry {
        // NOLINTNEXTLINE(cppcoreguidelines-avoid-const-or-ref-data-members)
        i_dense_hash_tree &dht;
        uint64_t offset;
        int level_count; ///< Number of levels of the dense tree, so climbing stops at its root
        bool operator==(const dense_node_entry &other) const {
            return &dht == &other.dht && offset == other.offset;
        }
    };
    using dense_node_entries = std::pmr::vector<dense_node_entry>;
    using sparse_node_entries = std::pmr::vector<std::pair<int, int>>; ///< Log2 size and index of sparse nodes
    using pristine_hashes = std::array<machine_hash, HASH_TREE_LOG2_ROOT_SIZE + 1>;

    using index_type = int64_t;

    static constexpr index_type AR_NODE_TAG{-1};
    static constexpr index_type PRISTINE_NODE_TAG{0};

    struct node_type {
        index_type left{};
        index_type right{};
        index_type parent{};
        uint32_t log2_size{};
        machine_hash hash{};
        uint32_t reserved{};
    };

    // The stale-ancestor regression in tests/lua/spec-backing-stores.lua edits stored nodes directly.
    // Lua cannot inspect this C++ layout, so pin the offsets and size that the test relies on.
    static_assert(offsetof(node_type, left) == 0);
    static_assert(offsetof(node_type, right) == 8);
    static_assert(offsetof(node_type, parent) == 16);
    static_assert(offsetof(node_type, log2_size) == 24);
    static_assert(offsetof(node_type, hash) == 28);
    static_assert(offsetof(node_type, reserved) == 60);
    static_assert(sizeof(node_type) == 64);

    static bool is_ar_node(const node_type &node) {
        return node.left == AR_NODE_TAG;
    }

    static bool is_pristine(index_type index) {
        return index == PRISTINE_NODE_TAG;
    }

    static index_type get_ar_sparse_node_index(index_type ar_index) {
        return ar_index + 2;
    }

    // This is ensures we use the hash_tree_view of machine_address_ranges everywhere
    template <typename MAR>
    class hash_tree_view final : public std::ranges::view_interface<hash_tree_view<MAR>> {
        using V = decltype(std::declval<MAR>().hash_tree_view());
        static_assert(std::ranges::random_access_range<V>, "not a random access range");
        static_assert(std::ranges::view<V>, "not a view");
        V m_view;

    public:
        /// \brief Automatic construction from object of type MAR
        explicit(false) hash_tree_view(MAR &ars) : m_view{ars.hash_tree_view()} {}
        auto begin() const
            requires std::ranges::range<const V>
        {
            return std::ranges::begin(m_view);
        }
        auto end() const
            requires std::ranges::range<const V>
        {
            return std::ranges::end(m_view);
        }
        auto begin() {
            return std::ranges::begin(m_view);
        }
        auto end() {
            return std::ranges::end(m_view);
        }
    };
    using address_ranges = hash_tree_view<machine_address_ranges>;
    using const_address_ranges = hash_tree_view<const machine_address_ranges>;

public:
    using proof_type = hash_tree_proof;

    using dirty_words_type = ankerl::unordered_dense::set<uint64_t>;
    using dirty_pages_type = ankerl::unordered_dense::set<uint64_t>;
    using nodes_type = std::vector<node_type>;
    using nodes_view_type = std::span<node_type>;
    using sibling_hashes_type = std::vector<machine_hash>;

    hash_tree(const hash_tree_config &config, uint64_t concurrency, const nodes_type &init_sparse_nodes);
    hash_tree(const hash_tree_config &config, uint64_t concurrency, machine_address_ranges &mars,
        const std::string &dir, scope_remove &remover);

    hash_tree(const hash_tree &other) = delete;
    hash_tree(hash_tree &&other) = delete;
    hash_tree &operator=(hash_tree &&other) = delete;
    hash_tree &operator=(const hash_tree &other) = delete;

    ~hash_tree();

    static uint64_t get_sht_storage_length(const_address_ranges ars) {
        return create_nodes(ars).size() * sizeof(node_type);
    }

    static uint64_t get_phtc_storage_length(const hash_tree_config &config) {
        return page_hash_tree_cache::get_storage_length(config.phtc_size);
    }

    std::span<const unsigned char> get_sht_storage_data() const noexcept {
        return m_mapped_memory.get_storage_data();
    }

    std::span<const unsigned char> get_phtc_storage_data() const noexcept {
        return m_page_cache.get_storage_data();
    }

    /// \brief Returns whether the hash-tree backing stores are shared with the host
    bool has_shared_backing_store() const noexcept {
        return m_mapped_memory.get_flags().shared;
    }

    /// \brief Resets cached hashes and dirty-page tracking to freshly initialized values.
    /// \details Keeps the sparse tree topology, backing-store mappings, and statistics.
    void clear(address_ranges ars) noexcept;

    /// \brief Makes full updates rehash the ancestors of dirty pages with unchanged hashes, until one succeeds.
    void require_bubble_up_unchanged_pages() noexcept {
        m_bubble_up_unchanged_pages = true;
    }

    bool update(address_ranges ars);

    bool update_words(address_ranges ars, const dirty_words_type &dirty_words);

    bool update_page(address_ranges ars, uint64_t paddr_page);

    bool verify(address_ranges ars) const;

    machine_hash get_root_hash() const noexcept;
    machine_hash get_node_hash(address_ranges ars, uint64_t address, int log2_size);
    /// \note The target_address in the returned proof is the absolute machine address, even when
    /// log2_root_size is smaller than HASH_TREE_LOG2_ROOT_SIZE. To obtain the offset relative to
    /// the subtree root, compute target_address % (1 << log2_root_size).
    proof_type get_proof(address_ranges ars, uint64_t address, int log2_target_size,
        int log2_root_size = HASH_TREE_LOG2_ROOT_SIZE);

    void dump(const_address_ranges ars, std::ostream &out);

    hash_tree_stats get_stats(bool clear = false) noexcept;

    /// \brief Sets the number of threads used by hash-tree updates (0 means all available threads)
    void set_concurrency(uint64_t concurrency) noexcept;

private:
    using changed_address_ranges = std::pmr::vector<int>;

    /// \brief Work, in hashes, that each thread of a parallel update must have for the thread to pay for itself
    /// \details Tuned on hosts whose OpenMP runtime puts idle threads to sleep, the default on macOS and the
    /// recommended setting elsewhere (OMP_WAIT_POLICY=passive).
    static constexpr uint64_t PARALLEL_HASHES_PER_THREAD{300};
    /// \brief Work, in hashes, of comparing a dirty page with its cached copy
    static constexpr uint64_t PAGE_SCAN_HASHES{3};
    /// \brief Blocks of a page batch updated serially before its remaining work is estimated
    static constexpr int SERIAL_BLOCKS_BEFORE_ESTIMATE{2};

    /// \brief Returns the number of threads worth using for a given amount of work
    /// \param work Estimated work, in hashes
    /// \param blocks Number of blocks the work can be split into
    /// \returns Number of threads, or 1 if the work does not pay for a parallel update
    int get_parallel_threads(uint64_t work, int blocks) const noexcept;

    void get_pristine_proof(int curr_log2_size, proof_type &proof) const;
    void get_dense_proof(address_range &ar, int ar_log2_size, uint64_t address, proof_type &proof);
    void get_page_proof(address_range &ar, uint64_t address, proof_type &proof);

    machine_hash get_dense_node_hash(address_range &ar, uint64_t address, int log2_size);

    static pristine_hashes get_pristine_hashes(hash_function_type hash_function);

    bool update_dirty_pages(address_ranges ars, changed_address_ranges &changed_ars);
    bool update_dirty_page(address_range &ar, page_hash_tree_cache::entry_metadata &entry, bool &changed);
    bool enqueue_hash_dirty_page(page_hash_tree_cache::simd_page_hasher<variant_hasher> &queue, address_range &ar,
        page_hash_tree_cache::entry_metadata &entry, page_hash_tree_cache_stats &stats);
    bool return_updated_dirty_pages(address_ranges ars, dirty_pages &batch, changed_address_ranges &changed_ars);

    bool update_dense_trees(address_ranges ars, const changed_address_ranges &changed_ars, dense_node_entries &batch);
    void update_and_clear_dense_node_entries(dense_node_entries &batch, int log2_size);

    const_machine_hash_view get_sparse_node_hash_view(index_type node_index, int log2_size) const noexcept;
    bool update_sparse_tree(address_ranges ars, const changed_address_ranges &changed_ars,
        sparse_node_entries &changed_backing, std::pmr::vector<uint8_t> &marked);

    template <std::random_access_iterator Iter, std::sentinel_for<Iter> Sent>
        requires(std::same_as<std::remove_cvref_t<std::iter_reference_t<Iter>>, address_range> &&
            std::is_reference_v<std::iter_reference_t<Iter>>)
    static index_type append_nodes(uint64_t begin_page_index, uint64_t log2_page_count, Iter &ar_curr /* modifiable! */,
        Iter ar_begin, Sent ar_sent, nodes_type &nodes, index_type parent);

    static nodes_type create_nodes(const_address_ranges ars);
    static void check_address_ranges(const_address_ranges ars);

    mutable page_hash_tree_cache m_page_cache;
    os::mapped_memory m_mapped_memory;
    nodes_view_type m_sparse_nodes;
    const pristine_hashes m_pristine_hashes;
    int m_concurrency;
    hash_function_type m_hash_function;
    std::pmr::unsynchronized_pool_resource m_memory_pool;
    uint64_t m_sparse_node_hashes{0};
    std::array<uint64_t, HASH_TREE_LOG2_ROOT_SIZE> m_dense_node_hashes{};
    /// \brief Whether to rehash ancestors of dirty pages whose hashes did not change, until an update succeeds
    /// \details Stored dense trees left by a failed update may hold the new hashes of dirty
    /// pages without those of their ancestors. So may the dense tree of a replaced range.
    bool m_bubble_up_unchanged_pages{true};
};

} // namespace cartesi

#endif // HASH_TREE_HPP
