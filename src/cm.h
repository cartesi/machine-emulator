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

#ifndef CARTESI_MACHINE_H // NOLINTBEGIN
#define CARTESI_MACHINE_H

#include "cm-version.h"

#ifdef __cplusplus
extern "C" {
#endif

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// -----------------------------------------------------------------------------
// API definitions
// -----------------------------------------------------------------------------

// Compiler visibility definition
#ifndef CM_API
#define CM_API __attribute__((visibility("default")))
#endif

static const uint64_t CM_MCYCLE_MAX = -1ULL;

#define CM_DTB_BOOTARGS_CONSOLE_PART "quiet earlycon=sbi console=hvc0 "
#define CM_DTB_BOOTARGS_UIO_PART "uio_pdrv_genirq.of_id=generic-uio "
#define CM_DTB_BOOTARGS_ROOT_PART "root=/dev/pmem0 rw "
#define CM_DTB_BOOTARGS_INIT_PART "init=/usr/sbin/cartesi-init"
#define CM_DTB_BOOTARGS_INIT                                                                                           \
    (CM_DTB_BOOTARGS_CONSOLE_PART CM_DTB_BOOTARGS_UIO_PART CM_DTB_BOOTARGS_ROOT_PART CM_DTB_BOOTARGS_INIT_PART)

// -----------------------------------------------------------------------------
// API enums and structures
// -----------------------------------------------------------------------------

/// \brief Constants.
typedef enum cm_constant {
    CM_HASH_SIZE = 32,
    CM_HASH_TREE_LOG2_WORD_SIZE = 5,
    CM_HASH_TREE_LOG2_PAGE_SIZE = 12,
    CM_HASH_TREE_LOG2_ROOT_SIZE = 64,
    CM_ROLLUP_LOG2_MAX_MCYCLES_PER_ADVANCE_STATE = 48,
    CM_ROLLUP_LOG2_MAX_UARCH_CYCLES_PER_MCYCLE = 20,
    CM_ROLLUP_LOG2_MAX_OUTPUT_COUNT = 63,
    CM_ROLLUP_LOG2_MAX_ADVANCE_STATES_PER_EPOCH = 24,
    CM_FLASH_DRIVE_MAX = 8,         ///< Maximum number of flash drives
    CM_NVRAM_MAX = 8,               ///< Maximum number of NVRAMs
    CM_MEMORY_RANGE_LABEL_MAX = 31, ///< Maximum length of a memory range user label (DT alias constraint)
    CM_RTC_FREQ_DIV = 8192,         ///< mtime increments once per this many mcycle increments
} cm_constant;

static const uint64_t CM_UARCH_CYCLE_MAX = (1ULL << CM_ROLLUP_LOG2_MAX_UARCH_CYCLES_PER_MCYCLE) - 1;

/// \brief Physical memory addresses (only the most useful are exposed in the API).
typedef enum cm_pmas_constant {
    CM_AR_CMIO_RX_BUFFER_START = 0x60000000,
    CM_AR_CMIO_RX_BUFFER_LOG2_SIZE = 21,
    CM_AR_CMIO_TX_BUFFER_START = 0x60800000,
    CM_AR_CMIO_TX_BUFFER_LOG2_SIZE = 21,
    CM_AR_SHADOW_REVERT_ROOT_HASH_START = 0xfe0,
    CM_AR_RAM_START = 0x80000000,
    CM_AR_SHADOW_STATE_START = 0x0,
    CM_AR_SHADOW_STATE_LENGTH = 0x8000,
    CM_AR_SHADOW_TLB_START = 0x1000,
    CM_AR_SHADOW_TLB_LENGTH = 0x6000,
    CM_AR_PMAS_START = 0x10000,
    CM_AR_PMAS_LENGTH = 0x1000,
    CM_AR_CLINT_START = 0x2000000,
    CM_AR_CLINT_LENGTH = 0xC0000,
    CM_AR_HTIF_START = 0x40008000,
    CM_AR_HTIF_LENGTH = 0x1000,
    CM_AR_FIRST_VIRTIO_START = 0x40010000,
    CM_AR_LAST_VIRTIO_END = 0x40020000,
    CM_AR_PLIC_START = 0x40100000,
    CM_AR_PLIC_LENGTH = 0x00400000,
    CM_AR_CMIO_RX_BUFFER_LENGTH = 0x200000,
    CM_AR_CMIO_TX_BUFFER_LENGTH = 0x200000,
    CM_AR_DTB_START = 0x7ff00000,
    CM_AR_DTB_LENGTH = 0x100000,
    CM_UARCH_STATE_START_ADDRESS = 0x400000,
    CM_UARCH_STATE_LOG2_SIZE = 22,
    CM_UARCH_STATE_LENGTH = 0x400000,
} cm_pmas_constant;

/// \brief Shadow TLB constants.
typedef enum cm_tlb_constant {
    CM_TLB_CODE = 0,              ///< Index of the TLB set for instruction fetches
    CM_TLB_READ = 1,              ///< Index of the TLB set for loads
    CM_TLB_WRITE = 2,             ///< Index of the TLB set for stores
    CM_TLB_NUM_SETS = 3,          ///< Number of TLB sets
    CM_TLB_SET_SIZE = 256,        ///< Number of slots in each TLB set
    CM_SHADOW_TLB_SLOT_SIZE = 32, ///< Size in bytes of each slot of the shadow TLB
} cm_tlb_constant;

/// \brief Driver IDs for PMA entries.
typedef enum cm_pma_did {
    CM_PMA_EMPTY_DID = 0,              ///< Driver ID for empty range
    CM_PMA_MEMORY_DID = 1,             ///< Driver ID for memory
    CM_PMA_SHADOW_STATE_DID = 2,       ///< Driver ID for shadow state device
    CM_PMA_FLASH_DRIVE_DID = 3,        ///< Driver ID for flash drive device
    CM_PMA_CLINT_DID = 4,              ///< Driver ID for CLINT device
    CM_PMA_HTIF_DID = 5,               ///< Driver ID for HTIF device
    CM_PMA_PLIC_DID = 6,               ///< Driver ID for PLIC device
    CM_PMA_CMIO_RX_BUFFER_DID = 7,     ///< Driver ID for CMIO RX buffer
    CM_PMA_CMIO_TX_BUFFER_DID = 8,     ///< Driver ID for CMIO TX buffer
    CM_PMA_SHADOW_UARCH_STATE_DID = 9, ///< Driver ID for uarch shadow state device
    CM_PMA_VIRTIO_DID = 10,            ///< Driver ID for VirtIO devices
    CM_PMA_NVRAM_DID = 11,             ///< Driver ID for NVRAM
} cm_pma_did;

/// \brief Error codes returned from the C API.
typedef enum cm_error {
    CM_ERROR_OK = 0,
    CM_ERROR_INVALID_ARGUMENT = -1,
    CM_ERROR_DOMAIN_ERROR = -2,
    CM_ERROR_LENGTH_ERROR = -3,
    CM_ERROR_OUT_OF_RANGE = -4,
    CM_ERROR_LOGIC_ERROR = -5,
    CM_ERROR_RUNTIME_ERROR = -6,
    CM_ERROR_RANGE_ERROR = -7,
    CM_ERROR_OVERFLOW_ERROR = -8,
    CM_ERROR_UNDERFLOW_ERROR = -9,
    CM_ERROR_BAD_TYPEID = -10,
    CM_ERROR_BAD_CAST = -11,
    CM_ERROR_BAD_ANY_CAST = -12,
    CM_ERROR_BAD_OPTIONAL_ACCESS = -13,
    CM_ERROR_BAD_WEAK_PTR = -14,
    CM_ERROR_BAD_FUNCTION_CALL = -15,
    CM_ERROR_BAD_ALLOC = -16,
    CM_ERROR_BAD_ARRAY_NEW_LENGTH = -17,
    CM_ERROR_BAD_EXCEPTION = -18,
    CM_ERROR_BAD_VARIANT_ACCESS = -19,
    CM_ERROR_EXCEPTION = -20,
    CM_ERROR_UNKNOWN = -21,
} cm_error;

/// \brief Reasons for the machine to break from call to cm_run.
typedef enum cm_break_reason {
    CM_BREAK_REASON_FAILED,
    CM_BREAK_REASON_HALTED,
    CM_BREAK_REASON_YIELDED_MANUALLY,
    CM_BREAK_REASON_YIELDED_AUTOMATICALLY,
    CM_BREAK_REASON_YIELDED_SOFTLY,
    CM_BREAK_REASON_REACHED_TARGET_MCYCLE,
    CM_BREAK_REASON_CONSOLE_OUTPUT,
    CM_BREAK_REASON_CONSOLE_INPUT,
    CM_BREAK_REASON_MCYCLE_OVERFLOW,
} cm_break_reason;

/// \brief Reasons for the machine to break from call to cm_run_uarch.
typedef enum cm_uarch_break_reason {
    CM_UARCH_BREAK_REASON_REACHED_TARGET_UARCH_CYCLE,
    CM_UARCH_BREAK_REASON_UARCH_HALTED,
    CM_UARCH_BREAK_REASON_UARCH_CYCLE_OVERFLOW,
    CM_UARCH_BREAK_REASON_FAILED,
} cm_uarch_break_reason;

/// \brief Access log types.
typedef enum cm_access_log_type {
    CM_ACCESS_LOG_TYPE_ANNOTATIONS = 1, ///< Includes annotations
    CM_ACCESS_LOG_TYPE_LARGE_DATA = 2,  ///< Includes data larger than 8 bytes
} cm_access_log_type;

/// \brief Sharing modes.
typedef enum cm_sharing_mode {
    CM_SHARING_NONE = 0,   ///< No sharing, all machine changes will be in-memory
    CM_SHARING_CONFIG = 1, ///< Share backing stores marked as shared in the machine configuration
    CM_SHARING_ALL = 2,    ///< Share all backing stores, all machine changes will be on-disk
} cm_sharing_mode;

/// \brief Stored machine removal modes.
typedef enum cm_remove_mode {
    CM_REMOVE_STORED = 0, ///< Remove an empty directory, or a loadable stored machine with no other files
    CM_REMOVE_FORCED = 1, ///< Remove a directory holding any regular files
} cm_remove_mode;

/// \brief HTIF tohost/fromhost register field shifts.
typedef enum cm_htif_shift {
    CM_HTIF_DEV_SHIFT = 56,
    CM_HTIF_CMD_SHIFT = 48,
    CM_HTIF_REASON_SHIFT = 32,
    CM_HTIF_DATA_SHIFT = 0,
} cm_htif_shift;

/// \brief HTIF tohost/fromhost register field masks.
static const uint64_t CM_HTIF_DEV_MASK = 0xFF00000000000000ULL;
static const uint64_t CM_HTIF_CMD_MASK = 0x00FF000000000000ULL;
static const uint64_t CM_HTIF_REASON_MASK = 0x0000FFFF00000000ULL;
static const uint64_t CM_HTIF_DATA_MASK = 0x00000000FFFFFFFFULL;

/// \brief HTIF device identifiers (DEV field of tohost/fromhost).
typedef enum cm_htif_device {
    CM_HTIF_DEV_HALT = 0,    ///< Halts the machine
    CM_HTIF_DEV_CONSOLE = 1, ///< Console input and output
    CM_HTIF_DEV_YIELD = 2,   ///< Yield control back to the host
} cm_htif_device;

/// \brief HTIF device commands (CMD field of tohost/fromhost).
typedef enum cm_htif_command {
    CM_HTIF_HALT_CMD_HALT = 0,
    CM_HTIF_CONSOLE_CMD_GETCHAR = 0,
    CM_HTIF_CONSOLE_CMD_PUTCHAR = 1,
    CM_HTIF_YIELD_CMD_AUTOMATIC = 0,
    CM_HTIF_YIELD_CMD_MANUAL = 1,
} cm_htif_command;

/// \brief HTIF yield reasons (REASON field of tohost/fromhost).
typedef enum cm_htif_yield_reason {
    CM_HTIF_YIELD_AUTOMATIC_REASON_PROGRESS = 1,
    CM_HTIF_YIELD_AUTOMATIC_REASON_TX_OUTPUT = 2,
    CM_HTIF_YIELD_AUTOMATIC_REASON_TX_REPORT = 4,
    CM_HTIF_YIELD_MANUAL_REASON_RX_ACCEPTED = 1,
    CM_HTIF_YIELD_MANUAL_REASON_RX_REJECTED = 2,
    CM_HTIF_YIELD_MANUAL_REASON_TX_EXCEPTION = 4,
    CM_HTIF_YIELD_REASON_ADVANCE_STATE = 0,
    CM_HTIF_YIELD_REASON_INSPECT_STATE = 1,
} cm_htif_yield_reason;

/// \brief Machine x, f, and control and status registers.
typedef enum cm_reg {
    // Machine x registers
    CM_REG_X0,
    CM_REG_X1,
    CM_REG_X2,
    CM_REG_X3,
    CM_REG_X4,
    CM_REG_X5,
    CM_REG_X6,
    CM_REG_X7,
    CM_REG_X8,
    CM_REG_X9,
    CM_REG_X10,
    CM_REG_X11,
    CM_REG_X12,
    CM_REG_X13,
    CM_REG_X14,
    CM_REG_X15,
    CM_REG_X16,
    CM_REG_X17,
    CM_REG_X18,
    CM_REG_X19,
    CM_REG_X20,
    CM_REG_X21,
    CM_REG_X22,
    CM_REG_X23,
    CM_REG_X24,
    CM_REG_X25,
    CM_REG_X26,
    CM_REG_X27,
    CM_REG_X28,
    CM_REG_X29,
    CM_REG_X30,
    CM_REG_X31,
    // Machine f registers
    CM_REG_F0,
    CM_REG_F1,
    CM_REG_F2,
    CM_REG_F3,
    CM_REG_F4,
    CM_REG_F5,
    CM_REG_F6,
    CM_REG_F7,
    CM_REG_F8,
    CM_REG_F9,
    CM_REG_F10,
    CM_REG_F11,
    CM_REG_F12,
    CM_REG_F13,
    CM_REG_F14,
    CM_REG_F15,
    CM_REG_F16,
    CM_REG_F17,
    CM_REG_F18,
    CM_REG_F19,
    CM_REG_F20,
    CM_REG_F21,
    CM_REG_F22,
    CM_REG_F23,
    CM_REG_F24,
    CM_REG_F25,
    CM_REG_F26,
    CM_REG_F27,
    CM_REG_F28,
    CM_REG_F29,
    CM_REG_F30,
    CM_REG_F31,
    // Machine CSRs
    CM_REG_PC,
    CM_REG_FCSR,
    CM_REG_MVENDORID,
    CM_REG_MARCHID,
    CM_REG_MIMPID,
    CM_REG_MCYCLE,
    CM_REG_ICYCLEINSTRET,
    CM_REG_MSTATUS,
    CM_REG_MTVEC,
    CM_REG_MSCRATCH,
    CM_REG_MEPC,
    CM_REG_MCAUSE,
    CM_REG_MTVAL,
    CM_REG_MISA,
    CM_REG_MIE,
    CM_REG_MIP,
    CM_REG_MEDELEG,
    CM_REG_MIDELEG,
    CM_REG_MCOUNTEREN,
    CM_REG_MENVCFG,
    CM_REG_STVEC,
    CM_REG_SSCRATCH,
    CM_REG_SEPC,
    CM_REG_SCAUSE,
    CM_REG_STVAL,
    CM_REG_SATP,
    CM_REG_SCOUNTEREN,
    CM_REG_SENVCFG,
    CM_REG_ILRSC,
    CM_REG_IPRV,
    CM_REG_IFLAGS_X,
    CM_REG_IFLAGS_Y,
    CM_REG_IFLAGS_H,
    CM_REG_IUNREP,
    CM_REG_IMCYCLEMAX,
    // Device registers
    CM_REG_CLINT_MTIMECMP,
    CM_REG_PLIC_GIRQPEND,
    CM_REG_PLIC_GIRQSRVD,
    CM_REG_HTIF_TOHOST,
    CM_REG_HTIF_FROMHOST,
    CM_REG_HTIF_IHALT,
    CM_REG_HTIF_ICONSOLE,
    CM_REG_HTIF_IYIELD,
    // Microarchitecture registers
    CM_REG_UARCH_X0,
    CM_REG_UARCH_X1,
    CM_REG_UARCH_X2,
    CM_REG_UARCH_X3,
    CM_REG_UARCH_X4,
    CM_REG_UARCH_X5,
    CM_REG_UARCH_X6,
    CM_REG_UARCH_X7,
    CM_REG_UARCH_X8,
    CM_REG_UARCH_X9,
    CM_REG_UARCH_X10,
    CM_REG_UARCH_X11,
    CM_REG_UARCH_X12,
    CM_REG_UARCH_X13,
    CM_REG_UARCH_X14,
    CM_REG_UARCH_X15,
    CM_REG_UARCH_X16,
    CM_REG_UARCH_X17,
    CM_REG_UARCH_X18,
    CM_REG_UARCH_X19,
    CM_REG_UARCH_X20,
    CM_REG_UARCH_X21,
    CM_REG_UARCH_X22,
    CM_REG_UARCH_X23,
    CM_REG_UARCH_X24,
    CM_REG_UARCH_X25,
    CM_REG_UARCH_X26,
    CM_REG_UARCH_X27,
    CM_REG_UARCH_X28,
    CM_REG_UARCH_X29,
    CM_REG_UARCH_X30,
    CM_REG_UARCH_X31,
    CM_REG_UARCH_PC,
    CM_REG_UARCH_CYCLE,
    CM_REG_UARCH_HALT,
    // Views of registers
    CM_REG_HTIF_TOHOST_DEV,
    CM_REG_HTIF_TOHOST_CMD,
    CM_REG_HTIF_TOHOST_REASON,
    CM_REG_HTIF_TOHOST_DATA,
    CM_REG_HTIF_FROMHOST_DEV,
    CM_REG_HTIF_FROMHOST_CMD,
    CM_REG_HTIF_FROMHOST_REASON,
    CM_REG_HTIF_FROMHOST_DATA,
    // Enumeration helpers
    CM_REG_UNKNOWN_,
    CM_REG_FIRST_,
    CM_REG_LAST_,
    CM_REG_UARCH_FIRST_,
    CM_REG_UARCH_LAST_,
} cm_reg;

/// \brief Hash function types.
typedef enum cm_hash_function {
    CM_HASH_KECCAK256 = 0, ///< Keccak-256 (recommended for fraud proofs using microarchitecture)
    CM_HASH_SHA256 = 1,    ///< SHA-256 (recommended for fraud proofs using zkVMs)
} cm_hash_function;

/// \brief Storage for machine hash.
typedef uint8_t cm_hash[CM_HASH_SIZE];

/// \brief Machine object handle.
/// \details It's used only as an opaque handle to pass machine objects through the C API.
typedef struct cm_machine cm_machine;

// -----------------------------------------------------------------------------
// API functions
// -----------------------------------------------------------------------------

/// \brief Returns the machine emulator semantic version at runtime.
/// \returns Version as a 64-bit integer encoded as `(major * 1000000) + (minor * 1000) + patch`.
/// For example, version 0.18.1 is encoded as 18001.
CM_API uint64_t cm_get_version();

/// \brief Returns the error message set by the very last C API call.
/// \returns A C string, guaranteed to remain valid only until the next CM_API function call.
/// \details The string returned by this function must not be changed nor deallocated, and remains valid until
/// the next CM_API function that can return a cm_error code is called.
/// Must be called from the same thread as the function that produced the error.
/// In case the last CM_API function call on that thread was successful, returns an empty string.
/// \warning Do not use the empty string as an indication that the previous call was successful.
/// This would be error-prone since calls from different threads may see different strings.
/// Instead, use the return code of the previous call itself.
CM_API const char *cm_get_last_error_message();

/// \brief Obtains a JSON object with the default machine config as a string.
/// \param m Pointer to a machine object. Can be NULL (for local machines).
/// \param config Receives the default configuration as a JSON object in a string, guaranteed to remain valid only until
/// the next CM_API function is called from the same thread. Set to NULL on failure.
/// \returns 0 for success, non zero code for error.
/// \details The returned config is not sufficient to run a machine.
/// Additional configurations, such as RAM length, RAM image, flash drives, and entrypoint are still needed.
/// It's unnecessary to base configs on the default config,
/// because unset fields are automatically filled with defaults.
CM_API cm_error cm_get_default_config(const cm_machine *m, const char **config);

/// \brief Gets the address of any x, f, or control state register.
/// \param m Pointer to a machine object. Can be NULL (for local machines).
/// \param reg The register.
/// \param val Receives address of the register.
/// \returns 0 for success, non zero code for error.
CM_API cm_error cm_get_reg_address(const cm_machine *m, cm_reg reg, uint64_t *val);

/// \brief Gets the Keccak-256 hash of the pristine uarch state (shadow and RAM).
/// \param m Pointer to a machine object. Can be NULL (for local machines).
/// \param hash Valid pointer to cm_hash structure that receives the hash.
/// \returns 0 for success, non zero code for error.
CM_API cm_error cm_get_uarch_pristine_hash(const cm_machine *m, cm_hash *hash);

/// \brief Gets a description of what is at a given target physical address
/// \param m Pointer to a machine object. Can be NULL (for local machines).
/// \param paddr Target physical address of interest
/// \param name Receives the name in a string, guaranteed to remain valid only until
/// the next CM_API function is called from the same thread. Set to NULL on failure.
/// \returns 0 for success, non zero code for error.
/// \note The function will return the reg name if the address is that of a register.
/// It can also resolve TLB registers, uarch registers, and PMA registers, and other
/// static ranges in the address space, such as "uarch.ram", "htif", "plic",
/// "virtio", "cmio.tx_buffer" etc. It will but not identify "ram", any flash drives
/// or nvram , since these are not statically defined. It will report them as "memory".
CM_API cm_error cm_get_address_name(const cm_machine *m, uint64_t paddr, const char **name);

// -----------------------------------------------------------------------------
// Machine API functions
// -----------------------------------------------------------------------------

/// \brief Creates a new local machine object.
/// \param new_m Receives the pointer to the new machine object. Set to NULL on failure.
/// \returns 0 for success, non zero code for error.
/// \details A newly created object is empty (does not hold a machine instance).
/// Use cm_create() or cm_load() to instantiate a machine into the object.
/// Use cm_create_new() or cm_load_new() as single-call shortcuts.
/// Use cm_delete() to delete the object.
CM_API cm_error cm_new(cm_machine **new_m);

/// \brief Clones an empty machine object from an existing one.
/// \param m Pointer to the existing machine object to clone from.
/// \param new_m Receives the pointer to the new machine object. Set to NULL on failure.
/// \returns 0 for success, non zero code for error.
/// \details The new machine object will be of the same type as \p m.
/// Local if \p m is local, remote on the same host if \p m is remote.
/// Regardless, a newly created object is empty (does not hold a machine instance).
/// Use cm_create() or cm_load() to instantiate a machine into the object.
/// Use cm_delete() to delete the object.
/// \details A remote clone owns a newly forked server and inherits the communication timeout from \p m.
/// Deleting the clone implicitly shuts its server down, regardless of the cleanup policy of \p m.
/// Use cm_jsonrpc_set_timeout() and cm_jsonrpc_set_cleanup_call() to change these settings.
CM_API cm_error cm_clone_empty(const cm_machine *m, cm_machine **new_m);

/// \brief Checks if an object is empty (does not hold a machine instance).
/// \param m Pointer to the existing machine object.
/// \param yes Receives true if empty, false otherwise.
/// \returns 0 for success, non zero code for error.
CM_API cm_error cm_is_empty(const cm_machine *m, bool *yes);

/// \brief Checks if an object is a remote machine controlled via the JSONRPC API.
/// \param m Pointer to the existing machine object.
/// \param yes Receives true if remote, false otherwise.
/// \returns 0 for success, non zero code for error.
CM_API cm_error cm_is_jsonrpc_machine(const cm_machine *m, bool *yes);

/// \brief Deletes a machine object.
/// \param m Pointer to the existing machine object (can be NULL).
/// \details The pointer to the machine object must not be used after this call.
/// \details If the machine object is not empty (has a machine instance),
/// silently calls cm_destroy() to destroy the instance.
CM_API void cm_delete(cm_machine *m);

/// \brief Creates a new machine instance from configuration.
/// \param m Pointer to an empty machine object (does not hold a machine instance).
/// \param config Machine configuration as a JSON object in a string (at least RAM length must be set).
/// A useful config needs at least RAM length and image, a rootfs flash drive image, and a DTB entrypoint to be set.
/// For example:
/// ```json
/// {
///     "ram": {
///         "length": 134217728,
///         "backing_store": {
///             "data_filename": "linux.bin"
///         }
///     },
///     "flash_drive": [{
///         "backing_store": {
///             "data_filename": "rootfs.ext2"
///         }
///     }],
///     "dtb": {
///         "entrypoint": "echo Hello world!"
///     }
/// }
/// ```
/// \param runtime_config Machine runtime configuration as a JSON object in a string (can be NULL).
/// \param dir Directory to create an on-disk machine. If NULL or empty, the machine will be created in-memory.
/// \param sharing Sharing mode of the on-disk machine with its directory (ignored when created in-memory).
/// \returns 0 for success, non zero code for error.
/// \details Creating an on-disk machine is equivalent to creating it in-memory, storing it to \p dir with cm_store(),
/// and loading it back from \p dir with cm_load() using \p sharing. With CM_SHARING_ALL, the machine is instead built
/// directly in \p dir. The machine is the same, but the backing stores of \p config are only read, so their create and
/// truncate flags do not create or truncate files outside \p dir.
/// \details Use cm_destroy() to destroy the machine instance and remove it from the object.
CM_API cm_error cm_create(cm_machine *m, const char *config, const char *runtime_config, const char *dir,
    cm_sharing_mode sharing);

/// \brief Combines cm_new() and cm_create() for convenience.
/// \param config Machine configuration as a JSON object in a string (at least RAM length must be set).
/// \param runtime_config Machine runtime configuration as a JSON object in a string (can be NULL).
/// \param dir Directory to create an on-disk machine. If NULL or empty, the machine will be created in-memory.
/// \param sharing Sharing mode of the on-disk machine with its directory (ignored when created in-memory).
/// \param new_m Receives the pointer to the new machine object with a machine instance. Set to NULL on failure.
/// \returns 0 for success, non zero code for error.
/// \details Use cm_destroy() to destroy the machine instance and remove it from the object.
/// \details Use cm_delete() to delete the object.
/// \details See cm_new() and cm_create() for more details.
CM_API cm_error cm_create_new(const char *config, const char *runtime_config, const char *dir, cm_sharing_mode sharing,
    cm_machine **new_m);

/// \brief Loads a new machine instance from a previously stored directory.
/// \param m Pointer to an empty machine object (does not hold a machine instance).
/// \param dir Directory where previous machine is stored.
/// \param sharing Backing stores sharing mode.
/// CM_SHARING_NONE: Machine state will be fully in-memory.
/// CM_SHARING_CONFIG: Machine state will be on-disk for shared backing stores, but in-memory for everything else.
/// CM_SHARING_ALL: Machine state will be fully on-disk.
/// \param runtime_config Machine runtime configuration as a JSON object in a string (can be NULL).
/// \returns 0 for success, non zero code for error.
/// \details With CM_SHARING_CONFIG or CM_SHARING_ALL, the machine changes the shared backing store files in \p dir.
/// After cm_destroy() succeeds, processes on the same host see a valid machine in \p dir.
/// The files are durable only after cm_sync_stored() then succeeds.
/// Before that sync, a clone of \p dir is valid only if the filesystem clones changes not yet written to disk.
/// If the process stops before cm_destroy() succeeds, discard the directory.
/// If the system stops (crash or power loss) before cm_sync_stored() succeeds, also discard the directory.
/// \details Use cm_destroy() to destroy the machine instance and remove it from the object.
CM_API cm_error cm_load(cm_machine *m, const char *dir, const char *runtime_config, cm_sharing_mode sharing);

/// \brief Combines cm_new() and cm_load() for convenience.
/// \param dir Directory where previous machine is stored.
/// \param runtime_config Machine runtime configuration as a JSON object in a string (can be NULL).
/// \param sharing Backing stores sharing mode.
/// \param new_m Receives the pointer to the new machine object with a machine instance. Set to NULL on failure.
/// \returns 0 for success, non zero code for error.
/// \details Use cm_destroy() to destroy the machine instance and remove it from the object.
/// \details Use cm_delete() to delete the object.
/// \details See cm_load() and cm_create() for more details.
CM_API cm_error cm_load_new(const char *dir, const char *runtime_config, cm_sharing_mode sharing, cm_machine **new_m);

/// \brief Stores a machine instance to a directory, serializing its entire state.
/// \param m Pointer to a non-empty machine object (holds a machine instance).
/// \param dir Directory where the machine will be stored.
/// \param sharing Specifies how machine changes are reflected in the new store.
/// CM_SHARING_NONE: Copies backing stores from the initial machine state (rarely useful).
/// CM_SHARING_CONFIG: Store current machine state for shared backing stores; others are copied from the initial state.
/// CM_SHARING_ALL: Store current machine state for all backing stores.
/// \returns 0 for success, non zero code for error.
/// \details The function refuses to store into an existing directory (it will not overwrite an existing machine).
/// If the store is interrupted, discard the directory even if it can be loaded.
/// Remove it with cm_remove_stored() in CM_REMOVE_FORCED mode.
/// The stored files are durable only after cm_sync_stored() succeeds.
CM_API cm_error cm_store(const cm_machine *m, const char *dir, cm_sharing_mode sharing);

/// \brief Clones a machine stored from source directory to destination directory.
/// \param m Pointer to a machine object. Can be NULL (for local machines).
/// \param from_dir Path to the source directory containing a valid machine to be cloned.
/// \param to_dir Path to the destination directory where the cloned machine will be stored.
/// \returns 0 for success, non zero code for error.
/// \details Read-only files are copied using hard links on filesystems that support them.
/// Writable files are copied using reflinks on copy-on-write filesystems.
/// Sparsity of files is preserved.
/// The source directory machine must not have a running instance.
/// If the clone is interrupted, discard the destination directory even if it can be loaded.
/// Remove it with cm_remove_stored() in CM_REMOVE_FORCED mode.
/// The cloned files are durable only after cm_sync_stored() succeeds.
CM_API cm_error cm_clone_stored(const cm_machine *m, const char *from_dir, const char *to_dir);

/// \brief Renames a previously stored machine and makes the rename durable.
/// \param m Pointer to a machine object. Can be NULL (for local machines).
/// \param from_dir Path to the source directory containing a valid stored machine.
/// \param to_dir Path to the destination directory, which must not exist.
/// \returns 0 for success, non zero code for error.
/// \details The stored machine must not be in use.
/// The source directory cannot be a symbolic link.
/// The operation fails if source and destination are on different filesystems.
/// On success, the rename and the affected parent directory entries are durable on disk.
CM_API cm_error cm_rename_stored(const cm_machine *m, const char *from_dir, const char *to_dir);

/// \brief Removes all files and the directory of a previously stored machine.
/// \param m Pointer to a machine object. Can be NULL (for local machines).
/// \param dir Path to the directory containing the stored machine to be removed.
/// \param mode Removal mode.
/// CM_REMOVE_STORED: The directory must be empty, or hold a loadable stored machine and no other files.
/// CM_REMOVE_FORCED: The directory may hold any regular files, such as an incomplete stored machine left by
/// an interrupted cm_store() or cm_clone_stored().
/// \returns 0 for success, non zero code for error.
/// \details The stored machine must not be in use.
/// In both modes, the directory cannot be a symbolic link and must hold only regular files, and nothing is removed
/// otherwise.
/// On success, the entire directory and all its files are deleted, and the
/// removed parent directory entry is durable on disk.
/// On failure, some files or the directory may remain.
/// An interrupted removal can be completed by calling the function again with the same mode.
CM_API cm_error cm_remove_stored(const cm_machine *m, const char *dir, cm_remove_mode mode);

/// \brief Flushes all files of a previously stored machine to permanent storage.
/// \param m Pointer to a machine object. Can be NULL (for local machines).
/// \param dir Path to the directory containing the stored machine to be synced.
/// \returns 0 for success, non zero code for error.
/// \details No machine may be using the stored files: sync only after destroying the machine loaded from them.
/// A machine loaded with shared backing stores changes them on any call, including cm_get_root_hash() and
/// cm_get_proof(), and when it is destroyed.
/// Where file locks are available, the sync fails if a running machine maps any of the files for writing.
/// On success, all previous changes to the stored machine files are durable on disk.
CM_API cm_error cm_sync_stored(const cm_machine *m, const char *dir);

/// \brief Destroy a machine instance and remove it from the object.
/// \param m Pointer to the existing machine object.
/// \returns 0 for success, non zero code for error.
/// \details Destroying an empty machine object does nothing and succeeds.
/// \details cm_delete() may fail silently when implicitly calling cm_destroy().
/// To make sure the machine was successfully destroyed, call cm_destroy() explicitly.
/// \details This function does not delete the machine object.
/// You must still call cm_delete() afterwards.
CM_API cm_error cm_destroy(cm_machine *m);

/// \brief Changes the machine runtime configuration.
/// \param m Pointer to a non-empty machine object (holds a machine instance).
/// \param runtime_config Machine runtime configuration as a JSON object in a string (can be NULL).
/// \returns 0 for success, non zero code for error.
CM_API cm_error cm_set_runtime_config(cm_machine *m, const char *runtime_config);

/// \brief Gets the machine runtime configuration.
/// \param m Pointer to a non-empty machine object (holds a machine instance).
/// \param runtime_config Receives the runtime configuration as a JSON object in a string,
/// guaranteed to remain valid only until the next CM_API function is called from the same thread.
/// Set to NULL on failure.
/// \returns 0 for success, non zero code for error.
CM_API cm_error cm_get_runtime_config(const cm_machine *m, const char **runtime_config);

/// \brief Replaces a memory range.
/// \param m Pointer to a non-empty machine object (holds a machine instance).
/// \param range_config Memory range configuration as a JSON object in a string.
/// Must have the same start, length, and read-only settings as an existing memory range.
/// For example:
/// ```json
/// {
///     "start": 36028797018963968, // 0x80000000000000
///     "length": 1048576, // 0x100000
///     "read_only": false,
///     "backing_store": {
///         "data_filename": "linux.bin",
///         "dht_filename": "linux.dht",
///         "dpt_filename": "linux.dpt",
///         "shared": false
///     }
/// }
/// ```
/// \returns 0 for success, non zero code for error.
/// \details The memory range being replaced is identified by "label", or by "start" and "length".
/// A flash drive or NVRAM matches its own label and its automatic label ("flashdrive0", "nvram0", and so on).
/// The other memory ranges match the labels ".ram", ".dtb", ".cmio-rx-buffer", ".cmio-tx-buffer", and
/// ".uarch-ram", which no user label can take. A later cm_store() uses the new backing store.
/// \details Fails if the machine was created or loaded with a shared backing store, since the files it
/// keeps changing would not record the replacement.
CM_API cm_error cm_replace_memory_range(cm_machine *m, const char *range_config);

/// \brief Returns a JSON object with the machine config used to initialize the machine.
/// \param m Pointer to a non-empty machine object (holds a machine instance).
/// \param config Receives the initial configuration as a JSON object in a string,
/// guaranteed to remain valid only until the next CM_API function is called from the same thread.
/// Set to NULL on failure.
/// \returns 0 for success, non zero code for error.
CM_API cm_error cm_get_initial_config(const cm_machine *m, const char **config);

/// \brief Returns a list with all address ranges in the machine.
/// \param m Pointer to a non-empty machine object (holds a machine instance).
/// \param ranges Receives the address ranges as a JSON object in a string,
/// guaranteed to remain valid only until the next CM_API function is called from the same thread.
/// \returns 0 for success, non zero code for error.
CM_API cm_error cm_get_address_ranges(const cm_machine *m, const char **ranges);

/// \brief Obtains the root hash of the hash tree.
/// \param m Pointer to a non-empty machine object (holds a machine instance).
/// \param hash Valid pointer to cm_hash structure that receives the hash.
/// \returns 0 for success, non zero code for error.
CM_API cm_error cm_get_root_hash(const cm_machine *m, cm_hash *hash);

/// \brief Obtains the revert root hash from the shadow state.
/// \param m Pointer to a non-empty machine object (holds a machine instance).
/// \param hash Valid pointer to cm_hash structure that receives the hash.
/// \returns 0 for success, non zero code for error.
CM_API cm_error cm_read_revert_root_hash(const cm_machine *m, cm_hash *hash);

/// \brief Writes the revert root hash to the shadow state.
/// \param m Pointer to a non-empty machine object (holds a machine instance).
/// \param hash Valid pointer to cm_hash structure with hash to store.
/// \returns 0 for success, non zero code for error.
CM_API cm_error cm_write_revert_root_hash(cm_machine *m, const cm_hash *hash);

/// \brief Obtains the hash of a node in the hash tree.
/// \param m Pointer to a non-empty machine object (holds a machine instance).
/// \param address Address of node.
/// \param log2_size Log<sub>2</sub> of node size.
/// \param hash Valid pointer to cm_hash structure that receives the hash.
/// \returns 0 for success, non zero code for error.
CM_API cm_error cm_get_node_hash(const cm_machine *m, uint64_t address, int32_t log2_size, cm_hash *hash);

/// \brief Obtains the proof for a node in the machine state hash tree.
/// \param m Pointer to a non-empty machine object (holds a machine instance).
/// \param address Address of target node. Must be aligned to a 2^log2_target_size boundary.
/// \param log2_target_size The log base 2 of the size subtended by the target node.
/// Must be between CM_HASH_TREE_LOG2_WORD_SIZE (for a word) and \p log2_root_size, inclusive.
/// \param log2_root_size The log base 2 of the size subtended by the subtree root.
/// Must be between CM_HASH_TREE_LOG2_WORD_SIZE (for a word) and CM_HASH_TREE_LOG2_ROOT_SIZE
/// (for the entire address space), inclusive.
/// \param proof Receives the proof as a JSON object in a string,
/// guaranteed to remain valid only until the next CM_API function is called from the same thread.
/// \returns 0 for success, non zero code for error.
/// \note The target_address in the returned proof is the absolute machine address, even when
/// log2_root_size is smaller than CM_HASH_TREE_LOG2_ROOT_SIZE. To obtain the offset relative to
/// the subtree root, compute target_address % (1 << log2_root_size).
CM_API cm_error cm_get_proof(const cm_machine *m, uint64_t address, int32_t log2_target_size, int log2_root_size,
    const char **proof);

// ------------------------------------
// Reading and writing
// ------------------------------------

/// \brief Reads the value of a word in the machine state, by its physical address.
/// \param m Pointer to a non-empty machine object (holds a machine instance).
/// \param address Word address (aligned to 64-bit boundary).
/// \param val Receives word value (little-endian).
/// \returns 0 for success, non zero code for error.
/// \warning The implementation is slow when the word falls in a memory range mapped to a device.
CM_API cm_error cm_read_word(const cm_machine *m, uint64_t address, uint64_t *val);

/// \brief Writes the value of a word in the machine state, by its physical address.
/// \param m Pointer to a non-empty machine object (holds a machine instance).
/// \param address Word address (aligned to 64-bit boundary).
/// \param val Word value to write (little-endian).
/// \returns 0 for success, non zero code for error.
/// \warning The implementation is slow when the word falls in a memory range mapped to a device.
CM_API cm_error cm_write_word(cm_machine *m, uint64_t address, uint64_t val);

/// \brief Reads the value of a register.
/// \param m Pointer to a non-empty machine object (holds a machine instance).
/// \param reg Register to read.
/// \param val Receives the value (little-endian).
/// \returns 0 for success, non zero code for error.
CM_API cm_error cm_read_reg(const cm_machine *m, cm_reg reg, uint64_t *val);

/// \brief Writes the value of a register.
/// \param m Pointer to a non-empty machine object (holds a machine instance).
/// \param reg Register to write.
/// \param val Value to write (little-endian).
/// \returns 0 for success, non zero code for error.
CM_API cm_error cm_write_reg(cm_machine *m, cm_reg reg, uint64_t val);

/// \brief Reads a chunk of data, by its target physical address and length.
/// \param m Pointer to a non-empty machine object (holds a machine instance).
/// \param paddr Target physical address to start reading from.
/// \param data Buffer that receives data to read. Must be at least \p length bytes long.
/// \param length Number of bytes to read from \p paddr to \p data.
/// \returns 0 for success, non zero code for error.
/// \details The data can be anywhere in the entire address space.
CM_API cm_error cm_read_memory(const cm_machine *m, uint64_t paddr, uint8_t *data, uint64_t length);

/// \brief Writes a chunk of data to machine memory, by its target physical address and length.
/// \param m Pointer to a non-empty machine object (holds a machine instance).
/// \param paddr Target physical address to start writing to.
/// \param data Buffer that contains data to write. Must be at least \p length bytes long.
/// \param length Number of bytes to write starting from \p data to \p paddr.
/// \returns 0 for success, non zero code for error.
/// \details Unlike read_memory(), the entire chunk of data, from \p paddr to \p paddr + \p length,
/// must reside entirely in the same memory range. Moreover, it cannot be mapped to a device.
CM_API cm_error cm_write_memory(cm_machine *m, uint64_t paddr, const uint8_t *data, uint64_t length);

/// \brief Reads a chunk of data from a machine memory range, by its virtual address.
/// \param m Pointer to a non-empty machine object (holds a machine instance).
/// \param address Virtual address to start reading.
/// \param data Receives chunk of memory.
/// \param length Size of chunk in bytes.
/// \returns 0 for success, non zero code for error.
/// \details The translation is based on the current mapping, as defined in CM_REG_SATP.
CM_API cm_error cm_read_virtual_memory(cm_machine *m, uint64_t address, uint8_t *data, uint64_t length);

/// \brief Writes a chunk of data to a machine memory range, by its virtual address.
/// \param m Pointer to a non-empty machine object (holds a machine instance).
/// \param address Virtual address to start writing.
/// \param data Source for chunk of data.
/// \param length Size of chunk in bytes.
/// \returns 0 for success, non zero code for error.
/// \details The translation is based on the current mapping, as defined in CM_REG_SATP.
CM_API cm_error cm_write_virtual_memory(cm_machine *m, uint64_t address, const uint8_t *data, uint64_t length);

/// \brief Translates a virtual memory address to its corresponding physical memory address.
/// \param m Pointer to a non-empty machine object (holds a machine instance).
/// \param vaddr Virtual address to translate.
/// \param paddr Receives the physical memory address.
/// \returns 0 for success, non zero code for error.
/// \details The translation is based on the current mapping, as defined in CM_REG_SATP.
CM_API cm_error cm_translate_virtual_address(cm_machine *m, uint64_t vaddr, uint64_t *paddr);

/// \brief Reads and consumes data from the console output buffer.
/// \param m Pointer to a non-empty machine object (holds a machine instance).
/// \param data Buffer to receive console output data. Must be at least \p max_length bytes long.
/// \param max_length Maximum number of bytes to read.
/// \param read_len Receives the number of bytes actually read.
/// If \p max_length is zero or \p data is NULL, \p read_len receives the available size that could be read.
/// \returns 0 for success, non zero code for error.
/// \details Requires the runtime console output destination to be set to buffer.
/// Reads up to \p max_length bytes, or all available data if less is available.
/// Read data is consumed and removed from the buffer.
CM_API cm_error cm_read_console_output(cm_machine *m, uint8_t *data, uint64_t max_length, uint64_t *read_len);

/// \brief Writes data to the console input buffer.
/// \param m Pointer to a non-empty machine object (holds a machine instance).
/// \param data Buffer containing data to write. Must be at least \p length bytes long.
/// \param length Number of bytes to write.
/// \param written_len Receives the number of bytes actually written.
/// If \p length is zero or \p data is NULL, \p written_len receives the available space size that could be written.
/// \returns 0 for success, non zero code for error.
/// \details Requires the runtime console input destination to be set to buffer.
/// Writes up to \p length bytes, or less if the buffer lacks space.
/// If the buffer is full, \p written_len is set to zero.
CM_API cm_error cm_write_console_input(cm_machine *m, const uint8_t *data, uint64_t length, uint64_t *written_len);

// ------------------------------------
// Running
// ------------------------------------

/// \brief Runs the machine until CM_REG_MCYCLE reaches mcycle_end, the machine yields, or halts.
/// \param m Pointer to a non-empty machine object (holds a machine instance).
/// \param mcycle_end End cycle value.
/// \param break_reason Receives reason for returning (can be NULL). Set to CM_BREAK_REASON_FAILED on failure.
/// \returns 0 for success, non zero code for error.
/// \details You may want to receive cmio requests depending on the run break reason. The break reason precedence is
/// halt, manual yield, cycle overflow, then reaching the target mcycle.
CM_API cm_error cm_run(cm_machine *m, uint64_t mcycle_end, cm_break_reason *break_reason);

/// \brief Collects state root hashes after every 2^\p log2_mcycle_period machine cycles
/// until mcycle reaches \p mcycle_end or the machine reaches a fixed point (manual yields, halts, mcycle overflows).
/// \param m Pointer to a non-empty machine object (holds a machine instance).
/// \param mcycle_end End machine cycle value.
/// \param log2_mcycle_period Log base 2 of the number of machine cycles between sampling points.
/// \param mcycle_phase Number of machine cycles elapsed in the current sampling period.
/// \param log2_bundle_mcycle_count Log base 2 of the number of state root hashes covered by each bundle root hash.
/// \param previous_partial_bundle Optional partial bundle returned by a previous call.
/// If not NULL, it must be a JSON object as a string containing the partial bundle.
/// \param result Receives a JSON object as a string, guaranteed to remain valid only until
/// the next CM_API function is called from the same thread.
/// Each entry in "hashes" is a base64-encoded state root hash when \p log2_bundle_mcycle_count is zero, or a bundle
/// root hash when it is greater than zero.
/// The field "mcycle_phase" is the number of machine cycles elapsed in the current sampling period.
/// The field "break_reason" is a string with the reason why the function returned.
/// (Set to "failed" on failure.)
/// The optional field "partial_bundle" contains the partial bundle needed to continue collecting bundled root hashes.
/// For example:
/// ```json
/// {
///     "hashes": ["2av44Q3TaHKREgULA/iMoNe+btxCr+ja+hHGtXxaGjM=", ..., "FMAHn7mc2f+I30UjiywbAtOkw99iOa3NWS6fWql3UNU="],
///     "mcycle_phase": 1278,
///     "break_reason": "yielded_manually",
///     "partial_bundle": { ... },
///     "console_io_error": "..."
/// }
/// ```
/// \returns 0 for success, non zero code for error.
/// \detail Periodic sampling points are separated by 2^\p log2_mcycle_period machine cycles. Given
/// \p mcycle_phase, the next sampling point is reached after
/// (2^\p log2_mcycle_period - \p mcycle_phase) machine cycles. If execution reaches a fixed point before the next
/// periodic sampling point, the state root hash at that fixed point is collected as the final state root hash.
///
/// When \p log2_bundle_mcycle_count is greater than zero, each entry in "hashes" is the bundle root hash of
/// 2^log2_bundle_mcycle_count consecutive state root hashes. State root hashes from \p previous_partial_bundle, when
/// provided, precede those collected by this call in the first returned bundle.
///
/// If execution reaches a fixed point, its current state root hash is the final state root hash collected. Without
/// bundling, that state root hash is the final entry in "hashes" and can be used for padding. With bundling, it is
/// added to the current partial bundle, whose remaining positions are filled with copies of that state root hash.
/// The resulting bundle root hash is appended to "hashes", followed by one final bundle root hash covering only
/// copies of the fixed-point state root hash. This final fixed-point-only bundle root hash plays the same padding role
/// as the final fixed-point state root hash does without bundling. The preceding bundle root hash may also cover state
/// root hashes collected before the fixed point.
///
/// When the fixed point is a manual yield whose reason is rx-rejected, the recorded revert root hash is used instead
/// of the current state root hash. Consequently, the final entry and the padding entry described above are derived
/// from the recorded revert root hash.
///
/// If \p mcycle_end equals the current mcycle and the machine is not at a fixed point, no transition is requested
/// and "hashes" is empty. At a fixed point, the fixed-point entries described above are always returned, and the
/// machine remains unchanged.
///
/// "break_reason" is the same reason that cm_run() would return. The values "yielded_manually", "halted", and
/// "mcycle_overflow" identify fixed points.
///
/// The "partial_bundle" field is omitted when no partial bundle remains, including whenever execution reaches a fixed
/// point. Otherwise it contains the partial bundle and must be passed to a subsequent call to continue bundling the
/// sequence of state root hashes correctly.
///
/// With bundling, "final_bundle_sibling_hashes" is returned when the call stops on a sampling point that completes a
/// bundle, or at a fixed point. It contains log2_bundle_mcycle_count base64-encoded sibling hashes ordered from leaf
/// to root, proving the rightmost leaf of the last bundle in "hashes", excluding the fixed-point-only padding entry.
/// At a fixed point, that leaf is the final state root hash, including the revert root hash for rejected inputs.
/// Otherwise it is the state root hash at the final sampling point. The field is omitted when bundling is disabled
/// or the call does not complete a bundle at its stopping point. A bundle started in a previous call can supply the
/// proof when completed by this call.
///
/// If a console I/O error occurs during execution, it does NOT cause the operation to stop or fail.
/// Instead, the machine continues running until completion. Any console I/O error message is returned
/// in the "console_io_error" field of the result JSON object. This allows you to detect and handle
/// console I/O issues without interrupting the main execution flow.
CM_API cm_error cm_collect_mcycle_root_hashes(cm_machine *m, uint64_t mcycle_end, uint64_t log2_mcycle_period,
    uint64_t mcycle_phase, int32_t log2_bundle_mcycle_count, const char *previous_partial_bundle, const char **result);

/// \brief Collects the state root hashes covered by one bundle of periodic samples taken from the current mcycle.
/// \param m Pointer to a non-empty machine object (holds a machine instance).
/// \param bundle_offset Zero-based offset of the bundle among the consecutive bundles starting at the current mcycle.
/// \param log2_mcycle_period Log base 2 of the number of machine cycles between sampling points.
/// \param log2_bundle_mcycle_count Log base 2 of the number of state root hashes covered by each bundle.
/// \param result Receives a JSON array of 2^\p log2_bundle_mcycle_count base64-encoded state root hashes as a string,
/// guaranteed to remain valid only until the next CM_API function is called from the same thread.
/// \returns 0 for success, non zero code for error.
/// \detail Each bundle spans 2^(\p log2_mcycle_period + \p log2_bundle_mcycle_count) machine cycles. Execution first
/// advances to the start of the bundle, then collects a state root hash after every 2^\p log2_mcycle_period machine
/// cycles. If execution reaches a fixed point before the bundle is complete, the remaining positions are filled with
/// copies of the fixed-point state root hash, following the same rules as cm_collect_mcycle_root_hashes(). A machine
/// already at a fixed point returns copies of its state root hash and remains unchanged. Execution continues through
/// automatic yields and ignores console I/O errors.
CM_API cm_error cm_collect_mcycle_bundle(cm_machine *m, uint64_t bundle_offset, uint64_t log2_mcycle_period,
    int32_t log2_bundle_mcycle_count, const char **result);

/// \brief Runs the machine microarchitecture until CM_REG_UARCH_CYCLE reaches uarch_cycle_end or it halts.
/// \param m Pointer to a non-empty machine object (holds a machine instance).
/// \param uarch_cycle_end End micro cycle value.
/// \param uarch_break_reason Receives reason for returning (can be NULL).
/// \returns 0 for success, non zero code for error.
CM_API cm_error cm_run_uarch(cm_machine *m, uint64_t uarch_cycle_end, cm_uarch_break_reason *uarch_break_reason);

/// \brief Collects state root hashes after every uarch cycle until mcycle reaches \p mcycle_end,
/// or the machine reaches a fixed point (manual yields, halts, or mcycle overflows), implicitly
/// resetting the uarch between mcycles.
/// \param m Pointer to a non-empty machine object (holds a machine instance).
/// \param mcycle_end Value of mcycle to end execution, uarch cycle by uarch cycle.
/// \param log2_bundle_uarch_cycle_count Log base 2 of the number of state root hashes covered by each bundle root
/// hash.
/// \param revert_uarch_tail Optional JSON array of base64-encoded state root hashes after each uarch cycle of the
/// machine corresponding to the revert root hash. Its final two entries are the state root hash after the uarch
/// halted and the state root hash after reset, which equals the revert root hash (can be NULL).
/// It is obtained by calling this function with no bundling on the machine corresponding to revert root hash,
/// while it waits for a response.
/// It is required when the machine starts at a rejected manual yield, or when the call may execute a non-fixed-point
/// mcycle. Otherwise the call cannot consume it and ignores it.
/// \param result Receives an JSON object as a string, guaranteed to remain valid only until
/// the next CM_API function is called from the same thread.
/// Each entry in "hashes" is a base64-encoded state root hash when \p log2_bundle_uarch_cycle_count is zero, or a
/// bundle root hash when it is greater than zero.
/// The field "mcycle_hash_offsets" contains half-open offsets delimiting the entries for each mcycle in "hashes".
/// Its first entry is zero and each subsequent entry is the offset immediately after an implicit uarch reset.
/// The field "break_reason" is a string with the reason why the function returned.
/// (Set to "failed" on failure.)
/// If \p mcycle_end equals the current mcycle and the machine is not at a fixed point, no transition is requested
/// and "hashes" is empty. At a fixed point, one complete, reset-delimited mcycle is always represented in "hashes".
/// "break_reason" is the same reason that cm_run() would return.
/// For example:
/// ```json
/// {
///     "hashes": ["2av44Q3TaHKREgULA/iMoNe+btxCr+ja+hHGtXxaGjM=", ..., "FMAHn7mc2f+I30UjiywbAtOkw99iOa3NWS6fWql3UNU="],
///     "mcycle_hash_offsets": [0, 713, ..., 2293769],
///     "break_reason": "yielded_manually"
/// }
/// ```
/// \returns 0 for success, non zero code for error.
/// \detail The first state root hash covered by "hashes" is the state root hash after the first uarch cycle. The
/// final state root hash covered by each mcycle range is the state root hash immediately after the uarch reset.
///
/// When \p log2_bundle_uarch_cycle_count is greater than zero, each entry in "hashes" is the bundle root hash of
/// 2^log2_bundle_uarch_cycle_count consecutive state root hashes.
/// For each adjacent pair (begin, end) in "mcycle_hash_offsets", entries hashes[begin] through hashes[end - 1]
/// represent one mcycle:
///   - Without bundling, hashes[end - 2] is the state root hash after the uarch halted. With bundling, it is the
///     bundle root hash of copies of that state root hash. It can be used to pad the mcycle up to its final entry.
///   - Without bundling, hashes[end - 1] is the state root hash immediately after the uarch reset. With bundling, it
///     is the root hash of the final bundle, which may cover state root hashes collected during execution, followed
///     by zero or more copies of the state root hash after the uarch halted, and ends with the state root hash
///     immediately after the uarch reset.
///
/// If "break_reason" is "yielded_manually", "halted", or "mcycle_overflow", execution stopped at a fixed point. In
/// these cases, the function will attempt to execute one additional mcycle at this fixed point, and collect the
/// resulting state root hashes as well. As a result, the range ending at the final mcycle hash offset corresponds to
/// this fixed point.
///
/// The rejected manual yield is the exception to the paragraph above. When execution stops on a manual yield
/// whose reason is rx-rejected, the state root hash after the final uarch reset is replaced by the recorded
/// revert root hash, and instead of executing one additional mcycle, the function collects one extra period,
/// that of the reverted machine, as given by \p revert_uarch_tail.
CM_API cm_error cm_collect_uarch_cycle_root_hashes(cm_machine *m, uint64_t mcycle_end,
    int32_t log2_bundle_uarch_cycle_count, const char *revert_uarch_tail, const char **result);

/// \brief Collects the state root hashes covered by one bundle of uarch cycles of the current mcycle.
/// \param m Pointer to a non-empty machine object (holds a machine instance).
/// \param bundle_offset Zero-based offset of the bundle among the 2^(CM_ROLLUP_LOG2_MAX_UARCH_CYCLES_PER_MCYCLE -
/// \p log2_bundle_uarch_cycle_count) bundles of the mcycle.
/// \param log2_bundle_uarch_cycle_count Log base 2 of the number of state root hashes covered by the bundle.
/// \param revert_uarch_tail Same as in cm_collect_uarch_cycle_root_hashes() (can be NULL).
/// \param result Receives a JSON array of 2^\p log2_bundle_uarch_cycle_count base64-encoded state root hashes as a
/// string, guaranteed to remain valid only until the next CM_API function is called from the same thread.
/// \returns 0 for success, non zero code for error.
/// \detail The mcycle expands to 2^CM_ROLLUP_LOG2_MAX_UARCH_CYCLES_PER_MCYCLE state root hashes, one after each uarch
/// cycle. Once the uarch halts, its state root hash repeats up to the final position, which holds the state root hash
/// after the uarch reset, following the same rules as cm_collect_uarch_cycle_root_hashes() without bundling. The
/// bundle covers the positions starting at \p bundle_offset * 2^\p log2_bundle_uarch_cycle_count.
///
/// The machine is left as cm_collect_uarch_cycle_root_hashes() leaves it with \p mcycle_end set to the mcycle
/// following the current one. In particular, a machine already at a fixed point remains unchanged.
CM_API cm_error cm_collect_uarch_cycle_bundle(cm_machine *m, uint64_t bundle_offset,
    int32_t log2_bundle_uarch_cycle_count, const char *revert_uarch_tail, const char **result);

/// \brief Resets the entire microarchitecture state to pristine values.
/// \param m Pointer to a non-empty machine object (holds a machine instance).
/// \returns 0 for success, non zero code for error.
CM_API cm_error cm_reset_uarch(cm_machine *m);

/// \brief Receives a cmio request.
/// \param m Pointer to a non-empty machine object (holds a machine instance).
/// \param cmd Receives the yield command (manual or automatic).
/// \param reason Receives the yield reason (see below).
/// \param data Receives the yield data. If NULL, length will still be set without reading any data.
/// \param length Receives the yield data length. Must be initialized to the size of data buffer.
/// If initialized to 0, length will still be set without reading any data, as if data were NULL.
/// \details May fail if the machine is not in a valid yield state or the data buffer is too small.
/// A data length the guest declares beyond the CMIO TX buffer is clamped to the buffer's length.
/// In case of an automatic yield with progress reason, length is 4 and data is the per mille progress as an integer.
/// In case of other automatic yields, length is variable (up to 2MB) and data is an output or reports.
/// In case of a manual yield with accepted reason, length is 32 and data is filled with the outputs Merkle root.
/// In case of a manual yield with rejected reason, length and data can be ignored. Machine state should be reverted.
/// In case of a manual yield with exception reason, data/length point to a message. Machine state is irrecoverable.
/// In case of other manual yields (GIO request), reason is set to the domain, and data/length is filled with an id.
CM_API cm_error cm_receive_cmio_request(const cm_machine *m, uint8_t *cmd, uint16_t *reason, uint8_t *data,
    uint64_t *length);

/// \brief Sends a cmio response.
/// \param m Pointer to a non-empty machine object (holds a machine instance).
/// \param reason Reason for sending the response.
/// \param data Response data to send.
/// \param length Length of response data.
/// \param revert_root_hash Machine root hash to revert to in case the response is eventually rejected.
/// For advance-state responses, required to match the machine root hash when an rx-accepted manual
/// yield is pending, and ignored otherwise. Other responses (inspect-state queries and GIO responses)
/// require NULL. Validation happens before delivery, including when data exceeds the rx buffer;
/// validation errors leave the machine unchanged. Recorded only for advance-state delivery.
/// \returns 0 for success, non zero code for error.
/// \details After validation, the response is a no-op if no manual yield is pending, its data
/// exceeds the rx buffer, or an advance-state response finds a yield other than rx-accepted.
/// These no-ops match the logged transition and leave the machine state unchanged.
CM_API cm_error cm_send_cmio_response(cm_machine *m, uint16_t reason, const uint8_t *data, uint32_t length,
    const cm_hash *revert_root_hash);

// ------------------------------------
// Logging
// ------------------------------------

/// \brief Runs the machine for the given mcycle count and generates a log of accessed pages and proof data.
/// \param m Pointer to a non-empty machine object (holds a machine instance).
/// \param mcycle_count Number of mcycles to run.
/// \param log_filename Name of the log file to be generated.
/// \param break_reason Receives reason for returning (can be NULL). Set to CM_BREAK_REASON_FAILED on failure.
/// \returns 0 for success, non zero code for error.
/// \details When the machine ends the step having rejected an input (a manual yield with reason rx-rejected is
/// pending), the root hash after the step recorded in the log header is the recorded revert root hash instead of
/// the machine root hash.
CM_API cm_error cm_log_step(cm_machine *m, uint64_t mcycle_count, const char *log_filename,
    cm_break_reason *break_reason);

/// \brief Runs the machine in the microarchitecture for one micro cycle logging all accesses to the state.
/// \param m Pointer to a non-empty machine object (holds a machine instance).
/// \param log_type Type of access log to generate.
/// \param log Receives the state access log as a JSON object in a string,
/// guaranteed to remain valid only until the next CM_API function is called from the same thread.
/// \returns 0 for success, non zero code for error.
CM_API cm_error cm_log_step_uarch(cm_machine *m, int32_t log_type, const char **log);

/// \brief Resets the entire microarchitecture state to pristine values logging all accesses to the state.
/// \param m Pointer to a non-empty machine object (holds a machine instance).
/// \param log_type Type of access log to generate.
/// \param log Receives the state access log as a JSON object in a string,
/// guaranteed to remain valid only until the next CM_API function is called from the same thread.
/// \returns 0 for success, non zero code for error.
/// \details When the machine has rejected an input (a manual yield with reason rx-rejected is pending), the
/// canonical state after the logged operation is the one recorded in the revert root hash, even though the
/// physical machine only has its uarch reset.
CM_API cm_error cm_log_reset_uarch(cm_machine *m, int32_t log_type, const char **log);

/// \brief Sends a cmio response logging all accesses to the state.
/// \param m Pointer to a non-empty machine object (holds a machine instance).
/// \param reason Reason for sending the response.
/// \param data Response data to send.
/// \param length Length of response data.
/// \param revert_root_hash Machine root hash to revert to in case the response is eventually rejected.
/// Unlike cm_send_cmio_response, it is not checked against the machine root hash.
/// \param log_type Type of access log to generate.
/// \param log Receives the state access log as a JSON object in a string,
/// guaranteed to remain valid only until the next CM_API function is called from the same thread.
/// \returns 0 for success, non zero code for error.
/// \details Only advance-state responses make sense here, since they are the responses whose state
/// transitions are proved. The logged operation cannot fail, so the honest party can always prove
/// the resulting state transition. It is a no-op that leaves the state unchanged when the machine
/// is not waiting on a manual yield, when an advance-state response finds the machine yielded with
/// a reason other than rx-accepted (e.g., it rejected an input or threw an exception), or when the
/// response data does not fit in the rx buffer.
CM_API cm_error cm_log_send_cmio_response(cm_machine *m, uint16_t reason, const uint8_t *data, uint32_t length,
    const cm_hash *revert_root_hash, int32_t log_type, const char **log);

// ------------------------------------
// Verifying
// ------------------------------------

/// \brief Checks the validity of a step log file.
/// \param root_hash_before State hash before step.
/// \param log_filename Path to the step log file to be verified.
/// \param mcycle_count Number of mcycles in the step.
/// \param obtained_root_hash Receives the state hash after step, for the caller to check (can be NULL).
/// \returns 0 for success, non zero code for error.
CM_API cm_error cm_verify_step(const cm_hash *root_hash_before, const char *log_filename, uint64_t mcycle_count,
    cm_hash *obtained_root_hash);

/// \brief Checks the validity of a state transition produced by cm_log_step_uarch.
/// \param m Pointer to a machine object. Can be NULL (for local machines).
/// \param root_hash_before State hash before step.
/// \param log State access log to be verified as a JSON object in a string.
/// \param obtained_root_hash Receives the state hash after step, for the caller to check (can be NULL).
/// \returns 0 for success, non zero code for error.
CM_API cm_error cm_verify_step_uarch(const cm_machine *m, const cm_hash *root_hash_before, const char *log,
    cm_hash *obtained_root_hash);

/// \brief Checks the validity of a state transition produced by cm_log_reset_uarch.
/// \param m Pointer to a machine object. Can be NULL (for local machines).
/// \param root_hash_before State hash before reset.
/// \param log State access log to be verified as a JSON object in a string.
/// \param obtained_root_hash Receives the state hash after reset, for the caller to check (can be NULL).
/// \returns 0 for success, non zero code for error.
CM_API cm_error cm_verify_reset_uarch(const cm_machine *m, const cm_hash *root_hash_before, const char *log,
    cm_hash *obtained_root_hash);

/// \brief Checks the validity of a state transition produced by cm_log_send_cmio_response.
/// \param m Pointer to a machine object. Can be NULL (for local machines).
/// \param reason Reason for sending the response.
/// \param data The response sent when the log was generated.
/// \param length Length of response.
/// \param root_hash_before State hash before response.
/// \param log State access log to be verified as a JSON object in a string.
/// \param revert_root_hash The revert root hash recorded when the log was generated.
/// \param obtained_root_hash Receives the state hash after response, for the caller to check (can be NULL).
/// \returns 0 for success, non zero code for error.
CM_API cm_error cm_verify_send_cmio_response(const cm_machine *m, uint16_t reason, const uint8_t *data, uint32_t length,
    const cm_hash *root_hash_before, const char *log, const cm_hash *revert_root_hash, cm_hash *obtained_root_hash);

// ------------------------------------
// Integrity checking
// ------------------------------------

/// \brief Clears all cached hash-tree data without changing machine state or statistics.
/// \param m Pointer to a machine instance.
/// \returns 0 for success, non zero code for error.
/// \details Resets hashes, page-cache entries, and dirty-page tracking to freshly initialized values.
/// Shared hash-tree backing stores are reset in place. Hashes are rebuilt lazily on the next hash or proof request.
CM_API cm_error cm_clear_hash_tree(cm_machine *m);

/// \brief Checks the page hashes and dirty page tracking of the hash tree against current machine state.
/// \param m Pointer to a non-empty machine object (holds a machine instance).
/// \param result True if every page is either marked dirty or has the hash of its contents, false otherwise.
/// \returns 0 for success, non zero code for error.
/// \details It does not check inner nodes or the root hash, which would cost more than rebuilding the tree.
/// To get a hash tree that can be trusted, rebuild it with cm_clear_hash_tree().
/// \details This method is used only for emulator internal tests and debugging.
CM_API cm_error cm_verify_hash_tree(cm_machine *m, bool *result);

/// \brief Obtains hash tree statistics
/// \param m Pointer to a non-empty machine object (holds a machine instance).
/// \param clear Whether to clear the statistics after retrieving them.
/// \param stats Receives the statistics as a JSON object in a string,
/// guaranteed to remain valid only until the next CM_API function is called from the same thread.
/// \returns 0 for success, non zero code for error.
CM_API cm_error cm_get_hash_tree_stats(cm_machine *m, bool clear, const char **stats);

// ------------------------------------
// Hashing
// ------------------------------------

/// \brief Gets the hash of data.
/// \param hash_function Hash function to use.
/// \param data Data to hash.
/// \param length Length of data in bytes.
/// \param result Valid pointer to cm_hash (32-byte array) that receives the hash.
/// \returns 0 for success, non zero code for error.
/// \details This function is optimized to hash words of hash trees, but can be used for any data.
CM_API cm_error cm_get_hash(cm_hash_function hash_function, const uint8_t *data, uint64_t length, cm_hash *result);

/// \brief Gets the hash of a concatenation of two hashes.
/// \param hash_function Hash function to use.
/// \param left Left hash to concatenate.
/// \param right Right hash to concatenate.
/// \param result Valid pointer to cm_hash (32-byte array) that receives the hash.
/// \returns 0 for success, non zero code for error.
/// \details This function is optimized and intended to be used for concatenating hashes of hash trees.
CM_API cm_error cm_get_concat_hash(cm_hash_function hash_function, const cm_hash *left, const cm_hash *right,
    cm_hash *result);

#ifdef __cplusplus
}
#endif

#endif // NOLINTEND
