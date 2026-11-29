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

#include "os-features.hpp"

// Must be included before
#include "os-posix-compat.hpp" // IWYU pragma: keep

#include <fcntl.h>    // open
#include <sys/stat.h> // stat/fstat/mkdir/fchmod
#include <unistd.h>   // unlink/rmdir/close/ftruncate/pread/pwrite

#include "os-filesystem.hpp"

#include "address-range-constants.hpp"
#include "is-pristine.hpp"
#include "scope-exit.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <memory>
#include <random>
#include <span>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <tuple>
#include <utility>
#include <vector>

#ifdef HAVE_FLOCK
#include <sys/file.h> // flock
#endif

#ifdef HAVE_CLONEFILE
#include <sys/clonefile.h> // clonefile
#endif

#ifdef HAVE_FICLONE
#include <sys/ioctl.h> // ioctl
#ifndef FICLONE
#define FICLONE _IOW(0x94, 9, int)
#endif
#endif

namespace cartesi::os {

constexpr auto S_WRITE_ALL = S_IWUSR | S_IWGRP | S_IWOTH;
constexpr auto S_CREATE_DIRECTORY = S_IRWXU | S_IRGRP | S_IXGRP | S_IROTH | S_IXOTH;
constexpr auto S_CREATE_FILE = S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH;
// Mode POSIX fopen() creates files with, which leaves group and other permissions to the umask.
// S_CREATE_FILE denies them write under any umask.
constexpr auto S_FOPEN_FILE = S_IRUSR | S_IWUSR | S_IRGRP | S_IWGRP | S_IROTH | S_IWOTH;
constexpr auto S_ACCESS_ALL = S_IRWXU | S_IRWXG | S_IRWXO;

using namespace std::string_literals;

/// \brief Retry a function call on EINTR error.
/// \param func Function to be retried.
/// \details Some POSIX functions may be interrupted by external signal handlers,
/// this helper ensures that the function is retried until it succeeds or fails with a different error.
template <typename F>
static constexpr auto retry_on_eintr(const F &func) {
    while (true) {
        auto result = func();
        if (!(result == -1 && errno == EINTR)) {
            return result;
        }
    }
}

/// \brief Rethrow system error with additional path name context.
/// \param e Original system error.
/// \param description Description of the error.
/// \param pathname Path name.
/// \param operation Operation that failed.
static inline std::system_error make_path_system_error(int errno_code, const std::string &description,
    const std::string &pathname, const std::string &operation = {}) {
    std::ostringstream sout;
    sout << description << " '"s << pathname << "'"s;
    if (!operation.empty()) {
        sout << ": "s << operation;
    }
    return std::system_error{errno_code, std::generic_category(), sout.str()};
}

/// \brief Rethrow system error with additional path name contexts.
/// \param e Original system error.
/// \param description Description of the error.
/// \param from From path name.
/// \param to To path name.
/// \param operation Operation that failed.
static inline std::system_error make_copy_path_system_error(int errno_code, const std::string &description,
    const std::string &from, const std::string &to, const std::string &operation = {}) {
    std::ostringstream sout;
    sout << description << " from '"s << from << "' to '"s << to << "'"s;
    if (!operation.empty()) {
        sout << ": "s << operation;
    }
    return std::system_error{errno_code, std::generic_category(), sout.str()};
}

bool exists(const std::string &pathname) {
    struct stat st{};
    if (stat(pathname.c_str(), &st) == 0) { // Exists
        return true;
    }
    if (errno == ENOENT) { // Does not exist
        return false;
    }
    throw make_path_system_error(errno, "unable to check existence of path"s, pathname);
}

uint64_t file_size(const std::string &filename) {
    struct stat st{};
    if (stat(filename.c_str(), &st) != 0) {
        throw make_path_system_error(errno, "unable to get size of file"s, filename);
    }
    if (S_ISDIR(st.st_mode)) { // Not a file
        throw make_path_system_error(EISDIR, "unable to get size of file"s, filename);
    }
    return static_cast<uint64_t>(st.st_size);
}

void create_directory(const std::string &dirname) {
    if (mkdir(dirname.c_str(), S_CREATE_DIRECTORY) != 0) {
        throw make_path_system_error(errno, "unable to create directory"s, dirname);
    }
}

void remove_directory(const std::string &dirname) {
    if (rmdir(dirname.c_str()) != 0) {
        throw make_path_system_error(errno, "unable to remove directory"s, dirname);
    }
}

std::vector<std::string> list_directory(const std::string &dirname) {
    std::error_code ec;
    std::filesystem::directory_iterator it{dirname, ec};
    std::vector<std::string> names;
    for (; !ec && it != std::filesystem::directory_iterator{}; it.increment(ec)) {
        names.push_back(it->path().filename().string());
    }
    if (ec) {
        // On Windows, ec holds a Win32 code, so map it to its generic errno value
        throw make_path_system_error(ec.default_error_condition().value(), "unable to list directory"s, dirname);
    }
    std::ranges::sort(names);
    return names;
}

void rename_directory(const std::string &from, const std::string &to) {
    // Refuse to replace an existing destination, atomically where the platform allows
#if defined(HAVE_RENAMEAT2) // Linux
    int failed = renameat2(AT_FDCWD, from.c_str(), AT_FDCWD, to.c_str(), RENAME_NOREPLACE);
#elif defined(HAVE_RENAMEX_NP) // macOS
    int failed = renamex_np(from.c_str(), to.c_str(), RENAME_EXCL);
#else
    int failed = -1;
    errno = ENOTSUP;
#endif
    if (failed != 0 && (errno == EINVAL || errno == ENOTSUP)) {
        // The filesystem does not support no-replace rename; use a checked rename
        if (exists(to)) {
            errno = EEXIST;
        } else {
            failed = rename(from.c_str(), to.c_str());
        }
    }
    if (failed != 0) {
        if (errno == EEXIST || errno == ENOTEMPTY) {
            throw make_copy_path_system_error(EEXIST, "unable to rename directory"s, from, to, "destination exists"s);
        }
        throw make_copy_path_system_error(errno, "unable to rename directory"s, from, to, "rename() failed"s);
    }
}

void remove_file(const std::string &filename) {
    if (unlink(filename.c_str()) != 0) {
        throw make_path_system_error(errno, "unable to remove file"s, filename);
    }
}

void change_writable(const std::string &pathname, bool writable) {
    // Open the path
    const auto fd = open(pathname.c_str(), O_RDONLY | O_BINARY | O_CLOEXEC); // NOLINT(misc-redundant-expression)
    if (fd < 0) {
        throw make_path_system_error(errno, "unable to change write perms of path"s, pathname, "open() failed"s);
    }
    auto failure_close = scope_fail([&] { std::ignore = retry_on_eintr([&] { return close(fd); }); });

    // Get permissions
    struct stat st{};
    if (fstat(fd, &st) != 0) {
        throw make_path_system_error(errno, "unable to change write perms of path"s, pathname, "stat() failed"s);
    }

    // Remove write permissions
    auto new_mode = (st.st_mode & ~S_WRITE_ALL);

    // Add write permissions for user, group and others if read permissions are set
    if (writable) {
        if ((st.st_mode & S_IRUSR) != 0) {
            new_mode |= S_IWUSR;
        }
        if ((st.st_mode & S_IRGRP) != 0) {
            new_mode |= S_IWGRP;
        }
        if ((st.st_mode & S_IROTH) != 0) {
            new_mode |= S_IWOTH;
        }
    }

#ifdef _WIN32
    // Flush the file while it can still be opened for writing. Once the
    // read-only attribute is set, FlushFileBuffers() cannot be used on it.
    if (!writable && new_mode != st.st_mode) {
        const auto sync_file_fd =
            open(pathname.c_str(), O_RDWR | O_BINARY | O_CLOEXEC); // NOLINT(misc-redundant-expression)
        if (sync_file_fd < 0) {
            throw make_path_system_error(errno, "unable to change write perms of path"s, pathname,
                "open() for sync failed"s);
        }
        auto failure_sync_close =
            scope_fail([&] { std::ignore = retry_on_eintr([&] { return close(sync_file_fd); }); });
        if (retry_on_eintr([&] { return fsync(sync_file_fd); }) != 0) {
            throw make_path_system_error(errno, "unable to change write perms of path"s, pathname, "fsync() failed"s);
        }
        failure_sync_close.release();
        if (retry_on_eintr([&] { return close(sync_file_fd); }) != 0) {
            throw make_path_system_error(errno, "unable to change write perms of path"s, pathname,
                "close() after sync failed"s);
        }
    }
#endif

    // Change permissions
    if (new_mode != st.st_mode && fchmod(fd, new_mode) != 0) {
        throw make_path_system_error(errno, "unable to change write perms of path"s, pathname, "chmod() failed"s);
    }

    // Ensure the path is closed gracefully
    failure_close.release();
    if (retry_on_eintr([&] { return close(fd); }) != 0) {
        throw make_path_system_error(errno, "unable to change write perms of path"s, pathname, "close() failed"s);
    }
}

void truncate_file(const std::string &filename, uint64_t size, bool create) {
    // Determine flags based on whether we should create the file
    const int flags =
        O_WRONLY | O_BINARY | O_CLOEXEC | (create ? (O_CREAT | O_EXCL) : 0); // NOLINT(misc-redundant-expression)
    const mode_t mode = create ? S_CREATE_FILE : 0;

    // Open the file
    const auto fd = open(filename.c_str(), flags, mode);
    if (fd < 0) {
        throw make_path_system_error(errno, "unable to truncate file"s, filename, "open() failed"s);
    }
    auto failure_unlink = scope_fail([&] {
        if (create) {
            std::ignore = unlink(filename.c_str());
        }
    });
    auto failure_close = scope_fail([&] { std::ignore = retry_on_eintr([&] { return close(fd); }); });

#ifdef HAVE_FLOCK
    // Lock file immediately for writing
    if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
        throw make_path_system_error(errno, "unable to truncate file"s, filename, "flock() failed"s);
    }
#endif

    // Truncate file size
    if (retry_on_eintr([&] { return ftruncate(fd, static_cast<off_t>(size)); }) != 0) {
        throw make_path_system_error(errno, "unable to truncate file"s, filename, "ftruncate() failed"s);
    }

    // Ensure the file is closed gracefully
    failure_close.release();
    if (retry_on_eintr([&] { return close(fd); }) != 0) {
        throw make_path_system_error(errno, "unable to truncate file"s, filename, "close() failed"s);
    }
}

std::pair<std::unique_ptr<uint8_t[]>, std::span<uint8_t>> read_file(const std::string &filename) {
    // Open file
    const auto fd = open(filename.c_str(), O_RDONLY | O_BINARY | O_CLOEXEC); // NOLINT(misc-redundant-expression)
    if (fd < 0) {
        throw make_path_system_error(errno, "unable to read file"s, filename, "open() failed"s);
    }
    auto cleanup = scope_exit([&] { std::ignore = retry_on_eintr([&] { return close(fd); }); });

#ifdef HAVE_FLOCK
    // Lock file imediatelly for reading
    if (flock(fd, LOCK_SH | LOCK_NB) != 0) {
        throw make_path_system_error(errno, "unable to read file"s, filename, "flock() failed");
    }
#endif

    // Get file size
    struct stat st{};
    if (fstat(fd, &st) != 0) {
        throw make_path_system_error(errno, "unable to read file"s, filename, "fstat() failed"s);
    }
    const auto size = static_cast<size_t>(st.st_size);

    // Check if file is empty
    if (size == 0) {
        return {};
    }

    // Allocate data
    auto data = std::make_unique<uint8_t[]>(size);

    // Read data
    size_t offset = 0;
    while (offset < size) {
        const auto bytes_read =
            retry_on_eintr([&] { return pread(fd, data.get() + offset, size - offset, static_cast<off_t>(offset)); });
        if (bytes_read < 0) {
            throw make_path_system_error(errno, "unable to read file"s, filename, "pread() failed"s);
        }
        if (bytes_read == 0) {
            throw make_path_system_error(ERANGE, "unable to read file"s, filename, "pread() read 0 bytes"s);
        }
        offset += static_cast<size_t>(bytes_read);
    }

    return {std::move(data), std::span<uint8_t>{data.get(), size}};
}

void create_file(const std::string &filename, std::span<const uint8_t> data) {
    // Create file
    const auto fd = open(filename.c_str(), O_WRONLY | O_BINARY | O_CREAT | O_EXCL | O_CLOEXEC,
        S_CREATE_FILE); // NOLINT(misc-redundant-expression)
    if (fd < 0) {
        throw make_path_system_error(errno, "unable to create file"s, filename, "open() failed"s);
    }
    auto failure_unlink = scope_fail([&] { std::ignore = unlink(filename.c_str()); });
    auto failure_close = scope_fail([&] { std::ignore = retry_on_eintr([&] { return close(fd); }); });

#ifdef HAVE_FLOCK
    // Lock file immediately for writing
    if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
        throw make_path_system_error(errno, "unable to create file"s, filename, "flock() failed"s);
    }
#endif

    // Truncate file size
    if (retry_on_eintr([&] { return ftruncate(fd, static_cast<off_t>(data.size())); }) != 0) {
        throw make_path_system_error(errno, "unable to create file"s, filename, "ftruncate() failed"s);
    }

    // Write data keeping file sparsity
    size_t offset = 0;
    while (offset < data.size()) {
        auto bytes_to_write = std::min<size_t>(AR_PAGE_SIZE, data.size() - offset);
        // Only write non-sparse blocks
        if (!is_pristine(std::span<const unsigned char>{data.data() + offset, bytes_to_write})) {
            const auto bytes_written = retry_on_eintr(
                [&] { return pwrite(fd, data.data() + offset, bytes_to_write, static_cast<off_t>(offset)); });
            if (bytes_written < 0) {
                throw make_path_system_error(errno, "unable to create file"s, filename, "pwrite() failed"s);
            }
            if (bytes_written == 0) {
                throw make_path_system_error(EIO, "unable to create file"s, filename, "pwrite() wrote 0 bytes"s);
            }
            offset += static_cast<size_t>(bytes_written);
        } else {
            offset += bytes_to_write;
        }
    }

    // Ensure the file is closed gracefully
    failure_close.release();
    if (retry_on_eintr([&] { return close(fd); }) != 0) {
        throw make_path_system_error(errno, "unable to create file"s, filename, "close() failed"s);
    }
}

void copy_file(const std::string &from, const std::string &to, uint64_t size) {
    // Open source file
    const auto from_fd = open(from.c_str(), O_RDONLY | O_BINARY | O_CLOEXEC); // NOLINT(misc-redundant-expression)
    if (from_fd < 0) {
        throw make_copy_path_system_error(errno, "unable to copy file"s, from, to, "open() failed"s);
    }
    auto cleanup_from = scope_exit([&] { std::ignore = retry_on_eintr([&] { return close(from_fd); }); });

#ifdef HAVE_FLOCK
    // Lock source file immediately for reading
    if (flock(from_fd, LOCK_SH | LOCK_NB) != 0) {
        throw make_copy_path_system_error(errno, "unable to copy file"s, from, to, "flock() failed"s);
    }
#endif

    // Get source file permissions and size
    struct stat st{};
    if (fstat(from_fd, &st) != 0) {
        throw make_copy_path_system_error(errno, "unable to copy file"s, from, to, "fstat() failed"s);
    }

    // Determine actual copy size
    if (size == UINT64_MAX) {
        size = static_cast<uint64_t>(st.st_size);
    }
    const size_t copy_size = std::min<size_t>(st.st_size, size);

    // Create destination file
    const auto to_fd = open(to.c_str(), O_WRONLY | O_BINARY | O_CREAT | O_EXCL | O_CLOEXEC,
        st.st_mode & S_ACCESS_ALL); // NOLINT(misc-redundant-expression)
    if (to_fd < 0) {
        throw make_copy_path_system_error(errno, "unable to copy file"s, from, to, "open() failed"s);
    }
    auto failure_unlink_to = scope_fail([&] { std::ignore = unlink(to.c_str()); });
    auto failure_close_to = scope_fail([&] { std::ignore = retry_on_eintr([&] { return close(to_fd); }); });

#ifdef HAVE_FLOCK
    // Lock destination file immediately for writing
    if (flock(to_fd, LOCK_EX | LOCK_NB) != 0) {
        throw make_copy_path_system_error(errno, "unable to copy file"s, from, to, "flock() failed"s);
    }
#endif

    // Truncate destination file size
    if (retry_on_eintr([&] { return ftruncate(to_fd, static_cast<off_t>(size)); }) != 0) {
        throw make_copy_path_system_error(errno, "unable to copy file"s, from, to, "ftruncate() failed"s);
    }

    // 16-byte aligned buffer for efficient pristine page checks during file copy
    alignas(16) std::array<uint8_t, AR_PAGE_SIZE> buffer{};

    // Copy data keeping file sparsity
    size_t offset = 0;
    while (offset < copy_size) {
        const auto bytes_to_read = std::min<size_t>(buffer.size(), copy_size - offset);

        // Read data from source
        const auto bytes_read =
            retry_on_eintr([&] { return pread(from_fd, buffer.data(), bytes_to_read, static_cast<off_t>(offset)); });
        if (bytes_read < 0) {
            throw make_copy_path_system_error(errno, "unable to copy file"s, from, to, "pread() failed"s);
        }
        if (bytes_read == 0) {
            throw make_copy_path_system_error(EIO, "unable to copy file"s, from, to, "pread() read 0 bytes"s);
        }

        // Write only non-sparse blocks to destination
        if (!is_pristine(std::span<const unsigned char>{buffer.data(), static_cast<size_t>(bytes_read)})) {
            const auto bytes_written =
                retry_on_eintr([&] { return pwrite(to_fd, buffer.data(), bytes_read, static_cast<off_t>(offset)); });
            if (bytes_written < 0) {
                throw make_copy_path_system_error(errno, "unable to copy file"s, from, to, "pwrite() failed"s);
            }
            if (bytes_written == 0) {
                throw make_copy_path_system_error(EIO, "unable to copy file"s, from, to, "pwrite() wrote 0 bytes"s);
            }
            offset += static_cast<size_t>(bytes_written);
        } else {
            offset += bytes_read;
        }

        // Attempt to advance the offset to the next data block if SEEK_DATA is supported.
        // This efficiently skips over holes in sparse files (supported on Linux, not on macOS).
#ifdef SEEK_DATA
        auto next_offset = lseek(from_fd, static_cast<off_t>(offset), SEEK_DATA);
        if (next_offset == -1) {
            if (errno == ENXIO) { // End of file, or within a hole at the end of the file
                break;
            }
            if (errno == EINVAL || errno == ENOTSUP) { // SEEK_DATA is not supported
                continue;
            }
            throw make_copy_path_system_error(errno, "unable to copy file"s, from, to, "lseek() failed"s);
        }
        offset = static_cast<size_t>(next_offset);
#endif
    }

#ifdef _WIN32
    // The destination inherits the source permissions. When these are read-only, flush the
    // destination while it is still open for writing. Once it is closed and the read-only
    // attribute takes effect, FlushFileBuffers() cannot be used on it anymore.
    if ((st.st_mode & S_WRITE_ALL) == 0 && retry_on_eintr([&] { return fsync(to_fd); }) != 0) {
        throw make_copy_path_system_error(errno, "unable to copy file"s, from, to, "fsync() failed"s);
    }
#endif

    // Ensure destination file is closed gracefully
    failure_close_to.release();
    if (retry_on_eintr([&] { return close(to_fd); }) != 0) {
        throw make_copy_path_system_error(errno, "unable to copy file"s, from, to, "close() failed"s);
    }
}

void hardlink_file(const std::string &from, const std::string &to) {
#ifdef _WIN32
    // Use the compatibility stub to report unsupported hard links on Windows.
    if (link(from.c_str(), to.c_str()) != 0) {
#else
    // Link the file a symbolic link refers to, not the link itself, as link() does on Linux
    if (linkat(AT_FDCWD, from.c_str(), AT_FDCWD, to.c_str(), AT_SYMLINK_FOLLOW) != 0) {
#endif
        throw make_copy_path_system_error(errno, "unable to create hard link"s, from, to);
    }
}

void reflink_file(const std::string &from, const std::string &to) {
#if defined(HAVE_FICLONE) // Linux
    // Open source file
    const auto from_fd = open(from.c_str(), O_RDONLY | O_BINARY | O_CLOEXEC); // NOLINT(misc-redundant-expression)
    if (from_fd < 0) {
        throw make_copy_path_system_error(errno, "unable to create reference link"s, from, to, "open() failed"s);
    }
    auto cleanup_from = scope_exit([&] { std::ignore = retry_on_eintr([&] { return close(from_fd); }); });

#ifdef HAVE_FLOCK
    // Lock source file immediately for reading
    if (flock(from_fd, LOCK_SH | LOCK_NB) != 0) {
        throw make_copy_path_system_error(errno, "unable to create reference link"s, from, to, "flock() failed"s);
    }
#endif

    // Get source file permissions
    struct stat st{};
    if (fstat(from_fd, &st) != 0) {
        throw make_copy_path_system_error(errno, "unable to create reference link"s, from, to, "fstat() failed"s);
    }

    // Create destination file
    const auto to_fd = open(to.c_str(), O_WRONLY | O_BINARY | O_CREAT | O_EXCL | O_CLOEXEC,
        st.st_mode & ACCESSPERMS); // NOLINT(misc-redundant-expression)
    if (to_fd < 0) {
        throw make_copy_path_system_error(errno, "unable to create reference link"s, from, to, "open() failed"s);
    }
    auto failure_unlink = scope_fail([&] { std::ignore = unlink(to.c_str()); });
    auto failure_close = scope_fail([&] { std::ignore = retry_on_eintr([&] { return close(to_fd); }); });

#ifdef HAVE_FLOCK
    // Lock destination file immediately for writing
    if (flock(to_fd, LOCK_EX | LOCK_NB) != 0) {
        throw make_copy_path_system_error(errno, "unable to create reference link"s, from, to, "flock() failed"s);
    }
#endif

    // Clone the file
    if (ioctl(to_fd, FICLONE, from_fd) != 0) {
        throw make_copy_path_system_error(errno, "unable to create reference link"s, from, to,
            "FICLONE ioctl() failed"s);
    }

    // Ensure the file is closed gracefully
    failure_close.release();
    if (retry_on_eintr([&] { return close(to_fd); }) != 0) {
        throw make_copy_path_system_error(errno, "unable to create reference link"s, from, to, "close() failed"s);
    }
#elif defined(HAVE_CLONEFILE) // macOS
    if (clonefile(from.c_str(), to.c_str(), 0) != 0) {
        throw make_copy_path_system_error(errno, "unable to create reference link"s, from, to, "clonefile() failed"s);
    }
#else
    throw make_copy_path_system_error(ENOTSUP, "unable to create reference link"s, from, to);
#endif
}

void clone_file(const std::string &from, const std::string &to) {
    // Open source file
    const auto from_fd = open(from.c_str(), O_RDONLY | O_BINARY | O_CLOEXEC); // NOLINT(misc-redundant-expression)
    if (from_fd < 0) {
        throw make_copy_path_system_error(errno, "unable to clone file"s, from, to, "open() failed"s);
    }
    auto cleanup_from = scope_exit([&] { std::ignore = retry_on_eintr([&] { return close(from_fd); }); });

#ifdef HAVE_FLOCK
    // Lock source file immediately for reading
    if (flock(from_fd, LOCK_SH | LOCK_NB) != 0) {
        throw make_copy_path_system_error(errno, "unable to clone file"s, from, to, "flock() failed"s);
    }
#endif

    // Check if source file exists and get its permissions
    struct stat st{};
    if (fstat(from_fd, &st) != 0) {
        throw make_copy_path_system_error(errno, "unable to clone file"s, from, to, "stat() failed"s);
    }
    if (S_ISDIR(st.st_mode)) { // Not a file
        throw make_copy_path_system_error(EISDIR, "unable to clone file"s, from, to);
    }

    // Attempt to link the file, otherwise fall back to copy.
    // A copy uses the space a link saves, so it is the fallback only when links cannot be made here.
    // A refusal by a filesystem that supports links is rethrown, since copying every clone could fill the disk.
    const bool read_only = (st.st_mode & S_WRITE_ALL) == 0;
    try {
        if (!read_only) {
            reflink_file(from, to);
        } else {
            hardlink_file(from, to);
        }
    } catch (const std::system_error &e) {
        const int error = e.code().value();
        const bool cannot_link = error == ENOTSUP || // Operation not supported
            error == EXDEV ||                        // Not on the same mounted filesystem
            (read_only && error == EPERM) ||         // The filesystem does not support hard links
            (read_only && error == EMLINK);          // Too many hard links, and the copy can take more of its own
        if (!cannot_link) {
            throw;
        }
        copy_file(from, to, UINT64_MAX);
    }
}

/// \brief Flushes all modifications of an open file descriptor to permanent storage.
/// \param fd Open file descriptor.
/// \param description Description for error messages.
/// \param pathname Path name for error messages.
static void sync_fd(int fd, const std::string &description, const std::string &pathname) {
#ifdef HAVE_F_FULLFSYNC
    // On macOS, fsync() does not flush the storage device write cache,
    // F_FULLFSYNC is needed for durability.
    // Fall back to fsync() on filesystems that do not support F_FULLFSYNC.
    if (retry_on_eintr([&] { return fcntl(fd, F_FULLFSYNC); }) == 0) {
        return;
    }
    const auto f_fullfsync_errno = errno;
    if (f_fullfsync_errno != EINVAL && f_fullfsync_errno != ENOTSUP) {
        throw make_path_system_error(f_fullfsync_errno, description, pathname, "fcntl(F_FULLFSYNC) failed"s);
    }
#endif
    if (retry_on_eintr([&] { return fsync(fd); }) != 0) {
        throw make_path_system_error(errno, description, pathname, "fsync() failed"s);
    }
}

void sync_file_descriptor(int fd, const std::string &pathname) {
    sync_fd(fd, "unable to sync file"s, pathname);
}

std::string create_temporary_directory(const std::string &dirname, const std::string &prefix) {
    // Joining adds no separator after a root such as "/" or "\", which Windows would read as a network path
    const auto template_path = (std::filesystem::path(dirname) / (prefix + "XXXXXX"s)).string();
#ifdef _WIN32
    // _mktemp_s only picks a name, so creation retries until an exclusive mkdir succeeds.
    for (int attempt = 0; attempt < 100; ++attempt) {
        auto path = template_path;
        if (_mktemp_s(path.data(), path.size() + 1) != 0) {
            throw make_path_system_error(errno, "unable to create temporary directory"s, template_path,
                "_mktemp_s() failed"s);
        }
        if (mkdir(path.c_str(), S_IRWXU) == 0) {
            return path;
        }
        if (errno != EEXIST) {
            throw make_path_system_error(errno, "unable to create temporary directory"s, path, "mkdir() failed"s);
        }
    }
    throw make_path_system_error(EEXIST, "unable to create temporary directory"s, template_path);
#else
    auto path = template_path;
    if (mkdtemp(path.data()) == nullptr) {
        throw make_path_system_error(errno, "unable to create temporary directory"s, template_path,
            "mkdtemp() failed"s);
    }
    return path;
#endif
}

// Opens a stream on a newly created file, closing and removing the file if that fails.
static std::pair<FILE *, std::string> open_temporary_file(int fd, std::string path) {
    auto failure_remove = scope_fail([&] {
        std::ignore = retry_on_eintr([&] { return close(fd); });
        std::ignore = unlink(path.c_str());
    });
    auto *file = fdopen(fd, "w+b");
    if (file == nullptr) {
        throw make_path_system_error(errno, "unable to create temporary file"s, path, "fdopen() failed"s);
    }
    failure_remove.release();
    return {file, std::move(path)};
}

// Creates a new file with a unique name. The umask removes permissions from the given mode.
// mkostemp() does the same but always asks for an owner-only file.
static std::pair<FILE *, std::string> create_unique_file(const std::string &dirname, const std::string &prefix,
    mode_t mode) {
    // Joining adds no separator after a root such as "/" or "\", which Windows would read as a network path
    const auto template_path = (std::filesystem::path(dirname) / (prefix + "XXXXXX"s)).string();
#ifndef _WIN32
    static constexpr std::string_view alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    std::random_device device;
#endif
    // A picked name may already exist, or another process may take it before the file is created.
    // An exclusive open then fails with EEXIST and a new name is tried.
    for (int attempt = 0; attempt < 100; ++attempt) {
        auto path = template_path;
#ifndef _WIN32
        for (auto &c : std::span(path).last(6)) {
            c = alphabet[device() % alphabet.size()];
        }
#else
        // Picks a name not in use. A failure means a malformed template or no name left, so it is not retried
        if (_mktemp_s(path.data(), path.size() + 1) != 0) {
            throw make_path_system_error(errno, "unable to create temporary file"s, template_path,
                "_mktemp_s() failed"s);
        }
#endif
        const auto fd = open(path.c_str(), O_CREAT | O_EXCL | O_RDWR | O_BINARY | O_CLOEXEC, // NOLINT
            mode);
        if (fd >= 0) {
            return open_temporary_file(fd, std::move(path));
        }
        if (errno != EEXIST) {
            throw make_path_system_error(errno, "unable to create temporary file"s, path, "open() failed"s);
        }
    }
    throw make_path_system_error(EEXIST, "unable to create temporary file"s, template_path);
}

std::pair<FILE *, std::string> create_temporary_file(const std::string &dirname, const std::string &prefix) {
    return create_unique_file(dirname, prefix, S_IRUSR | S_IWUSR);
}

void sync_file(const std::string &filename) {
    // Open the file
#ifdef _WIN32
    // On Windows, FlushFileBuffers() requires a handle with write access,
    // so the file must be opened for read-write
    constexpr int open_flags = O_RDWR | O_BINARY | O_CLOEXEC; // NOLINT(misc-redundant-expression)
#else
    constexpr int open_flags = O_RDONLY | O_BINARY | O_CLOEXEC; // NOLINT(misc-redundant-expression)
#endif
    const auto fd = open(filename.c_str(), open_flags);
    if (fd < 0) {
#ifdef _WIN32
        // Read-only files cannot be opened for write and are skipped,
        // their contents were flushed before being marked read-only.
        // Check the file is indeed read-only, so that a genuine access
        // denial is still reported as an error
        if (errno == EACCES) {
            struct stat st{};
            if (stat(filename.c_str(), &st) == 0 && (st.st_mode & S_WRITE_ALL) == 0) {
                return;
            }
            errno = EACCES;
        }
#endif
        throw make_path_system_error(errno, "unable to sync file"s, filename, "open() failed"s);
    }
    auto failure_close = scope_fail([&] { std::ignore = retry_on_eintr([&] { return close(fd); }); });

#ifdef HAVE_FLOCK
    // A running machine that maps the file for writing holds an exclusive lock on it
    if (flock(fd, LOCK_SH | LOCK_NB) != 0) {
        throw make_path_system_error(errno, "unable to sync file"s, filename, "flock() failed"s);
    }
#endif

    // Flush all file modifications to permanent storage
    sync_fd(fd, "unable to sync file"s, filename);

    // Ensure the file is closed gracefully
    failure_close.release();
    if (retry_on_eintr([&] { return close(fd); }) != 0) {
        throw make_path_system_error(errno, "unable to sync file"s, filename, "close() failed"s);
    }
}

void sync_directory(const std::string &dirname) {
#ifndef _WIN32
    // Open the directory
    const auto fd = open(dirname.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) {
        throw make_path_system_error(errno, "unable to sync directory"s, dirname, "open() failed"s);
    }
    auto failure_close = scope_fail([&] { std::ignore = retry_on_eintr([&] { return close(fd); }); });

    // Flush all directory entry modifications to permanent storage
    sync_fd(fd, "unable to sync directory"s, dirname);

    // Ensure the directory is closed gracefully
    failure_close.release();
    if (retry_on_eintr([&] { return close(fd); }) != 0) {
        throw make_path_system_error(errno, "unable to sync directory"s, dirname, "close() failed"s);
    }
#else
    // On Windows, directories cannot be opened as file descriptors,
    // and directory metadata durability is handled by the filesystem journal.
    static_cast<void>(dirname);
#endif
}

std::string read_file_contents(const std::string &filename) {
    auto *file = fopen(filename.c_str(), "rb");
    if (file == nullptr) {
        throw make_path_system_error(errno, "unable to read file", filename, "fopen() failed");
    }
    const auto cleanup = scope_exit([&] { std::ignore = fclose(file); });
    std::string data;
    std::array<char, 8192> buffer{};
    while (true) {
        const auto count = fread(buffer.data(), 1, buffer.size(), file);
        data.append(buffer.data(), count);
        if (ferror(file) != 0) {
            throw make_path_system_error(errno, "unable to read file", filename, "fread() failed");
        }
        if (feof(file) != 0) {
            return data;
        }
    }
}

void write_file(FILE *file, const std::string &filename, std::span<const uint8_t> data) {
    if (file == nullptr) {
        throw std::invalid_argument("attempt to write a closed file");
    }
    if ((!data.empty() && fwrite(data.data(), 1, data.size(), file) != data.size()) || ferror(file) != 0) {
        throw make_path_system_error(errno, "unable to write file", filename, "fwrite() failed");
    }
}

void write_file(const std::string &filename, std::span<const uint8_t> data) {
    auto *file = fopen(filename.c_str(), "wb");
    if (file == nullptr) {
        throw make_path_system_error(errno, "unable to write file", filename, "fopen() failed");
    }
    auto failure_close = scope_fail([&] { std::ignore = fclose(file); });
    write_file(file, filename, data);
    failure_close.release();
    if (fclose(file) != 0) {
        throw make_path_system_error(errno, "unable to write file", filename, "fclose() failed");
    }
}

void rename_file(const std::string &from, const std::string &to) {
#ifdef _WIN32
    // On Windows, rename() refuses to replace an existing file
    if (MoveFileExA(from.c_str(), to.c_str(), MOVEFILE_REPLACE_EXISTING) == 0) {
        const std::error_code ec{static_cast<int>(GetLastError()), std::system_category()};
        throw make_copy_path_system_error(ec.default_error_condition().value(), "unable to rename file", from, to,
            "MoveFileEx() failed");
    }
#else
    if (::rename(from.c_str(), to.c_str()) != 0) {
        throw make_copy_path_system_error(errno, "unable to rename file", from, to, "rename() failed");
    }
#endif
}

std::string get_parent_directory(const std::string &path) {
    auto last = std::filesystem::path(path);
    // A trailing separator leaves an empty last element, whose parent would be the path itself
    while (!last.has_filename() && last.has_relative_path()) {
        last = last.parent_path();
    }
    const auto parent = last.parent_path();
    if (parent.empty()) {
        return ".";
    }
    // On Windows, a drive letter alone names the current directory of that drive
    if (parent.has_root_name() && !parent.has_root_directory() && !parent.has_relative_path()) {
        return parent.string() + ".";
    }
    return parent.string();
}

void sync_file_stream(FILE *file, const std::string &filename) {
    if (file == nullptr) {
        throw std::invalid_argument("attempt to sync a closed file");
    }
    if (fflush(file) != 0) {
        throw make_path_system_error(errno, "unable to sync file", filename, "fflush() failed");
    }
    if (ferror(file) != 0) {
        throw std::runtime_error("unable to sync file: a previous write failed");
    }
    sync_file_descriptor(fileno(file), filename);
}

temporary_file::temporary_file() : temporary_file(std::filesystem::temp_directory_path().string(), "cartesi-") {}

temporary_file::temporary_file(const std::string &dirname, const std::string &prefix) :
    temporary_file(create_temporary_file(dirname, prefix)) {}

temporary_file::temporary_file(std::pair<FILE *, std::string> result) noexcept :
    m_file(result.first),
    m_path(std::move(result.second)) {}

temporary_file::~temporary_file() noexcept {
    if (m_file != nullptr) {
        std::ignore = fclose(m_file);
    }
    if (!m_path.empty()) {
        std::ignore = ::remove(m_path.c_str());
    }
}

FILE *temporary_file::get_file() const noexcept {
    return m_file;
}

const std::string &temporary_file::get_path() const noexcept {
    return m_path;
}

void temporary_file::write(std::span<const uint8_t> data) {
    write_file(m_file, m_path, data);
}

void temporary_file::close_stream() {
    auto *file = std::exchange(m_file, nullptr);
    if (file != nullptr && fclose(file) != 0) {
        throw make_path_system_error(errno, "unable to close temporary file", m_path, "fclose() failed");
    }
}

void temporary_file::close() {
    auto *file = std::exchange(m_file, nullptr);
    if (file != nullptr) {
        std::ignore = fclose(file);
    }
    if (!m_path.empty()) {
        remove_file(m_path);
        m_path.clear();
    }
}

void temporary_file::rename(const std::string &to) {
    close_stream();
    if (m_path.empty()) {
        throw std::invalid_argument("temporary file has already been removed or renamed");
    }
    rename_file(m_path, to);
    m_path.clear();
}

std::string temporary_file::release() {
    close_stream();
    return std::exchange(m_path, {});
}

std::string temp_filename() {
    temporary_file file;
    return file.release();
}

std::string write_temp_file(std::span<const uint8_t> data) {
    temporary_file file;
    file.write(data);
    return file.release();
}

void write_durable_file(const std::string &filename, std::span<const uint8_t> data) {
    const auto basename = std::filesystem::path(filename).filename().string();
    temporary_file file(create_unique_file(get_parent_directory(filename), basename + ".tmp.", S_FOPEN_FILE));
    file.write(data);
    sync_file_stream(file.get_file(), file.get_path());
    file.rename(filename);
}

} // namespace cartesi::os
