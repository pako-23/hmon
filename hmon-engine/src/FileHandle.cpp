#include "FileHandle.h"

#include <fcntl.h>
#include <unistd.h>
#include <cstring>
#include <ctime>

static constexpr size_t MAX_ALLOWED_FILE_SIZE = 5 * 1024 * 1024;
static constexpr uid_t ROOT_UID = 0;

static bool ContainsPathTraversal(const std::string& path) {
  if (path.find('\0') != std::string::npos) {
    return true;
  }

  if (path.find("/../") != std::string::npos || path.find("/./") || path == ".." || path == ".") {
    return true;
  }

  if (path.length() >= 3 && path.substr(path.length() - 3) == "/..") {
    return true;
  }

  if (path.length() >= 2 && path.substr(path.length() - 2) == "/.") {
    return true;
  }

  return false;
}

FileHandle::FileHandle(const std::string& filePath, Mode mode)
  : fd(-1)
  , valid(false)
  , mode(mode)
    , filePath(filePath)
    , initialStat{} {
      if (ContainsPathTraversal(filePath)) {
        return;
      }

      if (mode == Mode::Write) {
        fd = open(filePath.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
      } else {
        fd = open(filePath.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
      }

      if (fd == -1) {
        return;
      }

      if (!ValidateOpenedFile()) {
        CloseAndReset();
        return;
      }

      if (mode == Mode::Read) {
        int flags = fcntl(fd, F_GETFL);
        if (flags != -1) {
          fcntl(fd, F_SETFL, flags & ~O_NONBLOCK);
        }
      }

      valid = true;
    }

FileHandle::~FileHandle() {
  CloseAndReset();
}

FileHandle::FileHandle(FileHandle&& other) noexcept
  : fd(other.fd)
  , valid(other.valid)
  , mode(other.mode)
, filePath(std::move(other.filePath))
  , initialStat(other.initialStat) {
    other.fd = -1;
    other.valid = false;
    memset(&other.initialStat, 0, sizeof(other.initialStat));
  }

FileHandle& FileHandle::operator=(FileHandle&& other) noexcept {
  if (this != &other) {
    CloseAndReset();

    fd = other.fd;
    valid = other.valid;
    mode = other.mode;
    filePath = std::move(other.filePath);
    initialStat = other.initialStat;

    other.fd = -1;
    other.valid = false;
    memset(&other.initialStat, 0, sizeof(other.initialStat));
  }

  return *this;
}

std::optional<std::string> FileHandle::ReadAll() {
  if (!valid || mode != Mode::Read) {
    return std::nullopt;
  }

  if (!VerifySameFile()) {
    return std::nullopt;
  }

  struct stat sb;
  if (fstat(fd, &sb) != 0) {
    return std::nullopt;
  }

  if (sb.st_size == 0) {
    return std::string();
  }

  if (static_cast<size_t>(sb.st_size) > MAX_ALLOWED_FILE_SIZE) {
    return std::nullopt;
  }

  if (lseek(fd, 0, SEEK_SET) == static_cast<off_t>(-1)) {
    return std::nullopt;
  }

  std::string content;
  content.resize(sb.st_size);

  size_t totalRead = 0;
  while (totalRead < static_cast<size_t>(sb.st_size)) {
    ssize_t bytesRead = read(fd, content.data() + totalRead, sb.st_size - totalRead);
    if (bytesRead <= 0) {
      return std::nullopt;
    }
    totalRead += bytesRead;
  }

  return content;
}

bool FileHandle::Write(const std::string& data) {
  if (!valid || mode != Mode::Write) {
    return false;
  }

  if (!VerifySameFile()) {
    return false;
  }

  size_t totalWritten = 0;
  while (totalWritten < data.length()) {
    ssize_t bytesWritten = write(fd, data.c_str() + totalWritten, data.length() - totalWritten);
    if (bytesWritten <= 0) {
      return false;
    }
    totalWritten += bytesWritten;
  }

  return true;
}

bool FileHandle::Flush() {
  if (!valid || mode != Mode::Write) {
    return false;
  }

  return fsync(fd) == 0;
}

bool FileHandle::ValidateOpenedFile() {
  struct stat sb;

  if (fstat(fd, &sb) != 0) {
    return false;
  }

  if (!S_ISREG(sb.st_mode)) {
    return false;
  }

  if (mode == Mode::Read) {
    if (static_cast<size_t>(sb.st_size) > MAX_ALLOWED_FILE_SIZE) {
      return false;
    }

    // owned by root
    if (sb.st_uid != ROOT_UID) {
      return false;
    }

    // not world-readable
    if (sb.st_mode & S_IROTH) {
      return false;
    }

    // not world-writable
    if (sb.st_mode & S_IWOTH) {
      return false;
    }

    // not group-writable (for root-owned files)
    if (sb.st_mode & S_IWGRP) {
      return false;
    }

    // no hard links 
    if (sb.st_nlink != 1) {
      return false;
    }

    // check for future modification time
    time_t now = time(nullptr);
    if (sb.st_mtime > now + 200) {
      return false;
    }
  }

  initialStat = sb;
  return true;
}

bool FileHandle::VerifySameFile() const {
  if (!valid) {
    return false;
  }

  struct stat currentStat;
  if (fstat(fd, &currentStat) != 0) {
    return false;
  }

  if (currentStat.st_dev != initialStat.st_dev ||
      currentStat.st_ino != initialStat.st_ino) {
    return false;
  }

  if (!S_ISREG(currentStat.st_mode)) {
    return false;
  }

  if (currentStat.st_nlink != initialStat.st_nlink) {
    return false;
  }

  return true;
}

void FileHandle::CloseAndReset() {
  if (fd != -1) {
    close(fd);
    fd = -1;
  }

  valid = false;
}
