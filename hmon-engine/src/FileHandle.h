#pragma once
#include <string>
#include <optional>
#include <sys/stat.h>

class FileHandle {
  public:
    /**
     * File access mode
     */
    enum class Mode {
      Read, Write
    };

    /**
     * Constructs a file handle
     * @param filePath Path to the file
     * @param mode Access mode
     */
    explicit FileHandle(const std::string& filePath, Mode mode);
    ~FileHandle();

    // disable copy
    FileHandle(const FileHandle&) = delete;
    FileHandle& operator=(const FileHandle&) = delete;
    FileHandle(FileHandle&&) noexcept;
    FileHandle& operator=(FileHandle&&) noexcept;

    /**
     * Checks if the FileHandle is valid
     */
    bool IsValid() const { return valid; }

    /**
     * Reads the entire file contents
     * @return File contents, or nullopt if there is an error
     */
    std::optional<std::string> ReadAll();

    /**
     * Writes data to the file
     * @param data Data to write
     * @return true on success, false otherwise
     */
    bool Write(const std::string& data);

    /**
     * Flushes file buffer to disk
     * @return true on success, false otherwise
     */
    bool Flush();

  private:
    int fd;
    bool valid;
    Mode mode;
    std::string filePath;
    struct stat initialStat;

    bool ValidateOpenedFile();
    bool VerifySameFile() const;
    void CloseAndReset();
};
