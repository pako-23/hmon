#pragma once
#include <string>
#include <memory>
#include <cstdint>

/**
 * Log severity levels
 */
enum class LogLevel : uint8_t {
  Info,
  Warning,
  Error
};

/**
 * Output destination flags for logging
 */
enum class LogOutput : uint8_t {
  Terminal = 0x01,
  File     = 0x02,
  Both     = 0x03
};

class FileHandle;

/**
 * Singleton logger class
 */
class Logger {
  public:
    /**
     * Get the singleton instance
     * @return Reference to logger instance
     */
    static Logger& Instance();

    /**
     * Sets the output destinations
     * @param output Output flags
     */
    void SetOutput(LogOutput output);
    /**
     * Sets the log file path
     * @param filename Path to the log file. The file is created if it doesn't exsit
     */
    void SetLogFile(const std::string& filename);

    /**
     * Logs a message with specified level and format
     * @param level Log level
     * @param format Format string
     * @param ... Format arguments
     */
    void Log(LogLevel level, const char* format, ...);

    /**
     * Logs a message with level INFO
     * @param format Format string
     * @param ... Format arguments
     */
    void Info(const char* format, ...);
    /**
     * Logs a message with level WARNING
     * @param format Format string
     * @param ... Format arguments
     */
    void Warning(const char* format, ...);
    /**
     * Logs a message with level ERROR
     * @param format Format string
     * @param ... Format arguments
     */
    void Error(const char* format, ...);

    /**
     * Flushes all output buffers
     */
    void Flush();

  private:
    Logger() = default;
    ~Logger();

    Logger(const Logger&) = delete;
    Logger& operator=(const Logger&) = delete;

    void WriteToOutputs(LogLevel level, const std::string& message);
    void EnsureFileHandle();

    LogOutput outputType = LogOutput::Terminal;
    std::string logFilename;
    std::unique_ptr<FileHandle> logFile;
};

