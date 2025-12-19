#include "Logger.h"
#include "FileHandle.h"

#include <cstdio>
#include <cstdarg>
#include <cstring>
#include <ctime>

static constexpr size_t BUFFER_SIZE = 1024;
static constexpr size_t TIMESTAMP_BUFFER_SIZE = 32;

static std::string FormatTimestamp() {
  time_t now = time(nullptr);
  struct tm* localTime = localtime(&now);

  char buffer[TIMESTAMP_BUFFER_SIZE];
  int result = strftime(buffer, sizeof(buffer), "%d/%m/%Y-%H:%M:%S", localTime);

  if (result == 0) {
    snprintf(buffer, sizeof(buffer), "--/--/----/--:--:--");
  }

  return std::string(buffer);
}

static const char* GetLevelString(LogLevel level) {
  switch (level) {
    case LogLevel::Info:    return "INFO";
    case LogLevel::Warning: return "WARN";
    case LogLevel::Error:   return "ERROR";
    default:                return "???";
  }
}

Logger::~Logger() {
  logFile.reset();
}

Logger& Logger::Instance() {
  static Logger instance;
  return instance;
}

void Logger::SetOutput(LogOutput output) {
  outputType = output;
}

void Logger::SetLogFile(const std::string& filename) {
  logFilename = filename;
  logFile.reset();
}

void Logger::Log(LogLevel level, const char* format, ...) {
  va_list args;
  va_start(args, format);

  char buffer[BUFFER_SIZE];
  int written = vsnprintf(buffer, sizeof(buffer), format, args);

  if (written >= static_cast<int>(sizeof(buffer))) {
    buffer[sizeof(buffer) - 1] = '\0';
  } else if (written < 0) {
    buffer[0] = '\0';
  }

  va_end(args);

  WriteToOutputs(level, std::string(buffer));
}

void Logger::Info(const char* format, ...) {
  va_list args;
  va_start(args, format);

  char buffer[BUFFER_SIZE];
  int written = vsnprintf(buffer, sizeof(buffer), format, args);

  if (written >= static_cast<int>(sizeof(buffer))) {
    buffer[sizeof(buffer) - 1] = '\0';
  } else if (written < 0) {
    buffer[0] = '\0';
  }

  va_end(args);

  WriteToOutputs(LogLevel::Info, std::string(buffer));
}

void Logger::Warning(const char* format, ...) {
  va_list args;
  va_start(args, format);

  char buffer[BUFFER_SIZE];
  int written = vsnprintf(buffer, sizeof(buffer), format, args);

  if (written >= static_cast<int>(sizeof(buffer))) {
    buffer[sizeof(buffer) - 1] = '\0';
  } else if (written < 0) {
    buffer[0] = '\0';
  }

  va_end(args);

  WriteToOutputs(LogLevel::Warning, std::string(buffer));
}

void Logger::Error(const char* format, ...) {
  va_list args;
  va_start(args, format);

  char buffer[BUFFER_SIZE];
  int written = vsnprintf(buffer, sizeof(buffer), format, args);

  if (written >= static_cast<int>(sizeof(buffer))) {
    buffer[sizeof(buffer) - 1] = '\0';
  } else if (written < 0) {
    buffer[0] = '\0';
  }

  va_end(args);

  WriteToOutputs(LogLevel::Error, std::string(buffer));
}

void Logger::WriteToOutputs(LogLevel level, const std::string& message) {
  std::string timestamp = FormatTimestamp();
  const char* levelStr = GetLevelString(level);

  size_t totalSize = timestamp.length() + strlen(levelStr) + message.length() + 20;
  std::unique_ptr<char[]> logLine(new char[totalSize]);

  int written = snprintf(logLine.get(), totalSize, "%s [%s] %s%s",
      timestamp.c_str(), levelStr, message.c_str(),
      (message.empty() || message.back() != '\n') ? "\n" : "");

  if (written <= 0 || written >= static_cast<int>(totalSize)) {
    return;
  }

  std::string formattedLine(logLine.get());

  uint8_t outputFlags = static_cast<uint8_t>(outputType);

  if (outputFlags & static_cast<uint8_t>(LogOutput::Terminal)) {
    fwrite(formattedLine.c_str(), 1, formattedLine.length(), stderr);
    fflush(stderr);
  }

  if (outputFlags & static_cast<uint8_t>(LogOutput::File)) {
    EnsureFileHandle();
    if (logFile && logFile->IsValid()) {
      logFile->Write(formattedLine);
    }
  }
}

void Logger::Flush() {
  uint8_t outputFlags = static_cast<uint8_t>(outputType);

  if (outputFlags & static_cast<uint8_t>(LogOutput::Terminal)) {
    fflush(stderr);
  }

  if (outputFlags & static_cast<uint8_t>(LogOutput::File)) {
    if (logFile && logFile->IsValid()) {
      logFile->Flush();
    }
  }
}

void Logger::EnsureFileHandle() {
  if (logFilename.empty()) {
    return;
  }

  if (!logFile) {
    logFile = std::make_unique<FileHandle>(logFilename, FileHandle::Mode::Write);

    if (!logFile->IsValid()) {
      fprintf(stderr, "ERROR: Failed to open log file: %s\n", logFilename.c_str());
      logFile.reset();
    }
  }
}
