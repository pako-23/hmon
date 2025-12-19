#pragma once
#include "Rule.h"
#include "RuleSet.h"
#include "Logger.h"

#include <string>
#include <vector>

/**
 * Configuration for the Engine interface
 */
struct EngineConfig {
  std::string rulesPath;
  std::string logFilePath;
  LogOutput logOutput = LogOutput::Terminal;

  EngineConfig() = default;

  EngineConfig& SetRulesPath(const std::string& path) {
    rulesPath = path;
    return *this;
  }

  EngineConfig& SetLogFile(const std::string& path) {
    logFilePath = path;
    return *this;
  }

  EngineConfig& SetLogOutput(LogOutput output) {
    logOutput = output;
    return *this;
  }
};

/**
 * The engine interface which 
 */
class Engine {
  public:
    Engine() = default;

    /**
     * Initializes engine state with the give config
     * @param config The engine config
     * @return true on success, false otherwise
     */
    bool Initialize(const EngineConfig& config);

    /**
     * Loads the rules from a file
     * @param path Path to the file
     * @return true on success, false otherwise
     */
    bool LoadRules(const std::string& path);
    bool ReloadRules();

    /**
     * Match rules against an event
     * @param event The event to match against
     * @return Vector of rules which match the event
     */
    std::vector<const Rule*> Match(const Event& event) const;

    const RuleSet& Rules() const { return ruleSet; }
    size_t RuleCount() const { return ruleSet.RuleCount(); }

    bool HasError() const { return !error.empty(); }
    std::string GetError() const { return error; }

  private:
    RuleSet ruleSet;
    std::string rulesPath;
    std::string error;

    void SetError(const std::string& message);
    void ClearError();
};

