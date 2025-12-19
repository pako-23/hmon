#include "Engine.h"
#include "Logger.h"

bool Engine::Initialize(const EngineConfig& config) {
  ClearError();

  Logger::Instance().SetOutput(config.logOutput);

  if (!config.logFilePath.empty()) {
    Logger::Instance().SetLogFile(config.logFilePath);
  }

  if (!config.rulesPath.empty()) {
    if (!LoadRules(config.rulesPath)) {
      return false;
    }
  }

  return true;
}

bool Engine::LoadRules(const std::string& path) {
  ClearError();
  rulesPath = path;

  if (!ruleSet.LoadFromFile(path)) {
    SetError("Failed to load rules from '" + path + "': " + ruleSet.GetError());
    return false;
  }

  Logger::Instance().Info("Loaded %zu rules from %s", ruleSet.RuleCount(), path.c_str());
  return true;
}

bool Engine::ReloadRules() {
  if (rulesPath.empty()) {
    SetError("No rules path set");
    return false;
  }

  return LoadRules(rulesPath);
}

std::vector<const Rule*> Engine::Match(const Event& event) const {
  return ruleSet.Match(event);
}

void Engine::SetError(const std::string& message) {
  error = message;
  Logger::Instance().Error("%s", message.c_str());
}

void Engine::ClearError() {
  error.clear();
}
