#include "RuleSet.h"
#include "Parser.h"
#include "Tokenizer.h"
#include "FileHandle.h"

bool RuleSet::LoadFromFile(const std::string& path) {
  Clear();

  FileHandle file(path, FileHandle::Mode::Read);
  if (!file.IsValid()) {
    error = "Failed to open rules file: " + path;
    return false;
  }

  auto content = file.ReadAll();
  if (!content.has_value()) {
    error = "Failed to read rules file: " + path;
    return false;
  }

  return LoadFromString(content.value());
}

bool RuleSet::LoadFromString(const std::string& content) {
  Clear();

  Tokenizer tokenizer(content);
  Parser parser(tokenizer);

  auto parsedRules = parser.Parse();

  if (!parsedRules.has_value()) {
    error = parser.GetError();
    errorLine = parser.GetErrorLine();
    return false;
  }

  rules = std::move(parsedRules.value());
  return true;
}

std::vector<const Rule*> RuleSet::Match(const Event& event) const {
  std::vector<const Rule*> matchingRules;

  for (const Rule& rule : rules) {
    for (const Matcher& matcher : rule.matchers) {
      if (MatcherMatches(matcher, event)) {
        matchingRules.push_back(&rule);
        break;
      }
    }
  }

  return matchingRules;
}

bool RuleSet::MatcherMatches(const Matcher& matcher, const Event& event) const {
  if (matcher.identifier != event.identifier) {
    return false;
  }

  for (const ArgConstraint& constraint : matcher.constraints) {
    if (!ConstraintMatches(constraint, event)) {
      return false;
    }
  }

  return true;
}

bool RuleSet::ConstraintMatches(const ArgConstraint& constraint, const Event& event) const {
  auto it = event.args.find(constraint.name);
  if (it == event.args.end()) {
    return false;
  }

  return it->second == constraint.value;
}

void RuleSet::Clear() {
  rules.clear();
  error.clear();
  errorLine = 0;
}
