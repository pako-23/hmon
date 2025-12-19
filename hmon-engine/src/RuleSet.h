#pragma once
#include "Rule.h"

#include <string>
#include <vector>
 
/**
 * Contains parsed rules with matching support. Loads the rules from a file or strings
 * and matches received events against loaded rules
 */
class RuleSet {
  public:
    RuleSet() = default;

    /**
     * Loads rules from a file
     * @param path Path to rules file
     * @return true on success, false otherwise
     */
    bool LoadFromFile(const std::string& path);
    /**
     * Loads rules from a string
     * @param content The rules to parse
     * @return true on success, false otherwise
     */
    bool LoadFromString(const std::string& content);

    /**
     * Matches an event against all parsed rules
     * @param event Event to match
     * @return Vector of pointers to matching rules
     */
    std::vector<const Rule*> Match(const Event& event) const;

    const std::vector<Rule>& Rules() const { return rules; }
    size_t RuleCount() const { return rules.size(); }

    bool HasError() const { return !error.empty(); }
    std::string GetError() const { return error; }
    size_t GetErrorLine() const { return errorLine; }

    void Clear();

  private:
    std::vector<Rule> rules;
    std::string error;
    size_t errorLine = 0;

    bool MatcherMatches(const Matcher& matcher, const Event& event) const;
    bool ConstraintMatches(const ArgConstraint& constraint, const Event& event) const;
};

