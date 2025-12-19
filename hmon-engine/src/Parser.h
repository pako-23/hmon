#pragma once
#include "Rule.h"
#include "Tokenizer.h"

#include <string>
#include <vector>
#include <optional>

class Parser {
  public:
    explicit Parser(Tokenizer& tokenizer);

    std::optional<std::vector<Rule>> Parse();

    bool HasError() const { return !error.empty(); }
    std::string GetError() const { return error; }
    size_t GetErrorLine() const { return errorLine; }

  private:
    Tokenizer& tokenizer;
    std::string error;
    size_t errorLine;

    std::optional<Rule> ParseRule();
    std::optional<Action> ParseAction();
    std::optional<std::vector<Matcher>> ParseMatcherList();
    std::optional<Matcher> ParseMatcher();
    std::optional<std::vector<ArgConstraint>> ParseArgList();
    std::optional<ArgConstraint> ParseArg();

    void SetError(const std::string& message);
    void SkipToNextLine();
};
