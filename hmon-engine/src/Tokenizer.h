#pragma once
#include "Token.h"
#include <optional>

class Tokenizer {
  public:
    explicit Tokenizer(const std::string& input);

    Token Next();
    Token Peek();
    size_t CurrentLine() const { return line; }

  private:
    std::string input;
    size_t position;
    size_t line;
    std::optional<Token> peeked;

    char Current() const;
    char Advance();
    bool IsAtEnd() const;

    void SkipWhitespaceAndComments();
    Token ReadString();
    Token ReadNumber();
    Token ReadIdentifierOrKeyword();

    static bool IsAlpha(char c);
    static bool IsDigit(char c);
    static bool IsAlphaNumeric(char c);
};

