#pragma once
#include <string>
#include <cstdint>

enum class TokenType {
  Log,
  Shell,
  Identifier,
  String,
  Number,
  LeftParen,
  RightParen,
  Comma,
  Equals,
  Newline,
  Eof,
  Error
};

struct Token {
  TokenType type;
  std::string lexeme;
  int64_t numericValue;

  Token() 
    : type(TokenType::Eof)
      , lexeme()
      , numericValue(0) 
  {}

  Token(TokenType type, std::string lexeme = "", int64_t numericValue = 0)
    : type(type)
      , lexeme(std::move(lexeme))
      , numericValue(numericValue)
  {}

  static Token MakeError(const std::string& message) {
    return Token(TokenType::Error, message);
  }

  static Token MakeEof() {
    return Token(TokenType::Eof);
  }

  static Token MakeNewline() {
    return Token(TokenType::Newline);
  }

  static Token MakeSimple(TokenType type) {
    return Token(type);
  }

  static Token MakeIdentifier(const std::string& name) {
    return Token(TokenType::Identifier, name);
  }

  static Token MakeString(const std::string& value) {
    return Token(TokenType::String, value);
  }

  static Token MakeNumber(const std::string& lexeme, int64_t value) {
    return Token(TokenType::Number, lexeme, value);
  }

  static Token MakeKeyword(TokenType type, const std::string& lexeme) {
    return Token(type, lexeme);
  }

  bool IsError() const { return type == TokenType::Error; }
  bool IsEof() const { return type == TokenType::Eof; }
  bool IsNewline() const { return type == TokenType::Newline; }
};

