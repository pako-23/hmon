#include "Tokenizer.h"
#include <stdexcept>

Tokenizer::Tokenizer(const std::string& input)
  : input(input)
  , position(0)
  , line(1)
    , peeked(std::nullopt)
{}

char Tokenizer::Current() const {
  if (IsAtEnd()) {
    return '\0';
  }
  return input[position];
}

char Tokenizer::Advance() {
  if (IsAtEnd()) {
    return '\0';
  }

  char c = input[position];
  position++;

  if (c == '\n') {
    line++;
  }

  return c;
}

bool Tokenizer::IsAtEnd() const {
  return position >= input.length();
}

bool Tokenizer::IsAlpha(char c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

bool Tokenizer::IsDigit(char c) {
  return c >= '0' && c <= '9';
}

bool Tokenizer::IsAlphaNumeric(char c) {
  return IsAlpha(c) || IsDigit(c) || c == '_';
}

void Tokenizer::SkipWhitespaceAndComments() {
  while (!IsAtEnd()) {
    char c = Current();

    if (c == ' ' || c == '\t' || c == '\r') {
      Advance();
    } else if (c == '#') {
      while (!IsAtEnd() && Current() != '\n') {
        Advance();
      }
    } else {
      break;
    }
  }
}

Token Tokenizer::ReadString() {
  Advance();

  std::string value;

  while (!IsAtEnd() && Current() != '"') {
    char c = Current();

    if (c == '\n') {
      return Token::MakeError("Unterminated string (newline before closing quote)");
    }

    if (c == '\\') {
      Advance();
      if (IsAtEnd()) {
        return Token::MakeError("Unterminated escape sequence");
      }

      char escaped = Current();
      switch (escaped) {
        case '"':  value += '"';  break;
        case '\\': value += '\\'; break;
        case 'n':  value += '\n'; break;
        case 't':  value += '\t'; break;
        default:
                   return Token::MakeError("Unknown escape sequence: \\" + std::string(1, escaped));
      }
      Advance();
    } else {
      value += c;
      Advance();
    }
  }

  if (IsAtEnd()) {
    return Token::MakeError("Unterminated string");
  }

  Advance();

  return Token::MakeString(value);
}

Token Tokenizer::ReadNumber() {
  std::string lexeme;

  while (!IsAtEnd() && IsDigit(Current())) {
    lexeme += Advance();
  }

  int64_t value = 0;
  try {
    value = std::stoll(lexeme);
  } catch (const std::out_of_range&) {
    return Token::MakeError("Number out of range: " + lexeme);
  }

  return Token::MakeNumber(lexeme, value);
}

Token Tokenizer::ReadIdentifierOrKeyword() {
  std::string lexeme;

  while (!IsAtEnd() && IsAlphaNumeric(Current())) {
    lexeme += Advance();
  }

  if (lexeme == "log") {
    return Token::MakeKeyword(TokenType::Log, lexeme);
  } else if (lexeme == "shell") {
    return Token::MakeKeyword(TokenType::Shell, lexeme);
  }

  return Token::MakeIdentifier(lexeme);
}

Token Tokenizer::Next() {
  if (peeked.has_value()) {
    Token token = peeked.value();
    peeked = std::nullopt;
    return token;
  }

  SkipWhitespaceAndComments();

  if (IsAtEnd()) {
    return Token::MakeEof();
  }

  char c = Current();

  if (c == '\n') {
    Advance();
    return Token::MakeNewline();
  }

  if (c == '"') {
    return ReadString();
  }

  if (IsDigit(c)) {
    return ReadNumber();
  }

  if (IsAlpha(c)) {
    return ReadIdentifierOrKeyword();
  }

  switch (c) {
    case '(':
      Advance();
      return Token::MakeSimple(TokenType::LeftParen);
    case ')':
      Advance();
      return Token::MakeSimple(TokenType::RightParen);
    case ',':
      Advance();
      return Token::MakeSimple(TokenType::Comma);
    case '=':
      Advance();
      return Token::MakeSimple(TokenType::Equals);
    default:
      Advance();
      return Token::MakeError("Unexpected character: " + std::string(1, c));
  }
}

Token Tokenizer::Peek() {
  if (!peeked.has_value()) {
    peeked = Next();
  }
  return peeked.value();
}
