#include "Parser.h"

Parser::Parser(Tokenizer& tokenizer)
  : tokenizer(tokenizer)
  , error()
    , errorLine(0)
{}

void Parser::SetError(const std::string& message) {
  if (error.empty()) {
    error = message;
    errorLine = tokenizer.CurrentLine();
  }
}

void Parser::SkipToNextLine() {
  while (true) {
    Token token = tokenizer.Peek();
    if (token.IsEof() || token.IsNewline()) {
      if (token.IsNewline()) {
        tokenizer.Next();
      }
      break;
    }
    tokenizer.Next();
  }
}

std::optional<std::vector<Rule>> Parser::Parse() {
  std::vector<Rule> rules;

  while (true) {
    Token token = tokenizer.Peek();

    if (token.IsEof()) {
      break;
    }

    if (token.IsNewline()) {
      tokenizer.Next();
      continue;
    }

    if (token.IsError()) {
      SetError(token.lexeme);
      return std::nullopt;
    }

    auto rule = ParseRule();
    if (!rule.has_value()) {
      return std::nullopt;
    }

    rules.push_back(std::move(rule.value()));
  }

  return rules;
}

std::optional<Rule> Parser::ParseRule() {
  auto action = ParseAction();
  if (!action.has_value()) {
    return std::nullopt;
  }

  auto matchers = ParseMatcherList();
  if (!matchers.has_value()) {
    return std::nullopt;
  }

  Token token = tokenizer.Peek();
  if (!token.IsNewline() && !token.IsEof()) {
    SetError("Expected end of line after rule, got: " + token.lexeme);
    SkipToNextLine();
    return std::nullopt;
  }

  if (token.IsNewline()) {
    tokenizer.Next();
  }

  return Rule(std::move(action.value()), std::move(matchers.value()));
}

std::optional<Action> Parser::ParseAction() {
  Token token = tokenizer.Next();

  if (token.type == TokenType::Log) {
    return Action::MakeLog();
  }

  if (token.type == TokenType::Shell) {
    Token commandToken = tokenizer.Next();

    if (commandToken.type != TokenType::String) {
      SetError("Expected string after 'shell', got: " + commandToken.lexeme);
      return std::nullopt;
    }

    return Action::MakeShell(commandToken.lexeme);
  }

  SetError("Expected 'log' or 'shell', got: " + token.lexeme);
  return std::nullopt;
}

std::optional<std::vector<Matcher>> Parser::ParseMatcherList() {
  std::vector<Matcher> matchers;

  auto firstMatcher = ParseMatcher();
  if (!firstMatcher.has_value()) {
    return std::nullopt;
  }
  matchers.push_back(std::move(firstMatcher.value()));

  while (tokenizer.Peek().type == TokenType::Comma) {
    tokenizer.Next();

    auto matcher = ParseMatcher();
    if (!matcher.has_value()) {
      return std::nullopt;
    }
    matchers.push_back(std::move(matcher.value()));
  }

  return matchers;
}

std::optional<Matcher> Parser::ParseMatcher() {
  Token identToken = tokenizer.Next();

  if (identToken.type != TokenType::Identifier) {
    SetError("Expected identifier, got: " + identToken.lexeme);
    return std::nullopt;
  }

  Matcher matcher(identToken.lexeme);

  if (tokenizer.Peek().type == TokenType::LeftParen) {
    tokenizer.Next();

    auto args = ParseArgList();
    if (!args.has_value()) {
      return std::nullopt;
    }
    matcher.constraints = std::move(args.value());

    Token closeParen = tokenizer.Next();
    if (closeParen.type != TokenType::RightParen) {
      SetError("Expected ')' after argument list, got: " + closeParen.lexeme);
      return std::nullopt;
    }
  }

  return matcher;
}

std::optional<std::vector<ArgConstraint>> Parser::ParseArgList() {
  std::vector<ArgConstraint> args;

  if (tokenizer.Peek().type == TokenType::RightParen) {
    return args;
  }

  auto firstArg = ParseArg();
  if (!firstArg.has_value()) {
    return std::nullopt;
  }
  args.push_back(std::move(firstArg.value()));

  while (tokenizer.Peek().type == TokenType::Comma) {
    tokenizer.Next();

    auto arg = ParseArg();
    if (!arg.has_value()) {
      return std::nullopt;
    }
    args.push_back(std::move(arg.value()));
  }

  return args;
}

std::optional<ArgConstraint> Parser::ParseArg() {
  Token nameToken = tokenizer.Next();

  if (nameToken.type != TokenType::Identifier) {
    SetError("Expected argument name, got: " + nameToken.lexeme);
    return std::nullopt;
  }

  Token equalsToken = tokenizer.Next();
  if (equalsToken.type != TokenType::Equals) {
    SetError("Expected '=' after argument name, got: " + equalsToken.lexeme);
    return std::nullopt;
  }

  Token valueToken = tokenizer.Next();

  if (valueToken.type == TokenType::String) {
    return ArgConstraint(nameToken.lexeme, valueToken.lexeme);
  }

  if (valueToken.type == TokenType::Number) {
    return ArgConstraint(nameToken.lexeme, valueToken.numericValue);
  }

  SetError("Expected string or number as argument value, got: " + valueToken.lexeme);
  return std::nullopt;
}
