#pragma once
#include <string>
#include <vector>
#include <variant>
#include <unordered_map>

/**
 * Action types that can be triggered by a rule
 */
enum class ActionType { 
  Log, 
  Shell 
};

/**
 * Action to perform on rule match
 */
struct Action {
  ActionType type;
  std::string command;

  Action() 
    : type(ActionType::Log)
      , command() 
  {}

  Action(ActionType type, std::string command = "")
    : type(type)
    , command(std::move(command))
    {}

  static Action MakeLog() {
    return Action(ActionType::Log);
  }

  static Action MakeShell(const std::string& command) {
    return Action(ActionType::Shell, command);
  }
};

/**
 * Argument value type 
 */
using ArgValue = std::variant<std::string, int64_t>;

/**
 * Constraint on an argument for matching (eg. dport=53)
 */
struct ArgConstraint {
  std::string name;
  ArgValue value;

  ArgConstraint() = default;

  ArgConstraint(std::string name, ArgValue value)
    : name(std::move(name))
      , value(std::move(value))
  {}
};

/**
 * Matches events by specific identifier and optionally argument constraints (eg. "execve")
 */
struct Matcher {
  std::string identifier;
  std::vector<ArgConstraint> constraints;

  Matcher() = default;

  explicit Matcher(std::string identifier)
    : identifier(std::move(identifier))
      , constraints()
  {}

  Matcher(std::string identifier, std::vector<ArgConstraint> constraints)
    : identifier(std::move(identifier))
      , constraints(std::move(constraints))
  {}
};

/**
 * A rule with action and matchers. Can have multiple matchers
 */
struct Rule {
  Action action;
  std::vector<Matcher> matchers;

  Rule() = default;

  Rule(Action action, std::vector<Matcher> matchers)
    : action(std::move(action))
      , matchers(std::move(matchers))
  {}
};

/**
 * Runtime event to match against a rule
 *
 * These are created by applications from BPF events and are matched against the loaded rules
 */
struct Event {
  std::string identifier;
  std::unordered_map<std::string, ArgValue> args;

  Event() = default;

  explicit Event(std::string identifier)
    : identifier(std::move(identifier))
      , args()
  {}

  Event& SetArg(const std::string& name, const std::string& value) {
    args[name] = value;
    return *this;
  }

  Event& SetArg(const std::string& name, int64_t value) {
    args[name] = value;
    return *this;
  }
};

