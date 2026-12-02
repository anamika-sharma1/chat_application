// validation.hpp
// Parsing and validating credentials BEFORE they reach the database.
// Rule of thumb: never trust input that comes over the network.
#pragma once

#include <string>
#include <vector>
#include <sstream>
#include <cctype>

namespace validation {

// Split a line into whitespace-separated tokens: "LOGIN bob pw" -> {LOGIN, bob, pw}
inline std::vector<std::string> tokenize(const std::string& line) {
    std::istringstream iss(line);
    std::vector<std::string> tokens;
    std::string t;
    while (iss >> t) tokens.push_back(t);
    return tokens;
}

// Username: 3-20 chars, letters, digits or underscore, must start with a letter.
// Returns an empty string if valid, otherwise a human-readable reason.
inline std::string checkUsername(const std::string& u) {
    if (u.size() < 3 || u.size() > 20) return "Username must be 3-20 characters";
    if (!std::isalpha(static_cast<unsigned char>(u[0]))) return "Username must start with a letter";
    for (unsigned char c : u)
        if (!std::isalnum(c) && c != '_') return "Username may contain only letters, digits and _";
    return "";
}

// Password: 8-64 printable chars, at least one letter and one digit.
inline std::string checkPassword(const std::string& p) {
    if (p.size() < 8 || p.size() > 64) return "Password must be 8-64 characters";
    bool hasLetter = false, hasDigit = false;
    for (unsigned char c : p) {
        if (!std::isgraph(c)) return "Password may not contain spaces or control characters";
        if (std::isalpha(c)) hasLetter = true;
        if (std::isdigit(c)) hasDigit = true;
    }
    if (!hasLetter || !hasDigit) return "Password needs at least one letter and one digit";
    return "";
}

} // namespace validation
