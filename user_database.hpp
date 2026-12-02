// user_database.hpp
// Stores users in SQLite. Passwords are NEVER stored in plain text:
// we store a random salt + a slow PBKDF2-HMAC-SHA256 hash of (salt, password).
#pragma once

#include <string>
#include <mutex>
#include <sqlite3.h>

enum class AuthResult { Ok, UserExists, NoSuchUser, WrongPassword, DbError };

class UserDatabase {
public:
    explicit UserDatabase(const std::string& path);
    ~UserDatabase();

    // Not copyable: one object owns one database connection.
    UserDatabase(const UserDatabase&) = delete;
    UserDatabase& operator=(const UserDatabase&) = delete;

    AuthResult registerUser(const std::string& username, const std::string& password);
    AuthResult verifyUser(const std::string& username, const std::string& password);

private:
    sqlite3* db_ = nullptr;
    std::mutex mtx_;   // many client threads share this one connection

    static constexpr int SALT_LEN = 16;
    static constexpr int HASH_LEN = 32;
    static constexpr int ITERATIONS = 100000;  // makes brute force expensive

    static std::string toHex(const unsigned char* data, int len);
    static std::string fromHex(const std::string& hex);
    static std::string hashPassword(const std::string& password, const std::string& salt);
};
