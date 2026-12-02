// user_database.cpp
#include "user_database.hpp"

#include <stdexcept>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>

UserDatabase::UserDatabase(const std::string& path) {
    if (sqlite3_open(path.c_str(), &db_) != SQLITE_OK) {
        std::string err = sqlite3_errmsg(db_);
        sqlite3_close(db_);
        throw std::runtime_error("Cannot open database: " + err);
    }
    const char* schema =
        "CREATE TABLE IF NOT EXISTS users ("
        "  id            INTEGER PRIMARY KEY AUTOINCREMENT,"
        "  username      TEXT UNIQUE NOT NULL COLLATE NOCASE,"
        "  salt          TEXT NOT NULL,"
        "  password_hash TEXT NOT NULL,"
        "  created_at    TEXT DEFAULT CURRENT_TIMESTAMP"
        ");";
    char* errMsg = nullptr;
    if (sqlite3_exec(db_, schema, nullptr, nullptr, &errMsg) != SQLITE_OK) {
        std::string err = errMsg ? errMsg : "unknown";
        sqlite3_free(errMsg);
        throw std::runtime_error("Cannot create schema: " + err);
    }
}

UserDatabase::~UserDatabase() {
    if (db_) sqlite3_close(db_);
}

std::string UserDatabase::toHex(const unsigned char* data, int len) {
    static const char* digits = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (int i = 0; i < len; ++i) {
        out.push_back(digits[data[i] >> 4]);
        out.push_back(digits[data[i] & 0x0F]);
    }
    return out;
}

std::string UserDatabase::fromHex(const std::string& hex) {
    std::string out;
    for (std::size_t i = 0; i + 1 < hex.size(); i += 2)
        out.push_back(static_cast<char>(std::stoi(hex.substr(i, 2), nullptr, 16)));
    return out;
}

// PBKDF2 = run HMAC-SHA256 ITERATIONS times. Returns hex string.
std::string UserDatabase::hashPassword(const std::string& password, const std::string& salt) {
    unsigned char out[HASH_LEN];
    if (PKCS5_PBKDF2_HMAC(password.c_str(), static_cast<int>(password.size()),
                          reinterpret_cast<const unsigned char*>(salt.data()),
                          static_cast<int>(salt.size()),
                          ITERATIONS, EVP_sha256(), HASH_LEN, out) != 1) {
        throw std::runtime_error("PBKDF2 failed");
    }
    return toHex(out, HASH_LEN);
}

AuthResult UserDatabase::registerUser(const std::string& username, const std::string& password) {
    // 1. Fresh random salt from a cryptographically secure generator.
    unsigned char saltBytes[SALT_LEN];
    if (RAND_bytes(saltBytes, SALT_LEN) != 1) return AuthResult::DbError;
    std::string salt(reinterpret_cast<char*>(saltBytes), SALT_LEN);

    // 2. Hash OUTSIDE the lock - it's deliberately slow, no need to block others.
    std::string hash = hashPassword(password, salt);

    // 3. Insert using a prepared statement (the ? placeholders) => no SQL injection.
    std::lock_guard<std::mutex> lock(mtx_);
    sqlite3_stmt* stmt = nullptr;
    const char* sql = "INSERT INTO users (username, salt, password_hash) VALUES (?, ?, ?);";
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) return AuthResult::DbError;

    std::string saltHex = toHex(saltBytes, SALT_LEN);
    sqlite3_bind_text(stmt, 1, username.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, saltHex.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, hash.c_str(), -1, SQLITE_TRANSIENT);

    int rc = sqlite3_step(stmt);
    int ext = sqlite3_extended_errcode(db_);
    sqlite3_finalize(stmt);   // always release the statement

    if (rc == SQLITE_DONE) return AuthResult::Ok;
    if (ext == SQLITE_CONSTRAINT_UNIQUE) return AuthResult::UserExists;
    return AuthResult::DbError;
}

AuthResult UserDatabase::verifyUser(const std::string& username, const std::string& password) {
    std::string saltHex, storedHash;
    {
        std::lock_guard<std::mutex> lock(mtx_);
        sqlite3_stmt* stmt = nullptr;
        const char* sql = "SELECT salt, password_hash FROM users WHERE username = ?;";
        if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) return AuthResult::DbError;
        sqlite3_bind_text(stmt, 1, username.c_str(), -1, SQLITE_TRANSIENT);

        int rc = sqlite3_step(stmt);
        if (rc == SQLITE_ROW) {
            saltHex    = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 0));
            storedHash = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 1));
        }
        sqlite3_finalize(stmt);
        if (rc == SQLITE_DONE) return AuthResult::NoSuchUser;
        if (rc != SQLITE_ROW)  return AuthResult::DbError;
    } // lock released here

    std::string candidate = hashPassword(password, fromHex(saltHex));

    // Constant-time comparison: takes the same time whether the first or the
    // last character differs, so an attacker can't learn anything from timing.
    if (candidate.size() == storedHash.size() &&
        CRYPTO_memcmp(candidate.data(), storedHash.data(), candidate.size()) == 0)
        return AuthResult::Ok;
    return AuthResult::WrongPassword;
}
