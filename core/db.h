// Thin wrapper for SQLCipher. With a key, the database is encrypted
// (AES-256). The relay server opens its database with no key.
#pragma once
#include "util.h"

struct sqlite3;
struct sqlite3_stmt;

namespace dcy {

class Stmt {
public:
    Stmt(sqlite3* db, const char* sql);
    ~Stmt();
    Stmt(const Stmt&) = delete;
    Stmt& operator=(const Stmt&) = delete;

    Stmt& bind(int64_t v);
    Stmt& bind(uint64_t v) { return bind(int64_t(v)); }
    Stmt& bind(int v) { return bind(int64_t(v)); }
    Stmt& bind(unsigned v) { return bind(int64_t(v)); }
    Stmt& bind(const std::string& s);
    Stmt& bind(const uint8_t* p, size_t n);
    Stmt& bind(const Id16& id) { return bind(id.data(), id.size()); }
    Stmt& bind_null();

    bool step();      // true if a row is available
    void run();       // step, no row expected
    int64_t i64(int col);
    uint64_t u64(int col) { return uint64_t(i64(col)); }
    std::string text(int col);
    Bytes blob(int col);
    Id16 id(int col);
    bool is_null(int col);

private:
    sqlite3* db_;
    sqlite3_stmt* st_ = nullptr;
    int next_ = 1;
};

class Db {
public:
    // `key` is null (plain database) or 32 bytes.
    Db(const std::string& path, const SecureBuf* key);
    ~Db();
    Db(const Db&) = delete;
    Db& operator=(const Db&) = delete;

    void exec(const char* sql);
    Stmt q(const char* sql) { return Stmt(db_, sql); }
    int64_t changes();
    sqlite3* raw() { return db_; }

private:
    sqlite3* db_ = nullptr;
};

// A transaction that rolls back unless commit() is called.
class Txn {
public:
    explicit Txn(Db& db) : db_(db) { db_.exec("BEGIN IMMEDIATE"); }
    ~Txn() {
        if (!done_) {
            try { db_.exec("ROLLBACK"); } catch (...) {}
        }
    }
    void commit() {
        db_.exec("COMMIT");
        done_ = true;
    }

private:
    Db& db_;
    bool done_ = false;
};

}  // namespace dcy
