#include "db.h"

#include <sqlcipher/sqlite3.h>

namespace dcy {

static void fail(sqlite3* db, const char* what) {
    throw Error(std::string("database: ") + what + ": " + (db ? sqlite3_errmsg(db) : "error"));
}

Stmt::Stmt(sqlite3* db, const char* sql) : db_(db) {
    if (sqlite3_prepare_v2(db, sql, -1, &st_, nullptr) != SQLITE_OK) fail(db, "prepare");
}
Stmt::~Stmt() { sqlite3_finalize(st_); }

Stmt& Stmt::bind(int64_t v) {
    if (sqlite3_bind_int64(st_, next_++, v) != SQLITE_OK) fail(db_, "bind");
    return *this;
}
Stmt& Stmt::bind(const std::string& s) {
    if (sqlite3_bind_text(st_, next_++, s.data(), int(s.size()), SQLITE_TRANSIENT) != SQLITE_OK) fail(db_, "bind");
    return *this;
}
Stmt& Stmt::bind(const uint8_t* p, size_t n) {
    // A null pointer would bind NULL; an empty blob needs a valid pointer.
    if (sqlite3_bind_blob(st_, next_++, n ? p : reinterpret_cast<const uint8_t*>(""), int(n), SQLITE_TRANSIENT) !=
        SQLITE_OK)
        fail(db_, "bind");
    return *this;
}
Stmt& Stmt::bind_null() {
    if (sqlite3_bind_null(st_, next_++) != SQLITE_OK) fail(db_, "bind");
    return *this;
}

bool Stmt::step() {
    int rc = sqlite3_step(st_);
    if (rc == SQLITE_ROW) return true;
    if (rc == SQLITE_DONE) return false;
    fail(db_, "step");
    return false;
}
void Stmt::run() {
    while (step()) {}
}
int64_t Stmt::i64(int col) { return sqlite3_column_int64(st_, col); }
std::string Stmt::text(int col) {
    const unsigned char* t = sqlite3_column_text(st_, col);
    return t ? std::string(reinterpret_cast<const char*>(t), size_t(sqlite3_column_bytes(st_, col))) : std::string();
}
Bytes Stmt::blob(int col) {
    const uint8_t* b = static_cast<const uint8_t*>(sqlite3_column_blob(st_, col));
    int n = sqlite3_column_bytes(st_, col);
    return b ? Bytes(b, b + n) : Bytes();
}
Id16 Stmt::id(int col) {
    Id16 out{};
    const uint8_t* b = static_cast<const uint8_t*>(sqlite3_column_blob(st_, col));
    if (!b || sqlite3_column_bytes(st_, col) != 16) throw Error("database: bad ID column");
    memcpy(out.data(), b, 16);
    return out;
}
bool Stmt::is_null(int col) { return sqlite3_column_type(st_, col) == SQLITE_NULL; }

Db::Db(const std::string& path, const SecureBuf* key) {
    if (sqlite3_open_v2(path.c_str(), &db_, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX,
                        nullptr) != SQLITE_OK) {
        std::string msg = db_ ? sqlite3_errmsg(db_) : "out of memory";
        sqlite3_close(db_);
        throw Error("database: cannot open " + path + ": " + msg);
    }
    sqlite3_busy_timeout(db_, 5000);
    if (key) {
        if (key->size() != 32 || sqlite3_key(db_, key->data(), int(key->size())) != SQLITE_OK) {
            sqlite3_close(db_);
            throw Error("database: cannot set key");
        }
        try {
            exec("PRAGMA cipher_memory_security = ON");
            // Fails here if the key is wrong.
            exec("SELECT count(*) FROM sqlite_master");
        } catch (const Error&) {
            sqlite3_close(db_);
            throw Error("database: cannot decrypt (the profile belongs to a different computer?)");
        }
    }
    // Deleted rows are overwritten with zeros. A rollback journal is used
    // (not WAL) so that no second file keeps old pages.
    exec("PRAGMA secure_delete = ON");
    exec("PRAGMA journal_mode = DELETE");
    exec(g_test_no_fsync ? "PRAGMA synchronous = OFF" : "PRAGMA synchronous = FULL");
    exec("PRAGMA foreign_keys = ON");
}

Db::~Db() { sqlite3_close(db_); }

void Db::exec(const char* sql) {
    char* err = nullptr;
    if (sqlite3_exec(db_, sql, nullptr, nullptr, &err) != SQLITE_OK) {
        std::string msg = err ? err : "error";
        sqlite3_free(err);
        throw Error("database: " + msg);
    }
}

int64_t Db::changes() { return sqlite3_changes(db_); }

}  // namespace dcy
