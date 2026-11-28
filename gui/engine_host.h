// EngineHost: owns one unlocked session (sealer, Messenger, RelayClient) and
// connects it to the Qt event loop.
//
// The Messenger is not thread-safe. All calls to it happen on the GUI thread:
// the network callbacks copy their data and queue the call to this object.
// Engine events are queued too, so that a slot never runs inside an engine
// call. The only work on another thread is the long pad import step, which
// uses the Vault (thread-safe) and no Messenger function.
#pragma once
#include "session.h"

#include <QObject>
#include <QTimer>

#include <memory>

class EngineHost : public QObject {
    Q_OBJECT
public:
    // Opens the engine. Throws dcy::Error (for example a wrong passphrase).
    EngineHost(dcy::ProfileConfig cfg, dcy::Role role, dcy::KeyMode mode, std::unique_ptr<dcy::Sealer> sealer,
               QObject* parent = nullptr);
    ~EngineHost() override;

    dcy::Messenger& m() { return *m_; }
    const dcy::ProfileConfig& config() const { return cfg_; }
    dcy::Role role() const { return role_; }
    dcy::KeyMode mode() const { return mode_; }
    bool canLock() const { return dcy::needs_passphrase(mode_); }

    bool online() const { return online_; }
    bool hasServer() const { return hasServer_; }
    QString networkProblem() const { return netError_; }

    void startNetwork();
    void restartNetwork();  // after a change of the server settings

    // Stops the network and the timers. The object can only be destroyed after this.
    void stop();

    // Deletes all keys, pads and messages (Section 8.2). The object must be
    // destroyed after this call.
    void panicWipe();

    // True while a pad import runs: the session must not be locked.
    void setBusy(bool b) { busy_ = b; }
    bool busy() const { return busy_; }

Q_SIGNALS:
    void engineEvent(int type, QByteArray contact, QString text);  // dcy::Event::Type
    void onlineChanged(bool online);
    void networkProblemChanged(QString text);

private:
    void queueEvent(const dcy::Event& e);
    void flushEvents();
    void tick();
    // Runs an engine call from the network. Errors become notices.
    void call(const std::function<void()>& f);

    dcy::ProfileConfig cfg_;
    dcy::Role role_;
    dcy::KeyMode mode_;
    std::unique_ptr<dcy::Sealer> sealer_;
    std::unique_ptr<dcy::Messenger> m_;
    std::unique_ptr<dcy::RelayClient> net_;
    std::vector<dcy::Event> events_;
    bool flushQueued_ = false;
    bool stopped_ = false;
    bool online_ = false;
    bool hasServer_ = false;
    bool busy_ = false;
    QString netError_;
    QString lastTickError_;
    QTimer tickTimer_;
    uint64_t lastScan_ = 0;
};
