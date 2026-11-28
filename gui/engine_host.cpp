#include "engine_host.h"

#include "common.h"

using namespace dcy;

EngineHost::EngineHost(ProfileConfig cfg, Role role, KeyMode mode, std::unique_ptr<Sealer> sealer, QObject* parent)
    : QObject(parent), cfg_(std::move(cfg)), role_(role), mode_(mode), sealer_(std::move(sealer)) {
    m_ = std::make_unique<Messenger>(cfg_.dir, *sealer_, nullptr, role_ == Role::Companion);
    m_->on_event = [this](const Event& e) { queueEvent(e); };
    m_->rescan_media();
    connect(&tickTimer_, &QTimer::timeout, this, &EngineHost::tick);
    tickTimer_.start(1000);
}

EngineHost::~EngineHost() {
    stop();
    m_.reset();
    sealer_.reset();
}

void EngineHost::queueEvent(const Event& e) {
    events_.push_back(e);
    if (!flushQueued_) {
        flushQueued_ = true;
        QMetaObject::invokeMethod(this, [this] { flushEvents(); }, Qt::QueuedConnection);
    }
}

void EngineHost::flushEvents() {
    flushQueued_ = false;
    std::vector<Event> ev;
    ev.swap(events_);
    if (stopped_) return;
    for (auto& e : ev) Q_EMIT engineEvent(int(e.type), gui::idToBytes(e.contact), gui::qs(e.text));
}

void EngineHost::call(const std::function<void()>& f) {
    if (stopped_ || !m_) return;
    try {
        f();
    } catch (const std::exception& e) {
        queueEvent({Event::Notice, Id16{}, e.what()});
    }
}

void EngineHost::startNetwork() {
    if (stopped_) return;
    net_ = make_relay_client(*m_);
    hasServer_ = net_ != nullptr;
    if (!net_) {
        netError_ = tr("No server is set. Open Settings to set one.");
        Q_EMIT networkProblemChanged(netError_);
        return;
    }
    // These run on the network thread. Copy the data and queue the call.
    auto post = [this](std::function<void()> f) { QMetaObject::invokeMethod(this, std::move(f), Qt::QueuedConnection); };
    net_->on_registered = [this, post] { post([this] { call([this] { m_->set_registered(); }); }); };
    net_->on_connected = [this, post] {
        post([this] {
            if (stopped_) return;
            online_ = true;
            netError_.clear();
            call([this] { m_->on_connected(); });
            Q_EMIT onlineChanged(true);
            Q_EMIT networkProblemChanged(QString());
        });
    };
    net_->on_disconnected = [this, post] {
        post([this] {
            if (stopped_) return;
            online_ = false;
            call([this] { m_->on_disconnected(); });
            Q_EMIT onlineChanged(false);
        });
    };
    net_->on_delivery = [this, post](const uint8_t* d) {
        Bytes copy(d, d + DELIVERY_SIZE);
        post([this, copy] { call([&] { m_->on_delivery(copy.data()); }); });
    };
    net_->on_send_result = [this, post](uint64_t r, int st) {
        post([this, r, st] { call([&] { m_->on_send_result(r, st); }); });
    };
    net_->on_error = [this, post](const std::string& e) {
        QString text = gui::qs(e);
        post([this, text] {
            if (stopped_ || text == netError_) return;
            netError_ = text;
            Q_EMIT networkProblemChanged(text);
        });
    };
    m_->set_transport(net_.get());
    net_->start();
}

void EngineHost::restartNetwork() {
    if (net_) {
        net_->stop();  // joins the network thread
        m_->set_transport(nullptr);
        net_.reset();
    }
    if (online_) {
        online_ = false;
        m_->on_disconnected();
        Q_EMIT onlineChanged(false);
    }
    netError_.clear();
    startNetwork();
}

void EngineHost::stop() {
    if (stopped_) return;
    stopped_ = true;
    tickTimer_.stop();
    if (net_) {
        net_->stop();
        if (m_) m_->set_transport(nullptr);
        net_.reset();
    }
    online_ = false;
}

void EngineHost::panicWipe() {
    stop();
    m_->panic_wipe();
    m_.reset();
    remove_profile_files(cfg_.dir);
    sealer_.reset();
}

void EngineHost::tick() {
    if (stopped_) return;
    uint64_t now = now_ms();
    try {
        m_->tick(now);
        if (now - lastScan_ >= 3000) {
            lastScan_ = now;
            m_->rescan_media();
        }
        lastTickError_.clear();
    } catch (const std::exception& e) {
        QString text = gui::qs(e.what());
        if (text != lastTickError_) queueEvent({Event::Notice, Id16{}, e.what()});
        lastTickError_ = text;
    }
}
