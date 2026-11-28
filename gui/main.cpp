// dcypher-gui: the Qt 6 desktop client (spec Section 9).
//
// The Controller owns the session life cycle: unlock, lock (manual or after
// the idle time), quit and panic wipe. A lock destroys the session (keys,
// database handle, network) and shows the unlock dialog again.
#include "clipboard_guard.h"
#include "common.h"
#include "main_window.h"
#include "unlock_dialog.h"

#include <QApplication>
#include <QCommandLineParser>
#include <QDir>
#include <QTimer>

#include <csignal>

using namespace dcy;

namespace {

class Controller : public QObject {
public:
    Controller(ProfileConfig cfg, Role defaultRole) : cfg_(std::move(cfg)), defaultRole_(defaultRole) {
        qApp->installEventFilter(this);
        connect(&idle_, &QTimer::timeout, this, &Controller::idleCheck);
        idle_.start(1000);
    }

    // Returns false if the user quit.
    bool unlock() {
        std::unique_ptr<EngineHost> host;
        try {
            auto mode = profile_mode(cfg_.dir);
            if (mode && *mode == KeyMode::Tpm) {
                // TPM only: no passphrase to ask for.
                Role role = profile_role(cfg_.dir, defaultRole_);
                std::string none;
                host = std::make_unique<EngineHost>(cfg_, role, *mode, open_sealer(cfg_, *mode, role, none));
            }
        } catch (const std::exception& e) {
            QMessageBox::critical(nullptr, QObject::tr("DCypher"),
                                  QObject::tr("The profile cannot be opened: %1").arg(gui::qs(e.what())));
            return false;
        }
        if (!host) {
            UnlockDialog d(cfg_, defaultRole_);
            if (d.exec() != QDialog::Accepted) return false;
            host = d.takeHost();
        }
        win_ = new MainWindow(std::move(host));
        connect(win_, &MainWindow::lockRequested, this, &Controller::requestLock);
        connect(win_, &MainWindow::quitRequested, this, &Controller::quit);
        connect(win_, &MainWindow::panicRequested, this, &Controller::panic);
        win_->show();
        lastInput_ = now_ms();
        return true;
    }

protected:
    bool eventFilter(QObject* obj, QEvent* e) override {
        switch (e->type()) {
        case QEvent::KeyPress:
        case QEvent::MouseButtonPress:
        case QEvent::MouseMove:
        case QEvent::Wheel:
        case QEvent::TouchBegin:
            lastInput_ = now_ms();
            break;
        default:
            break;
        }
        return QObject::eventFilter(obj, e);
    }

private:
    void idleCheck() {
        if (!win_ || !win_->host() || lockPending_) return;
        EngineHost* h = win_->host();
        if (!h->canLock() || h->busy()) return;
        uint64_t idle = 0;
        try {
            idle = h->m().setting_int("idle_lock");
        } catch (const std::exception&) {
            return;
        }
        if (idle && now_ms() - lastInput_ > idle * 1000) requestLock();
    }

    void requestLock() {
        if (!win_ || !win_->host() || !win_->host()->canLock()) return;
        lockPending_ = true;
        QTimer::singleShot(0, this, &Controller::tryLock);
    }

    // Closes open dialogs first, so that no dialog runs on a destroyed window.
    void tryLock() {
        if (!win_ || !win_->host()) {
            lockPending_ = false;
            return;
        }
        if (win_->host()->busy()) {  // a pad import runs: do not stop it
            lockPending_ = false;
            return;
        }
        if (QWidget* modal = QApplication::activeModalWidget()) {
            if (auto* d = qobject_cast<QDialog*>(modal)) d->reject();
            else modal->close();
            QTimer::singleShot(50, this, &Controller::tryLock);
            return;
        }
        endSession();
        lockPending_ = false;
        if (!unlock()) qApp->quit();
    }

    void endSession() {
        if (!win_) return;
        win_->hide();
        win_->shutdown();
        win_->deleteLater();
        win_ = nullptr;
        guard_.clearOwned();
    }

    void quit() {
        if (win_ && win_->host() && win_->host()->busy()) {
            QMessageBox::information(win_, QObject::tr("DCypher"),
                                     QObject::tr("A pad import runs. Stop it first; you can continue it later."));
            return;
        }
        endSession();
        qApp->quit();
    }

    void panic() {
        if (!win_) return;
        win_->hide();
        win_->wipeAndShutdown();
        win_->deleteLater();
        win_ = nullptr;
        guard_.clearOwned();
        QMessageBox::information(nullptr, QObject::tr("DCypher"),
                                 QObject::tr("All keys, pads and messages on this computer are deleted."));
        qApp->quit();
    }

    ProfileConfig cfg_;
    Role defaultRole_;
    MainWindow* win_ = nullptr;
    ClipboardGuard guard_;
    QTimer idle_;
    uint64_t lastInput_ = 0;
    bool lockPending_ = false;
};

}  // namespace

int main(int argc, char** argv) {
    try {
        harden_process();
    } catch (const std::exception& e) {
        fprintf(stderr, "Error: %s\n", e.what());
        return 1;
    }
    signal(SIGPIPE, SIG_IGN);

    QApplication app(argc, argv);
    QApplication::setApplicationName(QStringLiteral("DCypher"));
    QApplication::setDesktopFileName(QStringLiteral("dcypher"));
    QApplication::setQuitOnLastWindowClosed(false);

    QCommandLineParser p;
    p.setApplicationDescription(QStringLiteral("DCypher: 1-to-1 text messenger with a one-time pad"));
    p.addHelpOption();
    QCommandLineOption profile(QStringLiteral("profile"), QStringLiteral("Profile directory (default ~/.dcypher)."),
                               QStringLiteral("DIR"), QDir::homePath() + QStringLiteral("/.dcypher"));
    QCommandLineOption companion(QStringLiteral("companion"), QStringLiteral("Make a companion-device profile on first start."));
    QCommandLineOption tcti(QStringLiteral("tcti"), QStringLiteral("tpm2-tss TCTI, for example device:/dev/tpmrm0."),
                            QStringLiteral("STRING"));
    QCommandLineOption nvBase(QStringLiteral("nv-base"), QStringLiteral("First TPM NV index for this profile."),
                              QStringLiteral("N"));
    p.addOptions({profile, companion, tcti, nvBase});
    p.process(app);

    ProfileConfig cfg;
    cfg.dir = p.value(profile).toStdString();
    cfg.tcti = p.value(tcti).toStdString();
    if (p.isSet(nvBase)) cfg.nv_base = uint32_t(p.value(nvBase).toUInt(nullptr, 0));

    Controller c(cfg, p.isSet(companion) ? Role::Companion : Role::Desktop);
    if (!c.unlock()) return 0;
    return app.exec();
}
