// dcypher-gui-smoke: drives the real GUI widgets end to end.
//
// One relay server (in this process, on 127.0.0.1) and two desktop clients,
// each with its own MainWindow. The test imports a pad through the import
// dialog (check code confirmation included), types and sends messages with
// the keyboard, and checks delivery, receipts, plain-text display, the byte
// counter and the "Insert pad media" state.
//
//   QT_QPA_PLATFORM=offscreen build/dcypher-gui-smoke [SCREENSHOT_DIR]
#include "conversation_view.h"
#include "engine_host.h"
#include "import_dialog.h"
#include "main_window.h"
#include "server.h"
#include "settings_dialog.h"
#include "unlock_dialog.h"
#include "ws.h"

#include <QApplication>
#include <QCheckBox>
#include <QDir>
#include <QElapsedTimer>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QPlainTextEdit>
#include <QProcess>
#include <QPushButton>
#include <QRadioButton>
#include <QTemporaryDir>
#include <QtTest/QTest>

#include <cstdio>
#include <thread>

using namespace dcy;

namespace {

int g_failed = 0, g_checks = 0;

#define CHECK(cond)                                                              \
    do {                                                                         \
        g_checks++;                                                              \
        if (!(cond)) {                                                           \
            g_failed++;                                                          \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);     \
        }                                                                        \
    } while (0)

bool waitFor(const std::function<bool()>& pred, int ms = 20000) {
    QElapsedTimer t;
    t.start();
    while (!pred()) {
        if (t.elapsed() > ms) return false;
        QTest::qWait(20);
    }
    return true;
}

template <class T>
T* byName(QWidget* root, const QString& accessibleName) {
    for (T* w : root->findChildren<T*>())
        if (w->accessibleName() == accessibleName) return w;
    return nullptr;
}

template <class T>
T* byText(QWidget* root, const QString& part) {
    for (T* w : root->findChildren<T*>())
        if (w->text().contains(part)) return w;
    return nullptr;
}

QString screenshotDir;

void shot(QWidget* w, const QString& name) {
    if (screenshotDir.isEmpty()) return;
    QTest::qWait(50);
    w->grab().save(screenshotDir + "/" + name + ".png");
}

std::unique_ptr<EngineHost> makeHost(const QString& dir, const std::string& server, const std::string& pin,
                                     const std::string& name) {
    ProfileConfig pc;
    pc.dir = dir.toStdString();
    std::string pass = "correct horse battery";
    auto sealer = create_profile(pc, KeyMode::Pass, Role::Desktop, pass);
    auto host = std::make_unique<EngineHost>(pc, Role::Desktop, KeyMode::Pass, std::move(sealer));
    store_server_settings(host->m(), {server, pin, ""});
    host->m().set_display_name(name);
    return host;
}

// Imports `pad` through the import dialog of `w`.
QByteArray importThroughDialog(MainWindow& w, const QString& pad, const QString& contactName, const QString& shotName) {
    w.host()->m().add_media_path(pad.toStdString());
    ImportDialog d(w.host(), false, &w);
    d.show();
    auto* list = d.findChild<QListWidget*>();
    QListWidgetItem* item = nullptr;
    for (int i = 0; list && i < list->count(); i++)
        if (list->item(i)->data(Qt::UserRole).toString() == pad) item = list->item(i);
    CHECK(item != nullptr);
    if (!item) return {};
    list->setCurrentItem(item);
    auto* words = byName<QLabel>(&d, "Check code");
    CHECK(words && words->text().split(' ', Qt::SkipEmptyParts).size() == 6);
    auto* importBtn = byText<QPushButton>(&d, "Import");
    auto* confirm = byText<QCheckBox>(&d, "matches");
    CHECK(importBtn && confirm);
    CHECK(!importBtn->isEnabled());  // not before the user confirms the code
    confirm->setChecked(true);
    CHECK(importBtn->isEnabled());
    byName<QLineEdit>(&d, "Contact name")->setText(contactName);
    shot(&d, shotName);
    QTest::mouseClick(importBtn, Qt::LeftButton);
    CHECK(waitFor([&] { return d.result() == QDialog::Accepted; }));
    CHECK(!d.contactId().isEmpty());
    return d.contactId();
}

void selectContact(MainWindow& w, const QString& namePart) {
    auto* list = w.findChild<QListWidget*>();
    CHECK(waitFor([&] {
        for (int i = 0; i < list->count(); i++)
            if (list->item(i)->text().contains(namePart)) return true;
        return false;
    }));
    for (int i = 0; i < list->count(); i++)
        if (list->item(i)->text().contains(namePart)) list->setCurrentRow(i);
}

bool conversationHas(MainWindow& w, const QString& text) {
    MessageModel* m = w.findChild<ConversationView*>()->messages();
    for (int i = 0; i < m->rowCount(); i++)
        if (m->data(m->index(i), Qt::DisplayRole).toString() == text) return true;
    return false;
}

QString lastMeta(MainWindow& w) {
    MessageModel* m = w.findChild<ConversationView*>()->messages();
    if (m->rowCount() == 0) return {};
    return m->data(m->index(m->rowCount() - 1), MessageModel::MetaRole).toString();
}

}  // namespace

int main(int argc, char** argv) {
    harden_process();
    g_test_no_fsync = true;
    if (qEnvironmentVariableIsEmpty("QT_QPA_PLATFORM")) qputenv("QT_QPA_PLATFORM", "offscreen");
    QApplication app(argc, argv);
    if (argc > 1) {
        screenshotDir = QString::fromLocal8Bit(argv[1]);
        QDir().mkpath(screenshotDir);
    }
    QTemporaryDir tmp;
    QString base = tmp.path();

    // Relay server
    ServerConfig cfg;
    cfg.cert = (base + "/cert.pem").toStdString();
    cfg.key = (base + "/key.pem").toStdString();
    cfg.db_path = (base + "/server.db").toStdString();
    cfg.bind = "127.0.0.1";
    cfg.port = 0;
    cfg.pow_bits = 8;
    make_self_signed(cfg.cert, cfg.key, "localhost");
    std::string pin = cert_file_pin(cfg.cert);
    RelayServer srv(cfg);
    std::string server = "127.0.0.1:" + std::to_string(srv.port());
    std::thread th([&] { srv.run(); });

    // First start: the setup dialog makes a profile. Then the unlock dialog
    // refuses a wrong passphrase and accepts the right one.
    {
        ProfileConfig pc;
        pc.dir = (base + "/carol").toStdString();
        {
            UnlockDialog d(pc, Role::Desktop);
            CHECK(d.isSetup());
            d.show();
            byText<QRadioButton>(&d, "Passphrase")->setChecked(true);
            QList<QLineEdit*> pw;
            for (auto* e : d.findChildren<QLineEdit*>())
                if (e->echoMode() == QLineEdit::Password) pw << e;
            CHECK(pw.size() == 2);
            pw[0]->setText("passphrase one");
            pw[1]->setText("passphrase two");
            byName<QLineEdit>(&d, "Server, host and port")->setText(QString::fromStdString(server));
            byName<QLineEdit>(&d, "Server key pin")->setText(QString::fromStdString(pin));
            shot(&d, "0-setup");
            d.accept();
            CHECK(d.result() != QDialog::Accepted && !profile_mode(pc.dir));  // different passphrases
            pw[0]->setText("passphrase one");
            pw[1]->setText("passphrase one");
            d.accept();
            CHECK(d.result() == QDialog::Accepted);
            auto host = d.takeHost();
            CHECK(host && host->m().setting("server") == server);
            CHECK(profile_mode(pc.dir) == KeyMode::Pass && profile_role(pc.dir, Role::Companion) == Role::Desktop);
        }
        {
            UnlockDialog d(pc, Role::Desktop);
            CHECK(!d.isSetup());
            d.show();
            auto* pw = byName<QLineEdit>(&d, "Passphrase");
            pw->setText("wrong passphrase");
            d.accept();
            CHECK(d.result() != QDialog::Accepted && !d.takeHost());
            auto* err = byName<QLabel>(&d, "Error");
            CHECK(err && err->isVisible() && err->text().contains("passphrase"));
            CHECK(pw->text().isEmpty());  // the field is cleared after use
            pw->setText("passphrase one");
            d.accept();
            CHECK(d.result() == QDialog::Accepted && d.takeHost());
        }
    }

    {
        MainWindow wa(makeHost(base + "/alice", server, pin, "Alice"));
        MainWindow wb(makeHost(base + "/bob", server, pin, "Bob"));
        wa.show();
        wb.show();
        CHECK(waitFor([&] { return wa.host()->online() && wb.host()->online(); }));
        shot(&wa, "1-empty");

        // Test pads, written by the test tool.
        QString padA = base + "/pad-a.img", padB = base + "/pad-b.img";
        int rc = QProcess::execute(QCoreApplication::applicationDirPath() + "/dcypher-mkpad",
                                   {QString::fromStdString(hex(wa.host()->m().account_id())),
                                    QString::fromStdString(hex(wb.host()->m().account_id())), "8", padA, padB});
        CHECK(rc == 0);

        importThroughDialog(wa, padA, "Bob", "2-import-dialog");
        importThroughDialog(wb, padB, "Alice", "");
        selectContact(wa, "Bob");
        selectContact(wb, "Alice");

        // Alice types two lines (Shift+Enter) and sends with Enter.
        auto* inA = wa.findChild<QPlainTextEdit*>();
        auto* sendA = byName<QPushButton>(&wa, "Send");
        CHECK(waitFor([&] { return inA->isEnabled(); }));
        inA->setFocus();
        QTest::keyClicks(inA, "Hello Bob");
        CHECK(sendA->isEnabled());
        QTest::keyClick(inA, Qt::Key_Return, Qt::ShiftModifier);
        QTest::keyClicks(inA, "second line");
        QTest::keyClick(inA, Qt::Key_Return);
        CHECK(inA->toPlainText().isEmpty());
        QString two = QStringLiteral("Hello Bob") + QChar::LineSeparator + QStringLiteral("second line");
        CHECK(conversationHas(wa, two));
        CHECK(waitFor([&] { return conversationHas(wb, two); }));
        CHECK(waitFor([&] { return lastMeta(wa).contains("delivered"); }));

        // Bob replies with markup and a right-to-left override: shown as plain
        // text, with the override character removed.
        auto* inB = wb.findChild<QPlainTextEdit*>();
        inB->setFocus();
        QTest::keyClicks(inB, "Hi <b>Alice</b> ");
        inB->insertPlainText(QString(QChar(0x202E)));  // keyClicks types ASCII only
        QTest::keyClicks(inB, "evil");
        QTest::keyClick(inB, Qt::Key_Return);
        CHECK(waitFor([&] { return conversationHas(wa, "Hi <b>Alice</b> evil"); }));
        CHECK(waitFor([&] { return lastMeta(wb).contains("delivered"); }));
        // Read receipts are off by default: the status stays "delivered".
        QTest::qWait(500);
        CHECK(lastMeta(wb).contains("delivered") && !lastMeta(wb).contains("read"));
        shot(&wa, "3-conversation");

        // Byte counter near the limit, and no send over 4,000 bytes.
        auto* counter = byName<QLabel>(&wa, "Message size");
        inA->setPlainText(QString(3700, 'x'));
        CHECK(counter->isVisible() && counter->text().startsWith("3,700"));
        CHECK(sendA->isEnabled());
        inA->setPlainText(QString(4001, 'x'));
        CHECK(!sendA->isEnabled());
        shot(&wa, "4-too-long");
        inA->clear();

        // Pad media removed: "Insert pad media", and Send is disabled.
        QString moved = padA + ".away";
        CHECK(QFile::rename(padA, moved));
        auto* notice = byName<QLabel>(&wa, "Notice");
        CHECK(waitFor([&] { return notice->isVisible() && notice->text().contains("Insert pad media"); }));
        inA->setPlainText("test");
        CHECK(!sendA->isEnabled());
        shot(&wa, "5-insert-media");
        CHECK(QFile::rename(moved, padA));
        CHECK(waitFor([&] { return !notice->isVisible(); }));
        CHECK(sendA->isEnabled());
        inA->clear();

        // The settings dialog opens with the account ID.
        {
            SettingsDialog sd(wa.host(), &wa);
            sd.show();
            auto* acct = byName<QLineEdit>(&sd, "Account ID");
            CHECK(acct && acct->text() == QString::fromStdString(hex(wa.host()->m().account_id())));
            shot(&sd, "6-settings");
        }

        wa.shutdown();
        wb.shutdown();
    }
    srv.stop();
    th.join();
    printf("%d of %d checks passed\n", g_checks - g_failed, g_checks);
    return g_failed ? 1 : 0;
}
