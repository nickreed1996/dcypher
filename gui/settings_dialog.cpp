#include "settings_dialog.h"

#include "common.h"

#include <QCheckBox>
#include <QComboBox>
#include <QDialogButtonBox>
#include <QFontDatabase>
#include <QFormLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QSpinBox>
#include <QTabWidget>
#include <QVBoxLayout>

using namespace dcy;

namespace {

QLabel* note(const QString& text) {
    auto* l = new QLabel(text);
    l->setTextFormat(Qt::PlainText);
    l->setWordWrap(true);
    return l;
}

}  // namespace

SettingsDialog::SettingsDialog(EngineHost* host, QWidget* parent) : QDialog(parent), host_(host) {
    setWindowTitle(tr("Settings"));
    Messenger& m = host_->m();
    auto* lay = new QVBoxLayout(this);
    auto* tabs = new QTabWidget;
    tabs->setAccessibleName(tr("Settings pages"));
    lay->addWidget(tabs);

    // --- General -----------------------------------------------------------
    auto* general = new QWidget;
    auto* gf = new QFormLayout(general);
    name0_ = m.setting("display_name");
    name_ = new QLineEdit(gui::qs(name0_));
    name_->setMaxLength(64);
    name_->setAccessibleName(tr("Display name"));
    gf->addRow(tr("Display &name:"), name_);
    gf->addRow(QString(), note(tr("Your contacts get the name inside encrypted messages. It never goes to the server.")));
    auto* account = new QLineEdit(gui::qs(hex(m.account_id())));
    account->setReadOnly(true);
    account->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    account->setAccessibleName(tr("Account ID"));
    gf->addRow(tr("Account &ID:"), account);
    gf->addRow(QString(), note(tr("Give this ID to the pad generator when you make a pad with a contact.")));
    QString role = host_->role() == Role::Companion ? tr("companion device") : tr("desktop");
    QString keys = host_->mode() == KeyMode::Tpm       ? tr("TPM")
                   : host_->mode() == KeyMode::TpmPass ? tr("TPM and passphrase")
                                                       : tr("passphrase");
    gf->addRow(tr("Role:"), note(role));
    gf->addRow(tr("Key storage:"), note(keys));
    tabs->addTab(general, tr("&General"));

    // --- Privacy -----------------------------------------------------------
    auto* privacy = new QWidget;
    auto* pf = new QFormLayout(privacy);
    receipts_ = new QCheckBox(tr("Send &read receipts"));
    receipts_->setChecked(m.setting_int("read_receipts") != 0);
    pf->addRow(QString(), receipts_);
    pf->addRow(QString(), note(tr("Off by default. When on, contacts see when you read their messages.")));
    defTimer_ = new QComboBox;
    defTimer_->setAccessibleName(tr("Default disappearing-message timer"));
    gui::fillTimerBox(defTimer_, uint32_t(m.setting_int("default_timer")));
    pf->addRow(tr("Default &timer for new contacts:"), defTimer_);
    idle_ = new QSpinBox;
    idle_->setRange(0, 1440);
    idle_->setSuffix(tr(" min"));
    idle_->setSpecialValueText(tr("off"));
    idle_->setValue(int(m.setting_int("idle_lock") / 60));
    idle_->setAccessibleName(tr("Lock after idle time, minutes"));
    idle_->setEnabled(host_->canLock());
    pf->addRow(tr("&Lock after idle time:"), idle_);
    if (!host_->canLock())
        pf->addRow(QString(), note(tr("The app lock needs a passphrase. This profile uses the TPM only.")));
    tabs->addTab(privacy, tr("&Privacy"));

    // --- Server ------------------------------------------------------------
    auto* server = new QWidget;
    auto* sf = new QFormLayout(server);
    server0_ = server_settings(m);
    server_ = new QLineEdit(gui::qs(server0_.server));
    server_->setPlaceholderText(tr("relay.example.org:8443"));
    server_->setAccessibleName(tr("Server, host and port"));
    pin_ = new QLineEdit(gui::qs(server0_.pin));
    pin_->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    pin_->setAccessibleName(tr("Server key pin"));
    socks_ = new QLineEdit(gui::qs(server0_.socks));
    socks_->setPlaceholderText(tr("optional, for example 127.0.0.1:9050 for Tor"));
    socks_->setAccessibleName(tr("SOCKS5 proxy"));
    sf->addRow(tr("&Server:"), server_);
    sf->addRow(tr("&Key pin:"), pin_);
    sf->addRow(tr("SOC&KS5 proxy:"), socks_);
    tabs->addTab(server, tr("&Server"));

    // --- Pads --------------------------------------------------------------
    auto* padsPage = new QWidget;
    auto* pl = new QVBoxLayout(padsPage);
    pl->addWidget(note(tr("Destroy a pad if you or your contact lost a computer or pad media. "
                          "This shreds all unused pad bytes for that contact. You cannot undo it.")));
    auto* row = new QHBoxLayout;
    pads_ = new QComboBox;
    pads_->setAccessibleName(tr("Contact whose pad to destroy"));
    auto* destroyBtn = new QPushButton(tr("&Destroy pad..."));
    row->addWidget(pads_, 1);
    row->addWidget(destroyBtn);
    pl->addLayout(row);
    pl->addSpacing(24);
    auto* danger = new QGroupBox(tr("Panic wipe"));
    auto* dl = new QVBoxLayout(danger);
    dl->addWidget(note(tr("Deletes the key tables, the master key and all messages on this computer at once. "
                          "Without the keys, the bound pad media is useless. The program closes.")));
    auto* panicBtn = new QPushButton(tr("&Panic wipe..."));
    dl->addWidget(panicBtn, 0, Qt::AlignLeft);
    pl->addWidget(danger);
    pl->addStretch();
    tabs->addTab(padsPage, tr("P&ads"));
    fillPads();

    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
    lay->addWidget(buttons);
    connect(buttons, &QDialogButtonBox::accepted, this, &SettingsDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, this, &SettingsDialog::reject);
    connect(destroyBtn, &QPushButton::clicked, this, &SettingsDialog::destroySelected);
    connect(panicBtn, &QPushButton::clicked, this, [this] {
        if (!gui::confirmTyped(this, tr("Panic wipe"),
                               tr("This deletes all keys, pads and messages on this computer now."), QStringLiteral("PANIC")))
            return;
        panic_ = true;
        QDialog::accept();
    });
    setMinimumWidth(560);
}

void SettingsDialog::fillPads() {
    pads_->clear();
    for (auto& c : host_->m().contacts()) {
        if (c.destroyed || c.kind == ContactKind::Virtual) continue;
        QString label = gui::qs(c.name);
        if (c.kind == ContactKind::Link) label += tr(" (desktop-companion link)");
        pads_->addItem(label, gui::idToBytes(c.id));
    }
    pads_->setEnabled(pads_->count() > 0);
}

void SettingsDialog::destroySelected() {
    if (pads_->currentIndex() < 0) return;
    QString name = pads_->currentText();
    if (!gui::confirmTyped(this, tr("Destroy pad"),
                           tr("Destroy the pad for %1? This shreds all unused pad bytes. You cannot undo it.").arg(name),
                           QStringLiteral("DESTROY")))
        return;
    Id16 id = gui::bytesToId(pads_->currentData().toByteArray());
    if (gui::guarded(this, tr("Destroy pad"), [&] { host_->m().destroy_pad(id); }))
        QMessageBox::information(this, tr("Destroy pad"), tr("The pad for %1 is destroyed.").arg(name));
    fillPads();
}

void SettingsDialog::accept() {
    Messenger& m = host_->m();
    ServerSettings s{server_->text().trimmed().toStdString(), pin_->text().trimmed().toLower().toStdString(),
                     socks_->text().trimmed().toStdString()};
    bool serverChanged = s.server != server0_.server || s.pin != server0_.pin || s.socks != server0_.socks;
    bool ok = gui::guarded(this, windowTitle(), [&] {
        if (serverChanged) check_server_settings(s);
        std::string name = name_->text().trimmed().toStdString();
        if (name != name0_) m.set_display_name(name);
        m.set_setting("read_receipts", receipts_->isChecked() ? "1" : "0");
        m.set_setting("default_timer", std::to_string(defTimer_->currentData().toUInt()));
        if (host_->canLock()) m.set_setting("idle_lock", std::to_string(idle_->value() * 60));
        if (serverChanged) {
            store_server_settings(m, s);
            host_->restartNetwork();
        }
    });
    if (ok) QDialog::accept();
}
