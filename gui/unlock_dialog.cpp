#include "unlock_dialog.h"

#include "common.h"

#include <QApplication>
#include <QButtonGroup>
#include <QComboBox>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QGroupBox>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QRadioButton>
#include <QVBoxLayout>

using namespace dcy;

namespace {

// Takes the text out of a password field and clears the field.
std::string takeSecret(QLineEdit* e) {
    std::string s = e->text().toStdString();
    e->clear();
    return s;
}

struct WaitCursor {
    WaitCursor() { QApplication::setOverrideCursor(Qt::WaitCursor); }
    ~WaitCursor() { QApplication::restoreOverrideCursor(); }
};

QLineEdit* passwordField(const QString& accessibleName) {
    auto* e = new QLineEdit;
    e->setEchoMode(QLineEdit::Password);
    e->setAccessibleName(accessibleName);
    return e;
}

}  // namespace

UnlockDialog::UnlockDialog(ProfileConfig cfg, Role defaultRole, QWidget* parent)
    : QDialog(parent), cfg_(std::move(cfg)) {
    auto mode = profile_mode(cfg_.dir);
    setup_ = !mode;
    if (mode) {
        mode_ = *mode;
        role_ = profile_role(cfg_.dir, defaultRole);
    }
    setWindowTitle(setup_ ? tr("DCypher: new profile") : tr("DCypher: unlock"));
    if (setup_) buildSetup(defaultRole);
    else buildUnlock();
}

void UnlockDialog::showError(const QString& text) {
    error_->setText(text);
    error_->setVisible(!text.isEmpty());
    if (!text.isEmpty()) error_->setFocus();
}

void UnlockDialog::buildUnlock() {
    auto* lay = new QVBoxLayout(this);
    auto* title = new QLabel(tr("Enter the passphrase to unlock DCypher."));
    title->setTextFormat(Qt::PlainText);
    lay->addWidget(title);
    auto* where = new QLabel(tr("Profile: %1").arg(gui::qs(cfg_.dir)));
    where->setTextFormat(Qt::PlainText);
    where->setEnabled(false);
    lay->addWidget(where);

    auto* form = new QFormLayout;
    pass1_ = passwordField(tr("Passphrase"));
    form->addRow(tr("&Passphrase:"), pass1_);
    lay->addLayout(form);

    error_ = new QLabel;
    error_->setTextFormat(Qt::PlainText);
    error_->setWordWrap(true);
    error_->setStyleSheet("color: #c62828;");
    error_->setFocusPolicy(Qt::TabFocus);
    error_->setAccessibleName(tr("Error"));
    error_->hide();
    lay->addWidget(error_);

    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
    buttons->button(QDialogButtonBox::Ok)->setText(tr("&Unlock"));
    buttons->button(QDialogButtonBox::Cancel)->setText(tr("&Quit"));
    connect(buttons, &QDialogButtonBox::accepted, this, &UnlockDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, this, &UnlockDialog::reject);
    lay->addWidget(buttons);
    pass1_->setFocus();
    setMinimumWidth(420);
}

void UnlockDialog::buildSetup(Role defaultRole) {
    auto* lay = new QVBoxLayout(this);
    auto* intro = new QLabel(tr("This computer has no DCypher profile yet. Choose how to protect it.\n"
                                "You can change the server later in Settings. You cannot change the key storage."));
    intro->setTextFormat(Qt::PlainText);
    intro->setWordWrap(true);
    lay->addWidget(intro);

    auto* form = new QFormLayout;
    roleBox_ = new QComboBox;
    roleBox_->addItem(tr("Desktop (holds the contact pads)"), int(Role::Desktop));
    roleBox_->addItem(tr("Companion device (holds the desktop-companion pad only)"), int(Role::Companion));
    roleBox_->setCurrentIndex(defaultRole == Role::Companion ? 1 : 0);
    roleBox_->setAccessibleName(tr("Device role"));
    form->addRow(tr("Device &role:"), roleBox_);
    lay->addLayout(form);

    auto* keys = new QGroupBox(tr("Key storage"));
    auto* kl = new QVBoxLayout(keys);
    tpmOnly_ = new QRadioButton(tr("&TPM only: unlocks with no passphrase"));
    tpmPass_ = new QRadioButton(tr("TPM and a passphrase: second factor and app &lock (recommended)"));
    passOnly_ = new QRadioButton(tr("Passphrase &only: for a computer with no TPM"));
    modeGroup_ = new QButtonGroup(this);
    modeGroup_->addButton(tpmOnly_, int(KeyMode::Tpm));
    modeGroup_->addButton(tpmPass_, int(KeyMode::TpmPass));
    modeGroup_->addButton(passOnly_, int(KeyMode::Pass));
    for (auto* b : {tpmOnly_, tpmPass_, passOnly_}) kl->addWidget(b);
    if (!tpm_supported()) {
        auto* note = new QLabel(tr("This build has no TPM support."));
        note->setTextFormat(Qt::PlainText);
        kl->addWidget(note);
    }
    lay->addWidget(keys);

    auto* pf = new QFormLayout;
    pass1_ = passwordField(tr("New passphrase"));
    pass2_ = passwordField(tr("Passphrase again"));
    pf->addRow(tr("New &passphrase:"), pass1_);
    pf->addRow(tr("Passphrase &again:"), pass2_);
    lay->addLayout(pf);

    auto* net = new QGroupBox(tr("Relay server"));
    auto* nf = new QFormLayout(net);
    server_ = new QLineEdit;
    server_->setPlaceholderText(tr("relay.example.org:8443"));
    server_->setAccessibleName(tr("Server, host and port"));
    pin_ = new QLineEdit;
    pin_->setPlaceholderText(tr("64 hex characters from dcypher-server --gen-cert"));
    pin_->setAccessibleName(tr("Server key pin"));
    socks_ = new QLineEdit;
    socks_->setPlaceholderText(tr("optional, for example 127.0.0.1:9050 for Tor"));
    socks_->setAccessibleName(tr("SOCKS5 proxy"));
    nf->addRow(tr("&Server:"), server_);
    nf->addRow(tr("&Key pin:"), pin_);
    nf->addRow(tr("SOC&KS5 proxy:"), socks_);
    lay->addWidget(net);

    error_ = new QLabel;
    error_->setTextFormat(Qt::PlainText);
    error_->setWordWrap(true);
    error_->setStyleSheet("color: #c62828;");
    error_->setFocusPolicy(Qt::TabFocus);
    error_->setAccessibleName(tr("Error"));
    error_->hide();
    lay->addWidget(error_);

    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
    buttons->button(QDialogButtonBox::Ok)->setText(tr("&Create profile"));
    buttons->button(QDialogButtonBox::Cancel)->setText(tr("&Quit"));
    connect(buttons, &QDialogButtonBox::accepted, this, &UnlockDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, this, &UnlockDialog::reject);
    lay->addWidget(buttons);

    connect(roleBox_, &QComboBox::currentIndexChanged, this, &UnlockDialog::updateSetup);
    connect(modeGroup_, &QButtonGroup::idClicked, this, &UnlockDialog::updateSetup);
    (tpm_supported() && defaultRole == Role::Desktop ? tpmPass_ : passOnly_)->setChecked(true);
    updateSetup();
    setMinimumWidth(560);
}

void UnlockDialog::updateSetup() {
    bool companion = Role(roleBox_->currentData().toInt()) == Role::Companion;
    bool tpm = tpm_supported() && !companion;
    tpmOnly_->setEnabled(tpm);
    tpmPass_->setEnabled(tpm);
    if (!tpm && !passOnly_->isChecked()) passOnly_->setChecked(true);
    bool needPass = KeyMode(modeGroup_->checkedId()) != KeyMode::Tpm;
    pass1_->setEnabled(needPass);
    pass2_->setEnabled(needPass);
}

void UnlockDialog::accept() {
    showError(QString());
    try {
        if (setup_) doSetup();
        else doUnlock();
    } catch (const std::exception& e) {
        host_.reset();
        showError(gui::qs(e.what()));
        return;
    }
    QDialog::accept();
}

void UnlockDialog::doUnlock() {
    std::string pass = takeSecret(pass1_);
    if (pass.empty()) throw Error("Enter the passphrase.");
    WaitCursor wait;
    auto sealer = open_sealer(cfg_, mode_, role_, pass);
    try {
        host_ = std::make_unique<EngineHost>(cfg_, role_, mode_, std::move(sealer));
    } catch (const Error& e) {
        throw Error(std::string("The passphrase is not correct, or the keys of this profile are not available (") +
                    e.what() + ").");
    }
}

void UnlockDialog::doSetup() {
    role_ = Role(roleBox_->currentData().toInt());
    mode_ = KeyMode(modeGroup_->checkedId());
    ServerSettings s{server_->text().trimmed().toStdString(), pin_->text().trimmed().toLower().toStdString(),
                     socks_->text().trimmed().toStdString()};
    check_server_settings(s);
    std::string a, b;
    if (needs_passphrase(mode_)) {
        a = takeSecret(pass1_);
        b = takeSecret(pass2_);
        bool same = a == b;
        sodium_memzero(&b[0], b.size());
        if (!same) {
            sodium_memzero(&a[0], a.size());
            throw Error("The two passphrases are not the same.");
        }
    }
    WaitCursor wait;
    auto sealer = create_profile(cfg_, mode_, role_, a);
    host_ = std::make_unique<EngineHost>(cfg_, role_, mode_, std::move(sealer));
    store_server_settings(host_->m(), s);
}
