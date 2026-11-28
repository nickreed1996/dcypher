// UnlockDialog: makes a new profile (first start) or unlocks an existing one
// with its passphrase. On success it holds an open EngineHost.
#pragma once
#include "engine_host.h"

#include <QDialog>

class QButtonGroup;
class QComboBox;
class QLabel;
class QLineEdit;
class QRadioButton;

class UnlockDialog : public QDialog {
    Q_OBJECT
public:
    // `defaultRole` is used for a new profile only.
    UnlockDialog(dcy::ProfileConfig cfg, dcy::Role defaultRole, QWidget* parent = nullptr);

    bool isSetup() const { return setup_; }
    std::unique_ptr<EngineHost> takeHost() { return std::move(host_); }

    void accept() override;

private:
    void buildSetup(dcy::Role defaultRole);
    void buildUnlock();
    void updateSetup();
    void doSetup();
    void doUnlock();
    void showError(const QString& text);

    dcy::ProfileConfig cfg_;
    bool setup_;
    dcy::KeyMode mode_ = dcy::KeyMode::Tpm;
    dcy::Role role_ = dcy::Role::Desktop;
    std::unique_ptr<EngineHost> host_;

    QLabel* error_ = nullptr;
    QComboBox* roleBox_ = nullptr;
    QButtonGroup* modeGroup_ = nullptr;
    QRadioButton* tpmOnly_ = nullptr;
    QRadioButton* tpmPass_ = nullptr;
    QRadioButton* passOnly_ = nullptr;
    QLineEdit* pass1_ = nullptr;
    QLineEdit* pass2_ = nullptr;
    QLineEdit* server_ = nullptr;
    QLineEdit* pin_ = nullptr;
    QLineEdit* socks_ = nullptr;
};
