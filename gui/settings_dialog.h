// SettingsDialog (Section 9): app lock, default timer, read receipts, display
// name, server, Destroy pad (per contact) and panic wipe.
#pragma once
#include "engine_host.h"

#include <QDialog>

class QCheckBox;
class QComboBox;
class QLineEdit;
class QSpinBox;

class SettingsDialog : public QDialog {
    Q_OBJECT
public:
    explicit SettingsDialog(EngineHost* host, QWidget* parent = nullptr);
    bool panicRequested() const { return panic_; }
    void accept() override;

private:
    void fillPads();
    void destroySelected();

    EngineHost* host_;
    bool panic_ = false;
    std::string name0_;
    dcy::ServerSettings server0_;

    QLineEdit* name_;
    QCheckBox* receipts_;
    QComboBox* defTimer_;
    QSpinBox* idle_;
    QLineEdit* server_;
    QLineEdit* pin_;
    QLineEdit* socks_;
    QComboBox* pads_;
};
