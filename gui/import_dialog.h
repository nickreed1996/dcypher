// ImportDialog: imports and binds a pad (Sections 5.2 and 8.1, UI in Section 9).
//
// The user selects the media, compares the 6-word check code with the code
// from the pad generator, and confirms it. The import reads every byte of the
// pad (about 24 minutes for 128 GB) on a worker thread, with progress and time
// left. Cancel stops it safely; a later import continues where it stopped.
#pragma once
#include "engine_host.h"

#include <QDialog>

#include <atomic>
#include <thread>

class QCheckBox;
class QLabel;
class QLineEdit;
class QListWidget;
class QProgressBar;
class QPushButton;

class ImportDialog : public QDialog {
    Q_OBJECT
public:
    ImportDialog(EngineHost* host, bool link, QWidget* parent = nullptr);
    ~ImportDialog() override;

    bool running() const { return worker_.joinable(); }
    QByteArray contactId() const { return contact_; }

    void reject() override;

protected:
    void closeEvent(QCloseEvent* e) override;

private:
    void refresh();
    void browse();
    void selectPath(const QString& path);
    void updateButtons();
    void start();
    void progress(quint64 done, quint64 total);
    void finished(QString error, bool cancelled);

    EngineHost* host_;
    bool link_;
    QString path_;
    bool needConfirm_ = false;
    QByteArray contact_;
    std::thread worker_;
    std::atomic<bool> cancel_{false};
    bool closeWhenStopped_ = false;
    quint64 t0_ = 0;

    QListWidget* list_;
    QCheckBox* linkBox_ = nullptr;
    QLineEdit* name_;
    QLabel* info_;
    QLabel* words_;
    QCheckBox* confirm_;
    QProgressBar* bar_;
    QLabel* timeLeft_;
    QPushButton* importBtn_;
    QPushButton* closeBtn_;
};
