#include "import_dialog.h"

#include "common.h"
#include "media.h"
#include "pad_store.h"

#include <QCheckBox>
#include <QCloseEvent>
#include <QDialogButtonBox>
#include <QFileDialog>
#include <QFontDatabase>
#include <QFormLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QProgressBar>
#include <QPushButton>
#include <QVBoxLayout>

using namespace dcy;

namespace {

QLabel* plainLabel(const QString& text = QString()) {
    auto* l = new QLabel(text);
    l->setTextFormat(Qt::PlainText);
    l->setWordWrap(true);
    return l;
}

QString durationText(quint64 seconds) {
    if (seconds >= 3600) return QObject::tr("about %1 h %2 min left").arg(seconds / 3600).arg((seconds % 3600) / 60);
    if (seconds >= 60) return QObject::tr("about %1 min left").arg((seconds + 59) / 60);
    return QObject::tr("about %1 s left").arg(seconds);
}

}  // namespace

ImportDialog::ImportDialog(EngineHost* host, bool link, QWidget* parent)
    : QDialog(parent), host_(host), link_(link || host->role() == Role::Companion) {
    setWindowTitle(link_ ? tr("Import the desktop-companion pad") : tr("Import a pad"));
    auto* lay = new QVBoxLayout(this);

    auto* mediaBox = new QGroupBox(tr("Pad media"));
    auto* ml = new QVBoxLayout(mediaBox);
    list_ = new QListWidget;
    list_->setAccessibleName(tr("Inserted pad media"));
    list_->setMinimumHeight(90);
    ml->addWidget(list_);
    auto* mb = new QHBoxLayout;
    auto* refreshBtn = new QPushButton(tr("&Refresh"));
    auto* browseBtn = new QPushButton(tr("Other device or &file..."));
    mb->addWidget(refreshBtn);
    mb->addWidget(browseBtn);
    mb->addStretch();
    ml->addLayout(mb);
    lay->addWidget(mediaBox);

    auto* form = new QFormLayout;
    if (host_->role() == Role::Desktop) {
        linkBox_ = new QCheckBox(tr("This is the desktop-companion pad (for my companion device)"));
        linkBox_->setChecked(link_);
        form->addRow(QString(), linkBox_);
    }
    name_ = new QLineEdit;
    name_->setMaxLength(64);
    name_->setAccessibleName(tr("Contact name"));
    form->addRow(tr("Contact &name:"), name_);
    lay->addLayout(form);

    auto* check = new QGroupBox(tr("Check code"));
    auto* cl = new QVBoxLayout(check);
    info_ = plainLabel(tr("Select the pad media."));
    cl->addWidget(info_);
    words_ = plainLabel();
    QFont big = QFontDatabase::systemFont(QFontDatabase::FixedFont);
    big.setPointSizeF(big.pointSizeF() * 1.6);
    big.setBold(true);
    words_->setFont(big);
    words_->setAccessibleName(tr("Check code"));
    words_->setFocusPolicy(Qt::TabFocus);
    words_->setTextInteractionFlags(Qt::TextSelectableByKeyboard);
    cl->addWidget(words_);
    confirm_ = new QCheckBox(tr("The code &matches the code from the pad generator"));
    confirm_->setEnabled(false);
    cl->addWidget(confirm_);
    auto* warn = plainLabel(tr("If the code is different, do not use the pad."));
    cl->addWidget(warn);
    lay->addWidget(check);

    bar_ = new QProgressBar;
    bar_->setRange(0, 1000);
    bar_->setValue(0);
    bar_->setAccessibleName(tr("Import progress"));
    bar_->setFormat(QStringLiteral("%p%"));
    bar_->hide();
    lay->addWidget(bar_);
    timeLeft_ = plainLabel();
    timeLeft_->hide();
    lay->addWidget(timeLeft_);

    auto* buttons = new QDialogButtonBox;
    importBtn_ = buttons->addButton(tr("&Import"), QDialogButtonBox::AcceptRole);
    closeBtn_ = buttons->addButton(QDialogButtonBox::Cancel);
    lay->addWidget(buttons);

    connect(refreshBtn, &QPushButton::clicked, this, &ImportDialog::refresh);
    connect(browseBtn, &QPushButton::clicked, this, &ImportDialog::browse);
    connect(list_, &QListWidget::currentItemChanged, this, [this](QListWidgetItem* it) {
        if (it) selectPath(it->data(Qt::UserRole).toString());
    });
    if (linkBox_)
        connect(linkBox_, &QCheckBox::toggled, this, [this](bool on) {
            link_ = on;
            if (!path_.isEmpty()) selectPath(path_);
        });
    connect(confirm_, &QCheckBox::toggled, this, &ImportDialog::updateButtons);
    connect(importBtn_, &QPushButton::clicked, this, &ImportDialog::start);
    connect(closeBtn_, &QPushButton::clicked, this, [this] {
        if (!running()) return QDialog::reject();
        cancel_ = true;  // Stop: the dialog stays open
        closeBtn_->setEnabled(false);
        timeLeft_->setText(tr("Stopping..."));
    });

    refresh();
    updateButtons();
    setMinimumWidth(560);
}

ImportDialog::~ImportDialog() {
    cancel_ = true;
    if (worker_.joinable()) worker_.join();
    host_->setBusy(false);
}

void ImportDialog::refresh() {
    if (running()) return;
    list_->clear();
    std::vector<MediaCandidate> found;
    gui::guarded(this, windowTitle(), [&] { found = host_->m().rescan_media(); });
    for (auto& c : found) {
        if (!c.for_us || c.imported) continue;
        QString label = QStringLiteral("%1  (pad %2, %3 MB)%4")
                            .arg(gui::qs(c.path), gui::qs(hex(c.header.pad_id).substr(0, 8)))
                            .arg(double(c.header.pad_len) / 1e6, 0, 'f', 0)
                            .arg(c.words.empty() ? tr(", import started before") : QString());
        auto* it = new QListWidgetItem(label, list_);
        it->setData(Qt::UserRole, gui::qs(c.path));
    }
    if (list_->count() == 0) {
        auto* it = new QListWidgetItem(tr("No new pad media found. Insert the media, or use \"Other device or file\"."), list_);
        it->setFlags(Qt::NoItemFlags);
    }
}

void ImportDialog::browse() {
    QFileDialog d(this, tr("Select the pad media"), QStringLiteral("/dev/disk/by-id"));
    d.setOption(QFileDialog::DontUseNativeDialog);  // the native dialog hides device files
    d.setOption(QFileDialog::DontResolveSymlinks);
    d.setFilter(QDir::AllEntries | QDir::System | QDir::Hidden | QDir::NoDotAndDotDot);
    d.setFileMode(QFileDialog::ExistingFile);
    if (d.exec() != QDialog::Accepted || d.selectedFiles().isEmpty()) return;
    QString path = d.selectedFiles().first();
    list_->clearSelection();
    selectPath(path);
}

void ImportDialog::selectPath(const QString& path) {
    if (running()) return;
    path_.clear();
    needConfirm_ = false;
    confirm_->setChecked(false);
    confirm_->setEnabled(false);
    words_->clear();
    MediaCandidate c;
    try {
        c = host_->m().check_import(path.toStdString(), link_);
    } catch (const std::exception& e) {
        info_->setText(tr("%1: %2").arg(path, gui::qs(e.what())));
        updateButtons();
        return;
    }
    path_ = path;
    info_->setText(tr("%1\nPad %2, %3 MB, %4 messages for each direction.")
                       .arg(path, gui::qs(hex(c.header.pad_id).substr(0, 8)))
                       .arg(double(c.header.pad_len) / 1e6, 0, 'f', 1)
                       .arg(gui::grouped(c.header.slots())));
    if (!c.words.empty()) {
        needConfirm_ = true;
        words_->setText(gui::qs(c.words));
        confirm_->setEnabled(true);
    } else {
        words_->setText(tr("This import was started before. It continues now."));
    }
    updateButtons();
}

void ImportDialog::updateButtons() {
    importBtn_->setEnabled(!running() && !path_.isEmpty() && (!needConfirm_ || confirm_->isChecked()));
}

void ImportDialog::start() {
    if (running() || path_.isEmpty()) return;
    cancel_ = false;
    host_->setBusy(true);
    list_->setEnabled(false);
    name_->setEnabled(false);
    confirm_->setEnabled(false);
    if (linkBox_) linkBox_->setEnabled(false);
    bar_->show();
    timeLeft_->show();
    timeLeft_->setText(tr("Importing. Do not remove the media."));
    closeBtn_->setText(tr("&Stop"));
    t0_ = now_ms();
    updateButtons();

    std::string path = path_.toStdString();
    Vault* vault = &host_->m().vault();
    worker_ = std::thread([this, path, vault] {
        QString error;
        uint64_t last = 0;
        try {
            Media media(path);
            PadStore::import(media, *vault, [&](uint64_t done, uint64_t total) {
                uint64_t now = now_ms();
                if (now - last >= 250 || done == total) {
                    last = now;
                    QMetaObject::invokeMethod(this, [this, done, total] { progress(done, total); }, Qt::QueuedConnection);
                }
                return !cancel_.load();
            });
        } catch (const std::exception& e) {
            error = gui::qs(e.what());
        }
        bool cancelled = cancel_.load();
        QMetaObject::invokeMethod(this, [this, error, cancelled] { finished(error, cancelled); }, Qt::QueuedConnection);
    });
}

void ImportDialog::progress(quint64 done, quint64 total) {
    if (!total) return;
    bar_->setValue(int(1000.0 * double(done) / double(total)));
    quint64 elapsed = now_ms() - t0_;
    if (done > 0 && elapsed > 2000) {
        double rate = double(done) / double(elapsed);  // bytes per ms
        timeLeft_->setText(tr("Importing. Do not remove the media. %1.").arg(durationText(quint64(double(total - done) / rate / 1000))));
    }
}

void ImportDialog::finished(QString error, bool cancelled) {
    if (worker_.joinable()) worker_.join();
    host_->setBusy(false);
    closeBtn_->setText(tr("Cancel"));
    closeBtn_->setEnabled(true);
    list_->setEnabled(true);
    name_->setEnabled(true);
    if (linkBox_) linkBox_->setEnabled(true);
    if (closeWhenStopped_) {
        QDialog::reject();
        return;
    }
    if (cancelled || !error.isEmpty()) {
        timeLeft_->setText(cancelled ? tr("Import stopped. Run the import again to continue where it stopped.")
                                     : tr("Import failed: %1").arg(error));
        updateButtons();
        return;
    }
    bar_->setValue(1000);
    bool ok = gui::guarded(this, windowTitle(), [&] {
        std::string path = path_.toStdString();
        host_->m().add_media_path(path);
        contact_ = gui::idToBytes(host_->m().finish_import(path, name_->text().trimmed().toStdString(), link_));
    });
    if (!ok) {
        timeLeft_->setText(tr("The pad is bound, but it was not added. See the message."));
        updateButtons();
        return;
    }
    QDialog::accept();
}

void ImportDialog::reject() {
    if (running()) {
        // Stop safely: the worker finishes the current chunk first.
        cancel_ = true;
        closeWhenStopped_ = true;
        closeBtn_->setEnabled(false);
        timeLeft_->setText(tr("Stopping..."));
        return;
    }
    QDialog::reject();
}

void ImportDialog::closeEvent(QCloseEvent* e) {
    if (running()) {
        e->ignore();
        reject();
        return;
    }
    QDialog::closeEvent(e);
}
