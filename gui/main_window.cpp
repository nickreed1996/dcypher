#include "main_window.h"

#include "common.h"
#include "conversation_view.h"
#include "import_dialog.h"
#include "settings_dialog.h"

#include <QAction>
#include <QApplication>
#include <QCloseEvent>
#include <QComboBox>
#include <QHBoxLayout>
#include <QInputDialog>
#include <QKeyEvent>
#include <QLabel>
#include <QListWidget>
#include <QMenu>
#include <QMenuBar>
#include <QPainter>
#include <QPlainTextEdit>
#include <QProcess>
#include <QPushButton>
#include <QSplitter>
#include <QStackedWidget>
#include <QStatusBar>
#include <QToolButton>
#include <QVBoxLayout>

using namespace dcy;

namespace {

constexpr int kCounterFrom = int(MAX_BODY) - 400;  // show the byte counter near the limit

QLabel* plainLabel(const QString& text = QString()) {
    auto* l = new QLabel(text);
    l->setTextFormat(Qt::PlainText);
    return l;
}

// A small round status icon. The status is always in the text too, not only
// in the color (WCAG 1.4.1).
QIcon dot(const QColor& c) {
    QPixmap pm(14, 14);
    pm.fill(Qt::transparent);
    QPainter p(&pm);
    p.setRenderHint(QPainter::Antialiasing);
    p.setPen(QPen(c.darker(140), 1));
    p.setBrush(c);
    p.drawEllipse(QRectF(1.5, 1.5, 11, 11));
    return QIcon(pm);
}

QString padStatus(const ContactInfo& c, QIcon* icon) {
    static const QIcon ok = dot(QColor(46, 160, 67)), warn = dot(QColor(230, 160, 0)), gone = dot(QColor(140, 140, 140));
    if (c.destroyed) {
        *icon = gone;
        return QObject::tr("pad destroyed");
    }
    if (!c.media_present) {
        *icon = warn;
        return QObject::tr("insert pad media");
    }
    if (c.send_left * 10 <= c.slots) {
        *icon = warn;
        return QObject::tr("pad low");
    }
    *icon = ok;
    return QObject::tr("pad ok");
}

}  // namespace

MainWindow::MainWindow(std::unique_ptr<EngineHost> host, QWidget* parent) : QMainWindow(parent), host_(std::move(host)) {
    setWindowTitle(host_->role() == Role::Companion ? tr("DCypher (companion)") : tr("DCypher"));
    auto* split = new QSplitter;
    split->addWidget(buildContacts());
    split->addWidget(buildConversation());
    split->setStretchFactor(0, 0);
    split->setStretchFactor(1, 1);
    split->setSizes({280, 620});
    split->setChildrenCollapsible(false);
    setCentralWidget(split);
    buildMenus();

    netLabel_ = plainLabel();
    netLabel_->setAccessibleName(tr("Connection status"));
    statusBar()->addPermanentWidget(netLabel_);

    connect(host_.get(), &EngineHost::engineEvent, this, &MainWindow::onEngineEvent);
    connect(host_.get(), &EngineHost::onlineChanged, this, &MainWindow::updateNetStatus);
    connect(host_.get(), &EngineHost::networkProblemChanged, this, &MainWindow::updateNetStatus);
    host_->startNetwork();
    updateNetStatus();
    refreshContacts();
    refreshConversation();
    resize(960, 640);
}

MainWindow::~MainWindow() { shutdown(); }

void MainWindow::shutdown() {
    if (!host_) return;
    disconnect(host_.get(), nullptr, this, nullptr);
    host_->stop();
    host_.reset();
    drafts_.clear();
    if (conv_) conv_->messages()->clear();
    if (input_) input_->clear();
}

void MainWindow::wipeAndShutdown() {
    if (!host_) return;
    disconnect(host_.get(), nullptr, this, nullptr);
    host_->panicWipe();
    host_.reset();
    drafts_.clear();
    conv_->messages()->clear();
    input_->clear();
}

// ---------------------------------------------------------------------------
// Layout
// ---------------------------------------------------------------------------

void MainWindow::buildMenus() {
    QMenu* app = menuBar()->addMenu(tr("&DCypher"));
    QAction* imp = app->addAction(tr("&Import a pad..."), this, [this] { importPad(false); });
    imp->setShortcut(QKeySequence::New);
    if (host_->role() == Role::Desktop)
        app->addAction(tr("Import the desktop-&companion pad..."), this, [this] { importPad(true); });
    app->addSeparator();
    QAction* settings = app->addAction(tr("&Settings..."), this, &MainWindow::openSettings);
    settings->setShortcut(QKeySequence(Qt::CTRL | Qt::Key_Comma));
    lockAct_ = app->addAction(tr("&Lock"), this, [this] { Q_EMIT lockRequested(); });
    lockAct_->setShortcut(QKeySequence(Qt::CTRL | Qt::Key_L));
    lockAct_->setEnabled(host_->canLock());
    if (!host_->canLock()) lockAct_->setToolTip(tr("The app lock needs a passphrase."));
    app->addSeparator();
    QAction* quit = app->addAction(tr("&Quit"), this, [this] { Q_EMIT quitRequested(); });
    quit->setShortcut(QKeySequence::Quit);

    QMenu* conv = menuBar()->addMenu(tr("&Conversation"));
    QAction* focusContacts = conv->addAction(tr("Go to &contacts"), this, [this] { contacts_->setFocus(); });
    focusContacts->setShortcut(QKeySequence(Qt::ALT | Qt::Key_1));
    QAction* focusMsgs = conv->addAction(tr("Go to &messages"), this, [this] { conv_->setFocus(); });
    focusMsgs->setShortcut(QKeySequence(Qt::ALT | Qt::Key_2));
    QAction* focusInput = conv->addAction(tr("Go to &text field"), this, [this] { input_->setFocus(); });
    focusInput->setShortcut(QKeySequence(Qt::ALT | Qt::Key_3));
    conv->addSeparator();
    retryAct_ = conv->addAction(tr("&Retry sending"), this, &MainWindow::retry);
    retryAct_->setShortcut(QKeySequence(Qt::CTRL | Qt::Key_R));
    renameAct_ = conv->addAction(tr("Re&name contact..."), this, &MainWindow::renameContact);
    renameAct_->setShortcut(QKeySequence(Qt::Key_F2));
    destroyAct_ = conv->addAction(tr("&Destroy pad..."), this, &MainWindow::destroyPad);

    QMenu* help = menuBar()->addMenu(tr("&Help"));
    help->addAction(tr("&Keyboard shortcuts"), this, &MainWindow::showShortcuts)->setShortcut(QKeySequence::HelpContents);
    help->addAction(tr("&About DCypher"), this, &MainWindow::showAbout);

    details_->addAction(renameAct_);
    details_->addAction(destroyAct_);
}

QWidget* MainWindow::buildContacts() {
    auto* w = new QWidget;
    auto* lay = new QVBoxLayout(w);
    lay->setContentsMargins(6, 6, 0, 6);
    auto* head = new QHBoxLayout;
    auto* title = plainLabel(tr("Contacts"));
    QFont f = title->font();
    f.setBold(true);
    title->setFont(f);
    auto* add = new QToolButton;
    add->setText(QStringLiteral("+"));
    add->setToolTip(tr("Import a pad (Ctrl+N)"));
    add->setAccessibleName(tr("Import a pad"));
    head->addWidget(title);
    head->addStretch();
    head->addWidget(add);
    lay->addLayout(head);
    contacts_ = new QListWidget;
    contacts_->setAccessibleName(tr("Contacts"));
    contacts_->setIconSize(QSize(14, 14));
    contacts_->setMinimumWidth(220);
    contacts_->setSpacing(2);
    lay->addWidget(contacts_);
    connect(add, &QToolButton::clicked, this, [this] { importPad(false); });
    connect(contacts_, &QListWidget::currentItemChanged, this, [this](QListWidgetItem* it) {
        if (it) selectContact(it->data(Qt::UserRole).toByteArray());
    });
    return w;
}

QWidget* MainWindow::buildConversation() {
    stack_ = new QStackedWidget;

    auto* empty = plainLabel(tr("Select a contact, or import a pad with +."));
    empty->setAlignment(Qt::AlignCenter);
    empty->setWordWrap(true);
    stack_->addWidget(empty);

    auto* page = new QWidget;
    auto* lay = new QVBoxLayout(page);
    lay->setContentsMargins(6, 6, 6, 6);

    auto* head = new QHBoxLayout;
    auto* names = new QVBoxLayout;
    name_ = plainLabel();
    QFont nf = name_->font();
    nf.setBold(true);
    nf.setPointSizeF(nf.pointSizeF() * 1.2);
    name_->setFont(nf);
    name_->setAccessibleName(tr("Contact name"));
    pad_ = plainLabel();
    pad_->setAccessibleName(tr("Pad remaining"));
    names->addWidget(name_);
    names->addWidget(pad_);
    head->addLayout(names, 1);
    timerLabel_ = plainLabel(tr("&Timer:"));
    timer_ = new QComboBox;
    timer_->setAccessibleName(tr("Disappearing-message timer"));
    timer_->setToolTip(tr("Messages disappear this long after they are read."));
    timerLabel_->setBuddy(timer_);
    details_ = new QToolButton;
    details_->setText(tr("Details"));
    details_->setAccessibleName(tr("Contact details"));
    details_->setPopupMode(QToolButton::InstantPopup);
    head->addWidget(timerLabel_);
    head->addWidget(timer_);
    head->addWidget(details_);
    lay->addLayout(head);

    banner_ = new QFrame;
    banner_->setFrameShape(QFrame::StyledPanel);
    auto* bl = new QHBoxLayout(banner_);
    bl->setContentsMargins(8, 4, 8, 4);
    bannerText_ = plainLabel();
    bannerText_->setWordWrap(true);
    bannerText_->setAccessibleName(tr("Notice"));
    bannerText_->setFocusPolicy(Qt::TabFocus);
    retryBtn_ = new QPushButton(tr("&Retry"));
    retryBtn_->setToolTip(tr("Sends the same ciphertext again (Ctrl+R)"));
    bl->addWidget(bannerText_, 1);
    bl->addWidget(retryBtn_);
    banner_->hide();
    lay->addWidget(banner_);

    conv_ = new ConversationView;
    lay->addWidget(conv_, 1);

    linkNote_ = plainLabel(tr("This is the link to your companion device. Messages from the companion to your "
                              "contacts go through it. It carries no messages of its own."));
    linkNote_->setWordWrap(true);
    lay->addWidget(linkNote_);

    composer_ = new QWidget;
    auto* cl = new QHBoxLayout(composer_);
    cl->setContentsMargins(0, 0, 0, 0);
    input_ = new QPlainTextEdit;
    input_->setAccessibleName(tr("Message text"));
    input_->setAccessibleDescription(tr("Enter sends. Shift+Enter adds a new line."));
    input_->setPlaceholderText(tr("Type a message. Enter sends; Shift+Enter adds a new line."));
    input_->setTabChangesFocus(true);
    input_->setFixedHeight(input_->fontMetrics().lineSpacing() * 4 + 12);
    input_->installEventFilter(this);
    auto* right = new QVBoxLayout;
    send_ = new QPushButton(tr("&Send"));
    send_->setAccessibleName(tr("Send"));
    counter_ = plainLabel();
    counter_->setAccessibleName(tr("Message size"));
    counter_->setAlignment(Qt::AlignRight);
    right->addStretch();
    right->addWidget(counter_);
    right->addWidget(send_);
    cl->addWidget(input_, 1);
    cl->addLayout(right);
    lay->addWidget(composer_);
    stack_->addWidget(page);

    connect(send_, &QPushButton::clicked, this, &MainWindow::sendMessage);
    connect(retryBtn_, &QPushButton::clicked, this, &MainWindow::retry);
    connect(input_, &QPlainTextEdit::textChanged, this, &MainWindow::refreshComposer);
    connect(timer_, &QComboBox::activated, this, &MainWindow::timerChanged);
    return stack_;
}

// ---------------------------------------------------------------------------
// Engine events and refresh
// ---------------------------------------------------------------------------

bool MainWindow::canMarkRead() const { return isVisible() && isActiveWindow() && !isMinimized(); }

void MainWindow::onEngineEvent(int type, const QByteArray& contact, const QString& text) {
    if (!host_) return;
    bool current = !current_.isEmpty() && contact == current_;
    switch (Event::Type(type)) {
    case Event::NewMessage:
        if (!current || !canMarkRead()) notifyNewMessage();
        refreshContacts();
        if (current) refreshConversation();
        break;
    case Event::MessageChanged:
        if (current) refreshConversation();
        break;
    case Event::ContactsChanged:
        refreshContacts();
        refreshConversation();
        break;
    case Event::SendFailed:
        if (!contact.isEmpty()) sendFailed_[contact] = true;
        if (current) refreshConversation();
        statusBar()->showMessage(text, 15000);
        break;
    case Event::PadLow:
    case Event::MediaNeeded:
        refreshContacts();
        if (current) refreshConversation();
        statusBar()->showMessage(text, 15000);
        break;
    case Event::Notice: {
        QString who;
        if (!contact.isEmpty() && contact != QByteArray(16, '\0'))
            if (auto c = host_->m().contact(gui::bytesToId(contact))) who = gui::qs(c->name) + QStringLiteral(": ");
        statusBar()->showMessage(who + text, 15000);
        break;
    }
    }
}

// Queued, so that the list is never rebuilt inside one of its own signals.
void MainWindow::refreshContacts() {
    if (contactsQueued_) return;
    contactsQueued_ = true;
    QMetaObject::invokeMethod(this, [this] {
        contactsQueued_ = false;
        doRefreshContacts();
    }, Qt::QueuedConnection);
}

void MainWindow::doRefreshContacts() {
    if (!host_) return;
    std::vector<ContactInfo> list;
    try {
        list = host_->m().contacts();
    } catch (const std::exception& e) {
        statusBar()->showMessage(gui::qs(e.what()), 15000);
        return;
    }
    QSignalBlocker block(contacts_);
    contacts_->clear();
    QListWidgetItem* sel = nullptr;
    for (auto& c : list) {
        QIcon icon;
        QString status = padStatus(c, &icon);
        QString name = gui::qs(c.name);
        if (c.kind == ContactKind::Link) name += tr(" (companion link)");
        QString first = c.unread ? QStringLiteral("%1  (%2 new)").arg(name).arg(c.unread) : name;
        QString second = c.last_time ? QStringLiteral("%1 · %2").arg(gui::clockText(c.last_time), status) : status;
        auto* it = new QListWidgetItem(icon, first + QLatin1Char('\n') + second, contacts_);
        it->setData(Qt::UserRole, gui::idToBytes(c.id));
        QString acc = name + QStringLiteral(", ") + status;
        if (c.unread) acc += tr(", %1 new messages").arg(c.unread);
        if (c.last_time) acc += tr(", last message %1").arg(gui::clockText(c.last_time));
        it->setData(Qt::AccessibleTextRole, acc);
        if (c.unread) {
            QFont f = it->font();
            f.setBold(true);
            it->setFont(f);
        }
        if (gui::idToBytes(c.id) == current_) sel = it;
    }
    if (sel) contacts_->setCurrentItem(sel);
    if (list.empty()) {
        auto* it = new QListWidgetItem(tr("No contacts.\nUse + to import a pad."), contacts_);
        it->setFlags(Qt::NoItemFlags);
    }
}

void MainWindow::selectContact(const QByteArray& id) {
    if (id == current_) return;
    if (!current_.isEmpty()) {
        QString d = input_->toPlainText();
        if (d.isEmpty()) drafts_.remove(current_);
        else drafts_[current_] = d;
    }
    current_ = id;
    {
        QSignalBlocker block(input_);
        input_->setPlainText(drafts_.value(id));
    }
    conv_->messages()->clear();
    refreshConversation();
    conv_->scrollToBottom();
    refreshContacts();  // the unread count changed
}

void MainWindow::setBanner(const QString& text, bool retry, bool warning) {
    banner_->setVisible(!text.isEmpty());
    bannerText_->setText(text);
    retryBtn_->setVisible(retry);
    banner_->setStyleSheet(warning ? "QFrame { background: #fff4e5; color: #5d3a00; }" : QString());
}

void MainWindow::refreshConversation() {
    if (!host_ || current_.isEmpty()) {
        stack_->setCurrentIndex(0);
        canSend_ = false;
        retryAct_->setEnabled(false);
        renameAct_->setEnabled(false);
        destroyAct_->setEnabled(false);
        return;
    }
    Id16 id = gui::bytesToId(current_);
    std::optional<ContactInfo> c;
    std::vector<MessageInfo> msgs;
    try {
        c = host_->m().contact(id);
        if (c) msgs = host_->m().messages(id);
    } catch (const std::exception& e) {
        statusBar()->showMessage(gui::qs(e.what()), 15000);
        return;
    }
    if (!c) {
        current_.clear();
        refreshConversation();
        return;
    }
    stack_->setCurrentIndex(1);
    linkOpen_ = c->kind == ContactKind::Link;
    name_->setText(gui::qs(c->name));
    pad_->setText(gui::padRemainingText(*c));
    bool low = !c->destroyed && c->send_left * 10 <= c->slots;
    pad_->setStyleSheet(low ? "color: #b26a00; font-weight: bold;" : QString());

    timer_->setVisible(!linkOpen_);
    timerLabel_->setVisible(!linkOpen_);
    if (!linkOpen_) gui::fillTimerBox(timer_, c->timer);
    timer_->setEnabled(!c->destroyed);
    linkNote_->setVisible(linkOpen_);
    composer_->setVisible(!linkOpen_);
    renameAct_->setEnabled(true);
    destroyAct_->setEnabled(!c->destroyed && c->kind != ContactKind::Virtual);

    conv_->show(std::move(msgs), gui::qs(c->name));
    bool failed = conv_->messages()->hasFailed() || sendFailed_.value(current_);
    retryAct_->setEnabled(failed && !c->destroyed);

    if (c->destroyed) setBanner(tr("The pad for this contact is destroyed. Exchange a new pad in person."), false, true);
    else if (!c->media_present) setBanner(tr("Insert pad media. You cannot send to this contact now."), false, true);
    else if (failed) setBanner(tr("A message was not sent. Retry sends the same ciphertext again."), true, true);
    else if (c->send_left == 0) setBanner(tr("The pad is used up. Exchange a new pad in person."), false, true);
    else if (low) setBanner(tr("Less than 10% of the pad remains. Exchange a new pad in person soon."), false, true);
    else setBanner(QString(), false, false);

    canSend_ = !linkOpen_ && !c->destroyed && c->media_present && c->send_left > 0;
    refreshComposer();

    if (canMarkRead() && c->unread) {
        gui::guarded(this, tr("DCypher"), [&] { host_->m().mark_read(id); });  // the timers start here
        refreshContacts();
    }
}

void MainWindow::refreshComposer() {
    int bytes = input_->toPlainText().toUtf8().size();
    bool tooLong = bytes > int(MAX_BODY);
    counter_->setVisible(bytes >= kCounterFrom);
    counter_->setText(tr("%1 / 4,000 bytes").arg(gui::grouped(uint64_t(bytes))));
    counter_->setStyleSheet(tooLong ? "color: #c62828; font-weight: bold;" : QString());
    input_->setEnabled(canSend_ || !input_->toPlainText().isEmpty());
    send_->setEnabled(canSend_ && !tooLong && !input_->toPlainText().trimmed().isEmpty());
}

void MainWindow::updateNetStatus() {
    if (!host_) return;
    if (host_->online()) netLabel_->setText(tr("● Connected"));
    else if (!host_->networkProblem().isEmpty()) netLabel_->setText(tr("○ Not connected: %1").arg(host_->networkProblem()));
    else netLabel_->setText(tr("○ Connecting..."));
}

// ---------------------------------------------------------------------------
// Actions
// ---------------------------------------------------------------------------

bool MainWindow::eventFilter(QObject* obj, QEvent* e) {
    if (obj == input_ && e->type() == QEvent::KeyPress) {
        auto* k = static_cast<QKeyEvent*>(e);
        if (k->key() == Qt::Key_Return || k->key() == Qt::Key_Enter) {
            if (k->modifiers() & Qt::ShiftModifier) input_->insertPlainText(QStringLiteral("\n"));
            else sendMessage();
            return true;
        }
    }
    return QMainWindow::eventFilter(obj, e);
}

void MainWindow::changeEvent(QEvent* e) {
    QMainWindow::changeEvent(e);
    if (e->type() == QEvent::ActivationChange && isActiveWindow() && host_) refreshConversation();
}

void MainWindow::closeEvent(QCloseEvent* e) {
    e->ignore();
    Q_EMIT quitRequested();
}

void MainWindow::sendMessage() {
    if (!host_ || current_.isEmpty() || !send_->isEnabled()) return;
    QString text = input_->toPlainText();
    text.replace(QChar::LineSeparator, QLatin1Char('\n')).replace(QChar::ParagraphSeparator, QLatin1Char('\n'));
    while (text.endsWith(QLatin1Char('\n'))) text.chop(1);
    if (text.trimmed().isEmpty()) return;
    std::string body = text.toStdString();
    if (body.size() > MAX_BODY) return;
    Id16 id = gui::bytesToId(current_);
    if (!gui::guarded(this, tr("Message not sent"), [&] { host_->m().send_text(id, body); })) {
        refreshConversation();
        return;
    }
    {
        QSignalBlocker block(input_);
        input_->clear();
    }
    drafts_.remove(current_);
    refreshConversation();
    conv_->scrollToBottom();
    refreshContacts();
}

void MainWindow::retry() {
    if (!host_ || current_.isEmpty()) return;
    sendFailed_.remove(current_);
    gui::guarded(this, tr("Retry"), [&] { host_->m().retry(gui::bytesToId(current_)); });
    refreshConversation();
}

void MainWindow::renameContact() {
    if (!host_ || current_.isEmpty()) return;
    bool ok = false;
    QString name = QInputDialog::getText(this, tr("Rename contact"), tr("New name:"), QLineEdit::Normal, name_->text(), &ok);
    if (!ok) return;
    gui::guarded(this, tr("Rename contact"), [&] { host_->m().rename_contact(gui::bytesToId(current_), name.toStdString()); });
}

void MainWindow::destroyPad() {
    if (!host_ || current_.isEmpty()) return;
    if (!gui::confirmTyped(this, tr("Destroy pad"),
                           tr("Destroy the pad for %1? This shreds all unused pad bytes for this contact. "
                              "You cannot undo it.").arg(name_->text()),
                           QStringLiteral("DESTROY")))
        return;
    gui::guarded(this, tr("Destroy pad"), [&] { host_->m().destroy_pad(gui::bytesToId(current_)); });
}

void MainWindow::timerChanged(int index) {
    if (!host_ || current_.isEmpty() || index < 0) return;
    uint32_t s = timer_->itemData(index).toUInt();
    gui::guarded(this, tr("Timer"), [&] { host_->m().set_timer(gui::bytesToId(current_), s); });
    refreshConversation();
}

void MainWindow::importPad(bool link) {
    if (!host_) return;
    ImportDialog d(host_.get(), link, this);
    if (d.exec() == QDialog::Accepted && !d.contactId().isEmpty()) {
        refreshContacts();
        selectContact(d.contactId());
        refreshContacts();
    }
}

void MainWindow::openSettings() {
    if (!host_) return;
    SettingsDialog d(host_.get(), this);
    int r = d.exec();
    if (d.panicRequested()) {
        Q_EMIT panicRequested();
        return;
    }
    if (r == QDialog::Accepted) {
        updateNetStatus();
        refreshContacts();
        refreshConversation();
    }
}

void MainWindow::notifyNewMessage() {
    // "New message" only: no sender and no text (Section 8.2).
    QProcess::startDetached(QStringLiteral("notify-send"), {QStringLiteral("DCypher"), QStringLiteral("New message")});
    QApplication::alert(this);
}

void MainWindow::showShortcuts() {
    QMessageBox::information(this, tr("Keyboard shortcuts"),
                             tr("Enter: send\n"
                                "Shift+Enter: new line\n"
                                "Alt+1 / Alt+2 / Alt+3: contacts / messages / text field\n"
                                "Ctrl+C in the messages: copy the selected message (cleared after 60 s)\n"
                                "Ctrl+N: import a pad\n"
                                "Ctrl+R: retry sending\n"
                                "F2: rename contact\n"
                                "Ctrl+,: settings\n"
                                "Ctrl+L: lock\n"
                                "Ctrl+Q: quit"));
}

void MainWindow::showAbout() {
    if (!host_) return;
    QMessageBox::about(this, tr("About DCypher"),
                       tr("DCypher: a 1-to-1 text messenger with a one-time pad.\n\n"
                          "Account ID: %1\n\n"
                          "Not reviewed. Do not use this for real secrets before the independent security review.")
                           .arg(gui::qs(hex(host_->m().account_id()))));
}
