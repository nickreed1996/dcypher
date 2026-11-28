// MainWindow (Section 9): contacts on the left, the open conversation on the
// right. Screens and input only; all cryptography is in the engine.
#pragma once
#include "engine_host.h"

#include <QMainWindow>
#include <QMap>

class ConversationView;
class QComboBox;
class QFrame;
class QLabel;
class QListWidget;
class QPlainTextEdit;
class QPushButton;
class QStackedWidget;
class QToolButton;

class MainWindow : public QMainWindow {
    Q_OBJECT
public:
    explicit MainWindow(std::unique_ptr<EngineHost> host, QWidget* parent = nullptr);
    ~MainWindow() override;

    EngineHost* host() { return host_.get(); }
    // Stops and closes the session. The window must be deleted after this.
    void shutdown();
    void wipeAndShutdown();

Q_SIGNALS:
    void lockRequested();
    void panicRequested();
    void quitRequested();

protected:
    bool eventFilter(QObject* obj, QEvent* e) override;
    void changeEvent(QEvent* e) override;
    void closeEvent(QCloseEvent* e) override;

private:
    void buildMenus();
    QWidget* buildContacts();
    QWidget* buildConversation();

    void onEngineEvent(int type, const QByteArray& contact, const QString& text);
    void refreshContacts();
    void doRefreshContacts();
    void refreshConversation();
    void refreshComposer();
    void selectContact(const QByteArray& id);
    void setBanner(const QString& text, bool retry, bool warning);
    void updateNetStatus();

    void importPad(bool link);
    void openSettings();
    void sendMessage();
    void retry();
    void renameContact();
    void destroyPad();
    void timerChanged(int index);
    void showShortcuts();
    void showAbout();
    void notifyNewMessage();
    bool canMarkRead() const;

    std::unique_ptr<EngineHost> host_;
    QByteArray current_;                       // the open contact, or empty
    QMap<QByteArray, QString> drafts_;          // unsent text per contact
    QMap<QByteArray, bool> sendFailed_;         // a send failed and was not retried
    bool linkOpen_ = false;
    bool canSend_ = false;
    bool contactsQueued_ = false;

    QListWidget* contacts_;
    QStackedWidget* stack_;
    QLabel* name_;
    QLabel* pad_;
    QLabel* timerLabel_;
    QComboBox* timer_;
    QToolButton* details_;
    QFrame* banner_;
    QLabel* bannerText_;
    QPushButton* retryBtn_;
    ConversationView* conv_;
    QWidget* composer_;
    QLabel* linkNote_;
    QPlainTextEdit* input_;
    QLabel* counter_;
    QPushButton* send_;
    QLabel* netLabel_;
    QAction* lockAct_;
    QAction* retryAct_;
    QAction* renameAct_;
    QAction* destroyAct_;
};
