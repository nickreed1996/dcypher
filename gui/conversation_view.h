// The open conversation: a list of text bubbles (Section 9).
//
// The text is drawn with QPainter::drawText, which never interprets markup.
// No label with automatic rich-text detection shows contact text, and links
// are not rendered or opened (Section 6.1). Each message is one list item, so
// a screen reader reads it with its sender, time and status, and arrow keys
// move between messages. Ctrl+C copies the selected message (the clipboard is
// cleared after 60 seconds, see ClipboardGuard).
#pragma once
#include "messenger.h"

#include <QAbstractListModel>
#include <QListView>
#include <QStyledItemDelegate>

class MessageModel : public QAbstractListModel {
    Q_OBJECT
public:
    enum Role { OutgoingRole = Qt::UserRole + 1, MetaRole, FailedRole };

    using QAbstractListModel::QAbstractListModel;
    int rowCount(const QModelIndex& parent = QModelIndex()) const override;
    QVariant data(const QModelIndex& index, int role) const override;

    // Replaces the list. Keeps the rows when only a status changed.
    void setMessages(std::vector<dcy::MessageInfo> msgs, const QString& contactName);
    void clear();
    bool hasFailed() const;

private:
    QString meta(const dcy::MessageInfo& m) const;
    std::vector<dcy::MessageInfo> msgs_;
    std::vector<QString> text_;  // display text, made safe once
    QString contact_;
};

class BubbleDelegate : public QStyledItemDelegate {
    Q_OBJECT
public:
    explicit BubbleDelegate(QListView* view) : QStyledItemDelegate(view), view_(view) {}
    void paint(QPainter* p, const QStyleOptionViewItem& opt, const QModelIndex& index) const override;
    QSize sizeHint(const QStyleOptionViewItem& opt, const QModelIndex& index) const override;

private:
    struct Geo {
        QRect bubble, text, meta;
    };
    Geo layout(const QStyleOptionViewItem& opt, const QModelIndex& index, int width) const;
    QListView* view_;
};

class ConversationView : public QListView {
    Q_OBJECT
public:
    explicit ConversationView(QWidget* parent = nullptr);
    MessageModel* messages() { return model_; }
    // Shows the messages and scrolls to the end if the view was at the end.
    void show(std::vector<dcy::MessageInfo> msgs, const QString& contactName);

protected:
    void keyPressEvent(QKeyEvent* e) override;
    void resizeEvent(QResizeEvent* e) override;

private:
    MessageModel* model_;
};
