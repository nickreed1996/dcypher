// Small helpers that the GUI files share.
#pragma once
#include "messenger.h"

#include <QByteArray>
#include <QDateTime>
#include <QMessageBox>
#include <QString>
#include <QWidget>

#include <functional>

class QComboBox;

namespace gui {

inline QByteArray idToBytes(const dcy::Id16& id) {
    return QByteArray(reinterpret_cast<const char*>(id.data()), int(id.size()));
}

inline dcy::Id16 bytesToId(const QByteArray& b) {
    dcy::Id16 id{};
    if (b.size() == int(id.size())) memcpy(id.data(), b.constData(), id.size());
    return id;
}

inline QString qs(const std::string& s) { return QString::fromStdString(s); }

// 15444015 -> "15,444,015"
inline QString grouped(uint64_t v) {
    QString s = QString::number(v);
    for (int i = s.size() - 3; i > 0; i -= 3) s.insert(i, ',');
    return s;
}

inline QString clockText(uint64_t ms) {
    if (!ms) return QString();
    QDateTime t = QDateTime::fromMSecsSinceEpoch(qint64(ms));
    if (t.date() == QDate::currentDate()) return t.toString("HH:mm");
    return t.toString("yyyy-MM-dd HH:mm");
}

inline QString statusText(dcy::MsgStatus s) {
    switch (s) {
    case dcy::MsgStatus::Pending: return QStringLiteral("sending");
    case dcy::MsgStatus::Sent: return QStringLiteral("sent");
    case dcy::MsgStatus::Delivered: return QStringLiteral("delivered");
    case dcy::MsgStatus::Read: return QStringLiteral("read");
    case dcy::MsgStatus::Failed: return QStringLiteral("not sent");
    }
    return QString();
}

QString timerText(uint32_t seconds);

// Text from a contact, made safe to show as plain text (Section 6.1): no
// control characters, and no bidirectional override characters that could
// make the text look different from what it is.
QString displayText(const std::string& body, bool keepNewlines);

// Runs `f`. If it throws, shows the error in a message box and returns false.
bool guarded(QWidget* parent, const QString& title, const std::function<void()>& f);

// Fills a combo box with the disappearing-message timer choices; the data of
// each item is the time in seconds. A value that is not a choice is added.
void fillTimerBox(QComboBox* box, uint32_t current);

// Asks the user to type `word` to confirm a destructive action.
bool confirmTyped(QWidget* parent, const QString& title, const QString& text, const QString& word);

// Pad remaining as "99.9% (about 15,444,000 messages)".
QString padRemainingText(const dcy::ContactInfo& c);

}  // namespace gui
