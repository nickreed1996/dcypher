#include "common.h"

#include <QComboBox>
#include <QInputDialog>

namespace gui {

QString timerText(uint32_t s) {
    if (s == 0) return QStringLiteral("off");
    if (s % 604800 == 0) return QStringLiteral("%1 w").arg(s / 604800);
    if (s % 86400 == 0) return QStringLiteral("%1 d").arg(s / 86400);
    if (s % 3600 == 0) return QStringLiteral("%1 h").arg(s / 3600);
    if (s % 60 == 0) return QStringLiteral("%1 min").arg(s / 60);
    return QStringLiteral("%1 s").arg(s);
}

QString displayText(const std::string& body, bool keepNewlines) {
    QString s = qs(dcy::sanitize_text(body, keepNewlines));
    QString out;
    out.reserve(s.size());
    for (QChar c : s) {
        ushort u = c.unicode();
        // Bidirectional embedding, override and isolate characters, and the
        // zero-width marks that can hide or reorder text.
        if ((u >= 0x202A && u <= 0x202E) || (u >= 0x2066 && u <= 0x2069) || u == 0x200E || u == 0x200F ||
            u == 0x061C)
            continue;
        out.append(c);
    }
    return out;
}

bool guarded(QWidget* parent, const QString& title, const std::function<void()>& f) {
    try {
        f();
        return true;
    } catch (const std::exception& e) {
        QMessageBox::warning(parent, title, qs(e.what()));
        return false;
    }
}

void fillTimerBox(QComboBox* box, uint32_t current) {
    QSignalBlocker block(box);
    box->clear();
    const uint32_t choices[] = {0, 30, 300, 3600, 28800, 86400, 604800, 2419200};
    bool found = false;
    for (uint32_t s : choices) {
        if (!found && current != 0 && current < s) {
            box->addItem(timerText(current), current);
            found = true;
        }
        box->addItem(timerText(s), s);
        found = found || s == current;
    }
    if (!found) box->addItem(timerText(current), current);
    box->setCurrentIndex(box->findData(current));
}

bool confirmTyped(QWidget* parent, const QString& title, const QString& text, const QString& word) {
    bool ok = false;
    QString got = QInputDialog::getText(parent, title, text + QStringLiteral("\n\n") +
                                        QObject::tr("Type %1 to confirm:").arg(word), QLineEdit::Normal, QString(), &ok);
    return ok && got.trimmed() == word;
}

QString padRemainingText(const dcy::ContactInfo& c) {
    if (c.destroyed) return QStringLiteral("Pad destroyed");
    double pct = c.slots ? 100.0 * double(c.send_left) / double(c.slots) : 0.0;
    return QStringLiteral("Pad remaining: %1% (about %2 messages)").arg(pct, 0, 'f', 1).arg(grouped(c.send_left));
}

}  // namespace gui
