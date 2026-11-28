// ClipboardGuard: clears text that this program put on the clipboard after
// 60 seconds (Section 8.2), and at lock and exit. On X11 this includes the
// primary selection, which selecting text fills.
#pragma once
#include <QClipboard>
#include <QObject>
#include <QTimer>

class ClipboardGuard : public QObject {
    Q_OBJECT
public:
    static constexpr int kClearMs = 60 * 1000;

    explicit ClipboardGuard(QObject* parent = nullptr);
    // Clears now each clipboard that this program owns.
    void clearOwned();

private:
    void changed(QClipboard::Mode mode);
    QTimer clip_, sel_;
};
