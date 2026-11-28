#include "clipboard_guard.h"

#include <QGuiApplication>

ClipboardGuard::ClipboardGuard(QObject* parent) : QObject(parent) {
    for (QTimer* t : {&clip_, &sel_}) {
        t->setSingleShot(true);
        t->setInterval(kClearMs);
    }
    QClipboard* cb = QGuiApplication::clipboard();
    connect(cb, &QClipboard::changed, this, &ClipboardGuard::changed);
    connect(&clip_, &QTimer::timeout, this, [cb] {
        if (cb->ownsClipboard()) cb->clear(QClipboard::Clipboard);
    });
    connect(&sel_, &QTimer::timeout, this, [cb] {
        if (cb->supportsSelection() && cb->ownsSelection()) cb->clear(QClipboard::Selection);
    });
}

void ClipboardGuard::changed(QClipboard::Mode mode) {
    QClipboard* cb = QGuiApplication::clipboard();
    if (mode == QClipboard::Clipboard) {
        if (cb->ownsClipboard()) clip_.start();  // restarts the 60 seconds
        else clip_.stop();
    } else if (mode == QClipboard::Selection) {
        if (cb->ownsSelection()) sel_.start();
        else sel_.stop();
    }
}

void ClipboardGuard::clearOwned() {
    QClipboard* cb = QGuiApplication::clipboard();
    if (cb->ownsClipboard()) cb->clear(QClipboard::Clipboard);
    if (cb->supportsSelection() && cb->ownsSelection()) cb->clear(QClipboard::Selection);
    clip_.stop();
    sel_.stop();
}
