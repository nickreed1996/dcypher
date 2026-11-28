#include "conversation_view.h"

#include "common.h"

#include <QApplication>
#include <QClipboard>
#include <QKeyEvent>
#include <QPainter>
#include <QScrollBar>
#include <QTextLayout>

#include <climits>
#include <cmath>

using namespace dcy;

namespace {

constexpr int kPad = 8;      // inside the bubble
constexpr int kMargin = 6;   // around the bubble
constexpr int kGap = 2;      // between text and meta line

QTextOption wrapOption() {
    QTextOption o;
    o.setWrapMode(QTextOption::WrapAtWordBoundaryOrAnywhere);
    return o;
}

// The size of plain text wrapped at `width`, as drawText draws it.
QSize measure(const QFont& font, const QString& text, int width) {
    QTextLayout layout(text, font);
    layout.setTextOption(wrapOption());
    layout.beginLayout();
    qreal h = 0, w = 0;
    for (;;) {
        QTextLine line = layout.createLine();
        if (!line.isValid()) break;
        line.setLineWidth(width);
        line.setPosition(QPointF(0, h));
        h += line.height();
        w = std::max(w, line.naturalTextWidth());
    }
    layout.endLayout();
    return QSize(int(std::ceil(w)), int(std::ceil(h)));
}

QFont metaFont(const QFont& base) {
    QFont f = base;
    f.setPointSizeF(base.pointSizeF() > 0 ? base.pointSizeF() * 0.85 : 8);
    return f;
}

}  // namespace

// ---------------------------------------------------------------------------

int MessageModel::rowCount(const QModelIndex& parent) const { return parent.isValid() ? 0 : int(msgs_.size()); }

QString MessageModel::meta(const MessageInfo& m) const {
    QString s = gui::clockText(m.time);
    if (m.outgoing) s += QStringLiteral(" · ") + gui::statusText(m.status);
    if (m.expire) s += QStringLiteral(" · disappears after %1").arg(gui::timerText(m.expire));
    return s;
}

QVariant MessageModel::data(const QModelIndex& index, int role) const {
    if (!index.isValid() || index.row() >= int(msgs_.size())) return {};
    const MessageInfo& m = msgs_[size_t(index.row())];
    const QString& text = text_[size_t(index.row())];
    switch (role) {
    case Qt::DisplayRole:
        return text;
    case Qt::AccessibleTextRole: {
        QString who = m.outgoing ? tr("You") : contact_;
        QString plain = text;
        plain.replace(QChar::LineSeparator, QLatin1Char(' '));
        return QStringLiteral("%1, %2: %3").arg(who, meta(m), plain);
    }
    case Qt::ToolTipRole:
        return QDateTime::fromMSecsSinceEpoch(qint64(m.time)).toString(Qt::TextDate);
    case OutgoingRole:
        return m.outgoing;
    case MetaRole:
        return meta(m);
    case FailedRole:
        return m.outgoing && m.status == MsgStatus::Failed;
    default:
        return {};
    }
}

void MessageModel::setMessages(std::vector<MessageInfo> msgs, const QString& contactName) {
    bool same = msgs.size() == msgs_.size() && contactName == contact_;
    for (size_t i = 0; same && i < msgs.size(); i++) same = msgs[i].id == msgs_[i].id;
    if (same) {
        for (size_t i = 0; i < msgs.size(); i++) {
            if (msgs[i].status != msgs_[i].status) {
                msgs_[i].status = msgs[i].status;
                QModelIndex ix = index(int(i));
                Q_EMIT dataChanged(ix, ix);
            }
        }
        return;
    }
    beginResetModel();
    contact_ = contactName;
    msgs_ = std::move(msgs);
    text_.clear();
    text_.reserve(msgs_.size());
    for (auto& m : msgs_) {
        QString t = gui::displayText(m.body, true);
        t.replace(QLatin1Char('\n'), QChar::LineSeparator);
        text_.push_back(t);
    }
    endResetModel();
}

void MessageModel::clear() {
    beginResetModel();
    msgs_.clear();
    text_.clear();
    contact_.clear();
    endResetModel();
}

bool MessageModel::hasFailed() const {
    for (auto& m : msgs_)
        if (m.outgoing && m.status == MsgStatus::Failed) return true;
    return false;
}

// ---------------------------------------------------------------------------

BubbleDelegate::Geo BubbleDelegate::layout(const QStyleOptionViewItem& opt, const QModelIndex& index, int width) const {
    QString text = index.data(Qt::DisplayRole).toString();
    QString meta = index.data(MessageModel::MetaRole).toString();
    bool out = index.data(MessageModel::OutgoingRole).toBool();
    int maxText = std::max(80, int(width * 0.72) - 2 * kPad);
    QSize t = measure(opt.font, text, maxText);
    QSize mt = measure(metaFont(opt.font), meta, maxText);
    int innerW = std::max(t.width(), mt.width());
    int bw = innerW + 2 * kPad;
    int bh = t.height() + kGap + mt.height() + 2 * kPad;
    int x = out ? width - kMargin - bw : kMargin;
    Geo g;
    g.bubble = QRect(x, kMargin, bw, bh);
    g.text = QRect(x + kPad, kMargin + kPad, innerW, t.height());
    g.meta = QRect(x + kPad, g.text.bottom() + 1 + kGap, innerW, mt.height());
    return g;
}

QSize BubbleDelegate::sizeHint(const QStyleOptionViewItem& opt, const QModelIndex& index) const {
    int width = view_->viewport()->width();
    Geo g = layout(opt, index, width);
    return QSize(width, g.bubble.height() + 2 * kMargin);
}

void BubbleDelegate::paint(QPainter* p, const QStyleOptionViewItem& opt, const QModelIndex& index) const {
    p->save();
    p->setRenderHint(QPainter::Antialiasing);
    Geo g = layout(opt, index, opt.rect.width());
    g.bubble.translate(opt.rect.topLeft());
    g.text.translate(opt.rect.topLeft());
    g.meta.translate(opt.rect.topLeft());

    bool out = index.data(MessageModel::OutgoingRole).toBool();
    bool failed = index.data(MessageModel::FailedRole).toBool();
    const QPalette& pal = opt.palette;
    QColor bg = out ? pal.color(QPalette::Highlight) : pal.color(QPalette::AlternateBase);
    QColor fg = out ? pal.color(QPalette::HighlightedText) : pal.color(QPalette::Text);
    if (!out && bg == pal.color(QPalette::Base)) bg = pal.color(QPalette::Button);
    p->setPen(failed ? QPen(QColor(200, 40, 40), 2) : Qt::NoPen);
    p->setBrush(bg);
    p->drawRoundedRect(g.bubble, 10, 10);
    if (opt.state & QStyle::State_Selected) {
        p->setPen(QPen(pal.color(QPalette::Text), 2, Qt::DotLine));
        p->setBrush(Qt::NoBrush);
        p->drawRoundedRect(g.bubble.adjusted(-3, -3, 3, 3), 12, 12);
    }

    p->setPen(fg);
    p->setFont(opt.font);
    p->drawText(QRectF(g.text), index.data(Qt::DisplayRole).toString(), wrapOption());
    QColor metaColor = fg;
    metaColor.setAlphaF(0.75);
    p->setPen(failed ? QColor(200, 40, 40) : metaColor);
    p->setFont(metaFont(opt.font));
    p->drawText(QRectF(g.meta), index.data(MessageModel::MetaRole).toString(), wrapOption());
    p->restore();
}

// ---------------------------------------------------------------------------

ConversationView::ConversationView(QWidget* parent) : QListView(parent), model_(new MessageModel(this)) {
    setModel(model_);
    setItemDelegate(new BubbleDelegate(this));
    setSelectionMode(QAbstractItemView::SingleSelection);
    setVerticalScrollMode(QAbstractItemView::ScrollPerPixel);
    setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    setResizeMode(QListView::Adjust);
    setUniformItemSizes(false);
    setFrameShape(QFrame::NoFrame);
    setEditTriggers(QAbstractItemView::NoEditTriggers);
    setAccessibleName(tr("Messages"));
    setAccessibleDescription(tr("Use the arrow keys to read messages. Ctrl+C copies the selected message."));
}

void ConversationView::show(std::vector<MessageInfo> msgs, const QString& contactName) {
    QScrollBar* sb = verticalScrollBar();
    bool atEnd = sb->value() >= sb->maximum() - 4;
    model_->setMessages(std::move(msgs), contactName);
    if (atEnd) scrollToBottom();
}

void ConversationView::keyPressEvent(QKeyEvent* e) {
    if (e->matches(QKeySequence::Copy)) {
        QModelIndex ix = currentIndex();
        if (ix.isValid()) {
            QString t = ix.data(Qt::DisplayRole).toString();
            t.replace(QChar::LineSeparator, QLatin1Char('\n'));
            QApplication::clipboard()->setText(t);
        }
        return;
    }
    QListView::keyPressEvent(e);
}

void ConversationView::resizeEvent(QResizeEvent* e) {
    QListView::resizeEvent(e);
    scheduleDelayedItemsLayout();  // the bubble heights depend on the width
}
