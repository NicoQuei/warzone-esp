#include "render/drawing.h"

#include <algorithm>

#include <wrl/client.h>

namespace render {
namespace {

using Microsoft::WRL::ComPtr;

D2D1_COLOR_F to_d2d(cfg::Color c) {
    // Premultiplied alpha (swap chain is BGRA pre-mult).
    return D2D1::ColorF(c.r * c.a, c.g * c.a, c.b * c.a, c.a);
}

std::wstring widen(std::string_view s) {
    std::wstring out;
    out.reserve(s.size());
    for (char ch : s) out.push_back(static_cast<wchar_t>(static_cast<unsigned char>(ch)));
    return out;
}

ComPtr<ID2D1SolidColorBrush> brush(const FrameContext& fc, cfg::Color c) {
    ComPtr<ID2D1SolidColorBrush> b;
    fc.d2d->CreateSolidColorBrush(to_d2d(c), b.GetAddressOf());
    return b;
}

ComPtr<IDWriteTextFormat> text_format(const FrameContext& fc, float size) {
    ComPtr<IDWriteTextFormat> f;
    fc.dwrite->CreateTextFormat(L"Segoe UI", nullptr,
                                DWRITE_FONT_WEIGHT_SEMI_BOLD,
                                DWRITE_FONT_STYLE_NORMAL,
                                DWRITE_FONT_STRETCH_NORMAL,
                                size, L"en-us", f.GetAddressOf());
    if (f) {
        f->SetTextAlignment(DWRITE_TEXT_ALIGNMENT_LEADING);
        f->SetParagraphAlignment(DWRITE_PARAGRAPH_ALIGNMENT_NEAR);
    }
    return f;
}

} // namespace

Draw::Draw(const FrameContext& fc) : fc_(fc) {}

void Draw::line(float x1, float y1, float x2, float y2, cfg::Color c, float thickness) const {
    auto b = brush(fc_, c);
    if (!b) return;
    fc_.d2d->DrawLine(D2D1::Point2F(x1, y1), D2D1::Point2F(x2, y2), b.Get(), thickness);
}

void Draw::rect(float x, float y, float w, float h, cfg::Color c, float thickness) const {
    auto b = brush(fc_, c);
    if (!b) return;
    fc_.d2d->DrawRectangle(D2D1::RectF(x, y, x + w, y + h), b.Get(), thickness);
}

void Draw::filled_rect(float x, float y, float w, float h, cfg::Color c) const {
    auto b = brush(fc_, c);
    if (!b) return;
    fc_.d2d->FillRectangle(D2D1::RectF(x, y, x + w, y + h), b.Get());
}

void Draw::box_outlined(float x, float y, float w, float h,
                        cfg::Color edge, cfg::Color fill) const {
    if (fill.a > 0.001f) filled_rect(x, y, w, h, fill);
    rect(x, y, w, h, edge, 1.5f);
}

void Draw::health_bar(float x, float y, float w, float h,
                      int health, int max_health,
                      cfg::Color full, cfg::Color empty) const {
    const int clamped_max = std::max(1, max_health);
    const float ratio = std::clamp(static_cast<float>(health) / clamped_max, 0.0f, 1.0f);

    filled_rect(x, y, w, h, {0.0f, 0.0f, 0.0f, 0.6f});
    const float fh = h * ratio;
    const float fy = y + (h - fh);

    cfg::Color lerp{
        empty.r + (full.r - empty.r) * ratio,
        empty.g + (full.g - empty.g) * ratio,
        empty.b + (full.b - empty.b) * ratio,
        1.0f,
    };
    filled_rect(x, fy, w, fh, lerp);
    rect(x, y, w, h, {0.0f, 0.0f, 0.0f, 1.0f}, 1.0f);
}

void Draw::text(float x, float y, std::string_view s, cfg::Color c,
                float size, bool outline) const {
    if (s.empty()) return;
    auto fmt = text_format(fc_, size);
    if (!fmt) return;

    const auto ws = widen(s);
    const auto rect = D2D1::RectF(x - 8.0f, y - 2.0f, x + 4096.0f, y + size + 4.0f);

    if (outline) {
        auto shadow = brush(fc_, {0.0f, 0.0f, 0.0f, 1.0f});
        if (shadow) {
            for (int dx = -1; dx <= 1; ++dx) {
                for (int dy = -1; dy <= 1; ++dy) {
                    if (dx == 0 && dy == 0) continue;
                    auto r = D2D1::RectF(rect.left + dx, rect.top + dy,
                                         rect.right + dx, rect.bottom + dy);
                    fc_.d2d->DrawTextW(ws.c_str(), static_cast<UINT32>(ws.size()),
                                       fmt.Get(), r, shadow.Get(),
                                       D2D1_DRAW_TEXT_OPTIONS_CLIP);
                }
            }
        }
    }

    auto fg = brush(fc_, c);
    if (fg) {
        fc_.d2d->DrawTextW(ws.c_str(), static_cast<UINT32>(ws.size()),
                           fmt.Get(), rect, fg.Get(),
                           D2D1_DRAW_TEXT_OPTIONS_CLIP);
    }
}

} // namespace render
