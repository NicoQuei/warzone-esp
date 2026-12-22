#pragma once

#include <functional>
#include <memory>

#include <windows.h>
#include <d2d1_1.h>
#include <d3d11.h>
#include <dcomp.h>
#include <dwrite.h>
#include <dxgi1_2.h>
#include <wrl/client.h>

namespace render {

using Microsoft::WRL::ComPtr;

struct FrameContext {
    ID2D1DeviceContext* d2d = nullptr;
    IDWriteFactory*     dwrite = nullptr;
    float               width = 0.0f;   // DIPs
    float               height = 0.0f;  // DIPs
};

// Transparent, click-through, topmost overlay built on:
//   WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW
//   HWND_TOPMOST
//   D3D11 swapchain for composition + DirectComposition + Direct2D
//
// WDA_EXCLUDEFROMCAPTURE is applied by default: the overlay is excluded from
// screenshots and PrintWindow() captures, which is the most common path for
// anti-cheat to compare what's drawn on your screen against what the game is
// rendering.
class Overlay {
public:
    using Painter = std::function<void(const FrameContext&)>;

    Overlay();
    ~Overlay();

    Overlay(const Overlay&) = delete;
    Overlay& operator=(const Overlay&) = delete;

    bool create(const wchar_t* class_name);
    void run(Painter paint);
    void request_exit() { exit_requested_ = true; }
    void toggle_visible();

private:
    bool init_d3d();
    bool init_d2d();
    bool init_composition();
    bool resize(UINT w, UINT h);
    void paint_frame(const Painter& paint);
    void follow_foreground();

    static LRESULT CALLBACK wnd_proc(HWND, UINT, WPARAM, LPARAM);

    HWND                             hwnd_{nullptr};
    UINT                             width_{0};
    UINT                             height_{0};
    bool                             exit_requested_{false};
    bool                             visible_{true};

    ComPtr<ID3D11Device>             d3d_;
    ComPtr<ID3D11DeviceContext>      d3d_ctx_;
    ComPtr<IDXGISwapChain1>          swap_;
    ComPtr<IDCompositionDevice>      dcomp_dev_;
    ComPtr<IDCompositionTarget>      dcomp_target_;
    ComPtr<IDCompositionVisual>      dcomp_visual_;

    ComPtr<ID2D1Factory1>            d2d_factory_;
    ComPtr<ID2D1Device>              d2d_dev_;
    ComPtr<ID2D1DeviceContext>       d2d_ctx_;
    ComPtr<ID2D1Bitmap1>             d2d_target_;

    ComPtr<IDWriteFactory>           dwrite_;
};

} // namespace render
