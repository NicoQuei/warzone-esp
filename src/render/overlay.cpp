#include "render/overlay.h"

#include <algorithm>

#include "config/settings.h"

namespace render {
namespace {

Overlay* g_overlay = nullptr;

} // namespace

Overlay::Overlay() { g_overlay = this; }

Overlay::~Overlay() {
    if (hwnd_) DestroyWindow(hwnd_);
    g_overlay = nullptr;
}

LRESULT CALLBACK Overlay::wnd_proc(HWND h, UINT msg, WPARAM w, LPARAM l) {
    switch (msg) {
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    case WM_SIZE:
        if (g_overlay) g_overlay->resize(LOWORD(l), HIWORD(l));
        return 0;
    default:
        return DefWindowProcW(h, msg, w, l);
    }
}

bool Overlay::create(const wchar_t* class_name) {
    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = &Overlay::wnd_proc;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.lpszClassName = class_name;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    if (!RegisterClassExW(&wc)) return false;

    const auto& s = cfg::kSettings;
    DWORD ex_style = WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_TOPMOST | WS_EX_TOOLWINDOW;
    if (s.noactivate_window) ex_style |= WS_EX_NOACTIVATE;

    const int screen_w = GetSystemMetrics(SM_CXSCREEN);
    const int screen_h = GetSystemMetrics(SM_CYSCREEN);

    hwnd_ = CreateWindowExW(
        ex_style,
        class_name, L"",
        WS_POPUP,
        0, 0, screen_w, screen_h,
        nullptr, nullptr, wc.hInstance, nullptr);
    if (!hwnd_) return false;

    // Hide from screenshots / anti-cheat captures.
    if (s.exclude_from_capture) {
        SetWindowDisplayAffinity(hwnd_, WDA_EXCLUDEFROMCAPTURE);
    }

    if (!init_d3d()) return false;
    if (!init_d2d()) return false;
    if (!init_composition()) return false;
    if (!resize(screen_w, screen_h)) return false;

    SetWindowPos(hwnd_, HWND_TOPMOST, 0, 0, screen_w, screen_h,
                 SWP_NOACTIVATE | SWP_SHOWWINDOW);
    return true;
}

bool Overlay::init_d3d() {
    UINT flags = D3D11_CREATE_DEVICE_BGRA_SUPPORT;
#ifdef _DEBUG
    flags |= D3D11_CREATE_DEVICE_DEBUG;
#endif

    D3D_FEATURE_LEVEL fl;
    HRESULT hr = D3D11CreateDevice(
        nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, flags,
        nullptr, 0, D3D11_SDK_VERSION,
        d3d_.GetAddressOf(), &fl, d3d_ctx_.GetAddressOf());
    return SUCCEEDED(hr);
}

bool Overlay::init_d2d() {
    HRESULT hr = D2D1CreateFactory(
        D2D1_FACTORY_TYPE_SINGLE_THREADED,
        __uuidof(ID2D1Factory1),
        reinterpret_cast<void**>(d2d_factory_.GetAddressOf()));
    if (FAILED(hr)) return false;

    ComPtr<IDXGIDevice> dxgi_dev;
    if (FAILED(d3d_.As(&dxgi_dev))) return false;

    hr = d2d_factory_->CreateDevice(dxgi_dev.Get(), d2d_dev_.GetAddressOf());
    if (FAILED(hr)) return false;

    hr = d2d_dev_->CreateDeviceContext(D2D1_DEVICE_CONTEXT_OPTIONS_NONE,
                                       d2d_ctx_.GetAddressOf());
    if (FAILED(hr)) return false;

    hr = DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED,
                             __uuidof(IDWriteFactory),
                             reinterpret_cast<IUnknown**>(dwrite_.GetAddressOf()));
    return SUCCEEDED(hr);
}

bool Overlay::init_composition() {
    ComPtr<IDXGIDevice> dxgi_dev;
    if (FAILED(d3d_.As(&dxgi_dev))) return false;

    HRESULT hr = DCompositionCreateDevice(dxgi_dev.Get(),
                                          __uuidof(IDCompositionDevice),
                                          reinterpret_cast<void**>(dcomp_dev_.GetAddressOf()));
    if (FAILED(hr)) return false;

    hr = dcomp_dev_->CreateTargetForHwnd(hwnd_, TRUE, dcomp_target_.GetAddressOf());
    if (FAILED(hr)) return false;

    hr = dcomp_dev_->CreateVisual(dcomp_visual_.GetAddressOf());
    if (FAILED(hr)) return false;
    return true;
}

bool Overlay::resize(UINT w, UINT h) {
    if (w == 0 || h == 0) return true;
    if (w == width_ && h == height_ && swap_) return true;

    width_ = w;
    height_ = h;

    d2d_ctx_->SetTarget(nullptr);
    d2d_target_.Reset();

    ComPtr<IDXGIDevice> dxgi_dev;
    if (FAILED(d3d_.As(&dxgi_dev))) return false;

    ComPtr<IDXGIAdapter> adapter;
    if (FAILED(dxgi_dev->GetAdapter(adapter.GetAddressOf()))) return false;

    ComPtr<IDXGIFactory2> factory;
    if (FAILED(adapter->GetParent(IID_PPV_ARGS(factory.GetAddressOf())))) return false;

    DXGI_SWAP_CHAIN_DESC1 scd{};
    scd.Width            = w;
    scd.Height           = h;
    scd.Format           = DXGI_FORMAT_B8G8R8A8_UNORM;
    scd.SampleDesc.Count = 1;
    scd.BufferUsage      = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    scd.BufferCount      = 2;
    scd.SwapEffect       = DXGI_SWAP_EFFECT_FLIP_SEQUENTIAL;
    scd.AlphaMode        = DXGI_ALPHA_MODE_PREMULTIPLIED;

    swap_.Reset();
    if (FAILED(factory->CreateSwapChainForComposition(dxgi_dev.Get(), &scd, nullptr,
                                                      swap_.GetAddressOf()))) {
        return false;
    }

    if (FAILED(dcomp_visual_->SetContent(swap_.Get()))) return false;
    if (FAILED(dcomp_target_->SetRoot(dcomp_visual_.Get()))) return false;
    if (FAILED(dcomp_dev_->Commit())) return false;

    ComPtr<IDXGISurface> surface;
    if (FAILED(swap_->GetBuffer(0, IID_PPV_ARGS(surface.GetAddressOf())))) return false;

    D2D1_BITMAP_PROPERTIES1 bp = D2D1::BitmapProperties1(
        D2D1_BITMAP_OPTIONS_TARGET | D2D1_BITMAP_OPTIONS_CANNOT_DRAW,
        D2D1::PixelFormat(DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED));
    if (FAILED(d2d_ctx_->CreateBitmapFromDxgiSurface(surface.Get(), &bp,
                                                     d2d_target_.GetAddressOf()))) {
        return false;
    }
    d2d_ctx_->SetTarget(d2d_target_.Get());
    return true;
}

void Overlay::follow_foreground() {
    // Resize to match the primary monitor the game is on. A full-screen game
    // is almost always on the primary monitor's full resolution; multi-mon
    // and exclusive-fullscreen edge cases are left to the caller.
    const int screen_w = GetSystemMetrics(SM_CXSCREEN);
    const int screen_h = GetSystemMetrics(SM_CYSCREEN);
    if (screen_w != static_cast<int>(width_) || screen_h != static_cast<int>(height_)) {
        MoveWindow(hwnd_, 0, 0, screen_w, screen_h, FALSE);
        resize(screen_w, screen_h);
    }
}

void Overlay::paint_frame(const Painter& paint) {
    if (!visible_) return;

    d2d_ctx_->BeginDraw();
    d2d_ctx_->SetTransform(D2D1::Matrix3x2F::Identity());
    d2d_ctx_->Clear(D2D1::ColorF(0, 0, 0, 0));

    FrameContext fc;
    fc.d2d = d2d_ctx_.Get();
    fc.dwrite = dwrite_.Get();
    fc.width  = static_cast<float>(width_);
    fc.height = static_cast<float>(height_);
    paint(fc);

    HRESULT hr = d2d_ctx_->EndDraw();
    if (SUCCEEDED(hr)) {
        swap_->Present(1, 0);
        dcomp_dev_->Commit();
    }
}

void Overlay::toggle_visible() {
    visible_ = !visible_;
    if (!visible_) {
        // Clear the swap chain so nothing is left on screen.
        d2d_ctx_->BeginDraw();
        d2d_ctx_->Clear(D2D1::ColorF(0, 0, 0, 0));
        d2d_ctx_->EndDraw();
        swap_->Present(1, 0);
        dcomp_dev_->Commit();
    }
}

void Overlay::run(Painter paint) {
    const auto& s = cfg::kSettings;
    MSG msg{};

    while (!exit_requested_) {
        while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
            if (msg.message == WM_QUIT) { exit_requested_ = true; break; }
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        if (GetAsyncKeyState(s.key_exit) & 1) { exit_requested_ = true; }
        if (GetAsyncKeyState(s.key_toggle_overlay) & 1) { toggle_visible(); }

        follow_foreground();
        paint_frame(paint);
        Sleep(1); // yield; the real pacing is DWM's vsync via Present
    }
}

} // namespace render
