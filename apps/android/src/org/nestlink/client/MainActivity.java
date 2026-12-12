package org.nestlink.client;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.KeyguardManager;
import android.content.res.Configuration;
import android.graphics.Bitmap;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Bundle;
import android.text.InputType;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.webkit.CookieManager;
import android.webkit.RenderProcessGoneDetail;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Button;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.ProgressBar;
import android.widget.TextView;
import java.util.Locale;
import java.util.UUID;

/** A controller only: no capture, input injection, native JS bridge or permission grants. */
public final class MainActivity extends Activity {
    private static final int INK = 0xff172d33;
    private static final int TEAL = 0xff06766b;
    private WebView browser;
    private FrameLayout root;
    private View fullscreen;
    private WebChromeClient.CustomViewCallback fullscreenCallback;
    private boolean chinese;
    private String pendingOrigin;
    private ConsoleOrigin console;
    private String taskId;
    private String initialPath;
    private boolean resumed;
    private boolean restoring;
    private int reloads;
    private int rendererFailures;
    private final Runnable reopen = () -> {
        if (console != null && browser == null && foreground()) showConsole();
    };

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        chinese = Locale.getDefault().getLanguage().equals("zh");
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        root = new FrameLayout(this);
        root.setBackgroundColor(0xfff2f6f6);
        root.setOnApplyWindowInsetsListener((v, insets) -> {
            v.setPadding(insets.getSystemWindowInsetLeft(), insets.getSystemWindowInsetTop(),
                    insets.getSystemWindowInsetRight(), insets.getSystemWindowInsetBottom());
            return insets;
        });
        setContentView(root);
        if (state != null && state.containsKey("console")) {
            try {
                console = new ConsoleOrigin(state.getString("console", ""));
                taskId = UUID.fromString(state.getString("activity", "")).toString();
                initialPath = state.getBoolean("tunnels") ? "/tunnels" : "/";
                pendingOrigin = console.url;
                restoring = true;
                // Nothing is loaded over the Android lock screen. onResume or
                // the first unlocked focus event will reconstruct the WebView.
                return;
            } catch (IllegalArgumentException invalid) {
                console = null;
            }
        }
        launcher(null);
    }

    private String text(String zh, String en) { return chinese ? zh : en; }
    private int dp(int value) { return Math.round(value * getResources().getDisplayMetrics().density); }

    private TextView label(LinearLayout parent, String value, int sp, boolean bold) {
        TextView label = new TextView(this);
        label.setText(value);
        label.setTextSize(sp);
        label.setTextColor(INK);
        if (bold) label.setTypeface(Typeface.DEFAULT_BOLD);
        label.setPadding(0, dp(12), 0, dp(6));
        parent.addView(label);
        return label;
    }

    private void action(LinearLayout parent, String title, boolean primary, View.OnClickListener click) {
        Button button = new Button(this);
        GradientDrawable shape = new GradientDrawable();
        shape.setCornerRadius(dp(8));
        shape.setColor(primary ? TEAL : Color.WHITE);
        button.setBackground(shape);
        button.setText(title);
        button.setAllCaps(false);
        button.setTextColor(primary ? Color.WHITE : TEAL);
        button.setOnClickListener(click);
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(-1, dp(54));
        params.topMargin = dp(14);
        parent.addView(button, params);
    }

    private void launcher(String error) {
        root.removeCallbacks(reopen);
        console = null;
        taskId = null;
        restoring = false;
        reloads = 0;
        rendererFailures = 0;
        closeConsole();
        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        LinearLayout panel = new LinearLayout(this);
        panel.setOrientation(LinearLayout.VERTICAL);
        panel.setGravity(Gravity.CENTER_VERTICAL);
        panel.setPadding(dp(26), dp(18), dp(26), dp(26));
        ImageView icon = new ImageView(this);
        icon.setImageResource(R.drawable.nestlink);
        panel.addView(icon, dp(54), dp(54));
        label(panel, "NestLink", 30, true);
        label(panel, text("连接你的 Windows 电脑，或管理已有穿透。", "Control a Windows PC or manage your tunnels."), 16, false);
        label(panel, text("管理服务器", "Management server"), 14, true);
        EditText address = new EditText(this);
        address.setSingleLine();
        address.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        address.setHint("https://console.example.com");
        address.setText(pendingOrigin != null ? pendingOrigin : getPreferences(MODE_PRIVATE).getString("origin", ""));
        address.setSelection(address.length());
        address.setTextColor(INK);
        address.setHintTextColor(0xff556970);
        address.setTextSize(16);
        panel.addView(address);
        if (error != null) label(panel, error, 14, false).setTextColor(0xffac3046);
        action(panel, text("远程控制", "Remote desktop"), true, v -> open(address, "/"));
        action(panel, text("管理穿透", "Manage tunnels"), false, v -> open(address, "/tunnels"));
        label(panel, text("仅连接你信任的 HTTPS 服务器。此设备不会成为被控端。", "Only use a trusted HTTPS server. This device cannot be controlled remotely."), 13, false);
        scroll.addView(panel);
        root.addView(scroll);
    }

    private void open(EditText address, String path) {
        final ConsoleOrigin server;
        try {
            server = new ConsoleOrigin(address.getText().toString());
        } catch (IllegalArgumentException invalid) {
            address.setError(text("请输入完整的 HTTPS 服务器地址，不含路径。", "Enter an HTTPS origin without a path."));
            return;
        }
        pendingOrigin = server.url;
        console = server;
        taskId = UUID.randomUUID().toString();
        initialPath = path;
        showConsole();
    }

    private void showConsole() {
        final ConsoleOrigin server = console;
        root.removeCallbacks(reopen);
        root.removeAllViews();
        WebView view = new WebView(this);
        browser = view;
        WebSettings settings = view.getSettings();
        settings.setAllowFileAccess(false);
        settings.setAllowContentAccess(false);
        settings.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        settings.setSafeBrowsingEnabled(true);
        settings.setDomStorageEnabled(true);
        settings.setJavaScriptEnabled(true);
        settings.setMediaPlaybackRequiresUserGesture(false);
        CookieManager.getInstance().setAcceptThirdPartyCookies(view, false);
        ProgressBar progress = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        progress.setIndeterminate(true);
        progress.setContentDescription(text("正在连接服务器…", "Connecting to the server…"));
        // WebView only offers the page's Fullscreen API if both callbacks exist.
        // Keep the authenticated WebView mounted; rotation must not reload it.
        view.setWebChromeClient(new WebChromeClient() {
            @Override public void onShowCustomView(View content, CustomViewCallback callback) {
                String url = view == browser ? view.getUrl() : null;
                if (fullscreen != null || !foreground()
                        || url == null || !server.permits(url)) {
                    callback.onCustomViewHidden();
                    return;
                }
                fullscreen = content;
                fullscreenCallback = callback;
                root.addView(content, ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT);
                content.requestFocus();
            }

            @Override public void onHideCustomView() {
                if (view == browser) clearFullscreen();
            }
        });
        view.setWebViewClient(new WebViewClient() {
            @Override public boolean shouldOverrideUrlLoading(WebView current, WebResourceRequest request) {
                return !server.permits(request.getUrl().toString());
            }

            @Override public void onPageStarted(WebView current, String url, Bitmap icon) {
                if (current == browser && !server.permits(url)) {
                    current.stopLoading();
                    launcher(text("已阻止跳转到其他服务器。", "Blocked navigation to another server."));
                }
            }

            @Override public void onPageFinished(WebView current, String url) {
                if (current != browser || !server.permits(url)) return;
                progress.setVisibility(View.GONE);
                restoring = false;
                reloads = 0;
                notifyVisibility();
                getPreferences(MODE_PRIVATE).edit().putString("origin", server.url).apply();
            }

            @Override public void onReceivedHttpError(WebView current, WebResourceRequest request,
                    WebResourceResponse response) {
                if (current != browser || !request.isForMainFrame()) return;
                launcher(text("无法打开控制台，请检查服务器地址和 Web 部署。", "Check the server address and Web deployment.")
                        + " (HTTP " + response.getStatusCode() + ")");
            }

            @Override public void onReceivedError(WebView current, WebResourceRequest request, WebResourceError error) {
                if (current == browser && request.isForMainFrame()) {
                    int code = error.getErrorCode();
                    boolean transientError = code == ERROR_CONNECT || code == ERROR_HOST_LOOKUP
                            || code == ERROR_TIMEOUT || code == ERROR_IO;
                    if (restoring && transientError && reloads < 6) {
                        closeConsole();
                        showRetry();
                        root.postDelayed(reopen, 1000L << reloads++);
                        return;
                    }
                    launcher(text("连接失败，请检查网络、地址和证书。", "Connection failed. Check the server, network and certificate."));
                }
            }

            @Override public boolean onRenderProcessGone(WebView current, RenderProcessGoneDetail detail) {
                if (current != browser) return true;
                // The old renderer can no longer load URLs or run JavaScript.
                clearFullscreen();
                browser = null;
                root.removeAllViews();
                current.destroy();
                if (++rendererFailures > 2) {
                    launcher(text("请更新系统 WebView 后重试。", "Update Android System WebView and try again."));
                } else {
                    restoring = true;
                    showRetry();
                    root.post(reopen);
                }
                return true;
            }
        });
        root.addView(view, ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT);
        root.addView(progress, new FrameLayout.LayoutParams(-1, dp(5), Gravity.TOP));
        // A non-secret activity identifier stays in the fragment, never in HTTP
        // requests. A new launch, Back or changing servers gets a different ID.
        view.loadUrl(server.url + initialPath + "#nl-activity=" + taskId);
    }

    private void showRetry() {
        LinearLayout panel = new LinearLayout(this);
        panel.setOrientation(LinearLayout.VERTICAL);
        panel.setGravity(Gravity.CENTER);
        panel.setPadding(dp(24), dp(16), dp(24), dp(16));
        label(panel, text("正在恢复连接…", "Resuming connection…"), 18, true);
        action(panel, text("取消", "Cancel"), false, v -> launcher(null));
        root.addView(panel);
    }

    private boolean foreground() {
        KeyguardManager guard = getSystemService(KeyguardManager.class);
        return resumed && hasWindowFocus() && guard != null && !guard.isKeyguardLocked();
    }

    private void notifyVisibility() {
        if (browser == null || console == null) return;
        String url = browser.getUrl();
        if (url == null || !console.permits(url)) return;
        // One-way lifecycle hints. No native JS bridge, URLs or session data.
        String paused = foreground() ? "false" : "true";
        browser.evaluateJavascript("document.documentElement.toggleAttribute('data-nestlink-paused',"
                + paused + ");window.dispatchEvent(new Event('nestlink-visibility'));", null);
    }

    @Override protected void onSaveInstanceState(Bundle state) {
        super.onSaveInstanceState(state);
        if (console != null) {
            state.putString("console", console.url);
            state.putString("activity", taskId);
            state.putBoolean("tunnels", "/tunnels".equals(initialPath));
        }
    }

    @Override protected void onPause() {
        resumed = false;
        notifyVisibility();
        if (browser != null) browser.onPause();
        super.onPause();
    }

    @Override protected void onResume() {
        super.onResume();
        resumed = true;
        if (browser != null) browser.onResume();
        if (foreground()) {
            reopen.run();
            notifyVisibility();
        }
    }

    @Override public void onWindowFocusChanged(boolean focused) {
        super.onWindowFocusChanged(focused);
        if (focused && foreground()) reopen.run();
        if (focused || !resumed) notifyVisibility();
    }

    @Override public void onConfigurationChanged(Configuration configuration) {
        super.onConfigurationChanged(configuration);
        // The cutout and system bars can move to either edge in landscape.
        root.requestApplyInsets();
        root.requestLayout();
    }

    private void clearFullscreen() {
        if (fullscreen != null) root.removeView(fullscreen);
        fullscreen = null;
        fullscreenCallback = null;
    }

    private void closeConsole() {
        clearFullscreen();
        WebView previous = browser;
        browser = null;
        root.removeAllViews();
        if (previous != null) {
            previous.stopLoading();
            previous.destroy();
        }
    }

    @Override public void onBackPressed() {
        if (fullscreenCallback != null) {
            WebChromeClient.CustomViewCallback callback = fullscreenCallback;
            clearFullscreen();
            callback.onCustomViewHidden();
        } else if (browser == null && console != null) {
            launcher(null);
        } else if (browser == null) {
            super.onBackPressed();
        } else if (browser.canGoBack()) {
            browser.goBack();
        } else {
            new AlertDialog.Builder(this)
                    .setMessage(text("返回服务器选择？正在进行的连接会中断，账号不会退出。", "Return to server selection? This disconnects sessions without signing out."))
                    .setNegativeButton(android.R.string.cancel, null)
                    .setPositiveButton(android.R.string.ok, (dialog, which) -> launcher(null)).show();
        }
    }

    @Override protected void onDestroy() {
        root.removeCallbacks(reopen);
        console = null;
        closeConsole();
        super.onDestroy();
    }
}
