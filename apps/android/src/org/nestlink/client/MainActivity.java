package org.nestlink.client;

import android.app.Activity;
import android.app.AlertDialog;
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

/** A controller only: no capture, input injection, native JS bridge or permission grants. */
public final class MainActivity extends Activity {
    private static final int INK = 0xff162643;
    private static final int PURPLE = 0xff5146ce;
    private WebView browser;
    private FrameLayout root;
    private boolean chinese;
    private String pendingOrigin;

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        chinese = Locale.getDefault().getLanguage().equals("zh");
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        root = new FrameLayout(this);
        root.setBackgroundColor(0xfff3f6fa);
        root.setOnApplyWindowInsetsListener((v, insets) -> {
            v.setPadding(insets.getSystemWindowInsetLeft(), insets.getSystemWindowInsetTop(),
                    insets.getSystemWindowInsetRight(), insets.getSystemWindowInsetBottom());
            return insets;
        });
        setContentView(root);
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
        shape.setCornerRadius(dp(12));
        shape.setColor(primary ? PURPLE : Color.WHITE);
        button.setBackground(shape);
        button.setText(title);
        button.setAllCaps(false);
        button.setTextColor(primary ? Color.WHITE : PURPLE);
        button.setOnClickListener(click);
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(-1, dp(54));
        params.topMargin = dp(14);
        parent.addView(button, params);
    }

    private void launcher(String error) {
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
        address.setHintTextColor(0xff52637b);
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
                    launcher(text("连接失败，请检查网络、地址和证书。", "Connection failed. Check the server, network and certificate."));
                }
            }
        });
        root.addView(view, ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT);
        root.addView(progress, new FrameLayout.LayoutParams(-1, dp(5), Gravity.TOP));
        view.loadUrl(server.url + path);
    }

    private void closeConsole() {
        WebView previous = browser;
        browser = null;
        root.removeAllViews();
        if (previous != null) {
            previous.stopLoading();
            previous.destroy();
        }
    }

    @Override public void onBackPressed() {
        if (browser == null) {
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
        closeConsole();
        super.onDestroy();
    }
}
