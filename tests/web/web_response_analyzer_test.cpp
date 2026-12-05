#include "../../engines/web/WebResponseAnalyzer.h"
#include <iostream>
#include <string>
static int failures = 0;
static void check(bool ok, const char *name) { if (ok) std::cout << "PASS: " << name << '\n'; else { std::cerr << "FAIL: " << name << '\n'; ++failures; } }
int main() {
    using Analyzer = argus::web::WebResponseAnalyzer;
    const auto weak = Analyzer::analyze({{"Server", "nginx/1.2"}, {"Set-Cookie", "sid=abc; Path=/"}, {"X-Powered-By", "PHP"}}, true);
    auto has = [&](const std::vector<argus::web::HeaderFinding> &v, const std::string &code) { for (const auto &f : v) if (f.code == code) return true; return false; };
    check(has(weak, "CSP_MISSING") && has(weak, "HSTS_MISSING"), "missing browser security headers detected");
    check(has(weak, "COOKIE_SECURE_MISSING") && has(weak, "COOKIE_HTTPONLY_MISSING") && has(weak, "COOKIE_SAMESITE_MISSING"), "cookie attribute gaps detected");
    check(has(weak, "SERVER_HEADER_EXPOSED") && has(weak, "X_POWERED_BY_EXPOSED"), "technology disclosure detected without copying values");
    const auto strong = Analyzer::analyze({{"Content-Security-Policy", "default-src 'self'"}, {"X-Content-Type-Options", "nosniff"}, {"Referrer-Policy", "no-referrer"}, {"Permissions-Policy", "camera=()"}, {"Strict-Transport-Security", "max-age=31536000"}, {"Set-Cookie", "sid=x; Secure; HttpOnly; SameSite=Lax"}}, true);
    check(!has(strong, "CSP_MISSING") && !has(strong, "HSTS_MISSING"), "complete HTTPS policy is not flagged as missing");
    check(!has(strong, "COOKIE_SECURE_MISSING") && !has(strong, "COOKIE_HTTPONLY_MISSING") && !has(strong, "COOKIE_SAMESITE_MISSING"), "secure cookie attributes are recognized");
    const auto plain = Analyzer::analyze({}, false);
    check(!has(plain, "HSTS_MISSING"), "HSTS is not required for plain HTTP response");
    return failures ? 1 : 0;
}
