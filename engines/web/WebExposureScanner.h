#pragma once
#include "../../core/CancellationToken.h"
#include "../../core/Finding.h"
#include <QList>
#include <QUrl>

// Low-impact, read-only checks for common accidentally exposed web resources.
// Response bodies are inspected in memory only and are never stored in findings.
class WebExposureScanner final {
public:
    struct Options { int timeoutMs = 1800; int maxBodyBytes = 8192; };
    QList<Finding> scan(const QUrl &baseUrl, const ScopeGuard &scopeGuard,
                        const Options &options,
                        const CancellationTokenPtr &cancel = {}) const;
};
