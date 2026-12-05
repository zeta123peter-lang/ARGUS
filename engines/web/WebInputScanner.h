#pragma once
#include "../../core/Finding.h"
#include "../../core/CancellationToken.h"
#include <QList>
#include <QUrl>

// Low-impact GET-only probes for reflected input and verbose SQL errors.
// Findings are candidates; no exploit payloads, state changes or POST requests are used.
class WebInputScanner final {
public:
    struct Options { int timeoutMs = 2500; int maxBodyBytes = 16384; int maxParameters = 5; };
    QList<Finding> scan(const QUrl &url, const ScopeGuard &scopeGuard,
                        const Options &options,
                        const CancellationTokenPtr &cancel = {}) const;
};
