#pragma once

#include "../../core/Finding.h"
#include "../../core/CancellationToken.h"
#include <QList>
#include <QUrl>

class WebAuditEngine final {
public:
    struct Options {
        int timeoutMs = 5000;
        bool inspectSecurityHeaders = true;
        bool inspectCertificate = true;
        bool inspectCommonExposurePaths = true;
        bool inspectInputParameters = true;
    };

    // Performs a single non-destructive HEAD request. The guard is checked
    // immediately before and after the request; redirects are not followed.
    QList<Finding> audit(const QUrl &url, const ScopeGuard &scopeGuard,
                         const Options &options,
                         const CancellationTokenPtr &cancel = {}) const;
    QList<Finding> audit(const QUrl &url, const ScopeGuard &scopeGuard) const
    {
        return audit(url, scopeGuard, Options{}, CancellationTokenPtr{});
    }
};
